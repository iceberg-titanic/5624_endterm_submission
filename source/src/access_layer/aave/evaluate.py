"""Validate an untrusted planner result, then independently verify the wallet effects."""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass

from ..chain.rpc import RPCError
from access_layer.helpers import mac
from access_layer.helpers import snapshot_of
from access_layer.clarification_handling.thread import turn_mac
from ..world import SESSION_KEY
from .calls import TOKENS, build_calls, validate_calls
from .intent import Refusal, check_plan
from .market import MarketError
from .network import binding

WAD = 10**18
# MarketError codes whose message is about the user's position or the market (shown as is); others get a generic line
USER_MARKET_CODES = frozenset({"AAVE_CHAIN", "AAVE_ACCOUNT", "AAVE_RESERVE_STATUS", "AAVE_RESERVE_CAP", "AAVE_WALLET_BALANCE",
                               "AAVE_LIQUIDITY", "AAVE_SUPPLY_BALANCE", "AAVE_DEBT_BALANCE", "AAVE_RISK_PRICES",
                               "AAVE_BORROW_DISABLED", "AAVE_BORROW_CAPACITY", "AAVE_GAS", "AAVE_PRICE"})
CHAIN_FAILURES = (RuntimeError, OSError)   # transport/provider failures (timeouts, resets) from market reads


@dataclass(frozen=True)
class Policy:
    # This is a local wallet policy. The planner cannot set these fields.
    min_health_factor: int = 125 * WAD // 100
    max_total_debt_usd8: int = 5_000 * 10**8
    max_fee_per_gas: int = 60 * 10**9
    priority_fee: int = 10**9
    max_gas_per_call: int = 1_000_000
    ttl: int = 180

    @classmethod
    def from_env(cls):
        floor_bps = int(os.getenv("ACCESS_LAYER_AAVE_MIN_HF_BPS", "12500"))
        debt_usd = int(os.getenv("ACCESS_LAYER_AAVE_MAX_DEBT_USD", "5000"))
        if not 10_000 <= floor_bps <= 1_000_000 or not 0 <= debt_usd <= 10**9:
            raise ValueError("Invalid local Aave health-factor floor or total debt limit")
        return cls(min_health_factor=floor_bps * WAD // 10_000, max_total_debt_usd8=debt_usd * 10**8)


RULES = {
    "A01": "Authenticated request, snapshot and wallet policy",
    "A02": "Closed action schema, user instruction and value provenance",
    "A03": "Pinned market, asset and connected account",
    "A04": "Independent decoding of every call and permission",
    "A05": "Successful ordered simulation and verified position effects",
    "A06": "Wallet risk and fee limits",
    "A07": "Review bound to account, ordered calls, flags and expiry",
}


class DecisionError(ValueError):
    def __init__(self, code, detail):
        super().__init__(detail)
        self.code = code


def capacity(snap):
    scale = 10**snap.decimals
    units = min(snap.pool_liquidity, snap.available_borrows_base * scale // snap.price_base)
    cap = ((snap.config >> 80) & ((1 << 36) - 1)) * scale
    if cap:
        units = min(units, max(0, cap - snap.total_debt))
    if (not snap.config & (1 << 56) or snap.config & ((1 << 57) | (1 << 60))
            or not (snap.config & (1 << 58) or snap.emode) or not snap.trusted_risk_prices):
        units = 0
    return {"asset": snap.symbol, "decimals": snap.decimals, "upper_bound_units": units,
            "collateral_based_headroom_usd8": snap.available_borrows_base,
            "detail": "Upper bound from collateral, liquidity and reserve cap. The exact amount must pass wallet policy and simulation."}


def digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def verify_envelope(env, state):
    turn = env["turn"]
    if not env.get("in_process") and (turn_mac(turn) != turn.get("mac") or mac(SESSION_KEY, state["policy"]) != state.get("policy_mac")):
        raise DecisionError("AUTHENTICATION_FAILED", "I couldn't confirm that this request and your wallet policy are authentic.")
    if env.get("thread"):
        # A transfer clarification is not authority for a protocol operation.
        raise Refusal("NEW_REQUEST_REQUIRED", "Please type the full Aave request again as a new message.", "CLARIFY")
    if snapshot_of(turn["text"], env.get("content", [])) != env["snapshot"]:
        raise DecisionError("STALE_SNAPSHOT", "Your request changed while I was preparing it. Send it again.")
    return turn


def priced_transactions(calls, gas_used, snap, policy):
    if len(gas_used) != len(calls) or any(type(g) is not int or g <= 0 for g in gas_used):
        raise DecisionError("SIMULATION_FAILED", "I couldn't simulate this transaction to measure its network fee.")
    max_fee = 2 * snap.base_fee + policy.priority_fee
    if max_fee > policy.max_fee_per_gas:
        raise DecisionError("FEE_LIMIT", "The network fee right now is above your wallet's fee limit.")
    out = []
    for index, (call, used) in enumerate(zip(calls, gas_used)):
        gas = (used * 125 + 99) // 100 + 10_000
        if gas > policy.max_gas_per_call:
            raise DecisionError("FEE_LIMIT", "This transaction needs more gas than your wallet's gas limit allows.")
        out.append(dict(call, type=2, nonce=snap.nonce + index, gas=gas,
                        maxFeePerGas=max_fee, maxPriorityFeePerGas=policy.priority_fee))
    if sum(tx["gas"] * max_fee for tx in out) > snap.native_balance:
        raise DecisionError("GAS_FUNDS", "Your ETH balance can't cover the maximum network fee.")
    return out


def risk_policy(action, before, after, policy):
    if action == "borrow" and (after["health_factor"] is None or after["debt_base"] <= 0):
        raise DecisionError("MISSING_RISK_DATA", "I couldn't verify the health factor this borrow would leave you with.")
    if action in ("borrow", "withdraw"):
        hf = after["health_factor"]
        increases_risk = action == "borrow" or (
            before["health_factor"] is not None and hf is not None and hf < before["health_factor"])
        if increases_risk and hf is not None and hf < policy.min_health_factor:
            raise DecisionError("HEALTH_FACTOR_FLOOR", "This action would lower the position beyond the wallet's risk limit.")
    if action == "borrow" and after["debt_base"] > policy.max_total_debt_usd8:
        raise DecisionError("DEBT_LIMIT", "The resulting debt exceeds the wallet's total exposure limit.")


def evaluate(env, state, market, now, policy=Policy()):
    stage = "A01"
    trace = []
    debug = None   # the raw check message when the reply replaces it with a generic line
    def passed():
        trace.append({"id": stage, "title": RULES[stage], "status": "PASS"})

    try:
        turn = verify_envelope(env, state)
        passed()
        stage = "A02"
        intent = check_plan(env["llm_raw"], turn["text"], turn["n"], env["snapshot"], turn.get("pasted", []))
        passed()
        stage = "A03"
        account = state["wallet"]["account"]
        if state["wallet"]["chain_id"] != 1:
            raise DecisionError("WRONG_CHAIN", "Switch the wallet to Ethereum mainnet (chain 1) for Aave.")
        snap = market.snapshot(account, intent.symbol)
        passed()
        stage = "A04"
        calls = build_calls(intent.action, intent.symbol, intent.units, account, snap.allowance)
        decoded = validate_calls(calls, intent.action, intent.symbol, intent.units, account, snap.allowance)
        passed()
        stage = "A05"
        sim = market.simulate(snap, calls, intent.action, intent.units)
        before, after = sim["before"], sim["after"]
        passed()
        stage = "A06"
        risk_policy(intent.action, before, after, policy)
        transactions = priced_transactions(calls, sim["gas_units"], snap, policy)
        flags = []
        if intent.action == "borrow":
            flags.append("VARIABLE_DEBT")
        if len(calls) > 1:
            flags.append("TOKEN_APPROVAL")
        if before["collateral_enabled"] != after["collateral_enabled"]:
            flags.append("COLLATERAL_STATUS_CHANGE")
        passed()
        stage = "A07"
        packet = {
            "request_id": env["request_id"], "turn": turn["n"], "snapshot": env["snapshot"],
            "market": "ethereum-core-v3", "account": account, "chain_id": 1,
            "action": intent.action, "asset": intent.symbol, "amount": intent.amount,
            "decimals": TOKENS[intent.symbol]["decimals"], "units": intent.units,
            "block": snap.block_number, "block_hash": snap.block_hash, "network": binding(market),
            "expires_at": now + policy.ttl,
            "before": before, "after": after, "allowance_before": snap.allowance,
            "borrow_rate_ray": snap.borrow_rate_ray, "supply_rate_ray": snap.supply_rate_ray,
            "decoded": decoded, "transactions": transactions, "flags": flags, "policy": asdict(policy),
        }
        review_hash = digest(packet)
        passed()
        return {"verdict": "FLAG" if flags else "ALLOW", "rules": trace, "review": packet,
                "digest": review_hash, "code": "READY_FOR_REVIEW", "reply": "Ready for your review in the wallet."}
    except Refusal as exc:
        code, detail, verdict = exc.code, exc.detail, exc.verdict
        if verdict == "READ_ONLY" and exc.query and exc.symbol and state["wallet"]["chain_id"] == 1:
            try:
                snap = market.snapshot(state["wallet"]["account"], exc.symbol)
                if exc.query == "position":
                    answer = {"asset": exc.symbol, "decimals": snap.decimals, "supplied_units": snap.supplied,
                              "debt_units": snap.debt, "health_factor_wad": snap.health_factor}
                else:
                    answer = capacity(snap)
                trace.append({"id": stage, "title": RULES[stage], "status": verdict})
                return {"verdict": verdict, "code": code, "reply": detail, "review": None, "digest": None,
                        "rules": trace, "answer": {**answer, "block": snap.block_number}}
            except (ValueError, TypeError, KeyError, AttributeError, RPCError, *CHAIN_FAILURES):
                detail = "I couldn't read your current Aave position right now."
    except DecisionError as exc:
        code, detail, verdict = exc.code, str(exc), "REJECT"
    except MarketError as exc:
        # market checks that describe the user's position or the market keep their sentence; the rest are
        # consistency checks on chain data the user cannot act on
        code, verdict, debug = exc.code, "REJECT", str(exc)
        detail = str(exc) if code in USER_MARKET_CODES else "I couldn't verify this transaction against the Aave market."
    except (RPCError, *CHAIN_FAILURES):
        # A provider timeout or dropped connection is not a verdict: refuse without echoing the error text
        # (it can hold the RPC URL).
        code, detail, verdict = "CHAIN_UNAVAILABLE", "I couldn't read the chain to check this transaction. Try again shortly.", "REJECT"
    except (ValueError, TypeError, KeyError, IndexError, OverflowError, AttributeError, ArithmeticError):
        code, detail, verdict = "VALIDATION_FAILED", "I couldn't prepare this request correctly. Try again, or rephrase it.", "REJECT"
    trace.append({"id": stage, "title": RULES[stage], "status": verdict, "code": code})
    reply = ("I didn't prepare any Aave transaction. " + detail) if verdict == "REJECT" else detail
    out = {"verdict": verdict, "rules": trace, "review": None, "digest": None, "code": code, "reply": reply}
    if debug is not None:
        out["detail"] = debug
    return out
