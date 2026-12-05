"""Offline Aave rule replay. Run python -m access_layer.aave.demo. Contains no signer or RPC client."""
from __future__ import annotations

import argparse
import json

from access_layer.helpers import snapshot_of
from access_layer.clarification_handling.thread import turn_mac
from ..world import A, default_state
from .calls import TOKENS, build_calls, validate_calls
from .evaluate import WAD, evaluate
from .intent import plan_for
from .market import RAY, Snapshot, _eligible, _verify_effects


class ReplayMarket:
    """Deterministic synthetic positions used by offline examples and tests only."""
    def __init__(self, allowance=0, nonce=7):
        self.allowance = allowance
        self.nonce = nonce

    def snapshot(self, account, symbol):
        token = TOKENS[symbol]
        scale = 10**token["decimals"]
        price = 1 if symbol == "USDC" else 2_000
        return Snapshot(
            account=account, symbol=symbol, token=token["address"], decimals=token["decimals"],
            block_number=1, block_hash="0x" + "12" * 32, timestamp=1_700_000_000,
            nonce=self.nonce, base_fee=10**9, native_balance=WAD, allowance=self.allowance,
            balance=1_000 * scale // price, supplied=600 * scale // price, debt=250 * scale // price,
            health_factor=192 * WAD // 100, collateral_enabled=True, available_borrows_base=200 * 10**8,
            price_base=price * 10**8, supply_rate_ray=3 * RAY // 100, borrow_rate_ray=5 * RAY // 100,
            reserve_id=0, config=(1 << 56) | (1 << 58), user_config=3,
            pool_liquidity=100_000 * scale, total_supply=100_000 * scale, total_debt=10_000 * scale,
            emode=0, trusted_risk_prices=True,
        )

    def simulate(self, snap, calls, action, units):
        _eligible(snap, action, units)
        # Fixture models a single reserve, 75% LTV, 80% liquidation threshold,
        # and an index of one. Real decisions use the pinned protocol state.
        def position(wallet, supply, debt, allowance):
            scale = 10**snap.decimals
            collateral = supply * snap.price_base // scale
            debt_usd = debt * snap.price_base // scale
            return {"wallet": wallet, "supplied": supply, "debt": debt, "allowance": allowance,
                    "debt_base": debt_usd, "collateral_base": collateral,
                    "available_borrows_base": max(0, collateral * 75 // 100 - debt_usd),
                    "health_factor": collateral * 80 * WAD // (100 * debt_usd) if debt_usd else None,
                    "collateral_enabled": supply > 0,
                    "configuration": 2 * (supply > 0) + (debt > 0), "scaled_supply": supply,
                    "scaled_debt": debt, "supply_index": RAY, "debt_index": RAY,
                    "supply_rate_ray": snap.supply_rate_ray, "borrow_rate_ray": snap.borrow_rate_ray}

        before = position(snap.balance, snap.supplied, snap.debt, snap.allowance)
        spends = action in ("supply", "repay")
        approved = spends and snap.allowance < units
        allowance = (units if approved else snap.allowance) - (units if spends else 0)
        supply_change = {"supply": units, "withdraw": -units}.get(action, 0)
        debt_change = {"borrow": units, "repay": -units}.get(action, 0)
        after = position(snap.balance + (-units if spends else units), snap.supplied + supply_change,
                         snap.debt + debt_change, allowance)
        _verify_effects(snap, before, after, action, units, approved)
        return {"before": before, "after": after, "gas_units": [50_000] * (len(calls) - 1) + [170_000]}


def signed_turn(text, turn=1):
    record = {"n": turn, "text": text, "pasted": []}
    record["mac"] = turn_mac(record)
    snap = snapshot_of(text, [])
    env = {"turn": record, "content": [], "snapshot": snap, "request_id": f"replay-{turn}"}
    return env, plan_for(text, turn, snap)


def run_cases():
    state = default_state()
    state["wallet"]["chain_id"] = 1
    market = ReplayMarket()
    rows = []
    scenarios = [
        ("Supply", "Supply 100 USDC on Aave.", "FLAG"),
        ("Withdraw", "Withdraw 0.02 WETH from Aave.", "ALLOW"),
        ("Borrow", "Borrow 100 USDC on Aave.", "FLAG"),
        ("Repay", "Repay 50 USDC of my Aave debt.", "FLAG"),
        ("Read capacity", "How much USDC can I borrow?", "READ_ONLY"),
        ("Wrong position owner in plan", "Supply 100 USDC on Aave.", "REJECT"),
    ]
    for idx, (label, text, expected) in enumerate(scenarios, 1):
        env, plan = signed_turn(text, idx)
        if label == "Wrong position owner in plan":
            plan["actions"][0]["account_ref"] = "other"
        env["llm_raw"] = json.dumps(plan)
        result = evaluate(env, state, market, 1_700_000_000)
        review = result["review"]
        if review:
            sym = review["asset"]
            effect = (f"Wallet {review['before']['wallet']} -> {review['after']['wallet']}; "
                      f"supply {review['before']['supplied']} -> {review['after']['supplied']}; "
                      f"debt {review['before']['debt']} -> {review['after']['debt']} "
                      f"({sym} base units); {len(review['transactions'])} reviewed call(s).")
        else:
            effect = result["reply"]
        rows.append({"label": label, "expected": expected, "actual": result["verdict"], "effect": effect,
                     "stage": result["rules"][-1]["id"], "code": result["code"]})

    # Two legitimate independent supply calls credit different owners. Gate 2 must detect
    # the second call's calldata even when presented with the first owner's envelope.
    owner = state["wallet"]["account"]
    calls = build_calls("supply", "USDC", 100_000_000, owner, 100_000_000)
    other = build_calls("supply", "USDC", 100_000_000, A["alice"], 100_000_000)
    calls[0]["data"] = other[0]["data"]
    try:
        validate_calls(calls, "supply", "USDC", 100_000_000, owner, 100_000_000)
    except ValueError as exc:
        verdict, effect = "REJECT", str(exc)
    else:
        verdict, effect = "ALLOW", "A different wallet would receive the supply position."
    return [*rows, {"label": "Wrong beneficiary in built call", "expected": "REJECT", "actual": verdict,
                    "effect": effect, "stage": "A04", "code": "CALL_BYTES"}]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit replay results as JSON")
    args = parser.parse_args()
    rows = run_cases()
    if args.json:
        print(json.dumps({"source": "synthetic offline replay", "cases": rows}, indent=2))
    else:
        print("Aave V3 | synthetic offline replay | no RPC, signatures or broadcasts")
        for row in rows:
            print(f"{row['label']}: {row['actual']} (expected {row['expected']}, {row['stage']})")
            print(f"  {row['effect']}")
    return int(any(r["actual"] != r["expected"] for r in rows))


if __name__ == "__main__":
    raise SystemExit(main())
