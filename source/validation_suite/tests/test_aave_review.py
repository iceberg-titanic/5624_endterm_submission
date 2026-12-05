import copy
import json
from dataclasses import replace

import pytest

from access_layer.aave.demo import ReplayMarket, signed_turn
from access_layer.aave.evaluate import DecisionError, Policy, WAD, evaluate, risk_policy
from access_layer.aave.handoff import Ledger
from access_layer.aave.market import MarketError, _eligible, _verify_effects
from access_layer.aave.calls import build_calls
from access_layer.world import A, default_state


def review(text, market, policy=Policy()):
    env, plan = signed_turn(text)
    env["llm_raw"] = json.dumps(plan)
    st = default_state()
    st["wallet"]["chain_id"] = 1
    return evaluate(env, st, market, 10, policy)


@pytest.mark.parametrize("action,change,code", [
    ("supply", {"config":(1 << 56) | (1 << 60)}, "AAVE_RESERVE_STATUS"),
    ("borrow", {"config":1 << 56}, "AAVE_BORROW_DISABLED"),
    ("borrow", {"trusted_risk_prices":False}, "AAVE_RISK_PRICES"),
    ("borrow", {"available_borrows_base":0}, "AAVE_BORROW_CAPACITY"),
    ("repay", {"debt":0}, "AAVE_DEBT_BALANCE"),
    ("supply", {"balance":0}, "AAVE_WALLET_BALANCE"),
    ("withdraw", {"pool_liquidity":0}, "AAVE_LIQUIDITY"),
    ("withdraw", {"supplied":0}, "AAVE_SUPPLY_BALANCE"),
])
def test_missing_protocol_precondition(action, change, code):
    snap = replace(ReplayMarket().snapshot(A["you"], "USDC"), **change)
    with pytest.raises(MarketError) as refusal:
        _eligible(snap, action, 1_000_000)
    assert refusal.value.code == code


@pytest.mark.parametrize("key", ["wallet","scaled_debt","scaled_supply","allowance","configuration"])
def test_simulated_position_changes_are_independently_checked(key):
    market = ReplayMarket()
    snap = market.snapshot(A["you"], "USDC")
    target = 10**6
    calls = build_calls("borrow","USDC",target,A["you"],0)
    sim = market.simulate(snap, calls, "borrow", target)
    changed = dict(sim["after"])
    changed[key] += 8
    with pytest.raises(MarketError):
        _verify_effects(snap, sim["before"], changed, "borrow", target, False)


def test_policy_is_directional_and_rate_bounded():
    old = {"health_factor":11*WAD//10}
    repaired = {"health_factor":12*WAD//10, "debt_base":10**8}
    risk_policy("repay", old, repaired, Policy())
    with pytest.raises(DecisionError):
        risk_policy("borrow", old, repaired, Policy())
    with pytest.raises(DecisionError):
        risk_policy("borrow", old, {"health_factor":None,"debt_base":10**8}, Policy())


def test_stored_digest_and_single_use_cannot_authorize_changed_packet(tmp_path):
    market = ReplayMarket()
    r = review("Supply 100 USDC on Aave", market)
    packet = copy.deepcopy(r["review"])
    packet["transactions"][0]["maxFeePerGas"] += 1
    ledger = Ledger(tmp_path / "ledger")
    with pytest.raises(DecisionError, match="digest"):
        ledger.release(packet, r["digest"], packet["flags"], 11, market)
    packet = r["review"]
    with pytest.raises(DecisionError, match="expired"):
        ledger.release(packet, r["digest"], packet["flags"], packet["expires_at"], market)
    assert not ledger.busy(packet["account"])


def test_caps_apply_to_opening_debt_not_outgoing_repayments():
    market = ReplayMarket()
    policy = Policy(max_total_debt_usd8=10**8)
    assert review("Borrow 10 USDC on Aave", market, policy)["code"] == "DEBT_LIMIT"
    assert review("Repay 10 USDC on Aave", market, policy)["verdict"] == "FLAG"
