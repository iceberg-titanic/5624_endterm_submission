"""Aave lending without a chain: the agent's amount parsing and dispatch, the PolicyWallet-mode Cedar gate on a
supply, the verifier's lending checks, and the planner's routed-only lending file. The chain side is in
test_lending_fork.py (real Aave V3 on a Sepolia fork)."""

# TUNABLE PARAMETERS
CHAIN = 11155111
POOL = "0x" + "55" * 20
AAVE_WETH = "0x" + "66" * 20
AAVE_USDC = "0x" + "77" * 20
FAUCET = "0x" + "88" * 20

from types import SimpleNamespace

import pytest

from core import Segment, Source


@pytest.fixture()
def registry():
    from policy_wallet import assets
    old = assets.for_chain(CHAIN)
    lend = assets.Lending(POOL, POOL, assets.Token("WETH", AAVE_WETH, 18), {"USDC": assets.Token("USDC", AAVE_USDC, 6)},
                          FAUCET)
    base = old or assets.Registry(CHAIN, {}, None, None, 0)
    from dataclasses import replace
    assets.set_for_chain(CHAIN, replace(base, lending=lend))
    yield lend
    assets.set_for_chain(CHAIN, old)


class _Signer:
    def __init__(self):
        self.lent = []

    def prepare_lend(self, action, symbol, amount):
        self.lent.append((action, symbol, amount))
        return SimpleNamespace(payload={"pendingId": f"p{len(self.lent)}"})

    def lending_position(self):
        return {"lending_support": True, "enabled": True, "min_health_factor": "1.5",
                "position": {"collateral_usd": "300.00", "debt_usd": "20.00", "available_borrow_usd": "200.00",
                             "ltv_pct": "80", "liquidation_threshold_pct": "82.5", "health_factor": "12.37"},
                "assets": [{"symbol": "ETH", "label": "ETH", "decimals": 18, "supplied": "0.1", "debt": "0",
                            "wallet_balance": "0.9", "supply_apr_pct": "1.9", "borrow_apr_pct": "3.1"},
                           {"symbol": "USDC", "label": "USDC (Aave test)", "decimals": 6, "supplied": "0",
                            "debt": "20", "wallet_balance": "20", "supply_apr_pct": "4.5", "borrow_apr_pct": "6.2",
                            "max_borrow_now": "145.5", "borrow_problem": None}]}


def _account():
    from core import parse_address
    from policy_wallet.agent import PolicyWalletAccount
    signer = _Signer()
    return PolicyWalletAccount.from_status(signer, {"wallet": "0x" + "aa" * 20, "chain_id": CHAIN}), signer


@pytest.mark.parametrize("asset, amount, want", [
    ("eth", "0.05", ("ETH", 5 * 10 ** 16)),
    ("ETH", "0.05 eth", ("ETH", 5 * 10 ** 16)),
    ("usdc", "20", ("USDC", 20 * 10 ** 6)),          # Aave's test USDC decimals
    ("usdc", "all", ("USDC", "max")),
    ("eth", "Everything", ("ETH", "max")),
])
def test_lend_amount(registry, asset, amount, want):
    assert _account()[0].lend_amount(asset, amount) == want


@pytest.mark.parametrize("asset, amount, match", [
    ("weth", "1", "supplies ETH as collateral and borrows USDC \\(Aave test\\); WETH is not one of them"),
    ("usdc", "1.0000001", "at most 6 decimal places"),
    ("eth", "-1", "plain decimal"),
])
def test_lend_amount_refusals_say_nothing_was_done(registry, asset, amount, match):
    with pytest.raises(ValueError, match="^Nothing was done: .*" + match):
        _account()[0].lend_amount(asset, amount)


def test_lending_tools_reach_the_signer_one_per_request(registry):
    account, signer = _account()
    account.asset_action("prepare_repay", {"asset": "usdc", "amount": "all"})
    assert signer.lent == [("repay", "USDC", "max")] and account.prepared_ids == ["p1"]
    with pytest.raises(ValueError, match="one wallet transaction per request"):
        account.asset_action("prepare_supply", {"asset": "eth", "amount": "0.1"})


def test_position_reads_as_one_answer(registry):
    text = _account()[0].asset_action("get_lending_position", {})
    assert text.splitlines() == [
        "Aave position: collateral $300.00, debt $20.00, health factor 12.37; this wallet's floor 1.5",
        "ETH: 0.1 supplied (about 1.9% a year), 0.9 in the wallet",
        "USDC (Aave test): 20 borrowed (about 6.2% a year), 20 in the wallet; up to about 145.5 more keeps the "
        "health factor above the floor"]


# ---------------------------------------------------------------- Cedar gate (executor.node)

class _Rules:
    def __init__(self, allow=True):
        self.allow, self.asked = allow, []
        self.security_module = SimpleNamespace(check_usdc_spend=self._usdc)

    def _usdc(self, to, units):
        self.asked.append(("usdc", str(to).lower(), units))
        return SimpleNamespace(allowed=self.allow), "over the USDC limit"

    def is_authorized(self, to, amount, caller, guard):
        self.asked.append(("eth", str(to.value).lower(), amount.value.value))
        return SimpleNamespace(allowed=self.allow)

    def explain(self, verdict):
        return "over the limit"


def _gate(rules):
    from executor.node import policy_wallet_asset
    account, signer = _account()
    return policy_wallet_asset(rules, account), signer


def test_supply_is_a_payment_to_the_pool(registry):
    rules = _Rules()
    act, signer = _gate(rules)
    act("prepare_supply", {"asset": "eth", "amount": "0.1"})
    assert rules.asked == [("eth", POOL, 10 ** 17)] and signer.lent == [("supply", "ETH", 10 ** 17)]


def test_a_denied_supply_never_reaches_the_signer(registry):
    act, signer = _gate(_Rules(allow=False))
    with pytest.raises(ValueError, match="^over the limit$"):
        act("prepare_supply", {"asset": "eth", "amount": "0.1"})
    assert signer.lent == []


@pytest.mark.parametrize("tool, amount", [("prepare_borrow", "20"), ("prepare_repay", "all"),
                                          ("prepare_withdraw", "0.05")])
def test_borrow_repay_withdraw_have_no_spending_check(registry, tool, amount):
    rules = _Rules(allow=False)
    act, signer = _gate(rules)
    act(tool, {"asset": "usdc" if tool != "prepare_withdraw" else "eth", "amount": amount})
    assert rules.asked == [] and len(signer.lent) == 1


# ---------------------------------------------------------------- verifier

def _call(fn, asset=None, amount=None, sid="s"):
    args = {} if asset is None else {"asset": {"span": {"segment": 0, "text": asset}},
                                     "amount": {"span": {"segment": 0, "text": amount}}}
    return {"id": sid, "op": "call", "fn": fn, "args": args}


def _verify(text, *steps):
    from verify import verify
    return verify({"kind": "plan", "steps": list(steps)}, [Segment(Source.USER, text)], {}, policy_wallet=True)


@pytest.mark.parametrize("text, step", [
    ("deposit 0.05 eth into aave", _call("prepare_supply", "eth", "0.05")),
    ("borrow 20 usdc against my eth", _call("prepare_borrow", "usdc", "20")),
    ("pay back all my usdc loan", _call("prepare_repay", "usdc", "all")),
    ("take everything out of aave, eth", _call("prepare_withdraw", "eth", "everything")),
    ("whats my health factor on aave", _call("get_lending_position")),
])
def test_lending_plans_pass(text, step):
    r = _verify(text, step)
    assert r.status == "ok", r.issues


def test_a_tool_against_the_users_verb_is_sent_back():
    r = _verify("repay 20 usdc", _call("prepare_borrow", "usdc", "20"))
    assert r.status == "clarify" and [i.code for i in r.issues] == ["lending_verb"] and r.repairable


def test_all_is_an_amount_only_for_withdraw_and_repay():
    r = _verify("supply all my eth", _call("prepare_supply", "eth", "all"))
    assert [i.code for i in r.issues] == ["missing_amount"]


def test_two_aave_actions_are_one_too_many():
    r = _verify("supply 0.1 eth and borrow 20 usdc", _call("prepare_supply", "eth", "0.1", "a"),
                _call("prepare_borrow", "usdc", "20", "b"))
    assert "lending_one_action" in [i.code for i in r.issues]


# ---------------------------------------------------------------- planner

def test_lending_tools_only_in_the_routed_prompt():
    from llm.planner import PLLM, plan_json_schema

    def tools(schema):
        out = set()
        for v in schema["anyOf"]:
            items = v.get("properties", {}).get("steps", {}).get("items", {}).get("anyOf", [])
            out |= {i["properties"]["fn"]["const"] for i in items if "const" in i["properties"].get("fn", {})}
        return out

    lend = {"get_lending_position", "prepare_supply", "prepare_withdraw", "prepare_borrow", "prepare_repay"}
    assert not lend & tools(plan_json_schema(False, "policy_wallet"))      # "other" fallback: not offered
    system, schema = PLLM(lambda *a: "", wallet_mode="policy_wallet", route_chat=False).routed_prompt(("protocol",))
    assert tools(schema) == lend and "## Aave lending (PolicyWallet on Sepolia)" in system
