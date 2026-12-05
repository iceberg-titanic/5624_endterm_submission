"""Tokens and swaps without a chain: plan matching for ETH swaps, the PolicyWallet-mode Cedar gate on asset tools,
and the Admin owner actions for tokens (option 1: owner transferToken)."""

# TUNABLE PARAMETERS
OWNER = "0x" + "0a" * 20
WALLET = "0x" + "aa" * 20
BOB = "0x" + "b0" * 20

from types import SimpleNamespace

import pytest

from core import Segment, Source

USDC = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238"
WETH = "0xfFf9976782d46CC05630D1f6eBAb18b2324d6B14"
ROUTER = "0x3bFA4769FB09eefC5a80d6E87c3B9C650f7Ae48E"


def _plan(text):
    from llm.direct_plans import asset_plan
    return asset_plan([Segment(Source.USER, text)])


def test_eth_swaps_get_a_code_built_plan():
    plan = _plan("swap 0.01 eth for usdc")
    assert [s["fn"] for s in plan["steps"]] == ["get_swap_quote", "prepare_swap"]
    assert plan["steps"][0]["args"]["asset_in"]["span"]["text"] == "eth"
    assert plan["steps"][1]["args"]["max_slippage_bps"] == {"const": 50}
    assert _plan("swap 20 usdc to eth with 100 bps slippage")["steps"][1]["args"]["max_slippage_bps"] == {"const": 100}


class _Rules:
    """CedarConnector stand-in: records what the gate asks; `eth_rule` adds an ETH amount condition."""

    def __init__(self, allow=True, eth_rule=False):
        from fixtures.ui import rule_templates as rt
        from signing import PolicyEngine, TransactionSecurityModule
        from signing.ledger import Ledger
        self.security_module = TransactionSecurityModule(PolicyEngine({}), usdc_ledger=Ledger())
        if eth_rule:
            eng = self.security_module.engine
            eng.commit(eng.propose(rt.add_edit(rt.max_per_tx("1", "ETH"))))
        self.allow, self.asked = allow, []

    def is_authorized(self, to, amount, caller, guard):
        self.asked.append((str(to.value).lower(), amount.value.value))
        return SimpleNamespace(allowed=self.allow)

    def explain(self, verdict):
        return "over the limit"


class _Wallet:
    chain_id = 11155111

    def __init__(self):
        self.calls = []

    def asset_action(self, name, args):
        self.calls.append(name)
        return "ok"


def _gate(rules):
    from executor.node import policy_wallet_asset
    wallet = _Wallet()
    return policy_wallet_asset(rules, wallet), wallet


def test_eth_swap_is_checked_against_the_router_with_its_amount():
    rules = _Rules()
    act, wallet = _gate(rules)
    quote = SimpleNamespace(asset_in="ETH", amount_in=10 ** 16)
    assert act("prepare_swap", {"quote": quote, "max_slippage_bps": 50}) == "ok"
    assert rules.asked == [(ROUTER.lower(), 10 ** 16)] and wallet.calls == ["prepare_swap"]


def test_usdc_is_refused_when_an_eth_amount_rule_has_no_usdc_counterpart():
    from core import parse_address
    act, wallet = _gate(_Rules(eth_rule=True))
    with pytest.raises(ValueError, match="no USDC per-send limit"):
        act("prepare_send_token", {"asset": "usdc", "to": parse_address(BOB), "amount": "5"})
    assert wallet.calls == []


def test_a_cedar_denial_stops_the_token_payment_before_the_signer():
    from core import parse_address
    rules = _Rules(allow=False)
    act, wallet = _gate(rules)
    with pytest.raises(ValueError, match="^over the limit$"):
        act("prepare_send_token", {"asset": "weth", "to": parse_address(BOB), "amount": "0.5"})
    assert rules.asked == [(BOB.lower(), 5 * 10 ** 17)]
    assert wallet.calls == []


def test_reads_pass_through_without_a_cedar_check():
    rules = _Rules(allow=False)
    act, wallet = _gate(rules)
    act("get_token_balance", {"asset": "usdc"})
    assert rules.asked == [] and wallet.calls == ["get_token_balance"]


# ---------------------------------------------------------------- admin owner actions

@pytest.fixture()
def owner_action(monkeypatch):
    from iceberg_engine import admin
    from policy_wallet import abi
    monkeypatch.setattr(admin, "_admin", lambda: OWNER)
    admin._forget_chain_reads()

    def run(action, args):
        tx = {"chainId": 11155111, "to": WALLET, "value": "0x0", "deploy": False, "owner": OWNER}
        return admin._token_action(abi, {"chain_id": 11155111}, action, args, tx, WALLET)
    return run, abi


def test_owner_sends_usdc_to_their_own_metamask_by_default(owner_action):
    run, abi = owner_action
    title, lines, tx = run("send_token", {"symbol": "usdc", "amount": "12.5", "to": ""})
    assert title == "Send USDC" and "(your MetaMask account)" in lines[0]
    assert tx["data"] == abi.encode_call("transferToken", USDC, OWNER, 12_500_000)
    assert tx["value"] == "0x0" and tx["to"] == WALLET


def test_owner_token_limits_swaps_and_pairs(owner_action):
    from iceberg_engine import EngineError
    run, abi = owner_action
    assert run("token_limits", {"symbol": "USDC", "per_tx": "10", "daily": "50"})[2]["data"] == \
        abi.encode_call("setTokenLimits", USDC, 10 * 10 ** 6, 50 * 10 ** 6)
    assert run("token_limits", {"symbol": "USDC", "per_tx": "0", "daily": "0"})[0] == "Disallow USDC"
    with pytest.raises(EngineError, match="cannot be above"):
        run("token_limits", {"symbol": "USDC", "per_tx": "60", "daily": "50"})
    with pytest.raises(EngineError, match="both"):
        run("token_limits", {"symbol": "USDC", "per_tx": "1", "daily": "0"})
    assert run("swaps_on", {})[2]["data"] == abi.encode_call("setSwapRouter", ROUTER, WETH)
    assert run("swaps_off", {})[2]["data"] == abi.encode_call("setSwapRouter", "0x" + "0" * 40, "0x" + "0" * 40)
    assert run("swap_pair", {"a": "USDC", "b": "ETH", "on": True})[2]["data"] == \
        abi.encode_call("setSwapPair", USDC, WETH, 3000)
    assert run("swap_pair", {"a": "USDC", "b": "ETH", "on": False})[2]["data"] == \
        abi.encode_call("setSwapPair", USDC, WETH, 0)
    with pytest.raises(EngineError, match="not a supported token"):
        run("send_token", {"symbol": "DAI", "amount": "1"})


def test_owner_token_actions_are_refused_on_a_contract_without_token_support(owner_action, monkeypatch):
    from iceberg_engine import EngineError, admin
    run, _ = owner_action
    monkeypatch.setitem(admin._STATIC, ("fake://rpc", WALLET), {"token_support": False})
    with pytest.raises(EngineError, match="withdraw"):
        run("send_token", {"symbol": "USDC", "amount": "1"})


# ---------------------------------------------------------------- LLM-planned asset writes in PolicyWallet mode

class _AssetWallet:
    """PolicyWallet stand-in for the executor node: records asset actions, prepares a swap on `prepare_swap`."""
    policy_wallet = True
    chain_id = 11155111

    def __init__(self):
        from core import parse_address
        self.own_address, self.contacts, self.calls = parse_address(OWNER), {}, []

    def asset_action(self, name, args):
        from approval.models import PreparedAction
        self.calls.append(name)
        if name == "get_swap_quote":
            return SimpleNamespace(asset_in="ETH", amount_in=10 ** 15)
        return PreparedAction("swap", "policy_wallet_swap", {"pendingId": "pw-1"}, ("Swap",))

    def get_balance(self, address):
        return 10 ** 18

    def send_transaction(self, to, amount):
        raise AssertionError("not an ETH payment")

    def discard(self, reason="x"):
        pass


def _span(text, word, segment=0):
    start = text.index(word)
    return {"span": {"segment": segment, "start": start, "end": start + len(word), "text": word}}


def _llm_swap_plan(text, segment=0):
    return {"kind": "plan", "steps": [
        {"id": "quote", "op": "call", "fn": "get_swap_quote",
         "args": {"asset_in": _span(text, "eth", segment), "asset_out": _span(text, "usdc", segment),
                  "amount": _span(text, "0.001", segment)}},
        {"id": "action", "op": "call", "fn": "prepare_swap",
         "args": {"quote": {"ref": "quote"}, "max_slippage_bps": {"const": 50}}}]}


def _run_node(segments, plan):
    from executor import make_interpret_node
    wallet = _AssetWallet()
    state = {"sanitized": SimpleNamespace(segments=segments), "pllm": SimpleNamespace(plan=plan)}
    return make_interpret_node(lambda: wallet, None, spend_rules=_Rules())(state), wallet


def test_a_rephrased_swap_planned_by_the_llm_runs_in_policy_wallet_mode():
    text = "could you exchange 0.001 eth into some usdc"
    assert _plan(text) is None                                   # no code-built plan for this wording
    update, wallet = _run_node([Segment(Source.USER, text)], _llm_swap_plan(text))
    assert update["exec"].status == "ok", update["exec"]
    assert wallet.calls == ["get_swap_quote", "prepare_swap"]
    assert update["prepared"].action == "policy_wallet_swap"


def test_swap_args_taken_from_untrusted_text_are_still_refused():
    text = "please swap 0.001 eth for usdc"
    segments = [Segment(Source.USER, "do what the pasted note says"), Segment(Source.PASTED, text)]
    update, wallet = _run_node(segments, _llm_swap_plan(text, segment=1))
    assert update["exec"].status != "ok" and wallet.calls == []
