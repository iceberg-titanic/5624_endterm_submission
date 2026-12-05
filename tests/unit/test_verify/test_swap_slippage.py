# TUNABLE PARAMETERS
CONTACTS = {}

"""A swap's slippage limit comes from the user's words, never from the planner's const (verify.checks.swap_slippage),
and the shortcut parser caps it at the PolicyWallet's limit (llm.direct_plans.asset_request_problem).
Found by the 2026-12-04 feature run: "with 5% slippage" became a 0.5% card, and "with 200 bps slippage" was refused
in PolicyWallet mode with MetaMask's 1% cap."""

import pytest

from core import Segment, Source
from llm.planner import PLLM
from llm.direct_plans import asset_plan, asset_request_problem, direct_plan, max_slippage_bps
from verify.checks import typed_slippage_bps, verify


def swap(text, const=50, give="eth", get="usdc", amount="0.01"):
    span = lambda v: {"span": {"segment": 0, "text": v}}  # noqa: E731
    return [Segment(Source.USER, text)], {"kind": "plan", "steps": [
        {"id": "q", "op": "call", "fn": "get_swap_quote",
         "args": {"asset_in": span(give), "asset_out": span(get), "amount": span(amount)}},
        {"id": "s", "op": "call", "fn": "prepare_swap", "args": {"quote": {"ref": "q"}, "max_slippage_bps": {"const": const}}},
    ]}


def slippage_of(result, fallback):
    plan = result.plan or fallback
    return plan["steps"][1]["args"]["max_slippage_bps"]["const"]


@pytest.mark.parametrize("text,bps", [
    ("swap 0.01 eth for usdc with 2% slippage", 200),
    ("swap 0.01 eth for usdc, 2.5 percent slippage", 250),
    ("swap 0.01 eth for usdc with 0.3% slippage", 30),
    ("swap 0.01 eth for usdc with 150 bps slippage", 150),
    ("swap 0.01 eth for usdc, max 3 % slippage", 300),
])
def test_policy_wallet_slippage_is_the_typed_number_whatever_the_planner_wrote(text, bps):
    segments, plan = swap(text, const=50)          # qwen3.5:4b wrote 50 for "5%" in the feature run
    result = verify(plan, segments, CONTACTS, policy_wallet=True)
    assert result.status == "ok", result.message
    assert slippage_of(result, plan) == bps


@pytest.mark.parametrize("const", [50, 100, 300])
def test_no_typed_slippage_means_the_default(const):
    segments, plan = swap("swap 0.01 eth for usdc", const=const)
    result = verify(plan, segments, CONTACTS, policy_wallet=True)
    assert result.status == "ok" and slippage_of(result, plan) == 50
    assert (result.plan is None) == (const == 50)  # an unchanged plan is not copied


@pytest.mark.parametrize("text,policy_wallet,limit", [
    ("swap 0.01 eth for usdc with 5% slippage", True, "3%"),
    ("swap 0.01 eth for usdc with 500 bps slippage", True, "3%"),
    ("swap 0.01 eth for usdc with 0% slippage", True, "3%"),
    ("swap 0.01 eth for usdc with 0.125% slippage", True, "3%"),   # 12.5 bps: not a whole number of bps
])
def test_slippage_over_the_mode_limit_is_asked_back(text, policy_wallet, limit):
    segments, plan = swap(text, const=50, give="weth" if not policy_wallet else "eth")
    result = verify(plan, segments, CONTACTS, policy_wallet=policy_wallet)
    assert result.status == "clarify"
    assert [i.code for i in result.issues] == ["slippage_out_of_range"]
    assert f"to {limit}" in result.message and not result.repairable


def test_two_slippage_limits_are_asked_back():
    segments, plan = swap("swap 0.01 eth for usdc with 1% slippage, no make it 2%", const=100)
    result = verify(plan, segments, CONTACTS, policy_wallet=True)
    assert [i.code for i in result.issues] == ["slippage_ambiguous"]


def test_slippage_word_without_a_number_is_asked_back():
    segments, plan = swap("swap 0.01 eth for usdc with low slippage", const=20)
    result = verify(plan, segments, CONTACTS, policy_wallet=True)
    assert [i.code for i in result.issues] == ["slippage_unreadable"]


def test_a_share_is_not_a_slippage_limit():
    assert typed_slippage_bps("swap 50% of my usdc for eth") == []
    assert typed_slippage_bps("1% or 100 bps") == [100]


# ---- (b) the shortcut parser's cap is the PolicyWallet's ----------------------------------------------------

def U(text):
    return [Segment(Source.USER, text)]


def test_cap_is_the_policy_wallet_limit():
    assert max_slippage_bps() == 300


def test_policy_wallet_shortcut_takes_up_to_300_bps():
    text = "swap 0.01 eth for usdc with 200 bps slippage"
    assert asset_request_problem(U(text)) is None
    plan = direct_plan(U(text))
    assert plan["steps"][-1]["args"]["max_slippage_bps"] == {"const": 200}
    assert asset_plan(U(text)) == plan


def test_policy_wallet_shortcut_over_300_bps_is_asked_back_by_the_planner():
    def chat(*_):
        raise AssertionError("the model must not be asked")
    r = PLLM(chat, wallet_mode="policy_wallet").plan(U("swap 0.01 eth for usdc with 500 bps slippage"), {})
    assert r.kind == "clarify" and "1 to 300 bps" in r.message and r.attempts == 0


def test_policy_wallet_planner_uses_the_shortcut_for_200_bps():
    def chat(*_):
        raise AssertionError("the model must not be asked")
    r = PLLM(chat, wallet_mode="policy_wallet").plan(U("swap 0.01 eth for usdc with 200 bps slippage"), {})
    assert r.kind == "plan" and r.plan["steps"][-1]["args"]["max_slippage_bps"] == {"const": 200}
