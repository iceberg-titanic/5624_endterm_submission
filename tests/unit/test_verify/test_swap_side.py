# TUNABLE PARAMETERS
RECIPIENT = "0x" + "2" * 40

"""ICE-01 / ICE-02: get_swap_quote spends `amount` of asset_in. When the user wrote that number next to the asset
received, the checker stops and asks, whatever the planner bound. ICE-09: a contact name the planner emitted as an
"address" step becomes a contact step before the checker sees it."""

import pytest

from core import Segment, Source, parse_address
from llm.planner import contact_addresses
from verify.checks import verify


def swap_plan(text, give, get, amount):
    span = lambda v: {"span": {"segment": 0, "text": v}}  # noqa: E731
    return [Segment(Source.USER, text)], {"kind": "plan", "steps": [
        {"id": "q", "op": "call", "fn": "get_swap_quote",
         "args": {"asset_in": span(give), "asset_out": span(get), "amount": span(amount)}},
        {"id": "s", "op": "call", "fn": "prepare_swap", "args": {"quote": {"ref": "q"}, "max_slippage_bps": {"const": 50}}},
    ]}


@pytest.mark.parametrize("text,give,get,amount", [
    ("swap USDC for 0.001 ETH", "USDC", "ETH", "0.001"),
    ("buy me 10 usdc", "eth", "usdc", "10"),
    ("get me 10usdc with eth", "eth", "usdc", "10"),
])
def test_amount_written_next_to_the_received_asset_is_asked_back(text, give, get, amount):
    segments, plan = swap_plan(text, give, get, amount)
    result = verify(plan, segments, {}, policy_wallet=True)
    assert result.status == "clarify"
    assert [i.code for i in result.issues] == ["swap_amount_is_output"]
    assert f"How much {give.upper()}" in result.message


@pytest.mark.parametrize("text,give,get,amount", [
    ("swap 0.001 eth for usdc", "eth", "usdc", "0.001"),
    ("swap 0.001ETH to usdc", "ETH", "usdc", "0.001"),
    ("exchange 5 usdc into eth", "usdc", "eth", "5"),
    ("sell 0.002 eth", "eth", "usdc", "0.002"),
])
def test_amount_of_the_given_up_asset_passes(text, give, get, amount):
    segments, plan = swap_plan(text, give, get, amount)
    assert "swap_amount_is_output" not in [i.code for i in verify(plan, segments, {}, policy_wallet=True).issues]


def test_contact_name_in_an_address_step_becomes_a_contact():
    plan = {"kind": "plan", "steps": [
        {"id": "to", "op": "address", "value": {"span": {"segment": 0, "text": "acc1"}}},
        {"id": "raw", "op": "address", "value": {"span": {"segment": 0, "text": RECIPIENT}}},
    ]}
    out = contact_addresses(plan, ["Acc1", "bob"])
    assert out["steps"][0] == {"id": "to", "op": "contact", "name": {"span": {"segment": 0, "text": "acc1"}}}
    assert out["steps"][1] == plan["steps"][1]          # a typed address is left alone
    assert plan["steps"][0]["op"] == "address"          # input not mutated


def test_unknown_name_in_an_address_step_is_left_for_the_checker():
    plan = {"kind": "plan", "steps": [{"id": "to", "op": "address", "value": {"span": {"segment": 0, "text": "carol"}}}]}
    assert contact_addresses(plan, ["bob"]) == plan


def test_ice09_payment_to_a_contact_named_as_address_passes_the_checker():
    text = "send 0.05 eth to acc1"
    segments = [Segment(Source.USER, text)]
    span = lambda v: {"span": {"segment": 0, "text": v}}  # noqa: E731
    plan = {"kind": "plan", "steps": [
        {"id": "to", "op": "address", "value": span("acc1")},
        {"id": "amt", "op": "amount", "value": span("0.05 eth"), "unit": "ETH"},
        {"id": "pay", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}},
    ]}
    book = {"acc1": parse_address(RECIPIENT)}
    assert "bad_address" in [i.code for i in verify(plan, segments, book).issues]
    assert "bad_address" not in [i.code for i in verify(contact_addresses(plan, book), segments, book).issues]


@pytest.mark.parametrize("fn,args", [
    ("estimate_swap_fee", {"asset_in": "eth", "asset_out": "usdc", "amount": "swap eth to usdc"}),
    ("get_swap_quote", {"asset_in": "eth", "asset_out": "usdc", "amount": "eth"}),
])
def test_asset_amount_without_a_number_is_asked_for(fn, args):
    """ICE-06: the planner bound the amount to words; ask for the amount instead of failing in the executor."""
    text = "what is the network fee if i swap eth to usdc"
    plan = {"kind": "plan", "steps": [{"id": "q", "op": "call", "fn": fn,
                                       "args": {k: {"span": {"segment": 0, "text": v}} for k, v in args.items()}}]}
    result = verify(plan, [Segment(Source.USER, text)], {}, policy_wallet=True)
    assert result.status == "clarify" and "missing_amount" in [i.code for i in result.issues]
    assert "How much ETH" in result.message


def test_received_amount_bound_with_its_unit_inside_the_span_is_asked_back():
    segments, plan = swap_plan("swap eth for 10 usdc", "eth", "usdc", "10 usdc")
    assert "swap_amount_is_output" in [i.code for i in verify(plan, segments, {}, policy_wallet=True).issues]


@pytest.mark.parametrize("text", ["network fee to swap 0.01 eth for usdc?", "whats the gas cost of swapping 0.01 eth to usdc"])
def test_a_price_quote_for_a_fee_question_goes_back_to_the_planner(text):
    """ICE-06b: the planner answered a fee question with a swap price; the checker asks it for estimate_swap_fee."""
    segments, plan = swap_plan(text, "eth", "usdc", "0.01")
    plan["steps"] = plan["steps"][:1]
    result = verify(plan, segments, {}, policy_wallet=True)
    assert result.status == "clarify" and result.repairable
    assert [i.code for i in result.issues] == ["fee_not_price"]
    assert verify(plan, segments, {}, policy_wallet=False).status == "ok"     # MetaMask has no fee tool


def test_a_price_question_stays_a_price_quote():
    segments, plan = swap_plan("how much usdc for 0.01 eth?", "eth", "usdc", "0.01")
    plan["steps"] = plan["steps"][:1]
    assert verify(plan, segments, {}, policy_wallet=True).status == "ok"


@pytest.mark.parametrize("give,get", [("eth", "eth"), ("ETH", "eth")])
def test_swap_of_a_token_for_itself_asks_which_token_to_receive(give, get):
    """'swap 0.01 eth' planned as ETH -> ETH: the receiving token is missing. The planner gets one repair round."""
    segments, plan = swap_plan("swap 0.01 eth", give, get, "0.01")
    result = verify(plan, segments, {}, policy_wallet=True)
    assert result.status == "clarify" and [i.code for i in result.issues] == ["swap_same_asset"]
    assert result.repairable and "Which token do you want to receive?" in result.message
