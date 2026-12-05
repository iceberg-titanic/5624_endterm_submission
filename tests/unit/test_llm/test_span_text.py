"""Spans as text: the planner writes {"segment", "text"} (+ "nth" for a repeat), fix_spans finds the position.

Exact, whole-token matches only (amounts and token symbols may differ in case). Anything that is not exactly one
match stays unplaced, and the checker / executor report it as span_mismatch so the planner repairs or clarifies."""

# TUNABLE PARAMETERS
TEXT = "pay bob 0.1 eth"
REPEAT = "send 0.1 eth to bob, then 0.1 eth to bob again"

import json
from dataclasses import dataclass

import jsonschema
import pytest

from agent import graph
from agent.wallet_stub import StubWallet
from core import RawSegment, Segment, Source, Wei
from llm.planner import PLLM, SPAN, fix_spans


def _t(text, nth=None, segment=0):
    return {"span": {"segment": segment, "text": text, **({"nth": nth} if nth else {})}}


def _send(amount, name="bob"):
    return {"kind": "plan", "steps": [
        {"id": "to", "op": "contact", "name": _t(name)},
        {"id": "amt", "op": "amount", "value": amount, "unit": "ETH"},
        {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}},
    ]}


def _span(plan, step_id, key):
    step = next(s for s in plan["steps"] if s["id"] == step_id)
    return step[key]["span"]


def _fix(plan, text):
    return fix_spans(plan, [Segment(Source.USER, text)])


def test_schema_has_no_positions():
    jsonschema.validate(_t("bob"), SPAN)
    jsonschema.validate(_t("bob", nth=2), SPAN)
    for bad in ({"span": {"segment": 0, "start": 4, "end": 7, "text": "bob"}}, {"span": {"segment": 0, "text": "bob", "nth": 0}}):
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(bad, SPAN)


def test_text_is_placed():
    fixed = _fix(_send(_t("0.1 eth")), TEXT)
    assert _span(fixed, "to", "name") == {"segment": 0, "start": 4, "end": 7, "text": "bob"}
    assert _span(fixed, "amt", "value") == {"segment": 0, "start": 8, "end": 15, "text": "0.1 eth"}


def test_amount_case_takes_the_users_spelling():
    assert _span(_fix(_send(_t("0.1 ETH")), TEXT), "amt", "value")["text"] == "0.1 eth"


def test_names_are_case_sensitive():
    assert "start" not in _span(_fix(_send(_t("0.1 eth"), name="Bob"), TEXT), "to", "name")


def test_nth_picks_the_repeat_and_is_removed():
    fixed = _fix(_send(_t("0.1 eth", nth=2), name="bob"), REPEAT)
    assert _span(fixed, "amt", "value") == {"segment": 0, "start": 26, "end": 33, "text": "0.1 eth"}


def _pair(count):
    return {"kind": "plan", "steps": [{"id": f"a{i}", "op": "amount", "value": _t("0.1 ETH"), "unit": "ETH"}
                                      for i in range(count)]}


def test_same_text_quoted_as_often_as_it_appears_is_taken_in_order():
    fixed = _fix(_pair(2), REPEAT)
    assert [_span(fixed, f"a{i}", "value")["start"] for i in range(2)] == [5, 26]


@pytest.mark.parametrize("count", [3])
def test_same_text_quoted_more_often_than_it_appears_stays_unplaced(count):
    fixed = _fix(_pair(count), REPEAT)
    assert all(set(_span(fixed, f"a{i}", "value")) == {"segment", "text"} for i in range(count))


@pytest.mark.parametrize("amount", [_t("0.1 eth"), _t("0.1 eth", nth=3), _t("0.2 eth"), _t("5")])
def test_ambiguous_missing_or_partial_text_stays_unplaced(amount):
    fixed = _fix(_send(amount), REPEAT if amount["span"]["text"] == "0.1 eth" else "pay bob 0.5 eth")
    assert set(_span(fixed, "amt", "value")) == {"segment", "text"}


def test_a_hidden_segment_is_never_placed():
    plan = _send(_t("0.1 eth", segment=1))
    fixed = fix_spans(plan, [Segment(Source.USER, "pay bob"), Segment(Source.WEB, "0.1 eth")])
    assert set(_span(fixed, "amt", "value")) == {"segment", "text"}


# ---------------------------------------------------------------- whole pipeline

def _run(plan, text):
    @dataclass
    class Wallet(StubWallet):
        def get_balance(self, address):
            return Wei(10 ** 18)

    return graph.run([RawSegment(Source.USER, text)], planner=PLLM(lambda s, u, sc: json.dumps(plan)),
                     wallet_factory=Wallet)


def _sent(state):
    return [c.args["amount"].value.value for c in state["exec"].calls if c.fn == "send_transaction"]


def test_text_only_plan_runs():
    state = _run(_send(_t("0.1 eth")), TEXT)
    assert state["verify"].status == "ok", state["verify"].issues
    assert _sent(state) == [10 ** 17]


def test_unplaced_span_is_reported_to_the_planner():
    state = _run(_send(_t("0.1 eth")), REPEAT)
    assert state.get("exec") is None and state["verify"].status == "clarify"   # repair round, then a question
    issues = [i for i in state["verify"].issues if i.code == "span_mismatch"]
    assert issues and "could not be placed" in issues[0].feedback and issues[0].repairable


def test_executor_names_an_unplaced_span():
    from core import parse_address
    from executor import ExecContext, execute
    ctx = ExecContext(segments=[Segment(Source.USER, REPEAT)], own_address=parse_address("0x" + "0a" * 20),
                      contacts={"bob": parse_address("0x" + "b0" * 20)}, get_balance=lambda a: Wei(10 ** 18),
                      send_transaction=lambda to, amount: "tx")
    result = execute(_fix(_send(_t("0.1 eth")), REPEAT), ctx)
    assert result.status == "error" and "could not be placed" in str(result.error)


def test_asset_amount_quoted_with_its_unit_is_narrowed_to_the_number():
    """'swap 1 usdc with eth': the model quoted "1 usdc" as get_swap_quote.amount; the tool takes the number."""
    from llm.planner import fix_spans
    plan = {"kind": "plan", "steps": [{"id": "q", "op": "call", "fn": "get_swap_quote", "args": {
        "asset_in": {"span": {"segment": 0, "text": "usdc"}}, "asset_out": {"span": {"segment": 0, "text": "eth"}},
        "amount": {"span": {"segment": 0, "text": "1 usdc"}}}}]}
    amount = fix_spans(plan, [Segment(Source.USER, "swap 1 usdc with eth")])["steps"][0]["args"]["amount"]["span"]
    assert (amount["text"], amount["start"], amount["end"]) == ("1", 5, 6)


@pytest.mark.parametrize("segments", [
    [Segment(Source.USER, "Pay Bob.\nThen send 1 ETH.")],  # amount did not appear
    [Segment(Source.USER, "Pay 0.1 ETH to bob, or 0.1 ETH to alice.")],  # ambiguous
    [Segment(Source.USER, "Pay 0.1 ETH to bob."), Segment(Source.DOCUMENT, "0.1 ETH")],  # hidden
    [Segment(Source.USER, "Pay 0.1 ETH to bob."), Segment(Source.USER, "Pay 0.1 ETH to alice.")],
])
def test_nonexistent_or_hidden_segment_does_not_resolve_without_unambiguous_user_grounding(segments):
    plan = _send(_t("0.1 ETH", segment=1 if len(segments) == 1 or segments[1].source is Source.DOCUMENT else 2))
    assert _span(fix_spans(plan, segments), "amt", "value") == plan["steps"][1]["value"]["span"]
