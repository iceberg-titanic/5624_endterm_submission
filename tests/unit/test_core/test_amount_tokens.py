"""T1: code reads the amounts. Tokenizer, whole-token spans, unit from the token, no substring relocation."""

import pytest

from core import Wei, parse_address
from executor import ExecContext, execute
from core.amount_tokens import address_tokens, amount_tokens, has_fraction_cue, is_whole, token_at, tokenize
from llm import fix_spans
from core import Segment, Source

ETH = 10 ** 18
GWEI = 10 ** 9
ME = parse_address("0x" + "11" * 20)
BOB = parse_address("0x" + "b0" * 20)


def kinds(text):
    return [(t.kind, t.text) for t in tokenize(text)]


@pytest.mark.parametrize("text, expect", [
    ("send 0.5 ETH to bob", [("amount", "0.5 ETH")]),
    ("send 250 gwei", [("amount", "250 gwei")]),
    ("send 0.1 eth", [("amount", "0.1 eth")]),
    ("send 1 ether", [("amount", "1 ether")]),
    ("send 3 Wei", [("amount", "3 Wei")]),
    ("send 0.5ETH.", [("amount", "0.5ETH")]),
    ("send 2 to bob", [("bare", "2")]),
    ("send 10% of it", [("percent", "10%")]),
    ("send 10 percent", [("percent", "10 percent")]),
    ("send 1,000 ETH", [("malformed", "1,000")]),
    ("send 1e18 wei", [("malformed", "1e18")]),
    ("send -1 ETH", [("malformed", "1")]),
    ("send $5", [("malformed", "5")]),
    ("send .5 ETH", [("amount", ".5 ETH")]),
    ("send .05 ETH", [("amount", ".05 ETH")]),
    ("send .5 gwei", [("amount", ".5 gwei")]),
    ("send ETH 0.1", [("amount", "ETH 0.1")]),
    ("send eth 1", [("amount", "eth 1")]),
    ("send gwei 250", [("amount", "gwei 250")]),
    ("send 0,1 eth", [("malformed", "0,1")]),
    ("send 1/2 of it", [("malformed", "1"), ("malformed", "2")]),
    ("send 10k", [("malformed", "10k")]),
    ("send 0.0000000000000000001 ETH", [("malformed", "0.0000000000000000001 ETH")]),   # finer than 1 wei
    ("pay bob2 1 ETH", [("amount", "1 ETH")]),                       # digits inside a word are not numbers
    ("send 1 ETH to 0x52908400098527886E0F7030069857D2E4169EE7", [("amount", "1 ETH")]),
])
def test_tokenize(text, expect):
    assert kinds(text) == expect


def test_unit_is_read_from_the_token():
    t, = amount_tokens("send 250 gwei to bob")
    assert (t.unit, t.wei, t.number) == ("gwei", Wei(250 * GWEI), "250")
    t, = amount_tokens("send 2 GWEI")
    assert t.unit == "gwei"


def test_token_at_needs_exact_whole_token():
    text = "send 0.5 ETH to bob"
    assert token_at(text, 5, 12).wei == Wei(ETH // 2)
    assert token_at(text, 7, 12) is None      # "5 ETH" inside "0.5 ETH"
    assert token_at(text, 5, 8) is None       # number only, no unit


@pytest.mark.parametrize("text, start, end, ok", [
    ("send 0.5 ETH to bob", 16, 19, True),
    ("send 0.5 ETH to bobby", 16, 19, False),
    ("send 0.5 ETH to bob", 7, 12, False),    # "5 ETH"
    ("send 10.5 ETH", 6, 13, False),          # "0.5 ETH" inside "10.5 ETH"
    ("to bob.", 3, 6, True),
    ("send 1000 ETH", 5, 8, False),           # "100" inside "1000"
])
def test_is_whole(text, start, end, ok):
    assert is_whole(text, start, end) is ok


def test_address_tokens_are_exactly_40_hex():
    a = "0x52908400098527886E0F7030069857D2E4169EE7"
    assert [t.text for t in address_tokens(f"pay {a} now")] == [a]
    assert address_tokens(f"pay {a}00 now") == []           # 42 hex digits: not an address


def test_fraction_cues():
    assert has_fraction_cue(["send half my balance"])
    assert has_fraction_cue(["send 10% to bob"])
    assert has_fraction_cue(["send a quarter of it"])
    assert has_fraction_cue(["send 1/3 of my balance"])
    assert not has_fraction_cue(["send it on behalf of bob"])
    assert not has_fraction_cue(["send 1 ETH to bob"])


# ---- executor: whole-token spans --------------------------------------------------------------

def _ctx(text, sent):
    return ExecContext([Segment(Source.USER, text)], ME, {"bob": BOB}, lambda a: Wei(2 * ETH),
                       lambda to, amt: sent.append((to, amt)) or "tx")


def _sp(start, end, text):
    return {"span": {"segment": 0, "start": start, "end": end, "text": text}}


@pytest.mark.parametrize("text, span", [
    ("send 0.5 ETH to bob", _sp(7, 12, "5 ETH")),      # tail of a number
    ("send 2 to bob", _sp(5, 6, "2")),                 # no unit anywhere and none given
    ("send 1000 ETH to bob", _sp(5, 8, "100")),        # head of a number
])
def test_amount_part_of_a_number_or_unitless_is_an_error(text, span):
    r = execute({"kind": "plan", "steps": [{"id": "amt", "op": "amount", "value": span}]}, _ctx(text, []))
    assert r.status == "error" and r.error.code == "bad_amount"


@pytest.mark.parametrize("text, span, wei", [
    ("send 0.5 ETH to bob", _sp(5, 8, "0.5"), ETH // 2),     # number only; its unit follows in the text
    ("send .5 ETH to bob", _sp(5, 7, ".5"), ETH // 2),
    ("send ETH 0.1 to bob", _sp(9, 12, "0.1"), ETH // 10),
    ("send 250 gwei to bob", _sp(5, 8, "250"), 250 * 10 ** 9),
])
def test_number_with_unit_in_text_is_read_with_that_unit(text, span, wei):
    r = execute({"kind": "plan", "steps": [{"id": "amt", "op": "amount", "value": span}]}, _ctx(text, []))
    assert r.status == "ok" and r.flags == [] and r.trace[-1].value == str(Wei(wei))


def test_planner_unit_that_differs_from_the_token_is_flagged_and_the_token_wins():
    r = execute({"kind": "plan", "steps": [{"id": "amt", "op": "amount", "value": _sp(5, 12, "0.5 ETH"), "unit": "wei"}]},
                _ctx("send 0.5 ETH to bob", []))
    assert r.status == "ok" and [f.code for f in r.flags] == ["unit_differs"] and r.trace[-1].value == str(Wei(ETH // 2))


def test_contact_span_must_be_whole_word():
    text = "send 1 ETH to bobby"
    r = execute({"kind": "plan", "steps": [{"id": "to", "op": "contact", "name": _sp(14, 17, "bob")}]}, _ctx(text, []))
    assert r.status == "ok" and [f.code for f in r.flags] == ["span_not_whole"]   # flagged, shown at approval


def test_address_span_must_be_whole():
    a = "0x52908400098527886E0F7030069857D2E4169EE7"
    text = f"pay {a}99"   # 42 hex digits: the first 40 look like an address
    r = execute({"kind": "plan", "steps": [{"id": "to", "op": "address", "value": _sp(4, 46, a)}]}, _ctx(text, []))
    assert r.status == "ok" and [f.code for f in r.flags] == ["span_not_whole"]


# ---- fix_spans: whole-token relocation only ----------------------------------------------------

def _plan_with(span):
    return {"kind": "plan", "steps": [{"id": "x", "op": "amount", "value": span}]}


def test_fix_spans_never_moves_into_part_of_a_number():
    """Review reproduction 2: '5' was moved to the 5 inside '0.5'. It must stay where it was."""
    segs = [Segment(Source.USER, "send 0.5 ETH to bob")]
    for wrong in (_sp(0, 1, "5"), _sp(0, 5, "5 ETH")):
        assert fix_spans(_plan_with(wrong), segs) == _plan_with(wrong)


def test_fix_spans_relocates_a_whole_token():
    segs = [Segment(Source.USER, "send 0.5 ETH to bob")]
    fixed = fix_spans(_plan_with(_sp(0, 7, "0.5 ETH")), segs)
    assert fixed["steps"][0]["value"]["span"] == {"segment": 0, "start": 5, "end": 12, "text": "0.5 ETH"}


def test_fix_spans_keeps_a_correct_span_even_if_ambiguous():
    segs = [Segment(Source.USER, "send 1 ETH to bob, keep 1 ETH")]
    right = _sp(24, 29, "1 ETH")
    assert fix_spans(_plan_with(right), segs) == _plan_with(right)
    wrong = _sp(0, 5, "1 ETH")                      # two whole occurrences: not moved
    assert fix_spans(_plan_with(wrong), segs) == _plan_with(wrong)
