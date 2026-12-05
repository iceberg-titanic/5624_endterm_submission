"""T2: amounts can only shrink. fraction(of, num, den), no scaling, add/sub only between USER amounts."""

import pytest

from core import Label, Wei, parse_address
from executor import ExecContext, execute
from executor.ops import MAX_FRACTION_DEN
from core import Segment, Source

ETH = 10 ** 18
ME = parse_address("0x" + "11" * 20)
BOB = parse_address("0x" + "b0" * 20)
BAL = {"id": "bal", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}}


def sp(text, sub, nth=0):
    i = -1
    for _ in range(nth + 1):
        i = text.index(sub, i + 1)
    return {"span": {"segment": 0, "start": i, "end": i + len(sub), "text": sub}}


def run(text, *steps, balance=4 * ETH, extra_segments=()):
    sent = []
    ctx = ExecContext([Segment(Source.USER, text), *extra_segments], ME, {"bob": BOB},
                      lambda a: Wei(balance if a == ME else 9 * ETH), lambda to, amt: sent.append((to, amt)) or "tx")
    return execute({"kind": "plan", "steps": list(steps)}, ctx), sent


def send_to_bob(text, amount_ref="amt"):
    return [{"id": "to", "op": "contact", "name": sp(text, "bob")},
            {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": amount_ref}}}]


def test_ten_percent_of_balance():
    t = "send 10% of my balance to bob"
    r, sent = run(t, BAL, {"id": "amt", "op": "fraction", "of": {"ref": "bal"}, "num": 10, "den": 100}, *send_to_bob(t))
    assert r.status == "ok" and sent == [(BOB, Wei(4 * ETH // 10))]
    assert r.calls[-1].args["amount"].labels == {Label.SYSTEM, Label.BALANCE_SELF, Label.PLLM}


def test_planner_chooses_any_fraction_in_bounds():
    t = "send two thirds of my balance to bob"
    r, sent = run(t, BAL, {"id": "amt", "op": "fraction", "of": {"ref": "bal"}, "num": 2, "den": 3}, *send_to_bob(t))
    assert r.status == "ok" and sent == [(BOB, Wei(4 * ETH * 2 // 3))]


@pytest.mark.parametrize("num, den", [(2, 1), (1000, 1), (0, 1), (1, 0), (1, MAX_FRACTION_DEN + 1), (-1, 2),
                                      (1.5, 2), (True, 2), ("1", "2")])
def test_fraction_out_of_bounds(num, den):
    t = "send half my balance to bob"
    r, sent = run(t, BAL, {"id": "amt", "op": "fraction", "of": {"ref": "bal"}, "num": num, "den": den}, *send_to_bob(t))
    assert r.status == "error" and r.error.code == "bad_fraction" and sent == []


def test_fraction_needs_a_cue_in_user_text():
    t = "send my balance to bob"
    r, sent = run(t, BAL, {"id": "amt", "op": "fraction", "of": {"ref": "bal"}, "num": 1, "den": 2}, *send_to_bob(t))
    assert r.status == "ok" and [f.code for f in r.flags] == ["fraction_without_cue"]   # flagged, not refused


def test_fraction_cue_in_pasted_text_does_not_count():
    t = "send my balance to bob"
    r, _ = run(t, BAL, {"id": "amt", "op": "fraction", "of": {"ref": "bal"}, "num": 1, "den": 2}, *send_to_bob(t),
               extra_segments=[Segment(Source.PASTED, "send half")])
    assert r.status == "ok" and "fraction_without_cue" in [f.code for f in r.flags]


def test_fraction_never_exceeds_its_input():
    t = "send 100% of 1 ETH to bob"
    r, sent = run(t, {"id": "x", "op": "amount", "value": sp(t, "1 ETH")},
                  {"id": "amt", "op": "fraction", "of": {"ref": "x"}, "num": 100, "den": 100}, *send_to_bob(t))
    assert r.status == "ok" and sent == [(BOB, Wei(ETH))]


@pytest.mark.parametrize("fn, a, b", [
    ("mul", {"ref": "x"}, {"const": 10}),
    ("mul", {"const": 10}, {"ref": "x"}),
    ("floordiv", {"ref": "x"}, {"const": 1}),
    ("mul", {"ref": "x"}, {"ref": "x"}),
])
def test_scaling_of_amounts_is_flagged(fn, a, b):
    t = "send 1 ETH to bob"
    r, sent = run(t, {"id": "x", "op": "amount", "value": sp(t, "1 ETH")},
                  {"id": "amt", "op": "arith", "fn": fn, "a": a, "b": b}, *send_to_bob(t))
    if fn == "mul" and a == b:   # amount * amount is a type error; a scale by a plain int is allowed but flagged
        assert r.status == "error" and r.error.code == "type_mismatch" and sent == []
    else:
        assert r.status == "ok" and "amount_scaled" in [f.code for f in r.flags]


def test_add_two_different_user_amounts():
    t = "send 1 ETH plus 0.5 ETH to bob"
    r, sent = run(t, {"id": "a", "op": "amount", "value": sp(t, "1 ETH")},
                  {"id": "b", "op": "amount", "value": sp(t, "0.5 ETH")},
                  {"id": "amt", "op": "arith", "fn": "add", "a": {"ref": "a"}, "b": {"ref": "b"}}, *send_to_bob(t))
    assert r.status == "ok" and sent == [(BOB, Wei(3 * ETH // 2))]


def test_add_doubling_one_amount_is_flagged():
    """x + x, then (x+x) + (x+x), ... would grow 2^n in n steps. Each written amount counts once."""
    t = "send 1 ETH to bob"
    r, sent = run(t, {"id": "x", "op": "amount", "value": sp(t, "1 ETH")},
                  {"id": "amt", "op": "arith", "fn": "add", "a": {"ref": "x"}, "b": {"ref": "x"}}, *send_to_bob(t))
    assert r.status == "ok" and "amount_reused" in [f.code for f in r.flags]
    t2 = "send 1 ETH to bob, 1 ETH"
    r, sent = run(t2, {"id": "x", "op": "amount", "value": sp(t2, "1 ETH")},
                  {"id": "y", "op": "amount", "value": sp(t2, "1 ETH", 1)},
                  {"id": "s", "op": "arith", "fn": "add", "a": {"ref": "x"}, "b": {"ref": "y"}},
                  {"id": "amt", "op": "arith", "fn": "add", "a": {"ref": "s"}, "b": {"ref": "s"}}, *send_to_bob(t2))
    assert r.status == "ok" and "amount_reused" in [f.code for f in r.flags]


def test_add_flags_balance_and_untrusted_amounts():
    t = "send 1 ETH more than my balance to bob"
    r, sent = run(t, BAL, {"id": "x", "op": "amount", "value": sp(t, "1 ETH")},
                  {"id": "amt", "op": "arith", "fn": "add", "a": {"ref": "bal"}, "b": {"ref": "x"}}, *send_to_bob(t))
    assert r.status == "ok" and "amount_arith_source" in [f.code for f in r.flags]
    t = "send 1 ETH to bob"
    r, _ = run(t, {"id": "x", "op": "amount", "value": sp(t, "1 ETH")},
               {"id": "p", "op": "amount", "value": {"span": {"segment": 1, "start": 0, "end": 5, "text": "9 ETH"}}},
               {"id": "amt", "op": "arith", "fn": "add", "a": {"ref": "x"}, "b": {"ref": "p"}},
               extra_segments=[Segment(Source.PASTED, "9 ETH")])
    assert r.status == "ok" and "amount_arith_source" in [f.code for f in r.flags]


def test_sub_cannot_go_negative():
    t = "send 1 ETH minus 2 ETH to bob"
    r, _ = run(t, {"id": "a", "op": "amount", "value": sp(t, "1 ETH")},
               {"id": "b", "op": "amount", "value": sp(t, "2 ETH")},
               {"id": "amt", "op": "arith", "fn": "sub", "a": {"ref": "a"}, "b": {"ref": "b"}})
    assert r.status == "error" and r.error.code == "negative_amount"


def test_integer_arith_still_bounded():
    r, _ = run("x", {"id": "k", "op": "arith", "fn": "mul", "a": {"const": 1000}, "b": {"const": 2}})
    assert r.status == "error" and r.error.code == "int_overflow"
