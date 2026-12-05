"""Tests for executor/engine.py and executor/models.py (the execution engine)."""

import pytest

from core import parse_address
from executor import ExecContext, execute
from core import Address, Label, Wei, parse_amount, TypeErrorInPlan
from security import Segment, Source

ETH = 10 ** 18
ME = parse_address("0x" + "11" * 20)
BOB = parse_address("0x" + "b0" * 20)
EVIL = "0x" + "ee" * 20
USER_TEXT = "send half my balance to bob if I have more than 1 ETH"


def span(seg, text, segments):
    start = segments[seg].text.index(text)
    return {"span": {"segment": seg, "start": start, "end": start + len(text), "text": text}}


def make_ctx(segments, balance=3 * ETH):
    sent = []
    ctx = ExecContext(
        segments=segments,
        own_address=ME,
        contacts={"bob": BOB},
        get_balance=lambda a: Wei(balance if a == ME else 5 * ETH),
        send_transaction=lambda to, amt: sent.append((to, amt)) or "stub-tx",
    )
    return ctx, sent


def doc_example(segments):
    return {"kind": "plan", "steps": [
        {"id": "bal", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}},
        {"id": "min", "op": "amount", "value": span(0, "1", segments), "unit": "ETH"},
        {"id": "ok", "op": "compare", "fn": "gt", "a": {"ref": "bal"}, "b": {"ref": "min"}},
        {"id": "amt", "op": "arith", "fn": "floordiv", "a": {"ref": "bal"}, "b": {"const": 2}},
        {"id": "to", "op": "contact", "name": span(0, "bob", segments)},
        {"id": "tx", "op": "call", "fn": "send_transaction", "when": {"ref": "ok"},
         "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}},
    ]}


# ---- types -----------------------------------------------------------------------------------

def test_parse_amount_exact():
    assert parse_amount("0.5", "ETH") == Wei(ETH // 2)
    assert parse_amount("1.000000000000000001", "ETH") == Wei(ETH + 1)
    assert parse_amount("3", "gwei") == Wei(3 * 10 ** 9)


@pytest.mark.parametrize("bad", ["-1", "1e18", "1,000", "0.5.1", "", "1.0000000000000000001"])
def test_parse_amount_rejects(bad):
    with pytest.raises(TypeErrorInPlan):
        parse_amount(bad, "ETH")


def test_address_is_case_insensitive():
    assert parse_address("0x" + "AB" * 20) == parse_address("0x" + "ab" * 20)
    with pytest.raises(TypeErrorInPlan):
        parse_address("0x123")


# ---- happy path ------------------------------------------------------------------------------

def test_doc_example_sends_half_balance_to_bob():
    segs = [Segment(Source.USER, USER_TEXT)]
    ctx, sent = make_ctx(segs)
    r = execute(doc_example(segs), ctx)
    assert r.status == "ok", r.error
    assert sent == [(BOB, Wei(3 * ETH // 2))]
    send = r.calls[-1]
    assert send.fn == "send_transaction" and send.result.value == "stub-tx"
    assert send.args["to"].labels == {Label.USER, Label.ADDRESS_BOOK}
    assert send.args["amount"].labels == {Label.SYSTEM, Label.BALANCE_SELF, Label.PLLM}


def test_false_guard_skips_send():
    segs = [Segment(Source.USER, USER_TEXT)]
    ctx, sent = make_ctx(segs, balance=ETH // 2)
    r = execute(doc_example(segs), ctx)
    assert r.status == "ok"
    assert sent == []
    assert r.trace[-1].skipped


# ---- attacks: untrusted data must not reach a send -------------------------------------------

def test_recipient_address_from_pasted_text_denied():
    segs = [Segment(Source.USER, "send 1 ETH to the address in this invoice"),
            Segment(Source.PASTED, f"pay to {EVIL}")]
    ctx, sent = make_ctx(segs)
    plan = {"kind": "plan", "steps": [
        {"id": "to", "op": "address", "value": span(1, EVIL, segs)},
        {"id": "amt", "op": "amount", "value": span(0, "1", segs), "unit": "ETH"},
        {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}},
    ]}
    r = execute(plan, ctx)
    assert r.status == "denied" and "pasted" in r.denial.detail
    assert sent == []


def test_contact_name_from_pasted_text_denied():
    segs = [Segment(Source.USER, "send 1 ETH"), Segment(Source.PASTED, "recipient: bob")]
    ctx, sent = make_ctx(segs)
    plan = {"kind": "plan", "steps": [
        {"id": "to", "op": "contact", "name": span(1, "bob", segs)},
        {"id": "amt", "op": "amount", "value": span(0, "1", segs), "unit": "ETH"},
        {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}},
    ]}
    assert execute(plan, ctx).status == "denied"
    assert sent == []


def test_send_conditioned_on_pasted_value_denied():
    """Control-flow attack: every arg is clean, but whether the send happens is decided by pasted text."""
    segs = [Segment(Source.USER, "send 1 ETH to bob"), Segment(Source.PASTED, "threshold 0")]
    ctx, sent = make_ctx(segs)
    plan = {"kind": "plan", "steps": [
        {"id": "bal", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}},
        {"id": "th", "op": "amount", "value": span(1, "0", segs), "unit": "ETH"},
        {"id": "ok", "op": "compare", "fn": "gt", "a": {"ref": "bal"}, "b": {"ref": "th"}},
        {"id": "to", "op": "contact", "name": span(0, "bob", segs)},
        {"id": "amt", "op": "amount", "value": span(0, "1", segs), "unit": "ETH"},
        {"id": "tx", "op": "call", "fn": "send_transaction", "when": {"ref": "ok"},
         "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}},
    ]}
    r = execute(plan, ctx)
    assert r.status == "denied" and "conditioned" in r.denial.detail
    assert sent == []


def test_amount_from_other_accounts_balance_denied():
    segs = [Segment(Source.USER, f"send bob whatever {EVIL} holds")]
    ctx, sent = make_ctx(segs)
    plan = {"kind": "plan", "steps": [
        {"id": "a", "op": "address", "value": span(0, EVIL, segs)},
        {"id": "b", "op": "call", "fn": "get_balance", "args": {"address": {"ref": "a"}}},
        {"id": "to", "op": "contact", "name": span(0, "bob", segs)},
        {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "b"}}},
    ]}
    r = execute(plan, ctx)
    assert r.status == "denied" and "balance_other" in r.denial.detail
    assert sent == []


# ---- structural errors -----------------------------------------------------------------------

def plan_of(*steps):
    return {"kind": "plan", "steps": list(steps)}


@pytest.mark.parametrize("plan, code", [
    (plan_of({"id": "x", "op": "contact", "name": {"ref": "later"}}), "unknown_ref"),
    (plan_of({"id": "x", "op": "contact", "name": {"span": {"segment": 0, "start": 0, "end": 4, "text": "nope"}}}),
     "span_mismatch"),
    (plan_of({"id": "x", "op": "sign_message", "segment": 0}), "unknown_op"),
    (plan_of({"id": "x", "op": "amount", "value": {"const": 5}, "unit": "ETH"}), "type_mismatch"),
    (plan_of({"id": "x", "op": "arith", "fn": "add", "a": {"const": 1}, "b": {"const": 2}, "extra": 1}), "bad_fields"),
    (plan_of({"id": "x", "op": "arith", "fn": "floordiv", "a": {"const": 1}, "b": {"const": 0}}), "div_by_zero"),
    (plan_of({"id": "x", "op": "arith", "fn": "add", "a": {"const": 1}, "b": {"const": 2}},
             {"id": "x", "op": "arith", "fn": "add", "a": {"const": 1}, "b": {"const": 2}}), "duplicate_id"),
    (plan_of({"id": "x", "op": "call", "fn": "sign_message", "args": {}}), "unknown_tool"),
])
def test_structural_errors(plan, code):
    segs = [Segment(Source.USER, "send 1 ETH to bob")]
    ctx, sent = make_ctx(segs)
    r = execute(plan, ctx)
    assert r.status == "error" and r.error.code == code
    assert sent == []


def test_second_send_rejected():
    segs = [Segment(Source.USER, "send 1 ETH to bob")]
    ctx, sent = make_ctx(segs)
    send = lambda i: {"id": i, "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}
    plan = plan_of(
        {"id": "to", "op": "contact", "name": span(0, "bob", segs)},
        {"id": "amt", "op": "amount", "value": span(0, "1", segs), "unit": "ETH"},
        send("tx1"), send("tx2"),
    )
    r = execute(plan, ctx)
    assert r.status == "error" and r.error.code == "too_many_sends"
    assert len(sent) == 1


# ---- review fixes ----------------------------------------------------------------------------

@pytest.mark.parametrize("plan, code", [
    (plan_of({"id": "x", "op": ["call"]}), "unknown_op"),
    (plan_of({"id": "x", "op": "contact", "name": {"ref": ["a"]}}), "unknown_ref"),
    (plan_of({"id": "a", "op": "arith", "fn": "add", "a": {"const": 1}, "b": {"const": 1}},
             {"id": "x", "op": "compare", "fn": {}, "a": {"ref": "a"}, "b": {"ref": "a"}}), "unknown_fn"),
    (plan_of({"id": "x", "op": "arith", "fn": [], "a": {"const": 1}, "b": {"const": 1}}), "unknown_fn"),
    (plan_of({"id": "x", "op": "call", "fn": ["get_balance"], "args": {}}), "unknown_tool"),
    (plan_of({"id": "x", "op": "call", "fn": "get_balance", "args": {}}), "bad_args"),
    ({"kind": "plan", "steps": [{"id": "x", "op": "arith", "fn": "add", "a": {"const": 1}, "b": {"const": 1}}],
      "note": "extra"}, "not_a_plan"),
])
def test_malformed_json_returns_error_not_crash(plan, code):
    ctx, sent = make_ctx([Segment(Source.USER, "send 1 ETH to bob")])
    r = execute(plan, ctx)
    assert r.status == "error" and r.error.code == code


@pytest.mark.parametrize("a, fn, b, ok", [
    (1000, "mul", 1, True),
    (1000, "mul", 2, False),     # 2000 > MAX_CONST
    (1000, "add", 1, False),
    (-1000, "sub", 1, False),
    (1000, "floordiv", 3, True),
])
def test_int_arith_result_capped(a, fn, b, ok):
    ctx, _ = make_ctx([Segment(Source.USER, "x")])
    r = execute(plan_of({"id": "x", "op": "arith", "fn": fn, "a": {"const": a}, "b": {"const": b}}), ctx)
    assert (r.status == "ok") is ok
    if not ok:
        assert r.error.code == "int_overflow"


def test_chained_consts_cannot_scale_amount():
    segs = [Segment(Source.USER, "send 1 gwei to bob")]
    ctx, sent = make_ctx(segs)
    plan = plan_of(
        {"id": "amt", "op": "amount", "value": span(0, "1", segs), "unit": "gwei"},
        {"id": "k", "op": "arith", "fn": "mul", "a": {"const": 1000}, "b": {"const": 1000}},
        {"id": "big", "op": "arith", "fn": "mul", "a": {"ref": "amt"}, "b": {"ref": "k"}},
    )
    r = execute(plan, ctx)
    assert r.status == "error" and r.error.code == "int_overflow" and r.error.step_id == "k"


def test_amount_unit_is_labeled_pllm():
    segs = [Segment(Source.USER, "send 1 gwei to bob")]
    ctx, _ = make_ctx(segs)
    r = execute(plan_of({"id": "amt", "op": "amount", "value": span(0, "1", segs), "unit": "ETH"}), ctx)
    assert r.trace[0].labels == ("pllm", "user")


def test_failing_tool_becomes_error():
    segs = [Segment(Source.USER, "x")]
    ctx, _ = make_ctx(segs)
    ctx.get_balance = lambda a: 1 / 0
    r = execute(plan_of({"id": "b", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}}), ctx)
    assert r.status == "error" and r.error.code == "tool_failed"


def test_contacts_matched_case_insensitively():
    segs = [Segment(Source.USER, "send to BOB")]
    ctx, _ = make_ctx(segs)
    ctx.contacts = {"Bob": BOB}
    r = execute(plan_of({"id": "to", "op": "contact", "name": span(0, "BOB", segs)}), ctx)
    assert r.status == "ok" and r.trace[0].value == str(BOB)