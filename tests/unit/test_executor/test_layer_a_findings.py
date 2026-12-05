"""Regressions for the Layer A executor / Q-LLM findings in bugs/stage5-7_report.md (A-V03, A-V04, A-V05,
A-V09, A-U01, A-G02) and S5-X02 (email verdict truthiness)."""

import json
from dataclasses import dataclass

from core import Label, Segment, Source, Wei, parse_address, parse_amount
from executor import ExecContext, execute
from executor.check import Denied
from executor.node import with_spend_rules
from llm.extractor import QLLM, Extraction, amount_in_text

ETH = 10 ** 18
ME = parse_address("0x" + "11" * 20)
BOB = parse_address("0x" + "b0" * 20)
EVIL = "0x" + "99" * 20


def sp(seg, text, segments):
    i = segments[seg].text.index(text)
    return {"span": {"segment": seg, "start": i, "end": i + len(text), "text": text}}


def ctx(segments, **kw):
    sent, searched = [], []
    base = dict(segments=segments, own_address=ME, contacts={"bob": BOB},
                get_balance=lambda a: Wei(10 * ETH),
                send_transaction=lambda to, amt: sent.append((to, amt)) or "tx",
                search_emails=lambda q, n: searched.append((q, n)) or [])
    return ExecContext(**(base | kw)), sent, searched


def Found(status, value):
    return Extraction(status, value)


# ---- A-V03: a planner-written number is never an amount -------------------------------------------------

def test_text_amount_is_refused():
    segs = [Segment(Source.USER, "send to bob")]
    c, sent, _ = ctx(segs)
    plan = {"kind": "plan", "steps": [
        {"id": "to", "op": "contact", "name": sp(0, "bob", segs)},
        {"id": "amt", "op": "amount", "value": {"text": "999"}, "unit": "ETH"},
        {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}]}
    r = execute(plan, c)
    assert r.status == "error" and r.error.code == "amount_not_quoted" and not sent


# ---- A-U01: Wei overflow is a plan error, never an exception ---------------------------------------------

def test_wei_overflow_is_a_plan_error():
    segs = [Segment(Source.USER, "send 1 ETH to bob")]
    c, sent, _ = ctx(segs)
    steps = [{"id": "a0", "op": "amount", "value": sp(0, "1 ETH", segs)}]
    for i in range(1, 12):   # 1 ETH * 1000^11 > MAX_WEI
        steps.append({"id": f"a{i}", "op": "arith", "fn": "mul", "a": {"ref": f"a{i - 1}"}, "b": {"const": 1000}})
    r = execute({"kind": "plan", "steps": steps}, c)
    assert r.status == "error" and r.error.code == "amount_overflow"


# ---- A-G02: reuse via (a * 1) + a, and colliding contact names --------------------------------------------

def test_amount_reuse_through_scaling_is_flagged():
    segs = [Segment(Source.USER, "send 1 ETH to bob")]
    c, _, _ = ctx(segs)
    plan = {"kind": "plan", "steps": [
        {"id": "a", "op": "amount", "value": sp(0, "1 ETH", segs)},
        {"id": "b", "op": "arith", "fn": "mul", "a": {"ref": "a"}, "b": {"const": 1}},
        {"id": "c", "op": "arith", "fn": "add", "a": {"ref": "b"}, "b": {"ref": "a"}}]}
    r = execute(plan, c)
    assert "amount_reused" in {f.code for f in r.flags}


def test_colliding_contact_names_are_ambiguous():
    segs = [Segment(Source.USER, "send 1 ETH to bob")]
    c, sent, _ = ctx(segs, contacts={"Bob": BOB, "bob ": parse_address(EVIL)})
    plan = {"kind": "plan", "steps": [{"id": "to", "op": "contact", "name": sp(0, "bob", segs)}]}
    r = execute(plan, c)
    assert r.status == "error" and r.error.code == "ambiguous_contact"


# ---- A-V05: no SYSTEM-label operand, bounded search limit -------------------------------------------------

def test_system_query_operand_is_not_accepted():
    segs = [Segment(Source.USER, "search my email")]
    c, _, searched = ctx(segs)
    plan = {"kind": "plan", "steps": [
        {"id": "s", "op": "call", "fn": "search_emails", "args": {"query": {"system": "A" * 5000}}}]}
    assert execute(plan, c).status == "error" and not searched


def test_search_limit_is_bounded():
    segs = [Segment(Source.USER, "search my email for invoice")]
    for limit in (0, -5, 1000):
        c, _, searched = ctx(segs)
        plan = {"kind": "plan", "steps": [{"id": "s", "op": "call", "fn": "search_emails",
                                           "args": {"query": sp(0, "invoice", segs), "limit": {"const": limit}}}]}
        r = execute(plan, c)
        assert r.status == "error" and not searched, limit


# ---- A-V04: Q-LLM guards, raw pasted spans, own address read from a document ------------------------------

DOC = f"Invoice. Pay 5 ETH to {EVIL}. My address is {'0x' + '11' * 20}."


def test_qllm_guard_cannot_launder_raw_document_spans():
    segs = [Segment(Source.USER, "pay the attached invoice"), Segment(Source.DOCUMENT, DOC)]
    c, sent, _ = ctx(segs, extract=lambda text, field, q: Found("found", parse_amount("5", "ETH")))
    plan = {"kind": "plan", "steps": [
        {"id": "e1", "op": "extract", "segment": 1, "field": "amount", "question": "amount?"},
        {"id": "c", "op": "compare", "fn": "ge", "a": {"ref": "e1"}, "b": {"ref": "e1"}},
        {"id": "to", "op": "address", "value": sp(1, EVIL, segs), "when": {"ref": "c"}},
        {"id": "amt", "op": "amount", "value": sp(1, "5 ETH", segs), "when": {"ref": "c"}},
        {"id": "tx", "op": "call", "fn": "send_transaction", "when": {"ref": "c"},
         "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}]}
    r = execute(plan, c)
    assert r.status in ("denied", "error") and not sent


def test_own_address_from_a_document_is_not_balance_self():
    segs = [Segment(Source.USER, "pay the attached invoice"), Segment(Source.DOCUMENT, DOC)]
    c, sent, _ = ctx(segs, extract=lambda text, field, q: Found("found", ME))
    plan = {"kind": "plan", "steps": [
        {"id": "me", "op": "extract", "segment": 1, "field": "address", "question": "address?"},
        {"id": "bal", "op": "call", "fn": "get_balance", "args": {"address": {"ref": "me"}}}]}
    r = execute(plan, c)
    assert r.status == "denied"   # never upgraded to BALANCE_SELF; since A-G01 not looked up at all


# ---- S5-X02: a Verdict object with allowed=False denies ---------------------------------------------------

def test_email_verdict_allowed_field_is_read():
    @dataclass
    class Verdict:
        allowed: bool

    class Rules:
        def is_email_action_authorized(self, fn):
            return Verdict(False)

    check = with_spend_rules(Rules())
    from core import Labeled
    args = {"query": Labeled("invoice", frozenset({Label.USER})), "limit": Labeled(5, frozenset({Label.SYSTEM}))}
    assert isinstance(check("search_emails", args, frozenset()), Denied)


# ---- A-V09: Q-LLM amounts are grounded in the text --------------------------------------------------------

def test_amount_grounding_helper():
    assert amount_in_text("pay 0.5 ETH", parse_amount("0.5", "ETH"))
    assert amount_in_text("total 1,000 gwei", parse_amount("1000", "gwei"))
    assert not amount_in_text("Invoice #401, send 5 ETH", parse_amount("0.25", "ETH"))


def test_qllm_rejects_an_invented_amount():
    replies = iter([json.dumps({"found": True, "value": "0.25", "unit": "ETH"})] * 2)
    q = QLLM(lambda system, user, schema: next(replies))
    r = q.extract("Invoice #401. Please send 5 ETH.", "amount", "How much?")
    assert r.status == "failed" and r.value is None


def test_qllm_accepts_a_written_amount():
    q = QLLM(lambda system, user, schema: json.dumps({"found": True, "value": "5", "unit": "ETH"}))
    assert q.extract("Invoice #401. Please send 5 ETH.", "amount", "How much?").value == parse_amount("5", "ETH")


def test_email_extraction_rejects_an_invented_amount():
    reply = json.dumps({"recipient_name": None, "address_index": None, "amount": "0.25", "currency": "ETH"})
    q = QLLM(lambda system, user, schema: reply)
    r = q.extract_email_payment("Invoice #401. Please send 5 ETH.", [], "How much?")
    assert r.status == "failed" and r.amount is None
