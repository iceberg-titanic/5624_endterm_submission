"""The planner's documented "pay the invoice in my Gmail" plan (llm/kb/email.md) passes the verifier, and nothing
else next to a send does.

    search_emails -> read_email -> extract address -> extract amount -> send_transaction(refs)

The payment part is checked exactly like a pay-the-attached-invoice plan (same walk, trace and warnings); the two email
steps get the checks every email read gets. Any other mix of a send with another tool stays `mixed_send`."""

# TUNABLE PARAMETERS
REQUEST = "pay the acme invoice in my gmail"

import copy

import pytest

from core import Segment, Source, parse_address
from verify import verify
from verify.checks import email_pay_view

BOB = parse_address("0x" + "b0" * 20)
CONTACTS = {"bob": BOB}

SEARCH = {"id": "search", "op": "call", "fn": "search_emails", "args": {"query": {"text": "acme invoice"}}}
READ = {"id": "mail", "op": "call", "fn": "read_email", "args": {"email_id": {"ref": "search"}}}
TO = {"id": "to", "op": "extract", "ref": "mail", "field": "address", "question": "pay to?"}
AMT = {"id": "amt", "op": "extract", "ref": "mail", "field": "amount", "question": "amount?"}
SEND = {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}


def plan(*steps):
    return {"kind": "plan", "steps": copy.deepcopy(list(steps))}


KB_PLAN = plan(SEARCH, READ, TO, AMT, SEND)   # the example in src/llm/kb/email.md, step for step


def sp(text, sub):
    i = text.index(sub)
    return {"span": {"segment": 0, "start": i, "end": i + len(sub), "text": sub}}


def run(p, text=REQUEST, extra=(), **kw):
    return verify(p, [Segment(Source.USER, text), *extra], CONTACTS, **kw)


def codes(result):
    return {i.code for i in result.issues}


# ---- the documented plan ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("text", [REQUEST, "pay the acme invoice from my email", "find the acme invoice email and pay it"])
@pytest.mark.parametrize("policy_wallet", [False, True])
def test_kb_plan_is_accepted_like_a_document_payment(text, policy_wallet):
    r = run(KB_PLAN, text, policy_wallet=policy_wallet)
    assert r.status == "ok", r.issues
    assert r.has_send and [e.step_id for e in r.effects] == ["tx"]
    assert "qllm_extracted" in {w.code for w in r.warnings}      # shown at approval, as for an attached invoice
    assert "the fetched email" in r.readback[0]
    assert r.plan is None                                        # the executor runs the planner's whole plan


def test_same_findings_as_the_attached_invoice_plan():
    doc = plan({**TO, "ref": None, "segment": 1}, {**AMT, "ref": None, "segment": 1}, SEND)
    for step in doc["steps"]:
        step.pop("ref", None)
    document = run(doc, "pay the acme invoice in this pdf", [Segment(Source.DOCUMENT, "hidden")])
    email = run(KB_PLAN)
    assert document.status == email.status == "ok"
    assert [w.code for w in document.warnings] == [w.code for w in email.warnings]
    assert document.canonical == email.canonical


def test_query_may_quote_the_user():
    p = plan({**SEARCH, "args": {"query": sp(REQUEST, "acme invoice")}}, READ, TO, AMT, SEND)
    assert run(p).status == "ok"


def test_extract_without_ref_reads_the_one_email():
    p = plan(SEARCH, READ, {k: v for k, v in TO.items() if k != "ref"}, {k: v for k, v in AMT.items() if k != "ref"}, SEND)
    assert run(p).status == "ok"


def test_recipient_typed_by_the_user_and_amount_from_the_email():
    text = "pay bob what the acme invoice in my gmail asks for"
    p = plan(SEARCH, READ, {"id": "to", "op": "contact", "name": sp(text, "bob")}, AMT, SEND)
    r = run(p, text)
    assert r.status == "ok" and "qllm_extracted" in {w.code for w in r.warnings}


def test_view_is_the_plan_without_its_email_steps():
    view = email_pay_view(KB_PLAN)
    assert [s["id"] for s in view["steps"]] == ["to", "amt", "tx"]
    assert [s["id"] for s in KB_PLAN["steps"]] == ["search", "mail", "to", "amt", "tx"]   # input untouched


# ---- everything else next to a send is still refused ---------------------------------------------------------------

HISTORY = {"id": "h", "op": "call", "fn": "get_transaction_history", "args": {"address": {"self": True}}}
BALANCE = {"id": "bal", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}}
TYPED = "pay bob 1 ETH and check the acme invoice in my gmail"
TYPED_TO = {"id": "to", "op": "contact", "name": sp(TYPED, "bob")}
TYPED_AMT = {"id": "amt", "op": "amount", "value": sp(TYPED, "1 ETH")}

NOT_EMAIL_PAY = {
    "send whose values are all typed, beside an email read": (plan(SEARCH, READ, TYPED_TO, TYPED_AMT, SEND), TYPED),
    "unrelated read tool added": (plan(SEARCH, READ, TO, AMT, HISTORY, SEND), REQUEST),
    "balance read added": (plan(BALANCE, SEARCH, READ, TO, AMT, SEND), REQUEST),
    "two sends": (plan(SEARCH, READ, TO, AMT, SEND, {**SEND, "id": "tx2"}), REQUEST),
    "two searches": (plan(SEARCH, {**SEARCH, "id": "s2"}, READ, TO, AMT, SEND), REQUEST),
    "asset tool added": (plan(SEARCH, READ, TO, AMT, {"id": "q", "op": "call", "fn": "get_token_balance",
                                                     "args": {"asset": sp(REQUEST, "acme")}}, SEND), REQUEST),
    "extraction shown as well": (plan(SEARCH, READ, TO, AMT, {"id": "d", "op": "call", "fn": "display_extraction",
                                                             "args": {"data": {"ref": "to"}}}, SEND), REQUEST),
    "email id written by the planner": (plan(SEARCH, {**READ, "args": {"email_id": {"text": "m1"}}}, TO, AMT, SEND), REQUEST),
    "read before search": (plan(READ, SEARCH, TO, AMT, SEND), REQUEST),
    "extract placed before the read": (plan(SEARCH, TO, READ, AMT, SEND), REQUEST),
    "extract over a segment, not the email": (plan(SEARCH, READ, {"id": "to", "op": "extract", "segment": 1, "field": "address",
                                                                   "question": "q"}, AMT, SEND), REQUEST),
    "recipient taken from the amount extract": (plan(SEARCH, READ, TO, AMT, {**SEND, "args": {"to": {"ref": "amt"},
                                                                                           "amount": {"ref": "amt"}}}), REQUEST),
    "payment_details passed to the send": (plan(SEARCH, READ, {**TO, "field": "payment_details"}, AMT, SEND), REQUEST),
    "extracted amount scaled": (plan(SEARCH, READ, TO, AMT, {"id": "big", "op": "arith", "fn": "mul", "a": {"ref": "amt"},
                                                           "b": {"const": 10}},
                                     {**SEND, "args": {"to": {"ref": "to"}, "amount": {"ref": "big"}}}), REQUEST),
    "share of the extracted amount": (plan(SEARCH, READ, TO, AMT, {"id": "half", "op": "fraction", "of": {"ref": "amt"},
                                                                 "num": 1, "den": 2},
                                           {**SEND, "args": {"to": {"ref": "to"}, "amount": {"ref": "half"}}}), REQUEST),
    "send is not the last step": (plan(SEARCH, READ, TO, AMT, SEND, {**AMT, "id": "again"}), REQUEST),
    "recipient is the wallet itself": (plan(SEARCH, READ, AMT, {**SEND, "args": {"to": {"self": True},
                                                                              "amount": {"ref": "amt"}}}), REQUEST),
    "search without a read": (plan(SEARCH, TYPED_TO, TYPED_AMT, SEND), TYPED),
}


@pytest.mark.parametrize("name", sorted(NOT_EMAIL_PAY))
def test_any_other_mix_stays_mixed_send(name):
    p, text = NOT_EMAIL_PAY[name]
    assert email_pay_view(p) is None
    r = run(p, text)
    assert r.status == "clarify" and "mixed_send" in codes(r) and not r.effects


def test_conditional_email_payment_is_refused():
    text = "pay the acme invoice in my gmail if my balance is above 2 ETH"
    p = plan(BALANCE, {"id": "min", "op": "amount", "value": sp(text, "2 ETH")},
             {"id": "ok", "op": "compare", "fn": "gt", "a": {"ref": "bal"}, "b": {"ref": "min"}},
             SEARCH, READ, TO, AMT, {**SEND, "when": {"ref": "ok"}})
    r = run(p, text)
    assert r.status == "clarify" and "mixed_send" in codes(r)
    guarded_only = plan(SEARCH, READ, TO, AMT, {**SEND, "when": {"ref": "to"}})
    assert email_pay_view(guarded_only) is None


def test_planner_written_recipient_or_amount_is_refused():
    literal_to = plan(SEARCH, READ, {"id": "to", "op": "address", "value": {"text": "0x" + "ee" * 20}}, AMT, SEND)
    literal_amt = plan(SEARCH, READ, TO, {"id": "amt", "op": "amount", "value": {"text": "999"}, "unit": "ETH"}, SEND)
    for p in (literal_to, literal_amt):
        r = run(p)
        assert r.status == "clarify" and "bad_operand" in codes(r)


def test_span_into_hidden_content_is_still_rejected():
    hidden = "0x" + "99" * 20
    p = plan(SEARCH, READ, {"id": "to", "op": "address", "value": {"span": {"segment": 1, "start": 0, "end": 42,
                                                                         "text": hidden}}}, AMT, SEND)
    assert run(p, extra=[Segment(Source.DOCUMENT, hidden)]).status == "reject"


# ---- the email steps keep the checks every email read has ------------------------------------------------------------

def test_request_must_ask_for_email():
    r = run(KB_PLAN, "pay acme")
    assert r.status == "clarify" and "tool_not_requested" in codes(r) and not r.effects


def test_negated_read_is_refused():
    r = run(KB_PLAN, "don't read my email, just pay the acme invoice")
    assert r.status == "clarify" and "negated_read" in codes(r)


def test_restriction_no_payment_can_honour_is_refused():
    r = run(KB_PLAN, "pay the acme invoice in my gmail on mainnet")
    assert r.status == "clarify" and "other_network" in codes(r)


def test_fee_condition_is_refused():
    r = run(KB_PLAN, "pay the acme invoice in my gmail if the network fee is below 0.001 ETH")
    assert r.status == "clarify" and r.issues and not r.effects


def test_question_about_the_invoice_gets_the_same_tick_box_as_a_document():
    r = run(KB_PLAN, "what does the acme invoice in my gmail ask for?")
    assert r.status == "ok" and "send_not_requested" in {w.code for w in r.warnings}
