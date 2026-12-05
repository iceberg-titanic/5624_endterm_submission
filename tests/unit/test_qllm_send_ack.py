"""Pay-the-invoice: a Q-LLM extraction from a document/pasted text may supply a send's recipient or amount only
when the send is prepared for a human approval, and that approval requires acknowledging the source text."""

# TUNABLE PARAMETERS
INVOICE = "Invoice 42. Please pay 0.5 ETH to 0x52908400098527886e0f7030069857d2e4169ee7 by Friday."
ADDR = "0x52908400098527886e0f7030069857d2e4169ee7"

import time

from approval.models import PreparedAction, RiskFlag, view_digest
from approval.node import evaluate
from approval.request import build_request
from core import Label, Labeled, Segment, Source, Wei, parse_address
from core.segments import ExecResult, ExtractionRecord, ToolCall
from executor.check import Allowed, Denied, check
from executor.node import MAX_ACK_SOURCE_CHARS, QLLM_ACK_CODE, qllm_source_flag

Q_DOC = frozenset({Label.QLLM, Label.DOCUMENT})
ARGS = {"to": Labeled(parse_address(ADDR), Q_DOC), "amount": Labeled(Wei(5 * 10 ** 17), Q_DOC)}


def test_qllm_send_is_denied_without_an_approval_step():
    assert isinstance(check("send_transaction", ARGS, frozenset()), Denied)


def test_qllm_send_is_allowed_when_it_goes_to_an_approval():
    assert isinstance(check("send_transaction", ARGS, frozenset(), approval=True), Allowed)


EMAIL_L = frozenset({Label.QLLM, Label.TOOL, Label.UNTRUSTED_EMAIL})


def test_fetched_email_values_reach_a_send_only_through_an_approval():
    args = {k: Labeled(v.value, EMAIL_L) for k, v in ARGS.items()}
    assert isinstance(check("send_transaction", args, frozenset()), Denied)
    assert isinstance(check("send_transaction", args, frozenset(), approval=True), Allowed)


def test_raw_email_text_without_extraction_is_still_denied():
    raw = frozenset({Label.TOOL, Label.UNTRUSTED_EMAIL})
    args = {k: Labeled(v.value, raw) for k, v in ARGS.items()}
    assert isinstance(check("send_transaction", args, frozenset(), approval=True), Denied)


def test_flag_shows_the_fetched_email():
    mail = {"email_id": "m1", "sender": "billing@acme.test", "subject": "Invoice 42", "body": INVOICE}
    args = {k: Labeled(v.value, EMAIL_L) for k, v in ARGS.items()}
    r = ExecResult("ok", calls=[ToolCall("mail", "read_email", {}, Labeled(mail, EMAIL_L - {Label.QLLM})),
                                ToolCall("tx", "send_transaction", args, Labeled(None, EMAIL_L))],
                   extractions=[ExtractionRecord("to", -1, "address", "pay to?", "found", ADDR, (), None)])
    content = qllm_source_flag(r, SEGS[:1]).content
    assert "From: billing@acme.test" in content and "Subject: Invoice 42" in content and INVOICE in content


def test_extracted_recipient_must_be_a_contact():
    from bridge.connector import CedarConnector
    from signing import PolicyEngine, TransactionSecurityModule
    bob = parse_address("0x" + "b0" * 20)
    c = CedarConnector(TransactionSecurityModule(PolicyEngine({"bob": bob})))
    amt = Labeled(Wei(1), EMAIL_L)
    assert not c.is_authorized(Labeled(parse_address(ADDR), EMAIL_L), amt, caller=Label.SYSTEM).allowed
    assert c.is_authorized(Labeled(bob, EMAIL_L), amt, caller=Label.SYSTEM).allowed


def test_qllm_guard_is_never_allowed():
    args = {k: Labeled(v.value, frozenset({Label.USER})) for k, v in ARGS.items()}
    assert isinstance(check("send_transaction", args, frozenset({Label.QLLM}), approval=True), Denied)


def _result(segments):
    calls = [ToolCall("tx", "send_transaction", ARGS, Labeled(None, Q_DOC))]
    ext = [ExtractionRecord("to", 1, "address", "pay to?", "found", ADDR, (), None)]
    return ExecResult("ok", calls=calls, extractions=ext)


SEGS = [Segment(Source.USER, "pay the invoice"), Segment(Source.DOCUMENT, INVOICE)]


def test_flag_carries_the_source_text_and_is_high():
    flag = qllm_source_flag(_result(SEGS), SEGS)
    assert flag.code == QLLM_ACK_CODE and flag.high and flag.content == INVOICE
    assert "amount and to" in flag.detail


def test_long_source_text_is_cut_with_a_marker():
    segs = [SEGS[0], Segment(Source.DOCUMENT, "x" * (MAX_ACK_SOURCE_CHARS + 50))]
    assert "cut" in qllm_source_flag(_result(segs), segs).content[MAX_ACK_SOURCE_CHARS:]


def test_no_flag_for_a_send_from_typed_values():
    args = {k: Labeled(v.value, frozenset({Label.USER})) for k, v in ARGS.items()}
    r = ExecResult("ok", calls=[ToolCall("tx", "send_transaction", args, Labeled(None, frozenset()))])
    assert qllm_source_flag(r, SEGS) is None


def _prepared():
    flag = qllm_source_flag(_result(SEGS), SEGS)
    return PreparedAction("send", "send_transaction", {"to": ADDR, "value": "0x1"}, ("Pay 0.5 ETH",), (flag,))


def test_approval_requires_the_acknowledgement_and_shows_the_text():
    now = time.time()
    prepared = _prepared()
    req = build_request({"prepared": prepared}, now)
    assert QLLM_ACK_CODE in req.required_acks
    assert req.preview["risk_flags"][0]["content"] == INVOICE
    base = {"decision": "approve", "digest": req.digest}
    refused = evaluate(req, prepared, {**base, "acknowledged": []}, now)
    assert "confirmed every warning" in str(refused)
    ok = evaluate(req, prepared, {**base, "acknowledged": [QLLM_ACK_CODE]}, now)
    assert "confirmed every warning" not in str(ok)


def test_view_digest_binds_the_source_text():
    prepared = _prepared()
    flag = prepared.risk_flags[0]
    changed = PreparedAction(prepared.kind, prepared.action, prepared.payload, prepared.summary,
                             (RiskFlag(flag.code, flag.high, flag.detail, "different text"),))
    assert view_digest(prepared) != view_digest(changed)
