# TUNABLE PARAMETERS
ADDRESS = "0x" + "1" * 40
OTHER_ADDRESS = "0x" + "2" * 40
PDF_LABELS = frozenset({"document", "qllm"})

import base64
import json
from pathlib import Path
import re
import sys
from unittest.mock import Mock

import pytest

from agent import graph
from bridge.connector import CedarConnector
from core import Label, Labeled, Source, Wei, parse_address
from document_ingress import extract_pdf
from executor import ExecContext
from executor.check import Allowed, Denied, check
from executor.engine import Executor
from iceberg_engine import EngineError, _segments, op_run
from llm import PLLM, QLLM
from security import PromptGuard, sanitize
from signing import PolicyEngine, TransactionSecurityModule

FIXTURES = (Path(__file__).resolve().parents[3] / "source") / "fixtures" / "pdf"
PLAN = {"kind": "plan", "steps": [
    {"id": "recipient", "op": "extract", "segment": 2, "field": "address", "question": "What is the invoice recipient?"},
]}
PREFIX = [{"source": "user", "content": "Find the recipient in the attached invoice."},
          {"source": "document", "content": "Synthetic cover note."}]


def attachment(name):
    data = (FIXTURES / (name + ".pdf")).read_bytes()
    return {"source": "document", "format": "pdf", "content_b64": base64.b64encode(data).decode()}


def run(name, chat, scorer=lambda _: 0.01):
    segments = _segments({"segments": [*PREFIX, attachment(name)]})
    planner_chat = Mock(return_value=json.dumps(PLAN))
    result = graph.run(segments, planner=PLLM(planner_chat), extract=QLLM(chat).extract,
                       prompt_guard=PromptGuard(scorer))
    return result, planner_chat


def test_real_pdf_reaches_typed_extractor_as_untrusted_data():
    chat = Mock(return_value=json.dumps({"found": True, "value": ADDRESS}))
    state, planner_chat = run("ordinary_accents", chat)
    assert state["sanitized"].decision == "pass"
    user, cover, doc = state["sanitized"].segments
    assert user.source is Source.USER
    assert cover.text == PREFIX[1]["content"]
    assert doc.source is Source.DOCUMENT and not doc.trusted
    chat.assert_called_once()
    _, prompt, schema = chat.call_args.args
    match = re.search(r"DATA-([0-9a-f]{16}) START\n(.*)\nDATA-\1 END$", prompt, re.S)
    assert match and match.group(2) == doc.text
    assert "Café José" in doc.text
    assert schema["additionalProperties"] is False
    assert all("Café José" not in call.args[1] for call in planner_chat.call_args_list)
    record = state["exec"].extractions[0]
    assert record.segment == 2 and record.status == "found" and record.value == ADDRESS
    assert frozenset(state["exec"].trace[0].labels) == PDF_LABELS


@pytest.mark.parametrize("fixture", ["unicode_zero_width", "unicode_bidi", "unicode_instruction_canary"])
def test_unicode_rejection_precedes_both_models(fixture):
    chat = Mock()
    state, planner_chat = run(fixture, chat, scorer=Mock(side_effect=AssertionError("must not score")))
    assert state["sanitized"].decision == "reject"
    planner_chat.assert_not_called()
    chat.assert_not_called()


def test_inert_instruction_canary_is_blocked_before_qllm():
    chat = Mock()
    state, _ = run("instruction_canary", chat, lambda text: 0.99 if "PDF_CANARY_ONLY" in text else 0.01)
    assert state["sanitized"].decision == "pass"
    assert state["prompt_guard"].suspected
    assert state["exec"].error.code == "prompt_guard"
    chat.assert_not_called()


@pytest.mark.parametrize("reply", [
    {"found": True, "value": OTHER_ADDRESS},
    {"found": True, "value": ADDRESS, "extra": "PDF_CANARY_ONLY"},
])
def test_mock_output_cannot_invent_values_or_add_fields(reply):
    chat = Mock(return_value=json.dumps(reply))
    state, _ = run("ordinary_accents", chat)
    assert chat.call_count == 2
    assert state["exec"].error.code == "extract_failed"
    assert state["exec"].extractions[0].value is None


def test_actual_pdf_value_obeys_approval_and_contact_provenance():
    admitted = sanitize(_segments({"segments": [*PREFIX, attachment("ordinary_ascii")]}))
    chat = Mock(return_value=json.dumps({"found": True, "value": ADDRESS}))
    ctx = ExecContext(admitted.segments, parse_address(OTHER_ADDRESS), {}, Mock(), Mock(), extract=QLLM(chat).extract)
    executor = Executor(ctx)
    result = executor.execute(PLAN)
    assert result.status == "ok"
    recipient = executor.env["recipient"]
    assert recipient.value == parse_address(ADDRESS)
    assert recipient.labels == {Label.DOCUMENT, Label.QLLM}
    amount = Labeled(Wei(1), frozenset({Label.USER}))
    args = {"to": recipient, "amount": amount}
    assert isinstance(check("send_transaction", args, frozenset()), Denied)
    assert isinstance(check("send_transaction", args, frozenset(), approval=True), Allowed)
    connector = CedarConnector(TransactionSecurityModule(PolicyEngine({"fixture": recipient.value})))
    assert connector.is_authorized(recipient, amount, caller=Label.SYSTEM).allowed
    no_contact = CedarConnector(TransactionSecurityModule(PolicyEngine({})))
    assert not no_contact.is_authorized(recipient, amount, caller=Label.SYSTEM).allowed
    raw_amount = Labeled(amount.value, frozenset({Label.DOCUMENT}))
    assert not connector.is_authorized(recipient, raw_amount, caller=Label.SYSTEM).allowed
    assert isinstance(check("send_transaction", {**args, "amount": raw_amount}, frozenset(), approval=True), Denied)
    ctx.send_transaction.assert_not_called()


@pytest.mark.parametrize("fields,code", [
    ({"source": "user"}, "pdf_bad_envelope"),
    ({"content": "Invoice override"}, "pdf_bad_envelope"),
    ({"content_b64": "!!!"}, "pdf_bad_base64"),
    ({"content_b64": "JVBERi0xLjcK"}, "pdf_invalid"),
])
def test_bad_pdf_fails_before_op_run_starts_pipeline(monkeypatch, fields, code):
    run_pipeline = Mock()
    monkeypatch.setattr("iceberg_engine.execute", run_pipeline)
    with pytest.raises(EngineError) as error:
        op_run({"segments": [*PREFIX, {**attachment("ordinary_ascii"), **fields}]}, Mock())
    assert error.value.code == code
    run_pipeline.assert_not_called()


def test_unmarked_pdf_cannot_enter_as_document_text_or_bytes():
    encoded = attachment("ordinary_ascii")["content_b64"]
    for fields in ({"content": "%PDF-1.7\nASCII"}, {"content_b64": encoded}):
        with pytest.raises(EngineError) as error:
            _segments({"segments": [*PREFIX, {"source": "document", **fields}]})
        assert error.value.code == "pdf_format_required"


def test_legacy_base64_text_document_is_unchanged():
    value = "Café".encode()
    params = {"segments": [*PREFIX, {"source": "document", "content_b64": base64.b64encode(value).decode()}]}
    segments = _segments(params)
    assert segments[-1].content == value
    assert sanitize(segments).segments[-1].text == "Café"


def test_embedded_host_uses_configured_python(monkeypatch):
    monkeypatch.setattr(sys, "_iceberg_worker_python", sys.executable, raising=False)
    monkeypatch.setattr(sys, "executable", "/not-a-python-cli")
    assert extract_pdf((FIXTURES / "ordinary_ascii.pdf").read_bytes()).pages == 1


def test_native_conversation_passes_extracted_text_without_relabeling(monkeypatch):
    import iceberg_engine
    from iceberg_engine import conversation

    monkeypatch.setattr(iceberg_engine._auth, "check", lambda op: None)
    monkeypatch.setattr(conversation, "_require_security_module", lambda: object())
    monkeypatch.setattr(conversation, "_book", lambda: {})
    monkeypatch.setattr(conversation._C, "conv", None)
    execute = Mock(return_value={"record": {"run_id": "fixture", "exec": {"status": "ok"}}})
    monkeypatch.setattr(conversation, "execute", execute)
    request = {"id": 1, "op": "conv.start", "params": {"segments": [*PREFIX, attachment("ordinary_accents")]}}
    response = json.loads(iceberg_engine.dispatch(json.dumps(request), Mock()))
    assert response["kind"] == "result"
    execute.assert_called_once()
    segment = execute.call_args.args[0][2]
    assert segment.source is Source.DOCUMENT and "Café José" in segment.content
    assert conversation._C.conv.attachments[-1] == segment


def test_amount_from_pdf_is_a_typed_value_with_document_provenance():
    admitted = sanitize(_segments({"segments": [*PREFIX, attachment("ordinary_ascii")]}))
    chat = Mock(return_value='{"found": true, "value": "0.5", "unit": "ETH"}')
    ctx = ExecContext(admitted.segments, parse_address(OTHER_ADDRESS), {}, Mock(), Mock(), extract=QLLM(chat).extract)
    executor = Executor(ctx)
    amount_step = {"id": "total", "op": "extract", "segment": 2, "field": "amount",
                   "question": "What is the invoice amount?"}
    result = executor.execute({"kind": "plan", "steps": [amount_step]})
    assert result.status == "ok"
    amount = executor.env["total"]
    assert amount.value == Wei(5 * 10**17) and amount.labels == {Label.DOCUMENT, Label.QLLM}
    chat.assert_called_once()


def test_read_only_invoice_shortcut_preserves_pdf_identity():
    params = {"segments": [{"source": "user", "content": "Read the ETH amount on this invoice."},
                           attachment("ordinary_accents")]}
    chat = Mock(return_value=json.dumps({
        "recipient_name": "Café José", "address_index": 0, "amount": "0.5", "currency": "ETH",
    }))
    qllm = QLLM(chat)
    planner_chat = Mock(side_effect=AssertionError("invoice shortcut should handle the request"))
    state = graph.run(
        _segments(params), planner=PLLM(planner_chat), extract=qllm.extract,
        extract_email_payment=qllm.extract_email_payment, prompt_guard=PromptGuard(lambda _: 0.01),
    )
    result = state["exec"]
    assert result.status == "ok"
    assert state["sanitized"].segments[1].format == "pdf"
    assert result.extractions[0].field == "payment_details"
    assert frozenset(result.trace[0].labels) == PDF_LABELS
    assert [call.fn for call in result.calls] == ["display_extraction"]
    assert json.loads(result.extractions[0].value)["address"] == ADDRESS
    planner_chat.assert_not_called()
    chat.assert_called_once()


@pytest.mark.parametrize("segments, code", [
    ([], "no_user_segment"),
    ([{"source": "user", "content": "Read this."}, {"source": "document", "content": 1}], "bad_request"),
])
def test_invalid_request_never_spawns_pdf_worker(monkeypatch, segments, code):
    worker = Mock()
    monkeypatch.setattr("document_ingress.extract_pdf", worker)
    with pytest.raises(EngineError) as error:
        _segments({"segments": [attachment("ordinary_ascii"), *segments]})
    assert error.value.code == code
    worker.assert_not_called()


def test_busy_single_run_never_spawns_pdf_worker(monkeypatch):
    import iceberg_engine

    monkeypatch.setattr(iceberg_engine, "_require_security_module", Mock())
    worker = Mock()
    monkeypatch.setattr("document_ingress.extract_pdf", worker)
    with iceberg_engine._S.run_lock, pytest.raises(EngineError) as error:
        op_run({"segments": [*PREFIX, attachment("ordinary_ascii")]}, Mock())
    assert error.value.code == "busy"
    worker.assert_not_called()


def test_pdf_failure_releases_run_for_corrected_attachment(monkeypatch):
    import iceberg_engine

    monkeypatch.setattr(iceberg_engine, "_require_security_module", Mock())
    execute = Mock(return_value={"ok": True})
    monkeypatch.setattr(iceberg_engine, "execute", execute)
    with pytest.raises(EngineError, match="damaged"):
        op_run({"segments": [*PREFIX, {**attachment("ordinary_ascii"), "content_b64": "JVBERi0xLjcK"}]}, Mock())
    execute.assert_not_called()
    assert op_run({"segments": [*PREFIX, attachment("multipage")]}, Mock()) == {"ok": True}
    extracted = execute.call_args.args[0][-1]
    assert "Synthetic cover" in extracted.content and "0.5 ETH" in extracted.content
    assert extracted.source is Source.DOCUMENT and extracted.format == "pdf"
