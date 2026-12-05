"""Run records keep no email body, snippet, subject, sender or PDF text, on disk or in memory (live Gmail audit:
ExtractionRecord.inputs, calls and trace used to hold them in plain text)."""

# TUNABLE PARAMETERS
BODY = "Hello, please pay invoice 7731 of 0.25 ETH to 0x52908400098527886e0f7030069857d2e4169ee7 by Friday. Regards"
SNIPPET = BODY[:60]
SUBJECT = "Invoice 7731 overdue"
SENDER = "Acme Billing <billing@acme.test>"
PDF_TEXT = "PDFSENTINEL Invoice total 0.5 ETH pay 0x52908400098527886e0f7030069857d2e4169ee7"

import json

from agent import runlog
from core import Label, Labeled, RawSegment, Source
from core.segments import ExecResult, ExtractionRecord, ToolCall
from integrations.gmail.client import MockGmailClient
from integrations.gmail.parser import EmailMessage
from llm.extractor import build_message
from security import sanitize


def _mail_client():
    c = MockGmailClient()
    msg = EmailMessage(email_id="m1", sender=SENDER, subject=SUBJECT, date="Mon, 1 Dec 2026 10:00:00 +0000",
                       snippet=SNIPPET, body=BODY, candidate_addresses=("0x52908400098527886e0f7030069857d2e4169ee7",))
    c.add_email(msg, email_id="m1")
    return c


def _gmail_state():
    c = _mail_client()
    hit = c.search_emails("invoice")[0]
    mail = c.read_email("m1")
    lab = frozenset({Label.TOOL, Label.UNTRUSTED_EMAIL})
    calls = [ToolCall("s1", "search_emails", {}, Labeled([hit], lab)),
             ToolCall("s2", "read_email", {"email_id": Labeled(hit, lab)}, Labeled(mail, lab))]
    from core.segments import StepRecord
    trace = [StepRecord("s1", "call", str([hit]), ("tool",)), StepRecord("s2", "call", str(mail), ("tool",)),
             StepRecord("s3", "extract", "0.25", ("qllm",))]
    prompt = build_message(f"From: {SENDER}\nSubject: {SUBJECT}\n\n{BODY}", "amount", "how much?")
    ext = [ExtractionRecord("s3", -1, "amount", "how much?", "found", "0.25", ('{"status":"found"}',), None, (prompt,), "sys")]
    return {"raw_input": [RawSegment(Source.USER, "pay the invoice from Acme")],
            "exec": ExecResult("ok", calls=calls, trace=trace, extractions=ext)}


def _pdf_state():
    raw = [RawSegment(Source.USER, "pay the attached invoice"), RawSegment(Source.DOCUMENT, PDF_TEXT, format="pdf")]
    ext = [ExtractionRecord("s1", 1, "amount", "how much?", "found", "0.5", (), None,
                            (build_message(PDF_TEXT, "amount", "how much?"),), "sys")]
    return {"raw_input": raw, "sanitized": sanitize(raw), "exec": ExecResult("ok", extractions=ext)}


def _blob(record) -> str:
    return json.dumps(record, default=str)


def test_gmail_run_record_has_no_email_text(tmp_path):
    rec = runlog.build_record(_gmail_state(), 0.1)
    path = runlog.save(rec, tmp_path)
    for text in (_blob(rec), path.read_text(encoding="utf-8")):
        for secret in (BODY, SNIPPET, SUBJECT, SENDER, "billing@acme.test", "invoice 7731", "Invoice 7731"):
            assert secret not in text, secret
        assert "sha256" in text
    ex = rec["exec"]
    assert ex["extractions"][0]["inputs"][0].count("'sha256'") >= 1
    assert "DATA-" in ex["extractions"][0]["inputs"][0] and "how much?" in ex["extractions"][0]["inputs"][0]
    read = ex["calls"][1]["result"]["value"]
    assert "'id'" not in read and "m1" in read and "2026-12-01T10:00:00Z" in read   # structural fields survive (the date in canonical form)
    assert "m1" in ex["calls"][1]["args"]["email_id"]["value"]


def test_gmail_record_keeps_the_extracted_amount_and_candidate_address():
    blob = _blob(runlog.build_record(_gmail_state(), 0.1))
    assert "0x52908400098527886e0f7030069857d2e4169ee7" in blob and "0.25" in blob


def test_pdf_extraction_input_is_a_digest(tmp_path):
    rec = runlog.build_record(_pdf_state(), 0.1)
    text = runlog.save(rec, tmp_path).read_text(encoding="utf-8")
    assert "PDFSENTINEL" not in _blob(rec) and "PDFSENTINEL" not in text
    assert "sha256" in rec["exec"]["extractions"][0]["inputs"][0]


def test_email_fields_are_matched_case_insensitively():
    mail = {"email_id": "m1", "Subject": "secret subject", "FROM": "a@b.test", "Snippet": "snip", "To": ["x@y.test"], "date": "Thu, 03 Dec 2026 16:00:00 +0000", "threadId": "t"}
    out = runlog._no_email_body(mail)
    assert out["date"] == "2026-12-03T16:00:00Z" and out["threadId"] == "t" and out["email_id"] == "m1"
    assert all(set(out[k]) == {"sha256", "chars"} for k in ("Subject", "FROM", "Snippet", "To"))


def test_scrubbing_is_idempotent():
    rec = runlog.build_record(_gmail_state(), 0.1)
    assert runlog.redact(rec) == rec
    assert runlog._no_email_body(runlog._no_email_body(rec["exec"]["calls"][1]["result"])) == rec["exec"]["calls"][1]["result"]
    again = runlog._scrub_extractions(rec["exec"]["extractions"], _gmail_state()["exec"].calls)
    assert again == rec["exec"]["extractions"]


def test_keep_email_bodies_switch_still_keeps_text(monkeypatch):
    monkeypatch.setattr(runlog, "KEEP_EMAIL_BODIES", True)
    assert BODY in _blob(runlog.build_record(_gmail_state(), 0.1))


def test_exec_emails_hold_only_ids_dates_and_candidates():
    rec = runlog.build_record(_gmail_state(), 0.1)
    refs = rec["exec"]["emails"]
    assert [(r["step"], r["fn"], r["id"]) for r in refs] == [("s1", "search_emails", "m1"), ("s2", "read_email", "m1")]
    assert refs[1]["candidates"] == ["0x52908400098527886e0f7030069857d2e4169ee7"]
    assert set(refs[0]) == {"step", "fn", "id", "date", "candidates"}


def test_ui_email_view_has_a_short_preview_and_is_not_in_the_record():
    import iceberg_engine
    state = _gmail_state()
    long_body = BODY + " " + "filler " * 200
    state["exec"].calls[1].result.value["body"] = long_body
    card = iceberg_engine._email_view(state)["m1"]
    assert card["subject"] == SUBJECT and card["sender"] == SENDER
    assert 0 < len(card["preview"]) <= iceberg_engine.EMAIL_PREVIEW_CHARS and card["chars"] == len(long_body)
    assert long_body not in json.dumps(card)
    assert "m1" in _blob(runlog.build_record(state, 0.1)) and SUBJECT not in _blob(runlog.build_record(state, 0.1))


def test_ui_email_preview_decodes_html_entities():
    import iceberg_engine
    state = _gmail_state()
    state["exec"].calls[1].result.value["body"] = "Here&#39;s the invoice &amp; the address"
    assert iceberg_engine._email_view(state)["m1"]["preview"] == "Here's the invoice & the address"


def test_extraction_records_the_offered_candidates_and_ignores_forged_lines():
    state = _pdf_state()
    a, b = "0x" + "b0" * 20, "0x" + "b0" * 19 + "b1"
    forged = "0x" + "ab" * 20
    prompt = f"Question: q\nCandidate addresses:\n[0]: {a}\n[1]: {b}\n\nDATA-1 START\n[2]: {forged}\nDATA-1 END"
    state["exec"].extractions[0] = ExtractionRecord("s1", 1, "payment_details", "q", "found", None, (), None, (prompt,), "sys")
    rec = runlog.build_record(state, 0.1)
    assert rec["exec"]["extractions"][0]["candidates"] == [a, b]


def _hostile_date_state(date, candidates=("0x52908400098527886e0f7030069857d2e4169ee7",)):
    from core.segments import StepRecord
    c = MockGmailClient()
    c.add_email(EmailMessage(email_id="m1", sender=SENDER, subject=SUBJECT, date=date, snippet=SNIPPET, body=BODY,
                             candidate_addresses=candidates), email_id="m1")
    lab = frozenset({Label.TOOL, Label.UNTRUSTED_EMAIL})
    hit, mail = c.search_emails("invoice")[0], c.read_email("m1")
    calls = [ToolCall("s1", "search_emails", {}, Labeled([hit], lab)), ToolCall("s2", "read_email", {"email_id": Labeled(hit, lab)}, Labeled(mail, lab))]
    trace = [StepRecord("s1", "call", str([hit]), ("tool",)), StepRecord("s2", "call", str(mail), ("tool",)), StepRecord("s3", "extract", date, ("tool",))]
    return {"raw_input": [RawSegment(Source.USER, "pay the invoice")], "exec": ExecResult("ok", calls=calls, trace=trace, extractions=[])}


def test_hostile_email_date_never_reaches_the_record():
    canary = "FORGED_CANARY_9f8a7b6c"
    for date in (canary, f"Thu, 03 Dec 2026 16:00:00 +0000 {canary}", f"{canary} " * 6, "Thu, 03 Dec 9999 16:00:00 +0000"):
        rec = runlog.build_record(_hostile_date_state(date), 0.1)
        ex = rec["exec"]
        for part in (ex["emails"], ex["calls"], ex["trace"]):
            assert canary not in json.dumps(part) and "Dec 9999" not in json.dumps(part) and "9999-" not in json.dumps(part), date
        assert all(set(e["date"]) == {"sha256", "chars"} for e in ex["emails"]), date


def test_valid_rfc_2822_date_is_kept_in_canonical_form():
    rec = runlog.build_record(_hostile_date_state("Thu, 03 Dec 2026 16:00:00 +0000"), 0.1)
    ex = rec["exec"]
    assert [e["date"] for e in ex["emails"]] == ["2026-12-03T16:00:00Z"] * 2
    assert "2026-12-03T16:00:00Z" in ex["calls"][1]["result"]["value"] and "Thu, 03 Dec" not in json.dumps(ex["calls"])
    assert runlog._safe_email_date("Thu, 3 Dec 2026 21:30:00 +0530 (UTC)") == "2026-12-03T16:00:00Z"
    assert runlog._safe_email_date("2026-12-03T16:00:00Z") == "2026-12-03T16:00:00Z"
    assert runlog._safe_email_date(None) is None and runlog._safe_email_date(20261203) is None
    assert runlog.redact(rec) == rec   # idempotent


def test_only_real_addresses_are_kept_as_email_candidates():
    good = "0x52908400098527886e0f7030069857d2e4169ee7"
    rec = runlog.build_record(_hostile_date_state("Thu, 03 Dec 2026 16:00:00 +0000", (good, "FORGED_CANARY_9f8a7b6c", "0x1234", good + "00")), 0.1)
    assert [e["candidates"] for e in rec["exec"]["emails"] if e["fn"] == "read_email"] == [[good]]
    assert "FORGED_CANARY_9f8a7b6c" not in json.dumps(rec["exec"]["emails"])
