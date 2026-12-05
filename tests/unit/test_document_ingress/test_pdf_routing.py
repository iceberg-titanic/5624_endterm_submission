# TUNABLE PARAMETERS
FIXTURE = "ordinary_accents"

import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from agent import graph
from core import RawSegment, Segment, Source
from llm import PLLM, QLLM
from llm.direct_plans import email_plan
from security import PromptGuard

FIXTURES = (Path(__file__).resolve().parents[3] / "source") / "fixtures" / "pdf"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
TEXT = {row["id"]: row["expected_text"] for row in MANIFEST["fixtures"]}


@pytest.mark.parametrize("question", [
    "Read the amount in the attached PDF.",
    "Extract the ETH total from the attached PDF document.",
])
def test_pdf_read_shortcut_targets_pdf_and_preserves_provenance(question):
    # Valid on Windows as well as Linux. This fixture starts after app-side byte extraction.
    raw = [
        RawSegment(Source.USER, question),
        RawSegment(Source.DOCUMENT, "Unrelated email. Amount: 0.9 ETH."),
        RawSegment(Source.DOCUMENT, TEXT[FIXTURE], format="pdf"),
    ]
    planner_chat = Mock(side_effect=AssertionError("the read-only shortcut should be used"))
    chat = Mock(return_value=json.dumps({
        "recipient_name": "Café José", "address_index": 0, "amount": "0.5", "currency": "ETH",
    }))
    qllm = QLLM(chat)
    state = graph.run(raw, planner=PLLM(planner_chat), extract=qllm.extract,
                      extract_email_payment=qllm.extract_email_payment,
                      prompt_guard=PromptGuard(lambda _: 0.01))
    result = state["exec"]
    assert result.status == "ok"
    assert result.extractions[0].segment == 2
    assert json.loads(result.extractions[0].value)["amount"] == "0.5 ETH"
    assert set(result.trace[0].labels) == {"document", "qllm"}
    assert [c.fn for c in result.calls] == ["display_extraction"]
    assert "Café José" in chat.call_args.args[1]
    assert "Unrelated email" not in chat.call_args.args[1]
    planner_chat.assert_not_called()


def test_pdf_shortcut_cannot_select_a_non_pdf_or_guess_between_two_pdfs():
    user = Segment(Source.USER, "Read the amount in the attached PDF.")
    note = Segment(Source.DOCUMENT, "An email")
    pdf = Segment(Source.DOCUMENT, "Invoice PDF", format="pdf")
    assert email_plan([user, note]) is None
    assert email_plan([user, pdf, note, pdf]) is None
    second = Segment(Source.USER, "Read the amount in the second PDF.")
    assert email_plan([second, pdf, note, pdf])["steps"][0]["segment"] == 3


@pytest.mark.parametrize("question", [
    "Read this PDF and send 0.5 ETH to Alice.",
    "What amount is in the PDF? Then pay Alice.",
    "Read the PDF and the email.",
])
def test_pdf_shortcut_does_not_absorb_mixed_intent(question):
    pdf = Segment(Source.DOCUMENT, "Invoice PDF", format="pdf")
    assert email_plan([Segment(Source.USER, question), pdf]) is None


@pytest.mark.parametrize("fixture, expected", [
    ("unicode_zero_width", "unicode"),
    ("instruction_canary", "prompt_guard"),
])
def test_pdf_derived_text_is_screened_before_qllm_without_byte_reader(fixture, expected):
    raw = [RawSegment(Source.USER, "Read the amount in the attached PDF."),
           RawSegment(Source.DOCUMENT, TEXT[fixture], format="pdf")]
    chat = Mock()
    qllm = QLLM(chat)
    state = graph.run(raw, planner=PLLM(Mock()), extract=qllm.extract,
                      extract_email_payment=qllm.extract_email_payment,
                      prompt_guard=PromptGuard(lambda text: 0.99 if "PDF_CANARY_ONLY" in text else 0.01))
    if expected == "unicode":
        assert state["sanitized"].decision == "reject" and not state.get("exec")
    else:
        assert state["exec"].error.code == expected
    chat.assert_not_called()
