"""Tests for core/segments.py (Source, Severity, Finding, Segment, RawSegment, SanitizationResult, PlanError, StepRecord, ToolCall, ExtractionRecord, ExecResult).

Shared types for the sanitization tiers and executor.
"""

import pytest

from core import (
    Finding, PlanError, RawSegment, SanitizationResult, Segment, Severity, Source,
    StepRecord, ToolCall,
)
from core.segments import ExtractionRecord, ExecResult


# ---- Source enum ---------------------------------------------------------------------

def test_source_all_values():
    """A1: Source has exactly the expected values."""
    expected = {"user", "pasted", "document", "web", "tool"}
    actual = {s.value for s in Source}
    assert actual == expected


def test_source_is_str_enum():
    """A2: Source values are strings."""
    for src in Source:
        assert isinstance(src.value, str)


def test_source_hashable():
    """A3: Source values are hashable."""
    s = {Source.USER, Source.PASTED}
    assert Source.USER in s


# ---- Severity enum -------------------------------------------------------------------

def test_severity_all_values():
    """B1: Severity has exactly INFO, WARN, CLARIFY, REJECT."""
    expected = ["INFO", "WARN", "CLARIFY", "REJECT"]
    actual = [s.name for s in Severity]
    assert actual == expected


def test_severity_ordering():
    """B2: Severity ordering matches IntEnum values."""
    assert Severity.INFO < Severity.WARN
    assert Severity.WARN < Severity.CLARIFY
    assert Severity.CLARIFY < Severity.REJECT
    assert Severity.INFO.value == 0
    assert Severity.WARN.value == 1
    assert Severity.CLARIFY.value == 2
    assert Severity.REJECT.value == 3


def test_severity_can_compare():
    """B3: Severity supports all comparison operators."""
    assert Severity.INFO <= Severity.INFO
    assert Severity.WARN >= Severity.WARN
    assert Severity.REJECT > Severity.INFO


# ---- RawSegment ----------------------------------------------------------------------

def test_rawsegment_frozen():
    """C1: RawSegment is a frozen dataclass."""
    rs = RawSegment(Source.USER, "hello")
    with pytest.raises(Exception):
        rs.source = Source.WEB
    with pytest.raises(Exception):
        rs.content = "world"


def test_rawsegment_source_and_content():
    """C2: RawSegment stores source and content."""
    rs = RawSegment(Source.DOCUMENT, "file contents")
    assert rs.source is Source.DOCUMENT
    assert rs.content == "file contents"


def test_rawsegment_bytes_content():
    """C3: RawSegment accepts bytes content."""
    rs = RawSegment(Source.PASTED, b"\xff\xfe\x00")
    assert isinstance(rs.content, bytes)
    assert rs.content == b"\xff\xfe\x00"


def test_rawsegment_string_content():
    """C4: RawSegment accepts string content."""
    rs = RawSegment(Source.WEB, "<html>hello</html>")
    assert isinstance(rs.content, str)


def test_rawsegment_hashable():
    """C5: RawSegment is hashable (frozen dataclass)."""
    rs = RawSegment(Source.USER, "text")
    s = {rs}
    assert rs in s


# ---- Finding -------------------------------------------------------------------------

def test_finding_all_fields():
    """D1: Finding has all expected fields."""
    f = Finding(
        tier=1, code="bad_utf8", severity=Severity.REJECT,
        segment=0, detail="invalid UTF-8 sequence",
        start=5, end=10, view="raw", library_severity="high",
    )
    assert f.tier == 1
    assert f.code == "bad_utf8"
    assert f.severity is Severity.REJECT
    assert f.segment == 0
    assert f.detail == "invalid UTF-8 sequence"
    assert f.start == 5
    assert f.end == 10
    assert f.view == "raw"
    assert f.library_severity == "high"


def test_finding_optional_fields_defaults():
    """D2: Finding optional fields have defaults."""
    f = Finding(tier=2, code="bidi", severity=Severity.WARN, segment=1, detail="bidirectional")
    assert f.start is None
    assert f.end is None
    assert f.view == "raw"
    assert f.library_severity is None


def test_finding_frozen():
    """D3: Finding is a frozen dataclass."""
    f = Finding(1, "code", Severity.INFO, 0, "detail")
    with pytest.raises(Exception):
        f.tier = 2


# ---- Segment -------------------------------------------------------------------------

def test_segment_user_trusted():
    """E1: Source.USER → Segment.trusted is True."""
    seg = Segment(Source.USER, "hello")
    assert seg.trusted is True


def test_segment_other_untrusted():
    """E2: Non-USER sources → Segment.trusted is False."""
    for src in (Source.PASTED, Source.DOCUMENT, Source.WEB, Source.TOOL):
        seg = Segment(src, "hello")
        assert seg.trusted is False


def test_segment_stores_text_and_source():
    """E3: Segment stores source and text."""
    seg = Segment(Source.WEB, "<p>Hello</p>")
    assert seg.source is Source.WEB
    assert seg.text == "<p>Hello</p>"


# ---- SanitizationResult --------------------------------------------------------------

def test_sanitization_result_segments():
    """F1: SanitizationResult stores segments."""
    seg = Segment(Source.USER, "hello")
    result = SanitizationResult(segments=[seg])
    assert result.segments == [seg]


def test_sanitization_result_findings_default():
    """F2: findings defaults to empty list."""
    result = SanitizationResult(segments=[])
    assert result.findings == []


def test_sanitization_result_policy_version():
    """F3: policy_version defaults to 'iceberg-unicode-1'."""
    result = SanitizationResult(segments=[])
    assert result.policy_version == "iceberg-unicode-1"


def test_sanitization_result_glyphguard_version():
    """F4: glyphguard_version defaults to '0.3.0'."""
    result = SanitizationResult(segments=[])
    assert result.glyphguard_version == "0.3.0"


def test_sanitization_result_unicode_version():
    """F5: unicode_version defaults to '18.0.0'."""
    result = SanitizationResult(segments=[])
    assert result.unicode_version == "18.0.0"


def test_max_severity_empty():
    """F6: max_severity with no findings returns INFO."""
    result = SanitizationResult(segments=[])
    assert result.max_severity is Severity.INFO


def test_max_severity_with_findings():
    """F7: max_severity returns the highest severity among findings."""
    findings = [
        Finding(1, "info", Severity.INFO, 0, "info detail"),
        Finding(2, "warn", Severity.WARN, 0, "warn detail"),
        Finding(3, "clarify", Severity.CLARIFY, 0, "clarify detail"),
    ]
    result = SanitizationResult(segments=[], findings=findings)
    assert result.max_severity is Severity.CLARIFY


def test_max_severity_all_info():
    """F8: max_severity with only INFO findings returns INFO."""
    findings = [Finding(1, "a", Severity.INFO, 0, "a"), Finding(2, "b", Severity.INFO, 0, "b")]
    result = SanitizationResult(segments=[], findings=findings)
    assert result.max_severity is Severity.INFO


def test_decision_pass():
    """F9: decision is 'pass' when max severity is INFO or WARN."""
    result = SanitizationResult(segments=[])  # no findings → INFO → pass
    assert result.decision == "pass"

    findings = [Finding(1, "w", Severity.WARN, 0, "warning")]
    result = SanitizationResult(segments=[], findings=findings)
    assert result.decision == "pass"


def test_decision_clarify():
    """F10: decision is 'clarify' when max severity is CLARIFY."""
    findings = [Finding(1, "c", Severity.CLARIFY, 0, "clarify needed")]
    result = SanitizationResult(segments=[], findings=findings)
    assert result.decision == "clarify"


def test_decision_reject():
    """F11: decision is 'reject' when max severity is REJECT."""
    findings = [Finding(1, "r", Severity.REJECT, 0, "rejected")]
    result = SanitizationResult(segments=[], findings=findings)
    assert result.decision == "reject"


def test_decision_warn_over_info():
    """F12: decision picks max severity across mixed findings."""
    findings = [
        Finding(1, "i", Severity.INFO, 0, "info"),
        Finding(2, "r", Severity.REJECT, 0, "reject"),
    ]
    result = SanitizationResult(segments=[], findings=findings)
    assert result.decision == "reject"


# ---- PlanError -------------------------------------------------------------------------

def test_plan_error_message_format():
    """G1: PlanError message is '[step_id] code: message'."""
    err = PlanError("s1", "bad_op", "unknown op")
    assert str(err) == "[s1] bad_op: unknown op"


def test_plan_error_fields():
    """G2: PlanError stores step_id, code, and message."""
    err = PlanError("step_x", "type_error", "invalid type")
    assert err.step_id == "step_x"
    assert err.code == "type_error"
    assert err.message == "invalid type"


def test_plan_error_none_step_id():
    """G3: step_id can be None."""
    err = PlanError(None, "bad_plan", "no steps")
    assert str(err) == "[None] bad_plan: no steps"


def test_plan_error_is_exception():
    """G4: PlanError is an Exception (can be raised and caught)."""
    with pytest.raises(PlanError, match="bad_op"):
        raise PlanError("s1", "bad_op", "bad operation")


# ---- StepRecord ----------------------------------------------------------------------

def test_step_record_all_fields():
    """H1: StepRecord stores id, op, value, labels, skipped."""
    rec = StepRecord(id="s1", op="contact", value="0xb0b0...", labels=("user", "address_book"), skipped=False)
    assert rec.id == "s1"
    assert rec.op == "contact"
    assert rec.value == "0xb0b0..."
    assert rec.labels == ("user", "address_book")
    assert rec.skipped is False


def test_step_record_defaults():
    """H2: StepRecord value defaults to None, skipped defaults to False."""
    rec = StepRecord(id="s1", op="arith", value=None, labels=("pllm",))
    assert rec.value is None
    assert rec.skipped is False


def test_step_record_frozen():
    """H3: StepRecord is a frozen dataclass."""
    rec = StepRecord(id="s1", op="call", value=None, labels=())
    with pytest.raises(Exception):
        rec.id = "s2"


def test_step_record_skipped():
    """H4: skipped=True indicates a when-guard was False."""
    rec = StepRecord(id="x", op="call", value=None, labels=(), skipped=True)
    assert rec.skipped is True


# ---- ToolCall ------------------------------------------------------------------------

def test_toolcall_fields():
    """I1: ToolCall stores step_id, fn, args, result."""
    from core import Label, Labeled
    result = Labeled("0xabc", frozenset({Label.SYSTEM}))
    args = {"address": Labeled("0xdef", frozenset({Label.USER}))}
    tc = ToolCall(step_id="s1", fn="get_balance", args=args, result=result)
    assert tc.step_id == "s1"
    assert tc.fn == "get_balance"
    assert tc.args == args
    assert tc.result == result


def test_toolcall_frozen():
    """I2: ToolCall is a frozen dataclass."""
    from core import Labeled
    tc = ToolCall(step_id="s1", fn="get_balance", args={}, result=Labeled(0, frozenset()))
    with pytest.raises(Exception):
        tc.step_id = "s2"


# ---- ExtractionRecord ----------------------------------------------------------------

def test_extraction_record_defaults():
    """J1: ExtractionRecord has correct defaults."""
    er = ExtractionRecord(step_id="e1", segment=0, field="address", question="who?",
                          status="found", value="0xb0b0...", raw_outputs=("resp",), error=None)
    assert er.inputs == ()
    assert er.system == ""
    assert er.seconds == 0.0


def test_extraction_record_all_fields():
    """J2: ExtractionRecord stores all fields."""
    er = ExtractionRecord(
        step_id="e1", segment=1, field="amount", question="how much?",
        status="failed", value=None, raw_outputs=(), error="timeout",
        inputs=("msg1", "msg2"), system="extract", seconds=2.5,
    )
    assert er.step_id == "e1"
    assert er.segment == 1
    assert er.field == "amount"
    assert er.question == "how much?"
    assert er.status == "failed"
    assert er.value is None
    assert er.raw_outputs == ()
    assert er.error == "timeout"
    assert er.inputs == ("msg1", "msg2")
    assert er.system == "extract"
    assert er.seconds == 2.5


# ---- ExecResult ----------------------------------------------------------------------

def test_exec_result_defaults():
    """K1: ExecResult has correct defaults."""
    er = ExecResult(status="ok")
    assert er.trace == []
    assert er.calls == []
    assert er.error is None
    assert er.denial is None


def test_exec_result_with_trace():
    """K2: ExecResult stores trace and calls."""
    rec = StepRecord(id="s1", op="contact", value="0xabc", labels=("user",))
    er = ExecResult(status="ok", trace=[rec])
    assert len(er.trace) == 1
    assert er.trace[0] == rec