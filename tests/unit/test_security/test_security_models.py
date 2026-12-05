"""Tests for security/models.py (shared types re-exported from core.segments).

Scenario ids (M1, M2, ...) refer to notes/models_scenarios.md.
"""

from security.models import Finding, RawSegment, SanitizationResult, Segment, Severity, Source


# ---- Severity ------------------------------------------------------------------------

def test_severity_values():
    """M1: Severity members."""
    assert Severity.INFO.value == 0
    assert Severity.WARN.value == 1
    assert Severity.CLARIFY.value == 2
    assert Severity.REJECT.value == 3


def test_severity_iterable():
    """M2: Severity has 4 members."""
    values = set(Severity)
    assert len(values) == 4


# ---- Source --------------------------------------------------------------------------

def test_source_values():
    """M3: Source members."""
    assert Source.USER.value == "user"
    assert Source.PASTED.value == "pasted"
    assert Source.WEB.value == "web"


def test_source_iterable():
    """M4: Source is iterable."""
    values = set(Source)
    assert len(values) >= 3  # at least USER, PASTED, WEB


# ---- Finding -------------------------------------------------------------------------

def test_finding_creation():
    """M5: Finding created with all fields."""
    f = Finding(tier=1, code="test_code", severity=Severity.INFO, segment=0, detail="test detail")
    assert f.tier == 1
    assert f.code == "test_code"
    assert f.severity == Severity.INFO
    assert f.segment == 0
    assert f.detail == "test detail"


def test_finding_has_all_attributes():
    """M6: Finding has all expected attributes."""
    f = Finding(tier=1, code="test", severity=Severity.INFO, segment=0, detail="d")
    assert hasattr(f, "tier")
    assert hasattr(f, "code")
    assert hasattr(f, "severity")
    assert hasattr(f, "segment")
    assert hasattr(f, "detail")
    assert hasattr(f, "start")
    assert hasattr(f, "end")
    assert hasattr(f, "view")
    assert hasattr(f, "library_severity")


def test_finding_defaults():
    """M7: Finding optional fields have defaults."""
    f = Finding(tier=1, code="test", severity=Severity.INFO, segment=0, detail="d")
    assert f.start is None
    assert f.end is None
    assert f.view == "raw"
    assert f.library_severity is None


# ---- RawSegment ----------------------------------------------------------------------

def test_raw_segment_creation():
    """M8: RawSegment created with source and content."""
    raw = RawSegment("user", "hello world")
    assert raw.source == "user"
    assert raw.content == "hello world"


def test_raw_segment_bytes():
    """M9: RawSegment with bytes content."""
    raw = RawSegment("web", b"hello")
    assert raw.source == "web"
    assert raw.content == b"hello"


# ---- Segment -------------------------------------------------------------------------

def test_segment_creation():
    """M10: Segment created with text, source, trusted."""
    seg = Segment(Source.USER, "hello")
    assert seg.text == "hello"
    assert seg.source == Source.USER
    assert seg.trusted is True


def test_segment_untrusted():
    """M11: Untrusted segment."""
    seg = Segment(Source.PASTED, "hello")
    assert seg.trusted is False


def test_segment_web():
    """M12: WEB source segment."""
    seg = Segment(Source.WEB, "hello")
    assert seg.source == Source.WEB
    assert seg.trusted is False


# ---- SanitizationResult --------------------------------------------------------------

def test_sanitization_result_creation():
    """M13: SanitizationResult with clean result."""
    result = SanitizationResult(segments=[], findings=[])
    assert result.segments == []
    assert result.findings == []


def test_sanitization_result_with_segments():
    """M14: SanitizationResult with segments and findings."""
    seg = Segment(Source.USER, "hello")
    f = Finding(tier=1, code="test", severity=Severity.INFO, segment=0, detail="d")
    result = SanitizationResult(segments=[seg], findings=[f])
    assert len(result.segments) == 1
    assert len(result.findings) == 1


def test_sanitization_result_has_versions():
    """M15: SanitizationResult carries version info."""
    result = SanitizationResult(segments=[], findings=[])
    assert hasattr(result, "policy_version")
    assert hasattr(result, "glyphguard_version")
    assert hasattr(result, "unicode_version")
    assert result.policy_version == "iceberg-unicode-1"


# ---- Module exports ------------------------------------------------------------------

def test_all_exports():
    """M16: __all__ contains expected names."""
    from security import models
    expected = {"Finding", "RawSegment", "SanitizationResult", "Segment", "Severity", "Source"}
    assert set(models.__all__) == expected