"""Tests for security/tier1_encoding.py (strict UTF-8 decoding).

Scenario ids (T1_1, T1_2, ...) refer to notes/tier1_scenarios.md.
"""

from security.tier1_encoding import MAX_SEGMENT_BYTES, MAX_SEGMENT_CHARS, TIER, run
from security.models import Finding, RawSegment, Severity


# ---- Constants -----------------------------------------------------------------------

def test_tier():
    """T1_1: TIER is 1."""
    assert TIER == 1


def test_max_segment_chars():
    """T1_2: MAX_SEGMENT_CHARS is 16_000."""
    assert MAX_SEGMENT_CHARS == 16_000


def test_max_segment_bytes():
    """T1_3: MAX_SEGMENT_BYTES is 64_000."""
    assert MAX_SEGMENT_BYTES == 64_000


# ---- Valid inputs --------------------------------------------------------------------

def test_run_ascii_string():
    """T1_4: ASCII string passes."""
    raw = RawSegment("user", "hello world")
    text, findings = run(0, raw)
    assert text == "hello world"
    assert findings == []


def test_run_unicode_string():
    """T1_5: Unicode string passes."""
    raw = RawSegment("user", "hello \u0915\u094b\u0936")  # Hindi
    text, findings = run(0, raw)
    assert "\u0915" in text
    assert findings == []


def test_run_utf8_bytes():
    """T1_6: UTF-8 bytes decode correctly."""
    raw = RawSegment("user", "hello world".encode("utf-8"))
    text, findings = run(0, raw)
    assert text == "hello world"
    assert findings == []


def test_run_utf8_bytes_unicode():
    """T1_7: UTF-8 bytes with Unicode decode correctly."""
    raw = RawSegment("user", "\u0915\u094b\u0936".encode("utf-8"))
    text, findings = run(0, raw)
    assert "\u0915" in text
    assert findings == []


# ---- Invalid inputs ------------------------------------------------------------------

def test_run_invalid_type():
    """T1_8: non-string, non-bytes rejected."""
    raw = RawSegment("user", 12345)
    text, findings = run(0, raw)
    assert text is None
    assert len(findings) == 1
    assert findings[0].code == "invalid_content"
    assert findings[0].severity == Severity.REJECT


def test_run_invalid_utf8_bytes():
    """T1_9: invalid UTF-8 bytes rejected."""
    raw = RawSegment("user", b"\xff\xfe")
    text, findings = run(0, raw)
    assert text is None
    assert len(findings) == 1
    assert findings[0].code == "invalid_utf8"


def test_run_lone_surrogate():
    """T1_10: lone surrogate rejected."""
    raw = RawSegment("user", "\ud800")
    text, findings = run(0, raw)
    assert text is None
    assert len(findings) == 1
    assert findings[0].code == "lone_surrogate"


def test_run_too_long_string():
    """T1_11: string exceeding MAX_SEGMENT_CHARS rejected."""
    raw = RawSegment("user", "a" * (MAX_SEGMENT_CHARS + 1))
    text, findings = run(0, raw)
    assert text is None
    assert len(findings) == 1
    assert findings[0].code == "too_long"


def test_run_too_long_bytes():
    """T1_12: bytes exceeding MAX_SEGMENT_BYTES rejected."""
    raw = RawSegment("user", b"a" * (MAX_SEGMENT_BYTES + 1))
    text, findings = run(0, raw)
    assert text is None
    assert len(findings) == 1
    assert findings[0].code == "too_long"


def test_run_exact_max_chars():
    """T1_13: string at exactly MAX_SEGMENT_CHARS passes."""
    raw = RawSegment("user", "a" * MAX_SEGMENT_CHARS)
    text, findings = run(0, raw)
    assert text == "a" * MAX_SEGMENT_CHARS
    assert findings == []


def test_run_exact_max_bytes():
    """T1_14: bytes at exactly MAX_SEGMENT_CHARS passes (within char limit)."""
    raw = RawSegment("user", b"a" * MAX_SEGMENT_CHARS)
    text, findings = run(0, raw)
    assert text == "a" * MAX_SEGMENT_CHARS
    assert findings == []


# ---- Index tracking ------------------------------------------------------------------

def test_run_index_in_finding():
    """T1_15: segment number stored in finding."""
    raw = RawSegment("user", b"\xff")
    _, findings = run(42, raw)
    assert findings[0].segment == 42