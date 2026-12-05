"""Tests for security/tier3_confusables.py (hex lookalike detection).

Scenario ids (T3_1, T3_2, ...) refer to notes/tier3_scenarios.md.
"""

from security.tier3_confusables import MIN_HEX_DIGITS, TIER, run
from security.models import Finding, Severity


# ---- Constants -----------------------------------------------------------------------

def test_tier():
    """T3_1: TIER is 3."""
    assert TIER == 3


def test_min_hex_digits():
    """T3_2: MIN_HEX_DIGITS is 4."""
    assert MIN_HEX_DIGITS == 4


# ---- Clean inputs --------------------------------------------------------------------

def test_run_ascii_hex():
    """T3_3: pure ASCII hex passes."""
    findings = run(0, "0x1a2b3c4d5e6f")
    assert findings == []


def test_run_non_hex_ascii():
    """T3_4: non-hex ASCII text passes."""
    findings = run(0, "hello world")
    assert findings == []


def test_run_unicode_non_hex():
    """T3_5: Unicode text that is not hex-like passes."""
    findings = run(0, "hello \u0915\u094b\u0936")  # Hindi
    assert findings == []


def test_run_short_hex():
    """T3_6: short hex token (< MIN_HEX_DIGITS) passes."""
    findings = run(0, "0x1a2")
    assert findings == []


# ---- Spoofed hex detection -----------------------------------------------------------

def test_run_cyrillic_a_in_hex():
    """T3_7: Cyrillic а (U+0430) in hex token rejected."""
    findings = run(0, "0x\u0430234567890abcdef")
    assert len(findings) == 1
    assert findings[0].code == "spoofed_hex"
    assert findings[0].severity == Severity.REJECT


def test_run_cyrillic_x_in_hex():
    """T3_8: Cyrillic х (U+0445) in hex token rejected."""
    findings = run(0, "0\u04451234567890abcdef")
    assert len(findings) == 1
    assert findings[0].code == "spoofed_hex"


def test_run_greek_alpha_in_hex():
    """T3_9: Greek α (U+03B1) in hex token rejected -> maps to 'a' which IS hex."""
    findings = run(0, "0x\u03b1234567890abcdef")
    assert len(findings) == 1
    assert findings[0].code == "spoofed_hex"


def test_run_fullwidth_x_in_hex():
    """T3_10: Fullwidth ｘ (U+FF58) in hex token rejected."""
    findings = run(0, "0\uff581234567890abcdef")
    assert len(findings) == 1
    assert findings[0].code == "spoofed_hex"


def test_run_full_alpha_in_hex():
    """T3_11: Full alpha text containing hex pattern rejected."""
    findings = run(0, "0x\u0430234567890abcdef more text")
    assert len(findings) == 1
    assert findings[0].code == "spoofed_hex"


def test_run_multiple_tokens_one_spoofed():
    """T3_12: multiple tokens, one spoofed -> rejected."""
    findings = run(0, "0x1a2b3c4d 0x\u0430234567890abcdef")
    assert len(findings) == 1
    assert findings[0].code == "spoofed_hex"


def test_run_multiple_tokens_all_clean():
    """T3_13: multiple clean tokens -> no findings."""
    findings = run(0, "0x1a2b3c4d 0x5e6f7a8b")
    assert findings == []


def test_run_uppercase_x_prefix():
    """T3_14: uppercase X prefix with spoofed hex rejected."""
    findings = run(0, "0X\u0430234567890abcdef")
    assert len(findings) == 1
    assert findings[0].code == "spoofed_hex"


def test_run_segment_index():
    """T3_15: segment index in finding."""
    findings = run(7, "0x\u0430234567890abcdef")
    assert findings[0].segment == 7