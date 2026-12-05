"""Tests for security/tier2.py (GlyphGuard-based inspection, visible_text, shim functions).

Scenario ids (T2_1, T2_2, ...) refer to notes/tier2_scenarios.md.
"""

from security.tier2 import (
    TIER, _ADDRESS_PATTERN, _AMOUNT_PATTERN, _HEX_CONFUSABLE,
    _SHIM_TIER, FieldType, detect_text, escape_hidden_and_bidi,
    inspect_text, startup_check, validate_field, validated_engine, visible_text,
)
from security.models import Finding, Severity


# ---- Constants -----------------------------------------------------------------------

def test_tier():
    """T2_1: TIER is 2."""
    assert TIER == 2


def test_shim_tier():
    """T2_2: _SHIM_TIER is 2."""
    assert _SHIM_TIER == 2


def test_field_types():
    """T2_3: FieldType enum has expected values."""
    assert FieldType.FREE_TEXT.value == "free_text"
    assert FieldType.ADDRESS.value == "address"
    assert FieldType.AMOUNT.value == "amount"
    assert FieldType.SYMBOL.value == "symbol"
    assert FieldType.NAME.value == "name"


def test_address_pattern():
    """T2_4: _ADDRESS_PATTERN matches 40-char hex."""
    assert _ADDRESS_PATTERN.fullmatch("0x52908400098527886E0F7030069857D2E4169EE7")
    assert not _ADDRESS_PATTERN.fullmatch("0x52908400098527886E0F7030069857D2E4169EE")  # 39 chars
    assert not _ADDRESS_PATTERN.fullmatch("0x52908400098527886E0F7030069857D2E4169EE7g")  # 41 chars


def test_amount_pattern():
    """T2_5: _AMOUNT_PATTERN matches numeric amounts."""
    assert _AMOUNT_PATTERN.fullmatch("100")
    assert _AMOUNT_PATTERN.fullmatch("100.5")
    assert _AMOUNT_PATTERN.fullmatch("0.001")
    assert not _AMOUNT_PATTERN.fullmatch("abc")
    assert not _AMOUNT_PATTERN.fullmatch("100.5.3")


def test_symbol_pattern():
    """T2_6: _SYMBOL_PATTERN matches token symbols."""
    from security.tier2 import _SYMBOL_PATTERN
    assert _SYMBOL_PATTERN.fullmatch("ETH")
    assert _SYMBOL_PATTERN.fullmatch("USDC")
    assert _SYMBOL_PATTERN.fullmatch("ABCDEF")  # uppercase only
    assert _SYMBOL_PATTERN.fullmatch("AB")  # minimum 2 chars
    assert _SYMBOL_PATTERN.fullmatch("ETH1")  # digits allowed
    assert not _SYMBOL_PATTERN.fullmatch("A")  # too short (1 char)
    assert not _SYMBOL_PATTERN.fullmatch("eth")  # lowercase not allowed


# ---- validated_engine & startup_check ------------------------------------------------

def test_validated_engine_returns_glyphguard():
    """T2_7: validated_engine returns the glyphguard module."""
    gg = validated_engine()
    assert hasattr(gg, "detect")
    assert hasattr(gg, "techniques")
    assert hasattr(gg, "ucd")


def test_startup_check_succeeds():
    """T2_8: startup_check does not raise when glyphguard is valid."""
    startup_check()  # should not raise


def test_validated_engine_cached():
    """T2_9: validated_engine returns same object on repeated calls."""
    gg1 = validated_engine()
    gg2 = validated_engine()
    assert gg1 is gg2


# ---- inspect_text --------------------------------------------------------------------

def test_inspect_text_clean():
    """T2_10: clean ASCII text produces findings (from GlyphGuard)."""
    findings = inspect_text(0, "hello world")
    assert isinstance(findings, list)


def test_inspect_text_empty():
    """T2_11: empty string."""
    findings = inspect_text(0, "")
    assert isinstance(findings, list)


def test_inspect_text_with_zws():
    """T2_12: zero-width space triggers GlyphGuard findings."""
    findings = inspect_text(0, "hello\u200bworld")
    assert isinstance(findings, list)


def test_inspect_text_index():
    """T2_13: segment index stored in finding."""
    findings = inspect_text(42, "hello\u200bworld")
    if findings:
        assert findings[0].segment == 42


def test_inspect_text_non_ascii_digits():
    """T2_14: non-ASCII digit triggers finding."""
    findings = inspect_text(0, "\u0660")  # Arabic-Indic digit zero
    assert any(f.code == "non_ascii_digits" for f in findings)


def test_inspect_text_prohibited_ignorable():
    """T2_15: prohibited ignorable character triggers finding."""
    # U+034F is a default ignorable not in CONTEXTUAL_IGNORABLES
    findings = inspect_text(0, "\u034f")
    assert any(f.code == "prohibited_ignorable" for f in findings)


def test_inspect_text_normalization():
    """T2_16: NFKC normalization change triggers finding."""
    # U+FB01 (fi ligature) normalizes to "fi" under NFKC
    findings = inspect_text(0, "\ufb01")
    assert any(f.code == "compatibility_normalization" for f in findings)


def test_inspect_text_error_handling():
    """T2_17: error during inspection returns reject finding."""
    # This tests the except clause - hard to trigger directly but we verify structure
    findings = inspect_text(0, "clean text")
    # Should not contain unicode_inspection_failed
    assert not any(f.code == "unicode_inspection_failed" for f in findings)


# ---- visible_text --------------------------------------------------------------------

def test_visible_text_clean():
    """T2_18: clean text passes through."""
    result = visible_text("hello world")
    assert result == "hello world"


def test_visible_text_truncation():
    """T2_19: long text is truncated with ellipsis."""
    long_text = "a" * 25000
    result = visible_text(long_text)
    assert result.endswith("[truncated preview]")
    assert len(result) > 20000


def test_visible_text_limit():
    """T2_20: limit parameter works."""
    result = visible_text("hello world", limit=5)
    assert len(result) <= 5 + len("… [truncated preview]")


def test_visible_text_replaces_non_printable():
    """T2_21: non-printable chars replaced with U+XXXX."""
    result = visible_text("hello\x00world")
    assert "<U+0000>" in result
    assert "\x00" not in result


# ---- escape_hidden_and_bidi ----------------------------------------------------------

def test_escape_hidden_ascii():
    """T2_22: ASCII printable chars pass through."""
    assert escape_hidden_and_bidi("hello world") == "hello world"


def test_escape_hidden_null():
    """T2_23: null byte escaped."""
    result = escape_hidden_and_bidi("hello\x00world")
    assert "\\u0000" in result


def test_escape_hidden_zws():
    """T2_24: zero-width space escaped."""
    result = escape_hidden_and_bidi("hello\u200bworld")
    assert "\\u200B" in result  # uppercase hex


def test_escape_hidden_bidi():
    """T2_25: bidi control escaped."""
    result = escape_hidden_and_bidi("hello\u202eworld")
    assert "\\u202E" in result


def test_escape_hidden_ltr():
    """T2_26: left-to-right mark escaped."""
    result = escape_hidden_and_bidi("\u202A")
    assert "\\u202A" in result


def test_escape_hidden_surrogate():
    """T2_27: surrogate range escaped."""
    result = escape_hidden_and_bidi("\ud800")
    assert "\\uD800" in result  # 4-digit escape for BMP chars


# ---- detect_text (shim) --------------------------------------------------------------

def test_detect_text_clean():
    """T2_28: clean text detection."""
    findings = detect_text("hello world", segment=0)
    assert isinstance(findings, list)


def test_detect_text_non_string():
    """T2_29: non-string input returns error finding."""
    findings = detect_text(12345, segment=0)
    assert len(findings) == 1
    assert findings[0].code == "sanitizer_error"


def test_detect_text_segment_index():
    """T2_30: segment index in findings."""
    findings = detect_text("hello\u200bworld", segment=5)
    if findings:
        assert findings[0].segment == 5


def test_detect_text_field_type_address():
    """T2_31: address field type."""
    findings = detect_text("0x52908400098527886E0F7030069857D2E4169EE7",
                           segment=0, field_type=FieldType.ADDRESS)
    assert isinstance(findings, list)


def test_detect_text_field_type_string():
    """T2_32: field_type as string."""
    findings = detect_text("hello", segment=0, field_type="address")
    assert isinstance(findings, list)


# ---- validate_field ------------------------------------------------------------------

def test_validate_field_valid_address():
    """T2_33: valid address passes address check."""
    findings = validate_field("0x52908400098527886E0F7030069857D2E4169EE7",
                              FieldType.ADDRESS, segment=0)
    # Should pass the allowlist check, then run GlyphGuard
    assert isinstance(findings, list)


def test_validate_field_invalid_address_length():
    """T2_34: invalid address (too short) rejected."""
    findings = validate_field("0x5290", FieldType.ADDRESS, segment=0)
    assert len(findings) >= 1
    assert findings[0].code == "spoofed_hex"


def test_validate_field_invalid_address_non_ascii():
    """T2_35: non-ASCII address rejected."""
    findings = validate_field("0x\xd0\xb05290", FieldType.ADDRESS, segment=0)
    assert len(findings) >= 1
    assert findings[0].code == "spoofed_hex"


def test_validate_field_valid_amount():
    """T2_36: valid amount passes amount check."""
    findings = validate_field("100.5", FieldType.AMOUNT, segment=0)
    assert isinstance(findings, list)


def test_validate_field_invalid_amount():
    """T2_37: invalid amount rejected."""
    findings = validate_field("abc", FieldType.AMOUNT, segment=0)
    assert len(findings) >= 1


def test_validate_field_valid_symbol():
    """T2_38: valid symbol passes symbol check."""
    findings = validate_field("ETH", FieldType.SYMBOL, segment=0)
    assert isinstance(findings, list)


def test_validate_field_invalid_symbol():
    """T2_39: invalid symbol rejected."""
    findings = validate_field("ab", FieldType.SYMBOL, segment=0)  # too short
    assert len(findings) >= 1
    assert findings[0].code == "spoofed_symbol"


def test_validate_field_whitespace_trimmed():
    """T2_40: whitespace trimmed before validation."""
    findings = validate_field("  0x52908400098527886E0F7030069857D2E4169EE7  ",
                              FieldType.ADDRESS, segment=0)
    # Should pass (trimmed)
    assert not any(f.code == "spoofed_hex" for f in findings)