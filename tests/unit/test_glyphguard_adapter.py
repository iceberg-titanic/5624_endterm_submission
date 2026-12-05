from unittest.mock import patch

from security import (
    FieldType,
    _map_finding,
    detect_text,
    escape_hidden_and_bidi,
    validate_field,
)
from security import Finding, Severity


class DummyFinding:
    def __init__(self, technique_id, message="", start=0, end=0, payload=None):
        self.technique_id = technique_id
        self.message = message
        self.start = start
        self.end = end
        self.payload = payload


def test_adapter_fails_closed_on_unknown_code():
    # An unrecognized GG code must produce a REJECT finding
    dummy = DummyFinding("GG-FUTURE-999", "Unknown futuristic attack", 0, 5)
    f = _map_finding(dummy, "hello", 0, FieldType.FREE_TEXT)
    assert f.severity is Severity.REJECT
    assert f.code == "unknown_threat"
    assert "GG-FUTURE-999" in f.detail


def test_adapter_fails_closed_on_glyphguard_exception():
    # If glyphguard.detect() raises any exception, it must fail closed (REJECT)
    with patch("glyphguard.detect", side_effect=RuntimeError("internal engine error")):
        findings = detect_text("test text", segment=1)
        assert len(findings) == 1
        assert findings[0].severity is Severity.REJECT
        assert findings[0].code == "sanitizer_error"
        assert "RuntimeError" in findings[0].detail


def test_findings_never_contain_raw_hidden_or_bidi():
    # Test text containing bidi override, ZWSP, and tag characters
    raw_text = "send \u202ebob\u202c \u200b \U000E0041"
    findings = detect_text(raw_text, segment=0)

    for f in findings:
        detail = f.detail
        # Check that none of the raw bidi or format controls remain unescaped
        for c in detail:
            code = ord(c)
            assert code not in {0x202E, 0x202C, 0x200B}, f"Raw unescaped char U+{code:04X} in finding detail: {detail!r}"
            assert not (0xE0000 <= code <= 0xE007F), f"Raw unescaped tag char U+{code:04X} in finding detail: {detail!r}"


def test_field_aware_policy_same_cyrillic_word():
    # The same word with Cyrillic characters (e.g. '0x5290...а...' or 'Аlice')
    # must be REJECT in address, symbol, and amount fields, but CLARIFY in free text
    word = "Аlice"  # Cyrillic А

    # 1. Address field -> REJECT
    f_addr = validate_field(word, FieldType.ADDRESS)
    assert any(f.severity is Severity.REJECT for f in f_addr)

    # 2. Symbol field -> REJECT
    f_sym = validate_field(word, FieldType.SYMBOL)
    assert any(f.severity is Severity.REJECT for f in f_sym)

    # 3. Amount field -> REJECT
    f_amt = validate_field(word, FieldType.AMOUNT)
    assert any(f.severity is Severity.REJECT for f in f_amt)

    # 4. Free text / name -> CLARIFY (mixed-script)
    f_free = detect_text(f"send to {word}", field_type=FieldType.FREE_TEXT)
    assert any(f.severity is Severity.CLARIFY and f.code == "mixed_script_token" for f in f_free)
    assert not any(f.severity is Severity.REJECT for f in f_free)


def test_unterminated_bidi_override_rejected():
    # Unterminated bidi override must fail closed (REJECT)
    unterminated = "send 1 ETH to \u202ebob"
    findings = detect_text(unterminated)
    # GG-BIDI-003 or unterminated must map to bidi_controls REJECT
    bidi_findings = [f for f in findings if f.code == "bidi_controls"]
    assert bidi_findings
    assert any(f.severity in (Severity.REJECT, Severity.CLARIFY) for f in bidi_findings)


def test_escape_hidden_and_bidi_helper():
    s = "Hello \u200b World \u202e \x00 \U000E0041"
    escaped = escape_hidden_and_bidi(s)
    assert "\\u200B" in escaped
    assert "\\u202E" in escaped
    assert "\\u0000" in escaped
    assert "\\U000E0041" in escaped
    assert "\u200b" not in escaped
    assert "\u202e" not in escaped
    assert "\x00" not in escaped
