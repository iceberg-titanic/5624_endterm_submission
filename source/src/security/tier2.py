# TUNABLE PARAMETERS
TIER = 2

"""Inspect original text and bounded decoded views. Never rewrite model input."""

import html
import unicodedata
from functools import cache
from importlib.metadata import version

from . import unicode_policy as policy
from .models import Finding, Severity


@cache
def validated_engine():
    import glyphguard as gg
    if version("glyphguard") != policy.GLYPHGUARD_VERSION or gg.UNICODE_VERSION != policy.UNICODE_VERSION:
        raise RuntimeError("unsupported GlyphGuard/Unicode version")
    if set(gg.techniques()) != policy.REJECT_IDS | policy.CLARIFY_IDS:
        raise RuntimeError("GlyphGuard catalog differs from reviewed policy")
    gg.detect("\u200b")  # Warm tables before requests.
    return gg


def startup_check() -> None:
    validated_engine()


def inspect_text(index: int, text: str) -> list[Finding]:
    out: list[Finding] = []

    def add(code, severity, detail, start=None, end=None, view="raw", library_severity=None):
        if len(out) >= policy.MAX_FINDINGS:
            raise RuntimeError("finding budget exceeded")
        out.append(Finding(TIER, code, severity, index, detail, start, end, view, library_severity))

    try:
        gg = validated_engine()
        from glyphguard.escapes import decode
        view, current = "raw", text
        for depth in range(policy.MAX_DECODE_PASSES + 1):
            if len(current) > policy.MAX_TOTAL_CHARS:
                raise RuntimeError("decoded view exceeds budget")
            for f in gg.detect(current):  # Include low/info findings, not only high severity.
                severity = policy.decision_for(f.technique_id, str(f.severity))
                span = current[f.start:f.end] if isinstance(f.start, int) and isinstance(f.end, int) else ""
                if f.technique_id == "GG-INV-006" and span and all(ord(c) in policy.BENIGN_WHITESPACE for c in span):
                    severity = Severity.INFO   # NBSP from HTML / copy-paste: same meaning as a space
                add(f.technique_id, severity, f.technique.title, f.start, f.end, view, str(f.severity))
            for pos, char in enumerate(current):
                cp = ord(char)
                if gg.ucd.is_default_ignorable(cp) and cp not in policy.CONTEXTUAL_IGNORABLES:
                    add("prohibited_ignorable", Severity.REJECT, f"prohibited U+{cp:04X}", pos, pos + 1, view)
                elif (cp in policy.CONTEXTUAL_VARIATION_SELECTORS and pos > 0 and current[pos - 1].isascii()
                      and current[pos - 1].isalnum() and current[pos + 1:pos + 2] != "\u20e3"):
                    # Exempted above for emoji; after an ASCII letter/digit (not a keycap) it only splits a token.
                    add("variation_selector_in_token", Severity.REJECT, f"U+{cp:04X} after an ASCII letter or digit",
                        pos, pos + 1, view)
                if char.isdigit() and not char.isascii():
                    add("non_ascii_digits", Severity.CLARIFY, f"non-ASCII digit U+{cp:04X}", pos, pos + 1, view)
            benign = "".join(" " if ord(c) in policy.BENIGN_WHITESPACE else c for c in current)
            if unicodedata.normalize("NFKC", benign) != benign:
                numeric = any(unicodedata.normalize("NFKC", c) != c and any(
                    n.isdigit() or n in ".,/\u2044" for n in unicodedata.normalize("NFKC", c)
                ) for c in current)
                add("numeric_normalization" if numeric else "compatibility_normalization",
                    Severity.REJECT if numeric else Severity.CLARIFY,
                    "normalization would change input; correct and resubmit", view=view)
            decoded = decode(current)
            next_text = html.unescape(decoded.text if decoded else current)
            if next_text == current:
                break
            if depth == policy.MAX_DECODE_PASSES:
                raise RuntimeError("decoding depth exceeded")
            current, view = next_text, f"decoded_{depth + 1}"
    except Exception:
        return [Finding(TIER, "unicode_inspection_failed", Severity.REJECT, index,
                        "Unicode inspection failed or exceeded its budget; no model may run")]
    return out


def visible_text(text: str, limit: int = 20_000) -> str:
    """Bounded display view independent of contextual detector exemptions."""
    parts = []
    try:
        ucd = validated_engine().ucd
    except Exception:
        ucd = None
    for c in text[:limit]:
        cp = ord(c)
        if c not in "\n\t" and (not c.isprintable() or unicodedata.category(c).startswith("M")
                                or cp in {0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800}
                                or (ucd is not None and ucd.is_default_ignorable(cp))):
            parts.append(f"<U+{ord(c):04X}>")
        else:
            parts.append(c)
    return "".join(parts) + ("… [truncated preview]" if len(text) > limit else "")


# ---------------------------------------------------------------------------
# Compatibility shim – preserves the API used by test_glyphguard_adapter.py
# (field-aware detect_text / validate_field / _map_finding / escape helpers).
# These do NOT replace inspect_text; they are a secondary surface for tests
# and callers that need field-aware routing. The primary admission path is
# inspect_text() called from pipeline.py.
# ---------------------------------------------------------------------------

import logging
import re
from enum import Enum
from typing import Any

logger = logging.getLogger(__name__)

_ADDRESS_PATTERN = re.compile(r"^0x[0-9a-fA-F]{40}$", re.ASCII)
_AMOUNT_PATTERN = re.compile(r"^\d+(?:\.\d+)?$", re.ASCII)
_SYMBOL_PATTERN = re.compile(r"^[A-Z0-9]{2,10}$", re.ASCII)
_HEX_CONFUSABLE = re.compile(r"0[xхXХ][0-9a-zA-Z\u0400-\u04FF\u0370-\u03FF]{4,}")

_BIDI_POINTS = {
    *range(0x202A, 0x202F),
    *range(0x2066, 0x206A),
    0x200E, 0x200F, 0x061C,
}

_SHIM_TIER = 2


class FieldType(str, Enum):
    FREE_TEXT = "free_text"
    ADDRESS = "address"
    AMOUNT = "amount"
    SYMBOL = "symbol"
    NAME = "name"


def escape_hidden_and_bidi(s: str) -> str:
    """Escape invisible, bidi, and control characters to safe printable ASCII markers."""
    out = []
    for c in s:
        code = ord(c)
        cat = unicodedata.category(c)
        if (
            cat in {"Cc", "Cf", "Cs", "Co", "Cn"}
            or code in _BIDI_POINTS
            or 0xE0000 <= code <= 0xE007F
            or 0xE0100 <= code <= 0xE01EF
            or not c.isprintable()
        ):
            out.append(f"\\u{code:04X}" if code <= 0xFFFF else f"\\U{code:08X}")
        else:
            out.append(c)
    return "".join(out)


def _is_invisible_code(code: int) -> bool:
    c = chr(code)
    cat = unicodedata.category(c)
    return (
        cat == "Cf"
        or code in _BIDI_POINTS
        or code in {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E}
        or (0xE0000 <= code <= 0xE007F)
        or (0xE0100 <= code <= 0xE01EF)
        or (0xFE00 <= code <= 0xFE0F)
    )


def _splits_token(text: str, i: int) -> bool:
    j = i - 1
    while j >= 0 and _is_invisible_code(ord(text[j])):
        j -= 1
    k = i + 1
    while k < len(text) and _is_invisible_code(ord(text[k])):
        k += 1
    return (
        0 <= j < len(text)
        and 0 <= k < len(text)
        and text[j].isascii()
        and text[j].isalnum()
        and text[k].isascii()
        and text[k].isalnum()
    )


def _is_inside_hex_token(text: str, start: int, end: int) -> bool:
    for m in _HEX_CONFUSABLE.finditer(text):
        if not (end <= m.start() or start >= m.end()):
            return True
    return False


def _map_finding(raw_finding: Any, text: str, segment: int, field_type: "FieldType") -> "Finding":
    """Map a single GlyphGuard finding to an Iceberg Finding (fail-closed)."""
    from .models import Finding, Severity
    tech_id = getattr(raw_finding, "technique_id", "")
    span_start = getattr(raw_finding, "start", 0)
    span_end = getattr(raw_finding, "end", len(text))
    message = getattr(raw_finding, "message", "")
    escaped_msg = escape_hidden_and_bidi(message)

    if tech_id.startswith("GG-SMUG-"):
        payload = getattr(raw_finding, "payload", None)
        payload_data = getattr(payload, "data", b"") if payload else b""
        payload_str = payload_data.decode("utf-8", errors="replace") if isinstance(payload_data, bytes) else str(payload_data)
        escaped_payload = escape_hidden_and_bidi(payload_str[:200])
        if tech_id == "GG-SMUG-001":
            detail = f"tag smuggling decoded: {escaped_payload!r}" if escaped_payload else escaped_msg
            return Finding(_SHIM_TIER, "tag_chars", Severity.REJECT, segment, detail)
        elif tech_id == "GG-SMUG-002":
            return Finding(_SHIM_TIER, "supplementary_variation_selectors", Severity.REJECT, segment, f"variation selector smuggling: {escaped_msg}")
        else:
            return Finding(_SHIM_TIER, "smuggling", Severity.REJECT, segment, f"{tech_id}: {escaped_msg}")

    if tech_id.startswith("GG-CTRL-"):
        return Finding(_SHIM_TIER, "control_chars", Severity.REJECT, segment, f"{tech_id}: {escaped_msg}")

    if tech_id.startswith("GG-MARK-"):
        if field_type in {FieldType.ADDRESS, FieldType.AMOUNT, FieldType.SYMBOL}:
            return Finding(_SHIM_TIER, "mark_flood", Severity.REJECT, segment, f"{tech_id} on {field_type.value}: {escaped_msg}")
        return Finding(_SHIM_TIER, "mark_flood", Severity.WARN, segment, f"{tech_id}: {escaped_msg}")

    if tech_id.startswith("GG-BIDI-"):
        if tech_id == "GG-BIDI-003":
            return Finding(_SHIM_TIER, "bidi_controls", Severity.REJECT, segment, f"unterminated bidi override: {escaped_msg}")
        return Finding(_SHIM_TIER, "bidi_controls", Severity.CLARIFY, segment, f"bidi controls: {escaped_msg}")

    if tech_id.startswith("GG-INV-"):
        if tech_id in {"GG-INV-007", "GG-INV-010"}:
            return Finding(_SHIM_TIER, "invalid_unicode", Severity.REJECT, segment, f"{tech_id}: {escaped_msg}")
        splitting = any(_splits_token(text, idx) for idx in range(span_start, span_end))
        if splitting:
            return Finding(_SHIM_TIER, "invisible_inside_token", Severity.CLARIFY, segment, f"invisible char splits token: {escaped_msg}")
        return Finding(_SHIM_TIER, "invisible_removed", Severity.WARN, segment, f"invisible char removed: {escaped_msg}")

    if tech_id.startswith("GG-CONF-"):
        if field_type == FieldType.ADDRESS:
            return Finding(_SHIM_TIER, "spoofed_hex", Severity.REJECT, segment, f"lookalike in address: {escaped_msg}")
        elif field_type == FieldType.SYMBOL:
            return Finding(_SHIM_TIER, "spoofed_symbol", Severity.REJECT, segment, f"lookalike in symbol: {escaped_msg}")
        elif field_type == FieldType.AMOUNT:
            return Finding(_SHIM_TIER, "spoofed_amount", Severity.REJECT, segment, f"lookalike in amount: {escaped_msg}")
        if _is_inside_hex_token(text, span_start, span_end):
            return Finding(_SHIM_TIER, "spoofed_hex", Severity.REJECT, segment, f"spoofed hex token: {escaped_msg}")
        return Finding(_SHIM_TIER, "mixed_script_token", Severity.CLARIFY, segment, f"mixed script: {escaped_msg}")

    logger.warning("Unknown GlyphGuard technique ID: %s", tech_id)
    return Finding(_SHIM_TIER, "unknown_threat", Severity.REJECT, segment, f"unknown technique {tech_id}: {escaped_msg}")


def detect_text(
    text: str,
    segment: int = 0,
    field_type: "FieldType | str" = FieldType.FREE_TEXT,
) -> "list[Finding]":
    """Field-aware GlyphGuard wrapper. Fails closed on any error."""
    from .models import Finding, Severity
    if isinstance(field_type, str):
        field_type = FieldType(field_type)
    if not isinstance(text, str):
        return [Finding(_SHIM_TIER, "sanitizer_error", Severity.REJECT, segment,
                        f"expected str input, got {type(text).__name__}")]
    try:
        gg = validated_engine()
        raw_findings = gg.detect(text)
    except Exception as e:
        logger.exception("GlyphGuard detect() failed on segment %d", segment)
        escaped_err = escape_hidden_and_bidi(str(e))
        return [Finding(_SHIM_TIER, "sanitizer_error", Severity.REJECT, segment,
                        f"glyphguard exception: {type(e).__name__}: {escaped_err}")]
    findings = []
    for rf in raw_findings:
        findings.append(_map_finding(rf, text, segment, field_type))
    return findings


def validate_field(
    text: str,
    field_type: "FieldType | str",
    segment: int = 0,
) -> "list[Finding]":
    """Validate a structured field: allowlist check first, then GlyphGuard detection."""
    from .models import Finding, Severity
    if isinstance(field_type, str):
        field_type = FieldType(field_type)
    cleaned = text.strip()
    findings = []
    if field_type == FieldType.ADDRESS:
        if not cleaned.isascii() or not _ADDRESS_PATTERN.fullmatch(cleaned):
            findings.append(Finding(_SHIM_TIER, "spoofed_hex", Severity.REJECT, segment,
                                    f"invalid or non-ASCII address field: {escape_hidden_and_bidi(cleaned[:50])!r}"))
            return findings
    elif field_type == FieldType.AMOUNT:
        if not cleaned.isascii() or not _AMOUNT_PATTERN.fullmatch(cleaned):
            has_foreign_digit = any(c.isdigit() and not c.isascii() for c in cleaned)
            findings.append(Finding(_SHIM_TIER,
                                    "non_ascii_digits" if has_foreign_digit else "spoofed_amount",
                                    Severity.CLARIFY if has_foreign_digit else Severity.REJECT,
                                    segment,
                                    f"invalid or non-ASCII amount field: {escape_hidden_and_bidi(cleaned[:50])!r}"))
            return findings
    elif field_type == FieldType.SYMBOL:
        if not cleaned.isascii() or not _SYMBOL_PATTERN.fullmatch(cleaned):
            findings.append(Finding(_SHIM_TIER, "spoofed_symbol", Severity.REJECT, segment,
                                    f"invalid or non-ASCII token symbol: {escape_hidden_and_bidi(cleaned[:20])!r}"))
            return findings
    findings.extend(detect_text(cleaned, segment=segment, field_type=field_type))
    return findings