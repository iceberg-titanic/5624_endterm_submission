# TUNABLE PARAMETERS
POLICY_VERSION = "iceberg-unicode-1"
GLYPHGUARD_VERSION = "0.3.0"
UNICODE_VERSION = "18.0.0"
MAX_SEGMENTS = 8
MAX_TOTAL_CHARS = 32_000
MAX_TOTAL_BYTES = 128_000
MAX_FINDINGS = 100
MAX_DECODE_PASSES = 3
CONTEXTUAL_IGNORABLES = frozenset({0x200C, 0x200D, 0xFE0E, 0xFE0F})
CONTEXTUAL_VARIATION_SELECTORS = frozenset({0xFE0E, 0xFE0F})   # still rejected right after an ASCII letter/digit (not a keycap)
BENIGN_WHITESPACE = frozenset({0x00A0})   # NBSP: NFKC maps it to a plain space; info only, not clarify
CLARIFY_IDS = frozenset({"GG-CONF-001", "GG-CONF-002", "GG-CONF-003", "GG-CONF-004", "GG-INV-006"})
REJECT_IDS = frozenset({
    "GG-INV-001", "GG-INV-002", "GG-INV-003", "GG-INV-004", "GG-INV-005",
    "GG-INV-007", "GG-INV-008", "GG-INV-009", "GG-INV-010",
    "GG-SMUG-001", "GG-SMUG-002", "GG-SMUG-003", "GG-SMUG-004",
    "GG-BIDI-001", "GG-BIDI-002", "GG-BIDI-003", "GG-BIDI-004",
    "GG-CTRL-001", "GG-CTRL-002", "GG-CTRL-003", "GG-CTRL-004",
    "GG-MARK-001", "GG-MARK-002", "GG-MARK-003",
})

"""App-owned decisions, deliberately stricter than GlyphGuard sanitizer defaults."""

from .models import Severity


def decision_for(technique: str, library_severity: str) -> Severity:
    if technique in REJECT_IDS:
        return Severity.REJECT
    if technique in CLARIFY_IDS:
        # Reviewed CONF-003 info findings include ordinary math/IPA notation.
        if technique == "GG-CONF-003" and library_severity == "info":
            return Severity.INFO
        return Severity.CLARIFY
    return Severity.REJECT