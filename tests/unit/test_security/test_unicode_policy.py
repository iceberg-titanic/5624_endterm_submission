"""Tests for security/unicode_policy.py (policy constants, decision_for).

Scenario ids (UP1, UP2, ...) refer to notes/unicode_policy_scenarios.md.
"""

from security import Severity
from security.unicode_policy import (
    CLARIFY_IDS, CONTEXTUAL_IGNORABLES, GLYPHGUARD_VERSION,
    MAX_DECODE_PASSES, MAX_FINDINGS, MAX_SEGMENTS, MAX_TOTAL_BYTES,
    MAX_TOTAL_CHARS, POLICY_VERSION, REJECT_IDS, UNICODE_VERSION,
    decision_for,
)


# ---- Constants -----------------------------------------------------------------------

def test_policy_version():
    """UP1: POLICY_VERSION is iceberg-unicode-1."""
    assert POLICY_VERSION == "iceberg-unicode-1"


def test_glyphguard_version():
    """UP2: GLYPHGUARD_VERSION is 0.3.0."""
    assert GLYPHGUARD_VERSION == "0.3.0"


def test_unicode_version():
    """UP3: UNICODE_VERSION is 18.0.0."""
    assert UNICODE_VERSION == "18.0.0"


def test_max_segments():
    """UP4: MAX_SEGMENTS is 8."""
    assert MAX_SEGMENTS == 8


def test_max_total_chars():
    """UP5: MAX_TOTAL_CHARS is 32_000."""
    assert MAX_TOTAL_CHARS == 32_000


def test_max_total_bytes():
    """UP6: MAX_TOTAL_BYTES is 128_000."""
    assert MAX_TOTAL_BYTES == 128_000


def test_max_findings():
    """UP7: MAX_FINDINGS is 100."""
    assert MAX_FINDINGS == 100


def test_max_decode_passes():
    """UP8: MAX_DECODE_PASSES is 3."""
    assert MAX_DECODE_PASSES == 3


def test_contextual_ignorables():
    """UP9: CONTEXTUAL_IGNORABLES contains ZWJ and variant selectors."""
    assert 0x200C in CONTEXTUAL_IGNORABLES  # ZWJ
    assert 0x200D in CONTEXTUAL_IGNORABLES  # ZWJ
    assert 0xFE0E in CONTEXTUAL_IGNORABLES  # VS15
    assert 0xFE0F in CONTEXTUAL_IGNORABLES  # VS16


def test_clarify_ids():
    """UP10: CLARIFY_IDS contains CONF-001 through CONF-004 and INV-006."""
    assert "GG-CONF-001" in CLARIFY_IDS
    assert "GG-CONF-002" in CLARIFY_IDS
    assert "GG-CONF-003" in CLARIFY_IDS
    assert "GG-CONF-004" in CLARIFY_IDS
    assert "GG-INV-006" in CLARIFY_IDS


def test_reject_ids_complete():
    """UP11: REJECT_IDS contains all expected reject techniques."""
    # INV
    for i in range(1, 6):
        assert f"GG-INV-00{i}" in REJECT_IDS
    assert "GG-INV-007" in REJECT_IDS
    assert "GG-INV-008" in REJECT_IDS
    assert "GG-INV-009" in REJECT_IDS
    assert "GG-INV-010" in REJECT_IDS
    # SMUG
    assert "GG-SMUG-001" in REJECT_IDS
    assert "GG-SMUG-002" in REJECT_IDS
    assert "GG-SMUG-003" in REJECT_IDS
    assert "GG-SMUG-004" in REJECT_IDS
    # BIDI
    for i in range(1, 5):
        assert f"GG-BIDI-00{i}" in REJECT_IDS
    # CTRL
    for i in range(1, 5):
        assert f"GG-CTRL-00{i}" in REJECT_IDS
    # MARK
    for i in range(1, 4):
        assert f"GG-MARK-00{i}" in REJECT_IDS


def test_reject_and_clarify_disjoint():
    """UP12: REJECT_IDS and CLARIFY_IDS are disjoint."""
    assert len(REJECT_IDS & CLARIFY_IDS) == 0


# ---- decision_for --------------------------------------------------------------------

def test_decision_for_reject_id():
    """UP13: technique in REJECT_IDS -> REJECT."""
    assert decision_for("GG-INV-001", "high") == Severity.REJECT
    assert decision_for("GG-SMUG-001", "medium") == Severity.REJECT
    assert decision_for("GG-BIDI-001", "low") == Severity.REJECT


def test_decision_for_clarify_id():
    """UP14: technique in CLARIFY_IDS -> CLARIFY."""
    assert decision_for("GG-CONF-001", "high") == Severity.CLARIFY
    assert decision_for("GG-CONF-002", "info") == Severity.CLARIFY
    assert decision_for("GG-INV-006", "medium") == Severity.CLARIFY


def test_decision_for_conf_003_info():
    """UP15: GG-CONF-003 with info severity -> INFO (special case)."""
    assert decision_for("GG-CONF-003", "info") == Severity.INFO


def test_decision_for_conf_003_high():
    """UP16: GG-CONF-003 with high severity -> CLARIFY (not INFO)."""
    assert decision_for("GG-CONF-003", "high") == Severity.CLARIFY


def test_decision_for_unknown():
    """UP17: unknown technique -> REJECT (fail closed)."""
    assert decision_for("GG-UNKNOWN-999", "high") == Severity.REJECT
    assert decision_for("GG-NEW-001", "info") == Severity.REJECT


def test_decision_for_unknown_library_severity():
    """UP18: unknown technique ignores library_severity."""
    assert decision_for("GG-FAKE-001", "anything") == Severity.REJECT