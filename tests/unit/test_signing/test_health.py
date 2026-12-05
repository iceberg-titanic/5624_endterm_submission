"""Tests for signing/health.py (problems, _check).

Scenario ids (H1, H2, ...) refer to notes/health_scenarios.md.
"""

import json
import tempfile
from pathlib import Path

import pytest

from signing.health import _check, problems
from signing.store import StoreError, init as store_init
from signing.ledger import init as ledger_init

NOW = 1_000_000.0


def _temp_dir() -> Path:
    import tempfile
    return Path(tempfile.mkdtemp())


def _write_rules(path: Path) -> None:
    """Create a valid rules file."""
    store_init(path)


def _write_ledger(path: Path) -> None:
    """Create a valid ledger file."""
    ledger_init(path)


# ---- problems ------------------------------------------------------------------------

def test_problems_clean():
    """H1: no problems when both files are valid."""
    d = _temp_dir()
    rules = d / "rules.json"
    ledger = d / "sent_log.json"
    _write_rules(rules)
    _write_ledger(ledger)
    probs = problems(rules_path=rules, ledger_path=ledger, now=NOW)
    assert probs == []


def test_problems_rules_missing():
    """H2: rules missing -> problem."""
    d = _temp_dir()
    rules = d / "rules.json"
    ledger = d / "sent_log.json"
    _write_ledger(ledger)
    probs = problems(rules_path=rules, ledger_path=ledger, now=NOW)
    assert len(probs) == 1
    assert "rules.json" in probs[0]
    assert "missing" in probs[0].lower()


def test_problems_ledger_missing():
    """H3: ledger missing -> problem."""
    d = _temp_dir()
    rules = d / "rules.json"
    ledger = d / "sent_log.json"
    _write_rules(rules)
    probs = problems(rules_path=rules, ledger_path=ledger, now=NOW)
    assert len(probs) == 1
    assert "sent_log.json" is not None and "sent_log.json" in probs[0]
    assert "missing" in probs[0].lower()


def test_problems_both_missing():
    """H4: both files missing -> two problems."""
    d = _temp_dir()
    rules = d / "rules.json"
    ledger = d / "sent_log.json"
    probs = problems(rules_path=rules, ledger_path=ledger, now=NOW)
    assert len(probs) == 2


def test_problems_rules_corrupt():
    """H5: corrupt rules file -> problem."""
    d = _temp_dir()
    rules = d / "rules.json"
    ledger = d / "sent_log.json"
    _write_ledger(ledger)
    rules.write_text("not json", encoding="utf-8")
    probs = problems(rules_path=rules, ledger_path=ledger, now=NOW)
    assert len(probs) == 1
    assert "rules.json" in probs[0]


def test_problems_ledger_corrupt():
    """H6: corrupt ledger file -> problem."""
    d = _temp_dir()
    rules = d / "rules.json"
    ledger = d / "sent_log.json"
    _write_rules(rules)
    ledger.write_text("not json", encoding="utf-8")
    probs = problems(rules_path=rules, ledger_path=ledger, now=NOW)
    assert len(probs) == 1
    assert "sent_log.json" in probs[0]


def test_problems_clock_backward():
    """H7: clock went backwards -> problem."""
    from core import Wei
    d = _temp_dir()
    rules = d / "rules.json"
    ledger = d / "sent_log.json"
    _write_rules(rules)
    _write_ledger(ledger)
    # Write ledger with future timestamps
    from signing.ledger import Ledger
    led = Ledger(ledger)
    led.record(NOW + 1000, Wei(10 ** 18))
    # Now check with a past time
    probs = problems(rules_path=rules, ledger_path=ledger, now=NOW)
    assert len(probs) > 0
    assert any("clock" in p.lower() for p in probs)


def test_problems_empty_ledger():
    """H8: empty ledger (just init'd) -> no problem."""
    d = _temp_dir()
    rules = d / "rules.json"
    ledger = d / "sent_log.json"
    _write_rules(rules)
    _write_ledger(ledger)
    probs = problems(rules_path=rules, ledger_path=ledger, now=NOW)
    assert probs == []


# ---- _check --------------------------------------------------------------------------

def test_check_clean():
    """H9: _check returns empty list when both files valid."""
    d = _temp_dir()
    rules = d / "rules.json"
    ledger = d / "sent_log.json"
    _write_rules(rules)
    _write_ledger(ledger)
    assert _check(rules, ledger, NOW) == []


def test_check_rules_only_missing():
    """H10: _check with only rules missing."""
    d = _temp_dir()
    rules = d / "rules.json"
    ledger = d / "sent_log.json"
    _write_ledger(ledger)
    probs = _check(rules, ledger, NOW)
    assert len(probs) == 1


def test_check_ledger_only_missing():
    """H11: _check with only ledger missing."""
    d = _temp_dir()
    rules = d / "rules.json"
    ledger = d / "sent_log.json"
    _write_rules(rules)
    probs = _check(rules, ledger, NOW)
    assert len(probs) == 1


def test_check_both_present_clean():
    """H12: both present and clean."""
    d = _temp_dir()
    rules = d / "rules.json"
    ledger = d / "sent_log.json"
    _write_rules(rules)
    _write_ledger(ledger)
    assert _check(rules, ledger, NOW) == []


# ---- Constants -----------------------------------------------------------------------

def test_retry_delay():
    """H13: RETRY_DELAY_S is 0.2."""
    from signing.health import RETRY_DELAY_S
    assert RETRY_DELAY_S == 0.2