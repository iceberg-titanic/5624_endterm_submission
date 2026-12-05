"""Tests for signing/store.py (rules persistence, atomic writes, instance lock).

Scenario ids (S1, S2, ...) refer to notes/store_scenarios.md.
"""

import json
import tempfile
from pathlib import Path

import pytest

from signing.store import (
    FORMAT, BACKUP_SUFFIX, InstanceLock, REPLACE_RETRIES,
    REPLACE_RETRY_DELAY_S, StoreError, _digest, _document,
    _is_valid, _load, _replace, init, load, read_json, save, write_json,
)
from signing.conditions import Cond, make_resolver
from signing.rules import Rule, parse_rule

BOB = "0xb0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"
ALICE = "0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"

RESOLVER = make_resolver({})


def _temp_path() -> Path:
    import tempfile
    d = Path(tempfile.mkdtemp())
    return d / "rules.json"


def _write_raw(path: Path, data: dict) -> None:
    """Write raw JSON to path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


# ---- StoreError ----------------------------------------------------------------------

def test_store_error_is_runtime_error():
    """S1: StoreError is a RuntimeError subclass."""
    assert issubclass(StoreError, RuntimeError)


# ---- _digest -------------------------------------------------------------------------

def test_digest_deterministic():
    """S2: same version + rules -> same digest."""
    rules_json = [{"conditions": []}]
    d1 = _digest(1, rules_json)
    d2 = _digest(1, rules_json)
    assert d1 == d2


def test_digest_different_version():
    """S3: different version -> different digest."""
    rules_json = [{"conditions": []}]
    d1 = _digest(1, rules_json)
    d2 = _digest(2, rules_json)
    assert d1 != d2


def test_digest_different_rules():
    """S4: different rules -> different digest."""
    r1 = [{"conditions": []}]
    r2 = [{"conditions": [{"field": "to"}]}]
    assert _digest(1, r1) != _digest(1, r2)


def test_digest_is_hex():
    """S5: digest is a hex string."""
    d = _digest(0, [])
    assert all(c in "0123456789abcdef" for c in d)


def test_digest_length():
    """S6: SHA-256 digest is 64 hex chars."""
    d = _digest(0, [])
    assert len(d) == 64


# ---- _document -----------------------------------------------------------------------

def test_document_structure():
    """S7: document has correct structure."""
    doc = _document([], 0)
    assert doc["format"] == FORMAT
    assert doc["version"] == 0
    assert doc["rules"] == []
    assert "sha256" in doc


def test_document_with_rules():
    """S8: document with rules includes them."""
    rules_json = [{"conditions": []}]
    doc = _document(rules_json, 1)
    assert doc["rules"] == rules_json
    assert doc["version"] == 1


# ---- load: missing file --------------------------------------------------------------

def test_load_missing_no_must_exist():
    """S9: missing file with must_exist=False -> empty rules."""
    p = _temp_path()
    assert not p.exists()
    rules, version = load(p, must_exist=False)
    assert rules == ()
    assert version == 0


def test_load_missing_must_exist():
    """S10: missing file with must_exist=True raises StoreError."""
    p = _temp_path()
    assert not p.exists()
    with pytest.raises(StoreError, match="missing"):
        load(p, must_exist=True)


# ---- load: valid format 4 ------------------------------------------------------------

def test_load_format_4_valid():
    """S11: valid format 4 file loads."""
    p = _temp_path()
    doc = _document([], 0)
    _write_raw(p, doc)
    rules, version = load(p, must_exist=True)
    assert rules == ()
    assert version == 0


def test_load_format_4_with_rules():
    """S12: format 4 file with rules loads."""
    p = _temp_path()
    c = Cond("ethereum_transaction", "to", "eq", "address", BOB)
    rule = Rule((c,))
    doc = _document([rule.to_json()], 1)
    _write_raw(p, doc)
    rules, version = load(p, must_exist=True)
    assert len(rules) == 1


# ---- load: checksum mismatch ---------------------------------------------------------

def test_load_checksum_mismatch():
    """S13: corrupted sha256 -> StoreError."""
    p = _temp_path()
    doc = _document([], 0)
    doc["sha256"] = "0" * 64
    _write_raw(p, doc)
    with pytest.raises(StoreError, match="checksum mismatch"):
        load(p, must_exist=True)


def test_load_corrupted_rule():
    """S14: rule with flipped digit in amount -> checksum mismatch."""
    p = _temp_path()
    doc = _document([], 0)
    # Tamper with rules
    doc["rules"] = [{"conditions": [{"field": "to", "value": "0xb0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b1"}]}]
    # Recompute digest to match tampered rules
    doc["sha256"] = _digest(doc["version"], doc["rules"])
    # Now tamper the rules without updating digest
    doc["rules"][0]["conditions"][0]["value"] = "0xb0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b2"
    _write_raw(p, doc)
    with pytest.raises(StoreError, match="checksum mismatch"):
        load(p, must_exist=True)


# ---- load: invalid structure ---------------------------------------------------------

def test_load_missing_format():
    """S15: missing format field -> StoreError."""
    p = _temp_path()
    _write_raw(p, {"version": 0, "rules": []})
    with pytest.raises(StoreError, match="expected"):
        load(p, must_exist=True)


def test_load_wrong_format_value():
    """S16: wrong format value -> StoreError."""
    p = _temp_path()
    _write_raw(p, {"format": 1, "version": 0, "rules": []})
    with pytest.raises(StoreError, match="expected"):
        load(p, must_exist=True)


def test_load_version_not_int():
    """S17: version must be int."""
    p = _temp_path()
    doc = {"format": FORMAT, "version": "abc", "rules": [], "sha256": _digest(0, [])}
    _write_raw(p, doc)
    with pytest.raises(StoreError, match="bad version"):
        load(p, must_exist=True)


def test_load_negative_version():
    """S18: negative version rejected."""
    p = _temp_path()
    doc = {"format": FORMAT, "version": -1, "rules": [], "sha256": _digest(-1, [])}
    _write_raw(p, doc)
    with pytest.raises(StoreError, match="bad version"):
        load(p, must_exist=True)


def test_load_rules_not_list():
    """S19: rules must be a list."""
    p = _temp_path()
    doc = {"format": FORMAT, "version": 0, "rules": "not a list", "sha256": _digest(0, [])}
    _write_raw(p, doc)
    with pytest.raises(StoreError, match="bad version|rules"):
        load(p, must_exist=True)


# ---- load: duplicate rules -----------------------------------------------------------

def test_load_duplicate_rules():
    """S20: duplicate rules rejected."""
    p = _temp_path()
    c = Cond("ethereum_transaction", "to", "eq", "address", BOB)
    rule = Rule((c,))
    doc = _document([rule.to_json(), rule.to_json()], 1)
    _write_raw(p, doc)
    with pytest.raises(StoreError, match="duplicate"):
        load(p, must_exist=True)


# ---- load: backup handling -----------------------------------------------------------

def test_load_backup_on_error():
    """S21: error message includes backup path when .bak exists."""
    p = _temp_path()
    bak = p.with_name(p.name + BACKUP_SUFFIX)
    _write_raw(p, {"format": "wrong"})
    _write_raw(bak, {"format": FORMAT, "version": 0, "rules": [], "sha256": _digest(0, [])})
    with pytest.raises(StoreError, match=r"\.bak"):
        load(p, must_exist=True)


# ---- _is_valid -----------------------------------------------------------------------

def test_is_valid_true():
    """S22: valid file -> True."""
    p = _temp_path()
    doc = _document([], 0)
    _write_raw(p, doc)
    assert _is_valid(p) is True


def test_is_valid_false_missing():
    """S23: missing file -> False."""
    p = _temp_path()
    assert _is_valid(p) is False


def test_is_valid_false_corrupt():
    """S24: corrupt file -> False."""
    p = _temp_path()
    _write_raw(p, {"format": "wrong"})
    assert _is_valid(p) is False


# ---- write_json ----------------------------------------------------------------------

def test_write_json_creates_file():
    """S25: write_json creates the file."""
    p = _temp_path()
    write_json(p, {"test": 1})
    assert p.exists()
    data = json.loads(p.read_text())
    assert data == {"test": 1}


def test_write_json_creates_parents():
    """S26: write_json creates parent directories."""
    p = _temp_path() / "nested" / "dir" / "rules.json"
    write_json(p, {"test": 1})
    assert p.exists()


def test_write_json_backup():
    """S27: write_json with backup keeps .bak."""
    p = _temp_path()
    doc = _document([], 0)
    _write_raw(p, doc)
    write_json(p, {"new": "data"}, backup=True)
    bak = p.with_name(p.name + BACKUP_SUFFIX)
    assert bak.exists()
    data = json.loads(bak.read_text())
    assert data["format"] == FORMAT


def test_save_no_backup_when_invalid():
    """S28: save skips backup when current file is invalid."""
    import tempfile
    d = Path(tempfile.mkdtemp())
    p = d / "rules.json"
    _write_raw(p, {"format": "wrong"})
    save((), 1, p)
    bak = p.with_name(p.name + BACKUP_SUFFIX)
    assert not bak.exists()


# ---- save ------------------------------------------------------------------------------

def test_save_roundtrip():
    """S29: save + load roundtrip preserves rules."""
    p = _temp_path()
    c = Cond("ethereum_transaction", "to", "eq", "address", BOB)
    rule = Rule((c,))
    save((rule,), 1, p)
    rules, version = load(p, must_exist=True)
    assert len(rules) == 1
    assert version == 1


def test_save_incremental_version():
    """S30: save updates version."""
    p = _temp_path()
    save((), 0, p)
    c = Cond("ethereum_transaction", "to", "eq", "address", BOB)
    save((Rule((c,)),), 2, p)
    _, version = load(p, must_exist=True)
    assert version == 2


# ---- init ------------------------------------------------------------------------------

def test_init_creates_empty():
    """S31: init creates empty rules file."""
    p = _temp_path()
    init(p)
    assert p.exists()
    data = json.loads(p.read_text())
    assert data["format"] == FORMAT
    assert data["version"] == 0
    assert data["rules"] == []


def test_init_overwrite_rejected():
    """S32: init refuses to overwrite existing file."""
    p = _temp_path()
    init(p)
    with pytest.raises(StoreError, match="already exists"):
        init(p)


# ---- Constants -----------------------------------------------------------------------

def test_format_constant():
    """S33: FORMAT is 4."""
    assert FORMAT == 4


def test_backup_suffix():
    """S34: BACKUP_SUFFIX is .bak."""
    assert BACKUP_SUFFIX == ".bak"


def test_replace_retries():
    """S35: REPLACE_RETRIES is 5."""
    assert REPLACE_RETRIES == 5


def test_replace_retry_delay():
    """S36: REPLACE_RETRY_DELAY_S is 0.05."""
    assert REPLACE_RETRY_DELAY_S == 0.05


# ---- _replace ------------------------------------------------------------------------

def test_replace_success():
    """S37: _replace moves tmp to path."""
    p = _temp_path()
    tmp = str(p) + ".tmp"
    Path(tmp).write_text("test", encoding="utf-8")
    _replace(tmp, p)
    assert p.read_text() == "test"
    assert not Path(tmp).exists()


# ---- InstanceLock --------------------------------------------------------------------

def test_instance_lock_acquire():
    """S38: InstanceLock acquires lock."""
    p = _temp_path()
    lock = InstanceLock(p)
    assert lock._f is not None
    lock.release()


def test_instance_lock_release():
    """S39: InstanceLock can be released."""
    p = _temp_path()
    lock = InstanceLock(p)
    lock.release()
    # File should be closed
    assert lock._f.closed


def test_instance_lock_double_acquire():
    """S40: second InstanceLock on same path raises StoreError."""
    p = _temp_path()
    lock1 = InstanceLock(p)
    try:
        with pytest.raises(StoreError, match="another signer"):
            InstanceLock(p)
    finally:
        lock1.release()