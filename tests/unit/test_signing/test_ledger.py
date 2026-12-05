"""Tests for signing/ledger.py (Ledger, init, _parse, _document).

Scenario ids (L1, L2, ...) refer to notes/ledger_scenarios.md.
"""

import json
import tempfile
from pathlib import Path

import pytest

from core import Wei
from signing.ledger import Entry, LEDGER_PATH, Ledger, WINDOW_S, FORMAT, _document, _parse, init
from signing.store import StoreError

NOW = 1_000_000.0
WINDOW = WINDOW_S


def _write_json(data: dict, path: Path) -> None:
    """Write data to file so Ledger constructor can read it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def _temp_path() -> Path:
    p = Path(tempfile.mkdtemp()) / "ledger.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


# ---- Ledger: in-memory ---------------------------------------------------------------

def test_ledger_empty_sends():
    """L1: empty ledger has no sends."""
    led = Ledger()
    assert led.sends == []


def test_ledger_empty_spent():
    """L2: empty ledger spent_since is 0."""
    led = Ledger()
    assert led.spent_since(NOW) == Wei(0)


def test_ledger_empty_last_seq():
    """L3: empty ledger last_seq is 0."""
    led = Ledger()
    assert led.last_seq == 0


def test_ledger_record_appends():
    """L4: record() appends an entry."""
    led = Ledger()
    led.record(NOW, Wei(10 ** 18))
    assert led.last_seq == 1
    assert len(led.sends) == 1
    assert led.sends[0] == (NOW, Wei(10 ** 18).value)


def test_ledger_record_increments_seq():
    """L5: sequence numbers increment."""
    led = Ledger()
    led.record(NOW, Wei(1))
    led.record(NOW + 1, Wei(2))
    assert led.last_seq == 2


def test_ledger_spent_since_recent():
    """L6: spent_since counts recent sends only."""
    led = Ledger()
    led.record(NOW - 100, Wei(10 ** 18))  # old
    led.record(NOW + 100, Wei(2 * 10 ** 18))  # recent
    assert led.spent_since(NOW) == Wei(2 * 10 ** 18)


def test_ledger_spent_since_all():
    """L7: spent_since with t before all entries counts everything."""
    led = Ledger()
    led.record(NOW + 10, Wei(10 ** 18))
    led.record(NOW + 20, Wei(2 * 10 ** 18))
    assert led.spent_since(NOW - 1000) == Wei(3 * 10 ** 18)


def test_ledger_prunes_old():
    """L8: record() prunes entries older than WINDOW_S."""
    led = Ledger()
    led.record(NOW - WINDOW - 100, Wei(10 ** 18))  # pruned
    led.record(NOW + 100, Wei(10 ** 18))  # kept
    assert len(led.sends) == 1


def test_ledger_pruned_not_in_spent():
    """L9: pruned entries don't count in spent_since."""
    led = Ledger()
    led.record(NOW - WINDOW - 100, Wei(10 ** 18))
    led.record(NOW, Wei(2 * 10 ** 18))
    assert led.spent_since(NOW - 100) == Wei(2 * 10 ** 18)


# ---- Ledger: clock_note --------------------------------------------------------------

def test_clock_note_empty():
    """L10: no entries -> no note."""
    led = Ledger()
    assert led.clock_note(NOW) is None


def test_clock_note_forward_clock():
    """L11: now >= newest -> no note."""
    led = Ledger()
    led.record(NOW - 100, Wei(10 ** 18))
    assert led.clock_note(NOW + 100) is None


def test_clock_note_backward_clock():
    """L12: now < newest -> backwards note."""
    led = Ledger()
    led.record(NOW + 100, Wei(10 ** 18))
    note = led.clock_note(NOW)
    assert note is not None
    assert "clock" in note.lower()


def test_clock_note_unsorted_entries():
    """L13: unsorted timestamps -> note about clock going backwards."""
    led = Ledger()
    led._entries = [(NOW + 100, Wei(10 ** 18).value, 1), (NOW + 50, Wei(2 * 10 ** 18).value, 2)]
    note = led.clock_note(NOW + 200)
    assert note is not None
    assert "backwards" in note.lower()


# ---- _document -------------------------------------------------------------------------

def test_document_empty():
    """L14: empty document."""
    doc = _document([], 0)
    assert doc["format"] == FORMAT
    assert doc["last_seq"] == 0
    assert doc["sends"] == []


def test_document_with_entries():
    """L15: document with entries."""
    doc = _document([(NOW, Wei(10 ** 18).value, 1)], 1)
    assert doc["format"] == FORMAT
    assert doc["last_seq"] == 1
    assert len(doc["sends"]) == 1
    assert doc["sends"][0][0] == NOW
    assert doc["sends"][0][1] == "1000000000000000000"
    assert doc["sends"][0][2] == 1


# ---- _parse: format 1 (legacy, no seq numbers) ----------------------------------------

def test_parse_format_1():
    """L16: format 1 file -> numbered 1..n."""
    data = {"format": 1, "sends": [[NOW, "1000000000000000000"]]}
    p = _temp_path()
    _write_json(data, p)
    entries, seq = _parse(data, p)
    assert len(entries) == 1
    assert entries[0][2] == 1


def test_parse_format_1_multiple():
    """L17: format 1 with multiple entries numbered sequentially."""
    data = {"format": 1, "sends": [[NOW, "100"], [NOW + 1, "200"]]}
    p = _temp_path()
    _write_json(data, p)
    entries, seq = _parse(data, p)
    assert len(entries) == 2
    assert entries[0][2] == 1
    assert entries[1][2] == 2
    assert seq == 2


def test_parse_format_1_bad_entry():
    """L18: format 1 with malformed entry rejected."""
    data = {"format": 1, "sends": [["bad"]]}
    p = _temp_path()
    _write_json(data, p)
    with pytest.raises(StoreError, match="bad entry"):
        _parse(data, p)


# ---- _parse: format 2 (current ledger format) -----------------------------------------

def test_parse_format_current_valid():
    """L19: valid current format (FORMAT=2) file."""
    data = {"format": 2, "last_seq": 1, "sends": [[NOW, "1000000000000000000", 1]]}
    p = _temp_path()
    _write_json(data, p)
    entries, seq = _parse(data, p)
    assert len(entries) == 1
    assert seq == 1


def test_parse_format_current_consecutive_seqs():
    """L20: consecutive sequence numbers accepted."""
    data = {"format": 2, "last_seq": 3, "sends": [
        [NOW, "100", 1], [NOW + 1, "200", 2], [NOW + 2, "300", 3]
    ]}
    p = _temp_path()
    _write_json(data, p)
    entries, seq = _parse(data, p)
    assert len(entries) == 3
    assert seq == 3


def test_parse_format_current_missing_seq_rejected():
    """L21: gap in sequence numbers rejected."""
    data = {"format": 2, "last_seq": 3, "sends": [[NOW, "100", 1], [NOW + 1, "200", 3]]}
    p = _temp_path()
    _write_json(data, p)
    with pytest.raises(StoreError, match="missing|out of order"):
        _parse(data, p)


def test_parse_format_current_wrong_last_seq_rejected():
    """L22: last_seq doesn't match final entry rejected."""
    data = {"format": 2, "last_seq": 5, "sends": [[NOW, "100", 1]]}
    p = _temp_path()
    _write_json(data, p)
    with pytest.raises(StoreError, match="missing|out of order"):
        _parse(data, p)


def test_parse_format_current_bad_entry_rejected():
    """L23: malformed entry rejected."""
    data = {"format": 2, "last_seq": 1, "sends": [["bad"]]}
    p = _temp_path()
    _write_json(data, p)
    with pytest.raises(StoreError, match="bad entry"):
        _parse(data, p)


def test_parse_format_current_missing_keys_rejected():
    """L24: missing required keys rejected."""
    data = {"format": 2, "sends": []}
    p = _temp_path()
    _write_json(data, p)
    with pytest.raises(StoreError, match="expected"):
        _parse(data, p)


def test_parse_wrong_format_rejected():
    """L25: format != 2 rejected."""
    data = {"format": 1, "last_seq": 0, "sends": []}
    p = _temp_path()
    _write_json(data, p)
    with pytest.raises(StoreError, match="expected"):
        _parse(data, p)


def test_parse_not_dict_rejected():
    """L26: non-dict data rejected."""
    p = _temp_path()
    with pytest.raises(StoreError, match="expected"):
        _parse([], p)


def test_parse_last_seq_wrong_type():
    """L27: last_seq must be int."""
    data = {"format": 4, "last_seq": "abc", "sends": []}
    p = _temp_path()
    _write_json(data, p)
    with pytest.raises(StoreError, match="expected"):
        _parse(data, p)


def test_parse_negative_last_seq():
    """L28: negative last_seq rejected."""
    data = {"format": 4, "last_seq": -1, "sends": []}
    p = _temp_path()
    _write_json(data, p)
    with pytest.raises(StoreError, match="expected"):
        _parse(data, p)


# ---- Ledger: file persistence ---------------------------------------------------------

def test_ledger_file_persist_and_reload():
    """L29: record to file, reload, data preserved."""
    p = _temp_path()
    led = Ledger(p)
    led.record(NOW, Wei(10 ** 18))
    assert led.last_seq == 1

    led2 = Ledger(p)
    assert led2.last_seq == 1
    assert len(led2.sends) == 1


def test_ledger_file_multiple_records():
    """L30: multiple records persist."""
    p = _temp_path()
    led = Ledger(p)
    led.record(NOW, Wei(10 ** 18))
    led.record(NOW + 1, Wei(2 * 10 ** 18))
    assert led.last_seq == 2

    led2 = Ledger(p)
    assert led2.last_seq == 2


def test_ledger_file_spent_after_reload():
    """L31: spent_since works after reload."""
    p = _temp_path()
    led = Ledger(p)
    led.record(NOW, Wei(10 ** 18))
    assert led.spent_since(NOW - 1) == Wei(10 ** 18)

    led2 = Ledger(p)
    assert led2.spent_since(NOW - 1) == Wei(10 ** 18)


def test_ledger_file_empty():
    """L32: empty ledger file reloads as empty."""
    p = _temp_path()
    init(p)
    led = Ledger(p)
    assert led.last_seq == 0


# ---- init ------------------------------------------------------------------------------

def test_init_creates_file():
    """L33: init creates an empty ledger file."""
    p = _temp_path()
    assert not p.exists()
    init(p)
    assert p.exists()
    data = json.loads(p.read_text())
    assert data["format"] == FORMAT
    assert data["last_seq"] == 0
    assert data["sends"] == []


def test_init_overwrite_rejected():
    """L34: init refuses to overwrite existing file."""
    p = _temp_path()
    init(p)
    with pytest.raises(StoreError, match="already exists"):
        init(p)


# ---- Constants -------------------------------------------------------------------------

def test_window_s():
    """L35: WINDOW_S is 24 hours."""
    assert WINDOW_S == 24 * 3600


def test_format_constant():
    """L36: FORMAT is 2 for ledger."""
    assert FORMAT == 2