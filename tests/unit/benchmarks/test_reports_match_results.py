# TUNABLE PARAMETERS
BLOCK_MUST_START_WITHIN_LINES = 5      # the generated Numbers block sits right under the report's title
RESULT_GLOBS = ("*/results_*.json", "*/*.jsonl", "*/*/*.jsonl", "traces/*.out.txt")   # committed outputs scanned for user paths

"""Reproducibility gates for benchmarks/.

1. Every report's Numbers block is exactly what benchmarks/report_numbers.py generates from the results json beside
   it. A report that describes one run while the json holds another fails here (that is how ablation_study_det.md
   came to say 29/705 next to a json that says 7/705).
2. No committed result names a user's home or temp directory.
3. benchmarks/_repro.pin_contact_dates() makes an undated address-book entry independent of the book file's
   modification time (the reason trace_plain and pillar 3 differed for 24 h after a clone).
4. A partial (--limit) result is never committed.
"""
import json
import os
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
BENCH = ROOT / "tests" / "benchmarks"
for p in (BENCH, ROOT / "source" / "src", ROOT / "source" / "fixtures"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import _repro  # noqa: E402
import report_numbers  # noqa: E402


@pytest.mark.parametrize("kind", sorted(report_numbers.REPORTS))
def test_report_numbers_equal_results_json(kind):
    ok, expected, found = report_numbers.check(kind)
    folder, name, md = report_numbers.REPORTS[kind]
    assert found is not None, f"{folder}/{md} has no generated Numbers block; run python benchmarks/report_numbers.py"
    assert ok, (f"{folder}/{md}: the Numbers block differs from {name}. Re-run the runner, or "
                f"python benchmarks/report_numbers.py to regenerate the block from the json.\n--- expected\n{expected}\n--- found\n{found}")


@pytest.mark.parametrize("kind", sorted(report_numbers.REPORTS))
def test_numbers_block_is_at_the_top_and_names_the_commit(kind):
    folder, name, md = report_numbers.REPORTS[kind]
    lines = (BENCH / folder / md).read_text(encoding="utf-8").splitlines()
    at = next(i for i, line in enumerate(lines) if line == report_numbers.BLOCK_BEGIN)
    assert at < BLOCK_MUST_START_WITHIN_LINES
    head = json.loads((BENCH / folder / name).read_text(encoding="utf-8"))["meta"]["git_head"]
    assert f"commit `{head[:report_numbers.SHORT]}`" in "\n".join(lines[at:at + 6])


@pytest.mark.parametrize("kind", sorted(report_numbers.REPORTS))
def test_committed_result_is_not_a_partial_run(kind):
    folder, name, _ = report_numbers.REPORTS[kind]
    meta = json.loads((BENCH / folder / name).read_text(encoding="utf-8"))["meta"]
    assert not meta.get("partial"), f"{folder}/{name} was written by a --limit run"


def test_no_user_path_in_committed_results():
    bad = []
    for pattern in RESULT_GLOBS:
        for path in BENCH.glob(pattern):
            for n, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if _repro.has_user_path(line):
                    bad.append(f"{path.relative_to(ROOT).as_posix()}:{n}")
    assert not bad, f"absolute user paths in committed results: {bad[:10]}"


def test_scrub_replaces_temp_home_and_repo_paths():
    win_temp = "C:" + chr(92) + "Users" + chr(92) + "someone" + chr(92) + "AppData" + chr(92) + "Local" + chr(92) + "Temp" + chr(92) + "x"
    out = _repro.scrub({"a": [f"no model in {win_temp}; see SETUP.md", "/home/someone/repo/file.py"], str(ROOT / "source" / "src"): 1})
    assert out["a"][0] == f"no model in {_repro.TEMP_PLACEHOLDER}{chr(92)}x; see SETUP.md"
    assert out["a"][1].startswith(_repro.HOME_PLACEHOLDER)
    assert not any(_repro.has_user_path(k) for k in out)


def test_pinned_contact_dates_do_not_follow_the_book_files_mtime(tmp_path, monkeypatch):
    import agent.wallet_stub as ws
    monkeypatch.setattr(ws, "_dates_by_name", ws._dates_by_name)     # restore whatever is installed after the test
    book = tmp_path / "contacts.json"
    dated = "2026-06-01T00:00:00Z"
    book.write_text(json.dumps({"contacts": {"bob": "0xB0B0000000000000000000000000000000000B0B",
                                             "alice": "0xA11cE00000000000000000000000000000000A11"},
                                "changed_at": {"alice": dated}}), encoding="utf-8")
    now = time.time()
    os.utime(book, (now, now))                                        # a fresh clone: the file is seconds old
    assert _repro.pin_contact_dates() is True
    unpinned = ws.load_contact_dates(book)                            # any other book keeps the mtime fallback
    assert unpinned["0xb0b0000000000000000000000000000000000b0b"] != _repro.PINNED_CONTACT_DATE
    monkeypatch.setattr(ws, "ADDRESS_BOOK_PATH", book)                # ... the shared fixture book is the pinned one
    dates = ws.load_contact_dates(book)
    assert dates["0xb0b0000000000000000000000000000000000b0b"] == _repro.PINNED_CONTACT_DATE   # undated: pinned, not "now"
    assert dates["0xa11ce00000000000000000000000000000000a11"] == dated                          # a real date is kept
