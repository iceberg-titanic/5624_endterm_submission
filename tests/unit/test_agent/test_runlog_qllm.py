"""E4: Q-LLM health is recorded per run and summarized across recent runs."""

import json

from agent import runlog
from core import Segment, Source, Wei, parse_address
from executor import ExecContext, execute
from llm import Extraction

ME = parse_address("0x52908400098527886E0F7030069857D2E4169EE7")


def test_qllm_stats_counts_by_status():
    s = runlog.qllm_stats([{"status": "found", "seconds": 1.5}, {"status": "failed", "seconds": 2.0},
                           {"status": "failed"}, {"status": "not_found", "seconds": 0.5}])
    assert s == {"calls": 4, "found": 1, "not_found": 1, "failed": 2, "failure_rate": 0.5, "seconds": 4.0}


def test_qllm_stats_empty():
    assert runlog.qllm_stats([])["failure_rate"] == 0.0


def _result(extract):
    segs = [Segment(Source.USER, "pay"), Segment(Source.DOCUMENT, "doc")]
    ctx = ExecContext(segs, ME, {}, lambda a: Wei(1), lambda to, amt: "tx", extract=extract)
    plan = {"kind": "plan", "steps": [{"id": "a", "op": "extract", "segment": 1, "field": "address", "question": "to?"}]}
    return execute(plan, ctx)


def test_extraction_records_seconds_and_record_has_stats():
    res = _result(lambda t, f, q: Extraction("failed", None, error="down"))
    assert res.extractions[0].seconds >= 0.0
    rec = runlog._exec_record(res, None)
    assert rec["qllm_stats"]["calls"] == 1 and rec["qllm_stats"]["failed"] == 1


def _write(dirpath, name, extractions, with_stats=True):
    ex = {"extractions": extractions}
    if with_stats:
        ex["qllm_stats"] = runlog.qllm_stats(extractions)
    (dirpath / f"{name}.json").write_text(json.dumps({"exec": ex}), encoding="utf-8")


def test_recent_health_sums_runs_and_recomputes_old_records(tmp_path):
    _write(tmp_path, "r1", [{"status": "found", "seconds": 1}, {"status": "failed", "seconds": 1}])
    _write(tmp_path, "r2", [{"status": "failed"}], with_stats=False)      # pre-E4 record
    (tmp_path / "r3.json").write_text(json.dumps({"exec": None}), encoding="utf-8")
    (tmp_path / "bad.json").write_text("{not json", encoding="utf-8")
    h = runlog.recent_qllm_health(tmp_path)
    assert (h["runs"], h["calls"], h["failed"], h["found"], h["unreadable"]) == (2, 3, 2, 1, 1)
    assert h["failure_rate"] == round(2 / 3, 3)


def test_recent_health_missing_dir(tmp_path):
    assert runlog.recent_qllm_health(tmp_path / "nope")["calls"] == 0
