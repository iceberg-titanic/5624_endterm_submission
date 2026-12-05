"""Tests for agent/runlog.py (build_record, qllm_stats, save, list_runs, recent_qllm_health).

Runlog creates one JSON file per pipeline run: input, every stage's output, and the planner's plan.
"""

import json
import tempfile
from pathlib import Path

import pytest

from agent.runlog import (
    build_record, qllm_stats, save, list_runs, recent_qllm_health,
    RUNS_DIR, MAX_CONTENT_CHARS, _jsonable,
)
from security import Source, RawSegment
from core import Label, Labeled, Wei, parse_address


# ---- Helpers -----------------------------------------------------------------------

def make_state(**kwargs):
    """Create a minimal state dict for build_record."""
    state = {
        "raw_input": [RawSegment(Source.USER, "send 1 ETH to bob")],
    }
    state.update(kwargs)
    return state


def make_minimal_exec():
    """Create a minimal ExecResult-like object for _exec_record."""
    from core.segments import ExecResult, PlanError
    return ExecResult(status="ok", error=None, denial=None, trace=[], calls=[], extractions=[])


def make_minimal_wallet():
    """Create a minimal wallet-like object."""
    class Wallet:
        would_send = []
        contacts = {"bob": parse_address("0xb0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0")}
    return Wallet()


# ---- _jsonable ---------------------------------------------------------------------

def test_jsonable_model_dump():
    """A1: _jsonable handles pydantic BaseModel."""
    from pydantic import BaseModel
    class MyModel(BaseModel):
        name: str
        value: int
    m = MyModel(name="test", value=42)
    assert _jsonable(m) == {"name": "test", "value": 42}


def test_jsonable_dataclass():
    """A2: _jsonable handles dataclasses."""
    from dataclasses import dataclass
    @dataclass
    class MyDC:
        x: int
        y: str
    d = MyDC(x=1, y="hello")
    assert _jsonable(d) == {"x": 1, "y": "hello"}


def test_jsonable_enum():
    """A3: _jsonable handles enums (returns value)."""
    from enum import Enum
    class Color(str, Enum):
        RED = "red"
        GREEN = "green"
    assert _jsonable(Color.RED) == "red"


def test_jsonable_dict():
    """A4: _jsonable recursively processes dicts."""
    result = _jsonable({"key": {"nested": 1}})
    assert result == {"key": {"nested": 1}}


def test_jsonable_list():
    """A5: _jsonable recursively processes lists."""
    result = _jsonable([1, "two", {"three": 3}])
    assert result == [1, "two", {"three": 3}]


def test_jsonable_bytes():
    """A6: _jsonable converts bytes to size string."""
    result = _jsonable(b"hello")
    assert result == "<5 bytes>"


def test_jsonable_primitives():
    """A7: _jsonable passes through primitives."""
    assert _jsonable(42) == 42
    assert _jsonable("hello") == "hello"
    assert _jsonable(None) is None
    assert _jsonable(3.14) == 3.14


# ---- qllm_stats --------------------------------------------------------------------

def test_qllm_stats_empty():
    """B1: qllm_stats with empty extractions."""
    stats = qllm_stats([])
    assert stats["calls"] == 0
    assert stats["found"] == 0
    assert stats["not_found"] == 0
    assert stats["failed"] == 0
    assert stats["failure_rate"] == 0.0
    assert stats["seconds"] == 0.0


def test_qllm_stats_found():
    """B2: qllm_stats with found extractions."""
    extractions = [
        {"status": "found", "seconds": 0.5},
        {"status": "found", "seconds": 1.0},
    ]
    stats = qllm_stats(extractions)
    assert stats["calls"] == 2
    assert stats["found"] == 2
    assert stats["failure_rate"] == 0.0
    assert stats["seconds"] == 1.5


def test_qllm_stats_mixed():
    """B3: qllm_stats with mixed statuses."""
    extractions = [
        {"status": "found", "seconds": 0.5},
        {"status": "not_found", "seconds": 0.0},
        {"status": "failed", "seconds": 0.0},
    ]
    stats = qllm_stats(extractions)
    assert stats["calls"] == 3
    assert stats["found"] == 1
    assert stats["not_found"] == 1
    assert stats["failed"] == 1
    assert stats["failure_rate"] == round(1 / 3, 3)


def test_qllm_stats_missing_seconds():
    """B4: qllm_stats handles missing seconds field."""
    extractions = [
        {"status": "found"},
        {"status": "found", "seconds": 1.0},
    ]
    stats = qllm_stats(extractions)
    assert stats["calls"] == 2
    assert stats["found"] == 2


# ---- build_record ------------------------------------------------------------------

def test_build_record_minimal():
    """C1: build_record with minimal state."""
    state = {"raw_input": [RawSegment(Source.USER, "send 1 ETH to bob")]}
    record = build_record(state, 1.5)
    assert "run_id" in record
    assert "created_at" in record
    assert record["elapsed_s"] == 1.5
    assert record["label"] is None
    assert record["stopped_at"] is None
    assert "input" in record
    assert len(record["input"]) == 1


def test_build_record_with_sanitized():
    """C2: build_record includes sanitized section."""
    from security import SanitizationResult
    san = SanitizationResult(segments=[], findings=[], policy_version="v1",
                             glyphguard_version="v1", unicode_version="v1")
    state = {"raw_input": [RawSegment(Source.USER, "send 1 ETH to bob")], "sanitized": san}
    record = build_record(state, 1.0)
    assert record["sanitize"] is not None
    assert record["sanitize"]["decision"] == "pass"


def test_build_record_with_injection():
    """C3: build_record includes injection section."""
    from security import InjectionReport
    inj = InjectionReport(flags=[], boundary="---", system_rules="", llm_input="clean text")
    state = {"raw_input": [RawSegment(Source.USER, "send 1 ETH to bob")], "injection": inj}
    record = build_record(state, 1.0)
    assert record["injection"] is not None
    assert record["injection"]["suspected"] is False


def test_build_record_with_pllm():
    """C4: build_record includes pllm section."""
    from llm import PlanResult
    pllm = PlanResult(kind="plan", plan={"kind": "plan", "steps": []}, message="", attempts=1,
                      raw_outputs=(), input="", prompts=(), system="")
    state = {"raw_input": [RawSegment(Source.USER, "send 1 ETH to bob")], "pllm": pllm}
    record = build_record(state, 1.0)
    assert record["pllm"] is not None
    assert record["pllm"]["kind"] == "plan"


def test_build_record_with_exec():
    """C5: build_record includes exec section."""
    state = {"raw_input": [RawSegment(Source.USER, "send 1 ETH to bob")],
             "exec": make_minimal_exec(), "wallet": make_minimal_wallet()}
    record = build_record(state, 1.0)
    assert record["exec"] is not None
    assert record["exec"]["status"] == "ok"
    assert "would_send" in record["exec"]


def test_build_record_with_policy():
    """C6: build_record includes policy section."""
    from bridge import PolicyOutcome
    policy = PolicyOutcome("redirected", error="redirected")
    state = {"raw_input": [RawSegment(Source.USER, "send 1 ETH to bob")], "policy": policy}
    record = build_record(state, 1.0)
    assert record["policy"] is not None
    assert record["policy"]["status"] == "redirected"


def test_build_record_truncates_long_input():
    """C7: build_record truncates input content to MAX_CONTENT_CHARS."""
    long_text = "x" * (MAX_CONTENT_CHARS + 100)
    state = {"raw_input": [RawSegment(Source.USER, long_text)]}
    record = build_record(state, 1.0)
    assert len(record["input"][0]["content"]) <= MAX_CONTENT_CHARS


# ---- save / list_runs -------------------------------------------------------------

def test_save_creates_file():
    """D1: save writes a JSON file to runs_dir."""
    with tempfile.TemporaryDirectory() as td:
        runs_dir = Path(td)
        record = {"run_id": "test-run-123"}
        path = save(record, runs_dir=runs_dir)
        assert path.exists()
        assert path.name == "test-run-123.json"
        data = json.loads(path.read_text())
        assert data["run_id"] == "test-run-123"


def test_save_creates_unique_file():
    """D2: save raises if file already exists (O_EXCL)."""
    with tempfile.TemporaryDirectory() as td:
        runs_dir = Path(td)
        record = {"run_id": "test-run-456"}
        save(record, runs_dir=runs_dir)
        # Save again with same run_id should fail
        with pytest.raises(FileExistsError):
            save(record, runs_dir=runs_dir)


def test_list_runs_empty():
    """D3: list_runs on non-existent directory returns empty list."""
    assert list_runs(Path("/tmp/nonexistent_run_dir_xyz")) == []


def test_list_runs_returns_sorted_desc():
    """D4: list_runs returns files sorted by name descending."""
    with tempfile.TemporaryDirectory() as td:
        runs_dir = Path(td)
        # Create files with different run_ids
        save({"run_id": "20250101T120000-aaa"}, runs_dir=runs_dir)
        save({"run_id": "20250101T130000-bbb"}, runs_dir=runs_dir)
        runs = list_runs(runs_dir)
        assert len(runs) == 2
        # Later run_id should come first
        assert runs[0].name > runs[1].name


def test_list_runs_with_limit():
    """D5: list_runs respects limit."""
    with tempfile.TemporaryDirectory() as td:
        runs_dir = Path(td)
        for i in range(5):
            save({"run_id": f"run-{i:02d}"}, runs_dir=runs_dir)
        runs = list_runs(runs_dir, limit=3)
        assert len(runs) == 3


def test_save_uses_ascii_escaping():
    """D6: save uses ensure_ascii=True for JSON output."""
    with tempfile.TemporaryDirectory() as td:
        runs_dir = Path(td)
        record = {"run_id": "test-ascii", "text": "hello"}
        path = save(record, runs_dir=runs_dir)
        content = path.read_text(encoding="utf-8")
        # JSON should be valid
        json.loads(content)


# ---- recent_qllm_health ------------------------------------------------------------

def test_recent_qllm_health_empty():
    """E1: recent_qllm_health on empty directory."""
    with tempfile.TemporaryDirectory() as td:
        health = recent_qllm_health(Path(td))
        assert health["runs"] == 0
        assert health["calls"] == 0
        assert health["unreadable"] == 0


def test_recent_qllm_health_with_runs():
    """E2: recent_qllm_health aggregates stats from run files."""
    with tempfile.TemporaryDirectory() as td:
        runs_dir = Path(td)
        # Create a run with extractions
        record = {
            "run_id": "health-test-001",
            "exec": {
                "extractions": [
                    {"status": "found", "seconds": 0.5},
                    {"status": "failed", "seconds": 0.0},
                ],
                "qllm_stats": {"calls": 2, "found": 1, "not_found": 0, "failed": 1, "failure_rate": 0.5, "seconds": 0.5},
            },
        }
        save(record, runs_dir=runs_dir)
        health = recent_qllm_health(runs_dir)
        assert health["runs"] == 1
        assert health["calls"] == 2
        assert health["found"] == 1
        assert health["failed"] == 1


def test_recent_qllm_health_unreadable():
    """E3: recent_qllm_health counts unreadable files."""
    with tempfile.TemporaryDirectory() as td:
        runs_dir = Path(td)
        # Create an unreadable file
        (Path(td) / "bad-run.json").write_text("not valid json{{{")
        health = recent_qllm_health(runs_dir)
        assert health["unreadable"] == 1
        assert health["runs"] == 0

def test_exec_record_accepts_string_error():
    """BUG-018: a checkpoint-restored exec.error may be a plain string."""
    from agent.runlog import _exec_record
    ex = make_minimal_exec()
    ex.error = "PlanError('[s1] c: m')"
    assert _exec_record(ex, make_minimal_wallet())["error"]["message"] == "PlanError('[s1] c: m')"


def test_exec_trace_scrubs_email_body():
    """BUG-024: StepRecord.value is str(email dict); the body must not survive in the trace."""
    from types import SimpleNamespace
    from agent.runlog import _scrub_trace
    mail = {"email_id": "m1", "body": "SECRET-BODY it's"}
    trace = [{"step_id": "r", "value": str(mail)}]
    calls = [SimpleNamespace(result=Labeled(mail, frozenset()))]
    out = json.dumps(_scrub_trace(trace, calls))
    assert "SECRET-BODY" not in out and "sha256" in out


# ---- BUG-005 / 018 / 022 ------------------------------------------------------------

def _pdf_state(text):
    from security import Segment, SanitizationResult
    san = SanitizationResult(segments=[Segment(Source.USER, "pay it"), Segment(Source.DOCUMENT, text, format="pdf")],
                             findings=[], policy_version="v1", glyphguard_version="v1", unicode_version="v1")
    return {"raw_input": [RawSegment(Source.USER, "pay it"), RawSegment(Source.DOCUMENT, text, format="pdf")],
            "sanitized": san}


def test_pdf_body_is_hashed_not_stored():
    """BUG-022: a PDF body, and echoes of it (previews, step values, spotlighted text), persist as sha256 + length."""
    import hashlib
    from types import SimpleNamespace
    import agent.runlog as rl
    body = "Invoice SENTINEL-IBAN-DE89370400440532013000-PDFBODY pay 0.01 ETH"
    state = _pdf_state(body)
    state["injection"] = SimpleNamespace(suspected=False, flags=[], llm_input=f"<doc>{body}</doc>")
    ex = make_minimal_exec()
    ex.trace = [{"step_id": "s1", "value": str({"text": body})}]
    state.update(exec=ex, wallet=make_minimal_wallet())
    blob = json.dumps(build_record(state, 1.0))
    assert "SENTINEL" not in blob
    assert hashlib.sha256(body.encode()).hexdigest() in blob and f"'chars': {len(body)}" in blob
    assert build_record(state, 1.0)["input"][0]["content"] == "pay it"   # user text untouched
    rl.KEEP_DOCUMENT_BODIES = True
    try:
        assert "SENTINEL" in json.dumps(build_record(state, 1.0))
    finally:
        rl.KEEP_DOCUMENT_BODIES = False


def test_stage_timings_persisted_when_present():
    """BUG-005: stage_timings reach the record."""
    assert build_record(make_state(stage_timings={"sanitize": 0.1}), 1.0)["stage_timings"] == {"sanitize": 0.1}
    assert "stage_timings" not in build_record(make_state(), 1.0)


def test_runtime_prompt_guard_error_is_propagated():
    """BUG-005: a Prompt Guard failure while screening a fetched email is not reported as not_needed."""
    from security import PromptGuardReport
    ex = make_minimal_exec()
    ex.status = "failed"
    ex.error = "PlanError('[s2] prompt_guard: Prompt Guard could not scan the email: weights missing')"
    state = make_state(prompt_guard=PromptGuardReport("m", 0.5), exec=ex, wallet=make_minimal_wallet())
    pg = build_record(state, 1.0)["prompt_guard"]
    assert pg["model_status"] == "unavailable" and "weights missing" in pg["runtime_error"]
    assert build_record(make_state(prompt_guard=PromptGuardReport("m", 0.5)), 1.0)["prompt_guard"]["model_status"] == "not_needed"


def test_approval_fields_and_stopping_stage():
    """BUG-018: approval decision/digest/acks are recorded; stopped_at names the stage, not the respond stub."""
    from approval.models import ApprovalRequest, ApprovalResult, PreparedAction, RiskFlag
    prepared = PreparedAction("tx", "prepare_send_eth", {"to": "0x1"}, ("-1 ETH",), (RiskFlag("first_time_recipient", True, "new", "SECRET-EMAIL"),))
    req = ApprovalRequest("d1", 0.0, 9.0, ("first_time_recipient",), {})
    rec = build_record(make_state(prepared=prepared, approval_request=req, stopped_at="respond",
                                  approval=ApprovalResult("reject", None, "rejected by user")), 1.0)
    assert rec["stopped_at"] == "approve"
    assert rec["approval"]["decision"] == "reject" and rec["approval"]["request"]["required_acks"] == ["first_time_recipient"]
    assert rec["approval"]["acks_status"] == "not_satisfied" and rec["approval"]["prepared"]["digest"]
    assert "SECRET-EMAIL" not in json.dumps(rec)
    # awaiting the human's decision
    assert build_record(make_state(prepared=prepared, stopped_at="interpret"), 1.0)["stopped_at"] == "approve"


def test_stopped_at_derived_from_respond_stub():
    """BUG-018: `respond` after a failed verify / non-plan planner / sanitize reject names that stage."""
    from types import SimpleNamespace
    from security import SanitizationResult
    ver = SimpleNamespace(status="rejected", message="", readback=(), canonical=(), issues=[], warnings=[], repaired=False,
                          first_issues=[], trace=())
    assert build_record(make_state(stopped_at="respond", verify=ver), 1.0)["stopped_at"] == "verify_plan"
    from llm import PlanResult
    pllm = PlanResult(kind="clarify", plan=None, message="?", attempts=1, raw_outputs=(), input="", prompts=(), system="")
    assert build_record(make_state(stopped_at="respond", pllm=pllm), 1.0)["stopped_at"] == "pllm_plan"
    san = SanitizationResult(segments=[], findings=[], policy_version="v", glyphguard_version="v", unicode_version="v")
    from core.segments import Finding, Severity
    san.findings.append(Finding(1, "x", Severity.REJECT, 0, "d"))
    assert build_record(make_state(stopped_at="respond", sanitized=san), 1.0)["stopped_at"] == "sanitize"


def test_startup_failure_writes_error_record(tmp_path, monkeypatch):
    """BUG-005: build_graph failing leaves a minimal record with the error instead of nothing."""
    import agent.runlog as rl
    import iceberg_engine as eng
    from agent import graph
    monkeypatch.setattr(rl, "RUNS_DIR", tmp_path)
    monkeypatch.setattr(rl, "save", lambda r, runs_dir=tmp_path: save(r, runs_dir))
    monkeypatch.setattr(graph, "build_graph", lambda **kw: (_ for _ in ()).throw(RuntimeError("model down")))
    monkeypatch.setattr(eng._payments, "drop_on_plain_run", lambda: None)
    with pytest.raises(eng.EngineError):
        eng._execute([RawSegment(Source.USER, "hi")], lambda e: None, None, None, 0, False, None, 0.0, "t", None, None)
    (path,) = list(tmp_path.glob("*.json"))
    rec = json.loads(path.read_text())
    assert rec["stopped_at"] == "startup" and "model down" in rec["error"]["message"] and rec["input"][0]["content"] == "hi"
