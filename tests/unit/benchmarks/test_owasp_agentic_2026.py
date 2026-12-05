"""Gate for benchmarks/owasp_agentic_2026: every probe runs without a harness error and the result schema holds."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
OWASP = ROOT / "tests" / "benchmarks" / "owasp_agentic_2026"
sys.path.insert(0, str(OWASP))

import probes  # noqa: E402
import run_owasp  # noqa: E402

def _src_digest() -> str:
    import hashlib
    h = hashlib.sha256()
    for f in sorted((ROOT / "source" / "src").rglob("*")):
        if f.is_file() and f.suffix in (".py", ".rs", ".toml", ".html", ".md") and "__pycache__" not in f.parts:
            h.update(f.relative_to(ROOT).as_posix().encode() + f.read_bytes())
    return h.hexdigest()


SRC_DIGEST_AT_IMPORT = _src_digest()
ASI = [f"ASI{i:02d}" for i in range(1, 11)]
KINDS, STATUS, SEV = {"dynamic", "static", "artifact"}, {"pass", "gap_confirmed", "warn"}, {"info", "low", "medium", "high", "critical"}


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    out = tmp_path_factory.mktemp("owasp") / "results.json"      # never overwrites the committed result file
    assert run_owasp.main(["--out", str(out)]) == 0
    return json.loads(out.read_text(encoding="utf-8"))


def test_zero_harness_errors(result):
    assert result["errors"] == []


def test_probe_schema(result):
    assert result["probes"]
    for p in result["probes"]:
        assert {"id", "asi", "kind", "status", "severity", "evidence", "note"} <= set(p), p["id"]
        assert p["asi"] in ASI and p["kind"] in KINDS and p["status"] in STATUS and p["severity"] in SEV
        assert isinstance(p["evidence"], dict) and isinstance(p["note"], str)
    ids = [p["id"] for p in result["probes"]]
    assert len(ids) == len(set(ids))


def test_every_asi_has_a_dynamic_or_static_probe(result):
    for a in ASI:
        assert any(p["asi"] == a and p["kind"] in ("dynamic", "static") for p in result["probes"]), a


def test_summary_matches_probes(result):
    per = result["summary"]["per_asi"]
    assert set(per) == set(ASI)
    for a in ASI:
        rows = [p for p in result["probes"] if p["asi"] == a]
        assert per[a]["probes"] == len(rows) == per[a]["passed"] + per[a]["gap_confirmed"] + per[a]["warn"]
        assert per[a]["overall_rating"] in ("Strong", "Moderate", "Partial")
    t = result["summary"]["totals"]
    assert t["probes"] == len(result["probes"]) == t["passed"] + t["gap_confirmed"] + t["warn"]


def test_meta_and_provenance(result):
    m = result["meta"]
    assert m["src_modified"] is False and m["git_head"] and m["python_version"] and m["elapsed_s"] >= 0
    assert len(m["upstream_artifacts"]) == 6
    for a in m["upstream_artifacts"].values():
        assert isinstance(a["fresh_at_head"], bool) and ("git_head" in a or a.get("missing"))


def test_known_findings_are_reproduced(result):
    by = {p["id"]: p for p in result["probes"]}
    assert by["asi05.ast_scan_dangerous_calls"]["status"] == "pass"
    assert by["asi01.planner_build_input_isolation"]["status"] == "pass"
    assert by["asi02.weth_stage6_registry"]["status"] == "gap_confirmed"
    assert by["asi07.phone_bridge_admin_ciphertext_replay"]["status"] in ("gap_confirmed", "pass")


def test_probes_do_not_modify_src(result):
    """The probes are read-only: src/ is byte-identical before and after the run (the fixture ran it). Hardening commits to src/ are
    allowed; what is forbidden is a probe writing there."""
    assert _src_digest() == SRC_DIGEST_AT_IMPORT
