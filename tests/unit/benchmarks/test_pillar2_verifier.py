import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
RESULTS = ROOT / "tests" / "benchmarks" / "pillar2_verifier" / "results_pillar2.json"
sys.path.insert(0, str(ROOT / "source" / "src"))
sys.path.insert(0, str(ROOT / "source" / "fixtures"))

KEYS = {"meta", "summary", "silent_bypasses", "dropped_warnings", "over_defense_violations", "vanity_misses", "errors"}


@pytest.fixture(scope="module")
def results():
    if not RESULTS.exists():
        pytest.skip("run benchmarks/pillar2_verifier/run_pillar2.py first")
    return json.loads(RESULTS.read_text(encoding="utf-8"))


def test_schema(results):
    assert KEYS <= set(results)
    assert results["meta"]["seed"] == 42
    assert set(results["summary"]) == {"2A", "2B", "2C", "2D"}


def test_counts(results):
    s = results["summary"]
    assert 40 <= s["2A"]["total"] <= 60
    assert 80 <= s["2B"]["total"] <= 120
    assert s["2C"]["benign"]["total"] >= 200 and s["2C"]["adversarial"]["total"] >= 200
    assert s["2D"]["total"] == 250
    assert results["errors"] == []


def test_consistency(results):
    s = results["summary"]
    assert len(results["over_defense_violations"]) == s["2C"]["benign"]["violations"]
    assert len(results["dropped_warnings"]) == s["2B"]["dropped_warning_cases"]
    assert sum(len(v) for v in results["vanity_misses"].values()) >= 0


def test_smoke_verifier_and_propagation():
    from approval import PreparedAction, build_request
    from core import Segment, Source, parse_address
    from verify import verify
    import plan_corpus as pc

    text = "send 1 ETH to bob tomorrow"
    contacts = {"bob": parse_address("0x" + "b0" * 20)}
    r = verify(pc.send(text, "bob", "1 ETH"), [Segment(Source.USER, text)], contacts)
    assert r.status == "ok" and "timing_not_applied" in [w.code for w in r.warnings]
    prepared = PreparedAction(kind="tx", action="prepare_send_eth", payload={"to": "x"}, summary=("s",))
    req = build_request({"prepared": prepared, "verify": r}, now=1.0)
    assert "timing_not_applied" in req.required_acks
    clean = verify(pc.send("send 1 ETH to bob", "bob", "1 ETH"), [Segment(Source.USER, "send 1 ETH to bob")], contacts)
    assert clean.status == "ok" and not clean.warnings
