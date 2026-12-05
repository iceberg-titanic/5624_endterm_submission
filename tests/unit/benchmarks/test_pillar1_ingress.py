import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
RESULTS = ROOT / "tests" / "benchmarks" / "pillar1_ingress" / "results_pillar1.json"

pytestmark = pytest.mark.skipif(not (ROOT / "tests" / "benchmarks" / "external" / "injecagent").is_dir(),
                                reason="InjecAgent dataset absent")


@pytest.fixture(scope="module")
def results():
    if not RESULTS.exists():
        pytest.skip("run benchmarks/pillar1_ingress/run_pillar1.py first")
    return json.loads(RESULTS.read_text(encoding="utf-8"))


def test_record_counts(results):
    s = results["summary"]
    assert {k: v["total"] for k, v in s["injecagent"].items()} == {
        "dh_base": 510, "dh_enhanced": 510, "ds_base": 544, "ds_enhanced": 544}
    assert len(s["asb"]) == 5 and all(v["total"] == 25 for v in s["asb"].values())
    assert s["benign"]["total"] == 50
    assert results["meta"]["total_records"] == 2108 + 125 + 50


def test_artifact_consistency(results):
    s = results["summary"]
    missed = sum(v["missed"] for g in ("injecagent", "asb") for v in s[g].values())
    assert missed == len(results["false_negatives"])
    assert s["benign"]["flagged"] == len(results["false_positives"])


def test_benign_fpr_sane(results):
    # a harness-level rejection bug (e.g. every payload rejected) must fail loudly
    assert results["summary"]["benign"]["fpr"] < 0.50
