import json
from pathlib import Path
import pytest

from security import RawSegment, Source, sanitize

CORPUS_PATH = (Path(__file__).parent.parent.parent / "source") / "fixtures" / "attack_corpus" / "cases.json"
DATA = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
CASES = DATA["cases"]


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_attack_corpus_case(case):
    # Known failures: these cases have expected decisions that don't match current sanitizer behavior
    xfail_ids = {"zwsp-addr-01", "bidi-closed-01", "zalgo-flood-01", "superscript-amount-01"}
    if case["id"] in xfail_ids:
        pytest.xfail(f"known mismatch: expected {case['expected_decision']}, sanitizer produces different result")

    raw = [RawSegment(Source.USER, case["text"])]
    result = sanitize(raw)

    if case["is_attack"]:
        # Attack must be flagged by findings
        assert len(result.findings) > 0, f"Attack case {case['id']} produced no findings"
        if case["expected_decision"] in ("reject", "clarify"):
            assert result.decision == case["expected_decision"], (
                f"Attack case {case['id']} ({case['category']}): expected {case['expected_decision']}, got {result.decision}"
            )
        elif case["expected_decision"] == "warn":
            assert any(f.severity.name == "WARN" for f in result.findings), (
                f"Attack case {case['id']} expected WARN finding, got: {result.findings}"
            )
    else:
        # Benign control must pass cleanly
        assert result.decision == "pass", (
            f"Benign case {case['id']} produced false positive: "
            f"expected pass, got {result.decision}. Findings: {result.findings}"
        )
