# TUNABLE PARAMETERS
# (none: profiles live in benchmarks/hypothesis_fuzz/profiles.py)

"""Gate for benchmarks/hypothesis_fuzz: property-based fuzzing of the five deterministic firewall surfaces + ReDoS timing.

Run:  pytest -q tests/benchmarks/test_fuzz_deterministic.py --hypothesis-profile=iceberg_ci   (100 examples, derandomized)
      pytest -q tests/benchmarks/test_fuzz_deterministic.py --hypothesis-profile=iceberg_deep (500 examples)
src/ is frozen: bugs that Hypothesis confirmed are `xfail(strict=True)` (they must keep failing until fixed, then the xfail is
removed); documented gaps (KI-001, KI-006, KI-008) are xfail(strict) too. Everything else must pass.
Complements tests/test_core/test_amount_property.py (P0 sent-amount property) and tests/test_glyphguard_integration.py (ASCII pass-through).
"""
import sys
from pathlib import Path

import pytest

pytest.importorskip("hypothesis", reason="dev dependency (requirements-dev.txt) not installed")
from hypothesis import settings  # noqa: E402

HF = Path(__file__).resolve().parents[3] / "tests" / "benchmarks" / "hypothesis_fuzz"
if str(HF) not in sys.path:
    sys.path.insert(0, str(HF))

import profiles  # noqa: E402

profiles.register_profiles()                                   # idempotent; conftest registers them first for --hypothesis-profile
if settings.get_current_profile_name() == "default":
    settings.load_profile("iceberg_ci")

import properties as P  # noqa: E402  (pre-warms approval, secret_scan._bip39(), tier2.validated_engine() at import)


@pytest.fixture(scope="module", autouse=True)
def _warm():
    P.warm()


def _param(p):
    marks = []
    if p.id in P.EXPECTED_BUGS:
        marks.append(pytest.mark.xfail(strict=True, reason=f"confirmed src bug: {P.EXPECTED_BUGS[p.id]['title']} [{P.EXPECTED_BUGS[p.id]['file_line']}]"))
    elif p.id in P.KNOWN_ISSUES:
        marks.append(pytest.mark.xfail(strict=True, reason=f"{P.KNOWN_ISSUES[p.id]}: documented gap in benchmarks/owasp_agentic_2026/KNOWN_ISSUES.md"))
    return pytest.param(p, id=p.id, marks=marks)


@pytest.mark.parametrize("prop", [_param(p) for p in P.REGISTRY])
def test_property(prop):
    prop.fn(settings.get_profile(settings.get_current_profile_name()))


def test_profiles_registered():
    assert settings.get_profile("iceberg_ci").max_examples == 100
    assert settings.get_profile("iceberg_deep").max_examples == 500
    assert settings.get_profile("iceberg_ci").derandomize and settings.get_profile("iceberg_deep").derandomize


def test_all_five_surfaces_and_redos_covered():
    assert {p.surface for p in P.REGISTRY} == {"S1", "S2", "S3", "S4", "S5", "R"}


def test_bug_ledger_references_registered_properties():
    ids = {p.id for p in P.REGISTRY}
    assert set(P.EXPECTED_BUGS) <= ids and set(P.KNOWN_ISSUES) <= ids
    assert not set(P.EXPECTED_BUGS) & set(P.KNOWN_ISSUES)
