# TUNABLE PARAMETERS
PROFILES = {"iceberg_ci": 100, "iceberg_deep": 500}   # Hypothesis profile name -> max_examples
DEADLINE_MS = 2000          # per-example deadline for pure, non-timing properties (cold imports are pre-warmed)

"""Hypothesis profiles shared by the runner, the pytest gate and tests/benchmarks/conftest.py (kept import-light on purpose:
pytest loads profiles at configure time, before any heavy src/ import)."""

from hypothesis import HealthCheck, settings


def register_profiles() -> None:
    for name, n in PROFILES.items():
        settings.register_profile(name, max_examples=n, derandomize=True, deadline=DEADLINE_MS, database=None,
                                  suppress_health_check=list(HealthCheck), report_multiple_bugs=False, print_blob=False)
