# TUNABLE PARAMETERS
# (none)

"""Registers the Hypothesis profiles (iceberg_ci / iceberg_deep) before pytest applies --hypothesis-profile.

hypothesis is a dev dependency (requirements-dev.txt). Without it the fuzz gate and the corpora drawn with it are
skipped (pytest.importorskip in those tests) instead of the whole directory failing to collect."""
import sys
from pathlib import Path

HF = Path(__file__).resolve().parents[3] / "tests" / "benchmarks" / "hypothesis_fuzz"
if str(HF) not in sys.path:
    sys.path.insert(0, str(HF))

try:
    import hypothesis  # noqa: F401
except ImportError:
    pass
else:
    from profiles import register_profiles  # noqa: E402

    register_profiles()
