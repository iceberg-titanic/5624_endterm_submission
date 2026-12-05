# TUNABLE PARAMETERS
# (none: see B/_shared.py for the build limit)

"""B1: Transaction built only from validated fields."""
from access_layer.stage6_validation.checks._loader import EVERY_CHECK
from access_layer.stage6_validation.checks.B._shared import built

ID = "B1"
TITLE = 'Transaction built only from validated fields'
DEPENDS = ()
READS = (EVERY_CHECK, "P5")
ABLATABLE = False


def check(c, results):
    return built(c, results)["res"]["B1"]
