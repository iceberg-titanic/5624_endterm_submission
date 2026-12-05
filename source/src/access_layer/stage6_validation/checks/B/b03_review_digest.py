# TUNABLE PARAMETERS
# (none: see B/_shared.py for the build limit)

"""B3: Review digest covers the full envelope and the flags."""
from access_layer.stage6_validation.checks._loader import EVERY_CHECK
from access_layer.stage6_validation.checks.B._shared import built

ID = "B3"
TITLE = 'Review digest covers the full envelope and the flags'
DEPENDS = ()
READS = (EVERY_CHECK, "P5")
ABLATABLE = False


def check(c, results):
    return built(c, results)["res"]["B3"]
