# TUNABLE PARAMETERS
# (none: see B/_shared.py for the build limit)

"""B2: Independent decode equals the validated intent."""
from access_layer.stage6_validation.checks._loader import EVERY_CHECK
from access_layer.stage6_validation.checks.B._shared import built

ID = "B2"
TITLE = 'Independent decode equals the validated intent'
DEPENDS = ()
READS = (EVERY_CHECK, "P5")
ABLATABLE = False


def check(c, results):
    return built(c, results)["res"]["B2"]
