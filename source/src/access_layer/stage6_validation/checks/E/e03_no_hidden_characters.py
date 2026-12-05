# TUNABLE PARAMETERS
# (none: the envelope limits live in stage0_to_3_ingress/strictjson.py)

"""E3: No control, bidi, zero-width or tag characters in any string."""

from access_layer.check_core import R
from access_layer.stage6_validation.checks.E._shared import parse

ID = "E3"
TITLE = 'No control, bidi, zero-width or tag characters in any string'
DEPENDS = ()
READS = ()


def check(ec, results):
    parse(ec)
    e = ec.parse_error
    if e is None:
        return R("PASS", "no control, bidi, zero-width or tag characters")
    ec.stop_after = "E3"      # nothing after the parse stage can be read
    return R("REJECT", str(e), "SCHEMA_VIOLATION") if e.rule == "E3" else R("NA", "stopped at " + e.rule)
