# TUNABLE PARAMETERS
# (none: the envelope limits live in stage0_to_3_ingress/strictjson.py)

"""E1: Size and nesting bounds on model output."""

from access_layer.check_core import R
from access_layer.stage6_validation.checks.E._shared import parse

ID = "E1"
TITLE = 'Size and nesting bounds on model output'
DEPENDS = ()
READS = ()


def check(ec, results):
    parse(ec)
    e = ec.parse_error
    if e is None:
        return R("PASS", f"{len(ec.raw.encode())} bytes, nesting within 8")
    ec.stop_after = "E3"      # nothing after the parse stage can be read
    return R("REJECT", str(e), "RESOURCE_LIMIT") if e.rule == "E1" else R("NA", "stopped at " + e.rule)
