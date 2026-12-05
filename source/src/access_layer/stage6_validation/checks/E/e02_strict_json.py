# TUNABLE PARAMETERS
# (none: the envelope limits live in stage0_to_3_ingress/strictjson.py)

"""E2: Strict JSON: one object, no duplicate keys, no floats or NaN."""

from access_layer.check_core import R
from access_layer.stage6_validation.checks.E._shared import parse

ID = "E2"
TITLE = 'Strict JSON: one object, no duplicate keys, no floats or NaN'
DEPENDS = ()
READS = ()


def check(ec, results):
    parse(ec)
    e = ec.parse_error
    if e is None:
        return R("PASS", "single object; no duplicate keys, floats or non-finite numbers")
    ec.stop_after = "E3"      # nothing after the parse stage can be read
    return R("REJECT", str(e), "SCHEMA_VIOLATION") if e.rule == "E2" else R("NA", "stopped at " + e.rule)
