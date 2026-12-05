# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""T2: External destinations need prior authorisation for that data."""
from access_layer.check_core import R, _merge
from access_layer.stage6_validation.checks.T._shared import tool_findings

ID = "T2"
TITLE = 'External destinations need prior authorisation for that data'
DEPENDS = ()
READS = ()


def check(c, results):
    t1, t2 = tool_findings(c)
    return _merge(t2, "no external destinations") if c.tools else R("NA", "no tool requests")
