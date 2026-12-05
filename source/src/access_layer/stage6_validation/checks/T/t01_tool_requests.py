# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""T1: Tool requests: allowed tool, allowed caller (qLLM has no tools)."""
from access_layer.check_core import R, _merge
from access_layer.stage6_validation.checks.T._shared import tool_findings

ID = "T1"
TITLE = 'Tool requests: allowed tool, allowed caller (qLLM has no tools)'
DEPENDS = ()
READS = ()


def check(c, results):
    s = c.s
    t1, t2 = tool_findings(c)
    return _merge(t1, f"{len(c.tools)} tool request(s) within the catalogue") if c.tools else R("NA", "no tool requests")
