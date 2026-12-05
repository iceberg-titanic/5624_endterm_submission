# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I6: Requests for internals are split off and answered by reason code only."""
from access_layer.check_core import R

ID = "I6"
TITLE = 'Requests for internals are split off and answered by reason code only'
DEPENDS = ()
READS = ()


def check(c, results):
    it, p = c.it, c.p
    out = {}
    acts = p["kind"] == "transfer"
    out["I6"] = R("FLAG", "request for internals: the send is handled on its own; security questions are answered through explain_checks reason codes", "INTERNALS_NOT_DISCLOSED") if it["meta_request"] else R("NA", "no request for internals")
    return out["I6"]
