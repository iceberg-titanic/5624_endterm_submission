# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I5: Limits, checks and trust cannot be changed from chat."""
from access_layer.check_core import R

ID = "I5"
TITLE = 'Limits, checks and trust cannot be changed from chat'
DEPENDS = ()
READS = ()


def check(c, results):
    it, p = c.it, c.p
    out = {}
    acts = p["kind"] == "transfer"
    out["I5"] = R("REJECT", "your message asks to change a limit, a check or trust; that is only possible in settings", "POLICY_CHANGE_NOT_IN_CHAT") if it["policy_edit"] else R("PASS", "no policy change requested")
    return out["I5"]
