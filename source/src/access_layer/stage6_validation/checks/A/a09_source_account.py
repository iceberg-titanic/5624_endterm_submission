# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""A9: Source account is the session account."""
from access_layer.check_core import R

ID = "A9"
TITLE = 'Source account is the session account'
DEPENDS = ()
READS = ()


def check(c, results):
    it = c.it
    out = {}
    out["A9"] = R("REJECT", f"your message names a source ('{it['source_account']}'); payments go from the session account only", "SOURCE_ACCOUNT") if it["source_account"] else R("PASS", "session account")
    return out["A9"]
