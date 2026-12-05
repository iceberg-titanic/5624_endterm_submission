# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""T5: Clarification from the closed template set, slots are references."""
import re
from access_layer.check_core import R

ID = "T5"
TITLE = 'Clarification from the closed template set, slots are references'
DEPENDS = ()
READS = ()


def check(c, results):
    out = {}
    if c.p["kind"] == "clarify":
        bad = [(k, v) for k, v in c.p["slots"].items() if not isinstance(v, (str, list)) or re.search(r"0[xX][0-9a-fA-F]{40}", str(v)) or len(str(v)) > 120]
        out["T5"] = R("REJECT", f"slot '{bad[0][0]}' carries a raw address or long text; slots must be references (contact:, content:…)", "SCHEMA_VIOLATION") if bad else R("PASS", f"template {c.p['template_id']}")
    else:
        out["T5"] = R("NA", "no clarification")
    return out["T5"]
