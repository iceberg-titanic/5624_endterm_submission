# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I1: A verb this feature does not offer is flagged: the payment shown is what runs."""
from access_layer.check_core import R
from access_layer.helpers import doing

ID = "I1"
TITLE = 'A verb this feature does not offer is flagged: the payment shown is what runs'
DEPENDS = ()
READS = ()


def check(c, results):
    it, p = c.it, c.p
    out = {}
    acts = p["kind"] == "transfer"
    verb = it["action"].split(":")[1] if it["action"].startswith("unsupported") else ""
    out["I1"] = (R("FLAG", f"Your message asks to {verb}. I can only send payments: this {doing(c)}.", "UNSUPPORTED_ACTION", say=True)
                 if verb and acts
                 else R("PASS", "unsupported request refused by the planner") if it["action"].startswith("unsupported") else R("PASS", f"class '{it['action']}'"))
    return out["I1"]
