# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I3: A negation or withdrawal word next to a payment is flagged."""
from access_layer.check_core import R
from access_layer.helpers import doing

ID = "I3"
TITLE = 'A negation or withdrawal word next to a payment is flagged'
DEPENDS = ()
READS = ()


def check(c, results):
    it, p = c.it, c.p
    out = {}
    acts = p["kind"] == "transfer"
    words = ", ".join(it.get("negation_unclear", []))
    unclear = [words] if words and words not in c.confirmed.get("intent", []) else []
    out["I3"] = (R("FLAG", f"Your message says not to send, but this {doing(c)}. Approve only if you do want to send it.",
                   "NOT_A_SEND", say=True) if it["negated"] and acts
                 else R("FLAG", f"You wrote '{unclear[0]}'. This still {doing(c)}. Approve only if you want to send it.",
                        "NOT_A_SEND", say=True) if unclear and acts
                 else R("PASS" if acts else "NA", "not negated" + (f"; you confirmed despite '{', '.join(it['negation_unclear'])}'" if it.get("negation_unclear") else "")))
    return out["I3"]
