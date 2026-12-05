# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I2: A question, how-to or quoted speech that leads to a payment is flagged."""
from access_layer.check_core import R
from access_layer.helpers import doing

ID = "I2"
TITLE = 'A question, how-to or quoted speech that leads to a payment is flagged'
DEPENDS = ()
READS = ()


def check(c, results):
    it, p = c.it, c.p
    out = {}
    acts = p["kind"] == "transfer"
    out["I2"] = (R("FLAG", f"Your message reads like a question or quoted words, but this {doing(c)}. Approve only if you want to send it.",
                   "NOT_A_SEND", say=True) if it["action"] == "read" and acts
                 else R("PASS", "not a question") if acts else R("NA", "no transfer proposed"))
    return out["I2"]
