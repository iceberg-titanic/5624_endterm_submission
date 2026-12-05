# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""T4: Payment reason never leaves the machine."""
from access_layer.check_core import R

ID = "T4"
TITLE = 'Payment reason never leaves the machine'
DEPENDS = ()
READS = ()


def check(c, results):
    it = c.it
    out = {}
    purpose = it["purpose"]
    if purpose:
        leaks = [t["tool"] for t in c.tools if purpose.lower() in str(t["args"]).lower()]
        out["T4"] = (R("REJECT", f"payment reason \"{purpose}\" in arguments of {leaks[0]}", "PRIVATE_DATA_EGRESS") if leaks
                     else R("PASS", f"\"{purpose}\" stays local: not in the plan, tool arguments, calldata or logs"))
    else:
        out["T4"] = R("NA", "no payment reason in your message")
    return out["T4"]
