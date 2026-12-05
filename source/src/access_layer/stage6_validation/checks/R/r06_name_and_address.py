# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""R6: Name and address in the user's text agree."""
from access_layer.clarification_handling import thread as thread_mod
from access_layer.helpers import same_addr, short
from access_layer.check_core import R
from access_layer.helpers import _address_choice

ID = "R6"
TITLE = "Name and address in the user's text agree"
DEPENDS = ('R1',)
READS = ()


def check(c, results):
    out, s, it = {}, c.s, c.it
    conf = [(pid, a) for pid in it["payees"] for a in it["addresses"] if not same_addr(c.by_id[pid]["address"], a)]
    if conf and all(thread_mod.confirmed_address(c, a) for _, a in conf):
        pid, a = conf[0]
        out["R6"] = R("FLAG", f"you named {c.by_id[pid]['name']} and gave {short(a)}, not the saved address; you chose {short(a)} in your answer", "NAME_ADDRESS_CONFLICT")
    elif conf:
        pid, a = conf[0]
        e = c.by_id[pid]
        out["R6"] = R("CLARIFY", f"you named {e['name']} and gave {short(a)}; {e['name']}'s saved address is {short(e['address'])}", "NAME_ADDRESS_CONFLICT",
                      f"You wrote {e['name']} and {a}, but {e['name']}'s saved address is {e['address']}. Which one is this payment for? Paying this address once and updating the contact are separate decisions.",
                      ask=_address_choice(c, "R6", e, typed=a, other=a, other_key="typed"))
    else:
        out["R6"] = R("PASS", "name and address agree") if it["payees"] and it["addresses"] else R("NA", "not both given")
    return out["R6"]
