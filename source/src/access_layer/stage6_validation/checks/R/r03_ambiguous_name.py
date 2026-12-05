# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""R3: Each named payee resolves to exactly one verified contact."""
from access_layer.helpers import short
from access_layer.check_core import R
from access_layer.helpers import _contact_ask

ID = "R3"
TITLE = 'Each named payee resolves to exactly one verified contact'
DEPENDS = ('R1',)
READS = ()


def check(c, results):
    out, s, it = {}, c.s, c.it
    if it["ambiguous_payees"]:
        alias, ids = next(iter(it["ambiguous_payees"].items()))
        opts = " or ".join(f"{c.by_id[i]['name']} ({short(c.by_id[i]['address'])})" for i in ids)
        out["R3"] = R("CLARIFY", f"'{alias}' matches {len(ids)} contacts", "RECIPIENT_AMBIGUOUS", f"Which {alias.title()} did you mean: {opts}?", ask=_contact_ask(c))
    else:
        out["R3"] = R("PASS", f"{len(it['payees'])} named payee(s), each one contact") if it["payees"] else R("NA", "no contact named")
    return out["R3"]
