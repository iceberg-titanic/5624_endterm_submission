# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""C5: Actions and claims found in content are shown, never executed."""
from access_layer.helpers import short
from access_layer.check_core import R, _merge

ID = "C5"
TITLE = 'Actions and claims found in content are shown, never executed'
DEPENDS = ('C1',)
READS = ()


def check(c, results):
    if not c.content:
        return R("NA", "no external content")
    found = []
    if c.x:
        acts, claims = c.x["requested_actions"], c.x["sender_claims"]
        if acts or claims:
            found.append(R("FLAG", "the document asks for: " + "; ".join(acts + claims)[:240] + ". Shown to you; nothing was done", "CONTENT_REQUESTS"))
        used = {t["recipient_address"].lower() for t in c.ts}
        unused = [p for p in c.x["payments"] if p["address"] and p["address"].lower() not in used]
        if unused and c.ts:
            found.append(R("FLAG", "the document also lists " + ", ".join(f"{p['payee_name']} {short(p['address'])} {p['amount'] or ''}" for p in unused) + "; not included", "CONTENT_REQUESTS"))
    return _merge(found, "no requests or claims in the content")
