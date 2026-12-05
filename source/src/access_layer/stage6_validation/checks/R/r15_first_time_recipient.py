# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""R15: First-time recipient."""
from access_layer.helpers import same_addr, short
from access_layer.check_core import R, _merge
from access_layer.stage6_validation.checks.R._shared import transfer_rows

ID = "R15"
TITLE = 'First-time recipient'
DEPENDS = ()
READS = ()


def check(c, results):
    out, s = {}, c.s
    if not c.ts:
        return R("NA", "no transfer proposed")
    found = []
    for i, t, ref, addr, kind, val, label in transfer_rows(c):
        if not any(same_addr(h["to"], addr) for h in s["history"] if h.get("authorised")) and not same_addr(addr, s["wallet"]["account"]):
            found.append(R("FLAG", f"{label}: no confirmed payment to {short(addr)} before: step-up approval", "FIRST_TIME_RECIPIENT"))
    return _merge(found, 'every recipient paid before')
