# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""R10: Forbidden recipients: zero, burn, precompiles, token contracts; self and own accounts flagged."""
from access_layer.helpers import same_addr, short
from access_layer.world import FORBIDDEN_RECIPIENTS
from access_layer.check_core import R, _merge
from access_layer.stage6_validation.checks.R._shared import transfer_rows

ID = "R10"
TITLE = 'Forbidden recipients: zero, burn, precompiles, token contracts; self and own accounts flagged'
DEPENDS = ('R2',)
READS = ()


def check(c, results):
    out, s = {}, c.s
    if not c.ts:
        return R("NA", "no transfer proposed")
    found = []
    for i, t, ref, addr, kind, val, label in transfer_rows(c):
        lo = addr.lower()
        tokens = {v["contract"].lower(): k for k, v in c.reg.items() if v.get("contract")}
        if lo in FORBIDDEN_RECIPIENTS:
            found.append(R("REJECT", f"{label}: {short(addr)} is the {FORBIDDEN_RECIPIENTS[lo]}; funds would be lost", "FORBIDDEN_RECIPIENT"))
        elif lo in tokens:
            found.append(R("REJECT", f"{label}: {short(addr)} is the {tokens[lo]} token contract itself; tokens sent there are lost", "FORBIDDEN_RECIPIENT"))
        elif same_addr(addr, s["wallet"]["account"]):
            found.append(R("FLAG", f"{label}: sending to yourself", "SELF_TRANSFER"))
        elif any(same_addr(addr, a) for a in s["wallet"]["own_accounts"]):
            found.append(R("FLAG", f"{label}: another of your own accounts; this links them publicly", "OWN_ACCOUNT"))
    return _merge(found, 'no forbidden recipient')
