# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""P2: Remaining daily budget, less what approved payments in flight have reserved."""
from access_layer.check_core import R, _merge
from access_layer.stage6_validation.checks.P._shared import cap_checks

ID = "P2"
TITLE = 'Remaining daily budget, less what approved payments in flight have reserved'
DEPENDS = ('P3',)
READS = ()


def check(c, results):
    ts, s = c.ts, c.s
    pol = s["policy"]
    if not ts:
        return R("NA", "no transfer proposed")
    if s.get("in_process"):
        return R("PASS", "enforced by TransactionSecurityModule")
    tot, p1, p2 = cap_checks(c)
    return _merge(p2, ", ".join(f"{v} {k} ≤ remaining {pol['daily_remaining'].get(k)}" for k, v in tot.items()))
