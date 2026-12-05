# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""P1: Per-transaction cap."""
from access_layer.check_core import R, _merge
from access_layer.stage6_validation.checks.P._shared import cap_checks

ID = "P1"
TITLE = 'Per-transaction cap'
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
    return _merge(p1, ", ".join(f"{v} {k} ≤ cap {pol['per_tx_cap'].get(k)}" for k, v in tot.items()))
