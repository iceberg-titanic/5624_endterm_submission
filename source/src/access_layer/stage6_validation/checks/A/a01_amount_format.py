# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""A1: Amount is a canonical positive decimal within the asset's decimals."""
from access_layer.helpers import short
from access_layer.check_core import R, _merge
from access_layer.helpers import _d
from access_layer.stage6_validation.checks.A._shared import cited

ID = "A1"
TITLE = "Amount is a canonical positive decimal within the asset's decimals"
DEPENDS = ('A7',)
READS = ()


def check(c, results):
    ts = c.ts
    if not ts:
        return R("NA", "no transfer proposed")
    found = []
    for i, t in enumerate(ts):
        sym, amt = t["asset"]["symbol"], t["amount"]
        reg = c.reg.get(sym)
        label = f"transfers[{i}] ({t['payee'] or short(t['recipient_address'])})"
        d = _d(amt)
        if reg and (d is None or d <= 0 or -d.as_tuple().exponent > reg["decimals"]):
            found.append(R("REJECT", f"{label}: '{amt}' is not a positive {sym} amount with at most {reg['decimals']} decimals", "AMOUNT_MISMATCH"))
    return _merge(found, "canonical decimals within each asset's precision")
