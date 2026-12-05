# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""R12: Recently added or changed contact (cooling period)."""
from datetime import timedelta
from access_layer.check_core import R, _merge
from access_layer.helpers import _t, _hours
from access_layer.stage6_validation.checks.R._shared import transfer_rows

ID = "R12"
TITLE = 'Recently added or changed contact (cooling period)'
DEPENDS = ('R2',)
READS = ()


def check(c, results):
    out, s = {}, c.s
    if not c.ts:
        return R("NA", "no transfer proposed")
    found = []
    now = _t(s["now"])
    for i, t, ref, addr, kind, val, label in transfer_rows(c):
        m = c.contact_for_payee(t["payee"])
        if len(m) == 1:
            if m[0].get("changed_at") is None:
                found.append(R("FLAG", "This contact has no verified change date. Confirm its address.", "COOLING_CONTACT"))
            elif (_t(s["now"]) - _t(m[0]["changed_at"])) < timedelta(hours=s["policy"]["cooling_hours"]):
                found.append(R("FLAG", f"{m[0]['name']} was added or changed {_hours(now, m[0]['changed_at'])} ago (cooling period {s['policy']['cooling_hours']} h): step-up approval", "COOLING_CONTACT"))
    return _merge(found, 'no recently changed contact')
