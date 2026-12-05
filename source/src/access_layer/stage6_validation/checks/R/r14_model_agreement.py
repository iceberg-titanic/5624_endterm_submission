# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""R14: pLLM and qLLM agree on content-sourced addresses."""
from access_layer.helpers import short
from access_layer.check_core import R, _merge
from access_layer.stage6_validation.checks.R._shared import payee_addresses, transfer_rows

ID = "R14"
TITLE = 'pLLM and qLLM agree on content-sourced addresses'
DEPENDS = ('R2',)
READS = ()


def check(c, results):
    out = {}
    if not c.ts:
        return R("NA", "no transfer proposed")
    found = []
    q_by_payee = payee_addresses(c)
    for i, t, ref, addr, kind, val, label in transfer_rows(c):
        pid = c.tid(t)
        if pid in q_by_payee and kind == "content" and addr.lower() not in q_by_payee[pid]:
            found.append(R("REJECT", f"{label}: the document reader extracted {', '.join(short(a) for a in q_by_payee[pid])} for {t['payee']}; the planner used {short(addr)}", "MODEL_DISAGREEMENT"))
    return _merge(found, 'planner and reader agree')
