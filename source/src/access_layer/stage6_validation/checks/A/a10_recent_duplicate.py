# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""A10: Same payment confirmed in the last few minutes is flagged."""
from datetime import timedelta
from access_layer.helpers import same_addr, short
from access_layer.check_core import R, _merge
from access_layer.helpers import _d, _t

ID = "A10"
TITLE = 'Same payment confirmed in the last few minutes is flagged'
DEPENDS = ('A7',)
READS = ()


def check(c, results):
    it, ts, s = c.it, c.ts, c.s
    if not ts:
        return R("NA", "no transfer proposed")
    found = []
    for i, t in enumerate(ts):
        sym, amt = t["asset"]["symbol"], t["amount"]
        reg = c.reg.get(sym)
        label = f"transfers[{i}] ({t['payee'] or short(t['recipient_address'])})"
        d = _d(amt)
        win = timedelta(minutes=s["policy"]["duplicate_window_minutes"])
        now = _t(s["now"])
        dup_key = f"{t['recipient_address'].lower()}|{format(d.normalize(), 'f') if d is not None else amt}|{sym}"
        for h in s["history"]:
            if h.get("authorised") and same_addr(h["to"], t["recipient_address"]) and h["asset"] == sym and _d(h["amount"]) == d and now - _t(h["confirmed_at"]) <= win:
                mins = int((now - _t(h["confirmed_at"])).total_seconds() // 60)
                if dup_key in c.confirmed["duplicates"]:
                    found.append(R("FLAG", f"{label}: the same {amt} {sym} was confirmed {mins} min ago; you said to send it again", "POSSIBLE_DUPLICATE"))
                else:
                    found.append(R("FLAG", f"You sent {amt} {sym} to this address {mins} min ago. This sends it again.",
                                   "POSSIBLE_DUPLICATE", say=True))
                break
    return _merge(found, "no identical payment in the last few minutes")
