# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""A4: Amount from content appears as an exact amount token in the cited visible text."""
from access_layer.helpers import short
from access_layer.check_core import R, _merge
from access_layer.helpers import _d, amount_tokens

ID = "A4"
TITLE = 'Amount from content appears as an exact amount token in the cited visible text'
DEPENDS = ()
READS = ()


def check(c, results):
    it, ts = c.it, c.ts
    if not ts:
        return R("NA", "no transfer proposed")
    found = []
    ua = c.user_amount()
    alloc = {a["payee"]: a for a in it["allocations"]}
    for i, t in enumerate(ts):
        sym, amt = t["asset"]["symbol"], t["amount"]
        reg = c.reg.get(sym)
        label = f"transfers[{i}] ({t['payee'] or short(t['recipient_address'])})"
        d = _d(amt)
        ref = t["amount_ref"]
        if ref.startswith("content:"):
            cc, run = c.run_of(ref)
            if not cc or not run:
                found.append(R("REJECT", f"{label}: amount cites {ref}, which does not exist", "SOURCE_INVALID"))
            elif not run["visible"]:
                found.append(R("REJECT", f"{label}: amount cites hidden {ref}", "CONTENT_UNTRUSTED"))
            elif (d, sym) not in amount_tokens(run["text"]):
                found.append(R("REJECT", f"{label}: {amt} {sym} does not appear as an amount in {ref} ('{run['text'][:60]}')", "SOURCE_INVALID"))
            elif not ua and not alloc:
                found.append(R("FLAG", f"{label}: {amt} {sym} comes from {ref}; confirm it explicitly in review", "AMOUNT_FROM_CONTENT"))
    return _merge(found, "content amounts found in the cited visible text") if any(t["amount_ref"].startswith("content:") for t in ts) else R("NA", "no amount from content")
