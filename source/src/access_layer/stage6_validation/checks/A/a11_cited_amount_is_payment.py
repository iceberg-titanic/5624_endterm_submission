# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""A11: Cited amount is the one the user asks to send, not a balance, limit or past amount."""
from access_layer.helpers import short
from access_layer.check_core import R, _merge
from access_layer.helpers import _to_base
from access_layer.stage6_validation.checks.A._shared import cited

ID = "A11"
TITLE = 'Cited amount is the one the user asks to send, not a balance, limit or past amount'
DEPENDS = ()
READS = ()


def check(c, results):
    it, ts = c.it, c.ts
    if not ts:
        return R("NA", "no transfer proposed")
    found = []
    alloc = {a["payee"]: a for a in it["allocations"]}
    for i, t in enumerate(ts):
        sym, amt = t["asset"]["symbol"], t["amount"]
        reg = c.reg.get(sym)
        label = f"transfers[{i}] ({t['payee'] or short(t['recipient_address'])})"
        ref = t["amount_ref"]
        target, share_k, n, bad = cited(c, t, label)
        if ref == "balance:self" and not it["relative"]:
            found.append(R("REJECT", f"{label}: the amount is computed from your balance, but your message names no fraction of it ('half', 'all')", "AMOUNT_MISMATCH"))
        if target is not None and target.get("role") == "condition":
            found.append(R("REJECT", f"{label}: cites '{target['raw']}', which is the threshold of your condition, not the amount to send", "AMOUNT_MISMATCH"))
        if target is not None and target.get("role") == "context":
            found.append(R("REJECT", f"{label}: cites '{target['raw']}', which your message mentions as context (a balance, a limit, a past amount), not as the amount to send", "AMOUNT_MISMATCH"))
        if target is not None and target.get("role") == "superseded":
            found.append(R("REJECT", f"{label}: cites '{target['raw']}', which your later answer replaced with '{target.get('superseded_by')}'", "AMOUNT_MISMATCH"))
    sends = [a for a in it["amounts"] if a["value"] and a["asset"] and a["role"] == "send"]
    exp_ids, _ = c.expected_payees()
    if len(sends) == 1 and not alloc and (len(ts) == 1 or it["each"]):
        for i, t in enumerate(ts):
            reg = c.reg.get(t["asset"]["symbol"])
            if reg and (c.tid(t) in exp_ids or not exp_ids) and sends[0]["asset"] == t["asset"]["symbol"] and \
                    _to_base(sends[0]["value"], sends[0]["unit"], reg) != _to_base(t["amount"], t["asset"]["symbol"].lower(), reg):
                found.append(R("REJECT", f"transfers[{i}]: your message asks to send {sends[0]['raw']}; the plan sends {t['amount']} {t['asset']['symbol']}, whatever it cites", "AMOUNT_MISMATCH"))
    if len(sends) > 1 and not alloc and not it["each"] and len(ts) == 1 and not found:
        found.append(R("CLARIFY", f"your message has {len(sends)} amounts that could be the payment ({', '.join(a['raw'] for a in sends)})", "AMOUNT_MISMATCH", "Which amount should I send?",
                     ask={"slot": "which_amount", "candidates": [{"value": a["value"], "asset": a["asset"], "raw": a["raw"], "raw_end": a["raw_end"]} for a in sends]}))
    return _merge(found, "cited amount is the one your message asks to send") if any(t["amount_ref"].startswith("user_amt") for t in ts) or found else R("NA", "no amount cited from your words")
