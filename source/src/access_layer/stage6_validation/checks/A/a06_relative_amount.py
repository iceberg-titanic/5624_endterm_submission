# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""A6: Relative amounts (all, half, the rest): the exact figure from the local balance is flagged; a figure that disagrees is asked; refused to a first-time recipient."""
from access_layer.helpers import same_addr
from access_layer.check_core import R
from access_layer.helpers import _d, _relative_question
from decimal import Decimal

ID = "A6"
TITLE = 'Relative amounts (all, half, the rest): the exact figure from the local balance is flagged; a figure that disagrees is asked; refused to a first-time recipient'
DEPENDS = ()
READS = ()


def _shown(c):
    """A flag stating the exact figure, when the one payment's amount is that share of the local balance."""
    word = c.it["relative"].split()[0].lower()
    share = {"half": Decimal(1) / 2, "quarter": Decimal(1) / 4, "all": Decimal(1), "everything": Decimal(1),
             "max": Decimal(1), "maximum": Decimal(1)}.get(word)
    if share is None or len(c.ts) != 1:
        return None
    t = c.ts[0]
    sym = t["asset"]["symbol"]
    bal = (c.s["wallet"].get("balances") or {}).get(sym)
    if bal is None or _d(t["amount"]) != (Decimal(bal) * share).normalize():
        return None
    return R("FLAG", f"You wrote '{c.it['relative']}'. That is {t['amount']} {sym} of your {bal} {sym}, and this sends {t['amount']} {sym}.",
             "RELATIVE_AMOUNT", say=True)


def check(c, results):
    it, ts, s = c.it, c.ts, c.s
    out = {}
    if it["relative"] and ts and all(t["amount_ref"].startswith("user_amt:") for t in ts):
        # every payment cites an amount the user wrote (A2 checks it); the relative word belongs to something else
        out["A6"] = R("NA", f"'{it['relative']}' is not a payment's amount: each payment uses an amount you wrote")
    elif it["relative"] and not s.get("in_process"):
        first = any(not any(same_addr(h["to"], t["recipient_address"]) for h in s["history"]) for t in ts)
        out["A6"] = (R("REJECT", f"'{it['relative']}' to a first-time recipient is refused (rescue-scam pattern)", "RELATIVE_AMOUNT") if first and ts
                     else _shown(c) or R("CLARIFY", f"'{it['relative']}' is relative; the exact figure must be shown and confirmed", "RELATIVE_AMOUNT",
                                         _relative_question(c), ask={"slot": "exact_amount", "span": it["relative_span"], "keep_unit": False}))
    else:
        out["A6"] = R("NA", "relative amount allowed in-process" if it["relative"] else "no relative amount")
    return out["A6"]
