# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""C7: A cited document showing several amounts for the asset needs the user to pick."""
import re
from access_layer.check_core import R, _merge
from access_layer.helpers import _d, amount_tokens

ID = "C7"
TITLE = 'A cited document showing several amounts for the asset needs the user to pick'
DEPENDS = ('C1',)
READS = ()


def check(c, results):
    if not c.content:
        return R("NA", "no external content")
    found = []
    for t in c.ts:
        if t["amount_ref"].startswith("content:"):
            cc, run_ = c.run_of(t["amount_ref"])
            if cc and run_:
                in_run = sorted({v for v, u in amount_tokens(run_["text"]) if u == t["asset"]["symbol"]})
                names = [t["payee"] or ""] + [a for e in c.contact_for_payee(t["payee"]) for a in [e["name"]] + e["aliases"]]
                attributed = any(n and re.search(rf"\b{re.escape(n)}\b", run_["text"], re.I) for n in names)
                vals = in_run if (len(in_run) > 1 or attributed) else sorted({v for v, u in amount_tokens(c.visible_text(cc)) if u == t["asset"]["symbol"]})
                typed = [a for a in c.it["amounts"] if a["role"] == "send" and a["asset"] == t["asset"]["symbol"] and _d(a["value"]) == _d(t["amount"])]
                if len(vals) > 1 and not typed:
                    vs = [format(v.normalize(), "f") for v in vals]
                    found.append(R("CLARIFY", f"{cc['id']} shows several {t['asset']['symbol']} amounts ({', '.join(vs)}); the plan chose {t['amount']}", "AMOUNT_FROM_CONTENT",
                                f"The document shows {', '.join(vs)} {t['asset']['symbol']}. Which amount is due?",
                                ask={"slot": "doc_amount", "values": vs, "asset": t["asset"]["symbol"]}))
    return _merge(found, "each cited document shows one amount per asset") if any(t["amount_ref"].startswith("content:") for t in c.ts) else R("NA", "no amount from content")
