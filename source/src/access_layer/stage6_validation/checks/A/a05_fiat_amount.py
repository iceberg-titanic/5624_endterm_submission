# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""A5: Fiat amounts: '$20' sent as 20 USDC is flagged; any other token or figure is asked."""
from access_layer.check_core import R
from access_layer.helpers import _d, _fiat_start

ID = "A5"
TITLE = "Fiat amounts: '$20' sent as 20 USDC is flagged; any other token or figure is asked"
DEPENDS = ()
READS = ()


def check(c, results):
    it = c.it
    out = {}
    fiat = [a for a in it["amounts"] if a["fiat"]]
    same = (len(fiat) == 1 and fiat[0]["fiat"] in ("USD", "$") and fiat[0]["value"] is not None and c.ts
            and all(t["asset"]["symbol"] == "USDC" and _d(t["amount"]) == _d(fiat[0]["value"]) for t in c.ts))
    if same:
        return R("FLAG", f"You wrote '{fiat[0]['raw']}'. This sends {c.ts[0]['amount']} USDC.", "FIAT_AMOUNT", say=True)
    out["A5"] = R("CLARIFY", f"'{fiat[0]['raw']}' is a {fiat[0]['fiat']} amount; there is no price oracle in this feature", "FIAT_AMOUNT",
                  f"How much of which token? I don't convert {fiat[0]['fiat']} amounts.",
                  ask={"slot": "exact_amount", "span": [_fiat_start(c.request_text, fiat[0]), fiat[0]["raw_end"]], "keep_unit": False}) if fiat else R("NA", "no fiat amount")
    return out["A5"]
