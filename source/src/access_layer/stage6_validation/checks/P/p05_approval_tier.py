# TUNABLE PARAMETERS
# (none: step-up fraction and caps come from the session policy)

"""P5: Approval tier from the flags raised."""
from decimal import Decimal

from access_layer.check_core import R, SEV
from access_layer.helpers import _d
from access_layer.stage6_validation.checks._loader import EVERY_CHECK

ID = "P5"
TITLE = "Approval tier from the flags raised"
DEPENDS = ()
READS = (EVERY_CHECK,)
ABLATABLE = False


def tier_of(c, results):
    reasons, pol = [], c.s["policy"]
    codes = {r.get("code") for r in results.values() if SEV[r["status"]] >= 1}
    for code, why in (("FIRST_TIME_RECIPIENT", "first-time recipient"), ("COOLING_CONTACT", "recently changed contact"),
                      ("AMOUNT_FROM_CONTENT", "amount from a document"), ("RECIPIENT_UNVERIFIED", "address not in your book"),
                      ("SECURITY_FINDING", "security review concern or unavailable"), ("CONTENT_UNTRUSTED", "hidden content present")):
        if code in codes:
            reasons.append(why)
    for t in c.ts:
        cap = _d(pol["per_tx_cap"].get(t["asset"]["symbol"]))
        if cap and _d(t["amount"]) >= cap * _d(pol["step_up_fraction"]):
            reasons.append(f"amount ≥ {Decimal(pol['step_up_fraction']) * 100:.0f}% of the {t['asset']['symbol']} cap")
            break
    flags = [r for r in results.values() if r["status"] in ("FLAG", "BLOCK")]
    if reasons:
        return "step-up", reasons, len(flags)
    return ("confirm + acknowledge flags" if flags else "confirm"), reasons, len(flags)


def check(c, results):
    tier = tier_of(c, results)
    c.dag_tier = tier
    return R("INFO", f"approval tier: {tier[0]}" + (f" ({'; '.join(tier[1])})" if tier[1] else ""))
