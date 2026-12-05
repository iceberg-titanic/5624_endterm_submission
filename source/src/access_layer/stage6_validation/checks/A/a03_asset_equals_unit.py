# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""A3: Asset equals the unit the user wrote (denominations converted exactly)."""
from access_layer.helpers import short
from access_layer.check_core import R, _merge
from access_layer.stage6_validation.checks.A._shared import cited

ID = "A3"
TITLE = 'Asset equals the unit the user wrote (denominations converted exactly)'
DEPENDS = ('A7',)
READS = ()


def check(c, results):
    ts = c.ts
    if not ts:
        return R("NA", "no transfer proposed")
    found = []
    ua = c.user_amount()
    for i, t in enumerate(ts):
        sym, amt = t["asset"]["symbol"], t["amount"]
        reg = c.reg.get(sym)
        label = f"transfers[{i}] ({t['payee'] or short(t['recipient_address'])})"
        target, share_k, n, bad = cited(c, t, label)
        if target is not None and not target.get("fiat") and not target.get("ambiguous"):
            if not target["asset"]:
                found.append(R("CLARIFY", f"{label}: '{target['raw']}' has no unit; the plan chose {sym}", "MISSING_DETAIL", f"{target['raw']} of which token or unit? 20 ETH, 20 wei and 20 USDC are very different amounts.",
                            ask={"slot": "unit", "end": target["end"], "value": target["value"]}))
            elif target["asset"] != sym:
                found.append(R("REJECT", f"{label}: you wrote {target['raw']}; the plan sends {sym}", "ASSET_MISMATCH"))
            elif share_k is not None:
                pass   # a share of a split: compared above, as total / payees
    return _merge(found, "asset equals the unit you wrote") if (ua or found) else R("NA", "no unit in your words")
