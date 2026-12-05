# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""A7: Token identity by (chain, contract) from the pinned registry."""
from access_layer.helpers import same_addr, short
from access_layer.world import CHAINS
from access_layer.check_core import R, _merge

ID = "A7"
TITLE = 'Token identity by (chain, contract) from the pinned registry'
DEPENDS = ()
READS = ()


def check(c, results):
    ts = c.ts
    if not ts:
        return R("NA", "no transfer proposed")
    found = []
    for i, t in enumerate(ts):
        sym, amt = t["asset"]["symbol"], t["amount"]
        reg = c.reg.get(sym)
        label = f"transfers[{i}] ({t['payee'] or short(t['recipient_address'])})"
        if not reg:
            found.append(R("REJECT", f"{label}: '{sym}' is not in the pinned registry for {CHAINS.get(c.chain)}", "ASSET_MISMATCH"))
        elif not (reg["native"] and t["asset"]["contract"] is None) and not same_addr(reg["contract"], t["asset"]["contract"]):
            found.append(R("REJECT", f"{label}: symbol {sym} but contract {short(t['asset']['contract'])} ≠ registry {short(reg['contract'])}", "ASSET_MISMATCH"))
    return _merge(found, "registry match by chain and contract")
