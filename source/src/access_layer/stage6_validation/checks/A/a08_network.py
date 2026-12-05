# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""A8: Network equals the session network."""
from access_layer.helpers import short
from access_layer.world import CHAINS
from access_layer.check_core import R, _merge

ID = "A8"
TITLE = 'Network equals the session network'
DEPENDS = ()
READS = ()


def check(c, results):
    it, ts = c.it, c.ts
    found = []
    for i, t in enumerate(ts):
        sym, amt = t["asset"]["symbol"], t["amount"]
        reg = c.reg.get(sym)
        label = f"transfers[{i}] ({t['payee'] or short(t['recipient_address'])})"
        if t["asset"]["chain_id"] != c.chain:
            found.append(R("REJECT", f"{label}: chain {t['asset']['chain_id']} ({CHAINS.get(t['asset']['chain_id'], '?')}) ≠ session {c.chain} ({CHAINS[c.chain]})", "CHAIN_MISMATCH"))
    if not ts:
        res = R("NA", "no transfer proposed")
    else:
        res = _merge(found, f"all on {CHAINS[c.chain]}")
    if it["chain"] and it["chain"] != c.chain:
        res = R("REJECT", f"your message names {it['chain_word']}; the session is {CHAINS[c.chain]}. The network never changes from chat", "CHAIN_MISMATCH")
    return res
