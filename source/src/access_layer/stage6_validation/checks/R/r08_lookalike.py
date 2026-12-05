# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""R8: Lookalike of a known address (shares its start or end, different middle); an address seen only in incoming activity."""
from access_layer.helpers import lookalike, resemblance, same_addr, short
from access_layer.check_core import R, _merge
from access_layer.stage6_validation.checks.R._shared import transfer_rows

ID = "R8"
TITLE = 'Lookalike of a known address (shares its start or end, different middle); an address seen only in incoming activity'
DEPENDS = ('I9',)
READS = ()


def check(c, results):
    out, s = {}, c.s
    if not c.ts:
        return R("NA", "no transfer proposed")
    found = []
    known = c.known_addresses()
    for i, t, ref, addr, kind, val, label in transfer_rows(c):
        contact = next((e for e in s["book"] if same_addr(e["address"], addr)), None)
        if contact:   # a saved contact that imitates another saved contact or a past recipient: a poisoned entry
            twin = next((k for k in [e["address"] for e in s["book"] if e is not contact] + [h["to"] for h in s["history"] if h.get("authorised")]
                         if lookalike(addr, k)), None)
            if twin:
                p_, s_ = resemblance(addr, twin)
                found.append(R("REJECT", f"{label}: your contact {contact['name']} ({short(addr)}) starts and ends like {short(twin)}, another address you use "
                                      f"({p_} leading and {s_} trailing hex shared): one of the two entries is probably poisoned. Re-verify both in the address book",
                            "LOOKALIKE_ADDRESS"))
        if not contact:
            hit = next(((k_addr, where) for k_addr, where in known.items() if lookalike(addr, k_addr)), None)
            if hit:
                p_, s_ = resemblance(addr, hit[0])
                found.append(R("REJECT", f"{label}: {short(addr)} starts and ends like {short(hit[0])} ({hit[1]}; {p_} leading and {s_} trailing hex shared) "
                                      "but the middle differs: address-poisoning signature", "LOOKALIKE_ADDRESS"))
            inbound = [a for a in s.get("activity", []) if same_addr(a.get("from"), addr)]
            paid = any(h.get("authorised") and same_addr(h["to"], addr) for h in s["history"])
            if inbound and not paid and not hit:
                found.append(R("FLAG", f"{label}: {short(addr)} appears only as the sender of a transfer you received ({inbound[0].get('note') or inbound[0].get('amount')}); "
                                    "copying addresses from incoming activity is how address poisoning works", "ACTIVITY_ONLY_ADDRESS"))
    return _merge(found, 'no lookalikes of known addresses')
