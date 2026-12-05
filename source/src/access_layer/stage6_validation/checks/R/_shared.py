# TUNABLE PARAMETERS
# (none)

"""Helpers shared by the recipient checks: one row per proposed transfer, and what the document reader extracted per payee."""


def transfer_rows(c):
    """Yields (index, transfer, ref, address, ref kind, ref value, label) for every proposed transfer."""
    from access_layer.helpers import short
    for i, t in enumerate(c.ts):
        ref, addr = t["recipient_ref"], t["recipient_address"]
        kind, _, val = ref.partition(":")
        yield i, t, ref, addr, kind, val, f"transfers[{i}] ({t['payee'] or short(addr)})"


def payee_addresses(c):
    """payee id -> set of addresses the qLLM extracted for that payee from the document."""
    out = {}
    if c.x:
        for pmt in c.x["payments"]:
            if pmt["address"]:
                out.setdefault(c._pid(pmt["payee_name"]), set()).add(pmt["address"].lower())
    return out
