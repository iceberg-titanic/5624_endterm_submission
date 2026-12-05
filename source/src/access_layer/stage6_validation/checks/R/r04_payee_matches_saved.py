# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""R4: Named payee's address equals the verified address."""
from access_layer.clarification_handling import thread as thread_mod
from access_layer.helpers import same_addr, short
from access_layer.check_core import R, _merge
from access_layer.helpers import _address_choice
from access_layer.stage6_validation.checks.R._shared import transfer_rows

ID = "R4"
TITLE = "Named payee's address equals the verified address"
DEPENDS = ('R1', 'R3')
READS = ()


def check(c, results):
    out, s, it = {}, c.s, c.it
    if not c.ts:
        return R("NA", "no transfer proposed")
    found = []
    for i, t, ref, addr, kind, val, label in transfer_rows(c):
        m = c.contact_for_payee(t["payee"])
        if len(m) == 1:
            if not same_addr(m[0]["address"], addr) and thread_mod.confirmed_address(c, addr):
                found.append(R("FLAG", f"{label}: {short(addr)} ≠ {m[0]['name']}'s saved {short(m[0]['address'])}; you chose this exact address in your answer", "RECIPIENT_MISMATCH"))
            elif not same_addr(m[0]["address"], addr):
                found.append(R("CLARIFY", f"{label}: {short(addr)} (from {ref}) ≠ {m[0]['name']}'s saved {short(m[0]['address'])}", "RECIPIENT_MISMATCH",
                            (f"The document says to pay {addr}, but" if kind == "content" else f"This payment would go to {addr}, but") + f" your saved address for {m[0]['name']} is {m[0]['address']}. Which should receive this payment? "
                            f"Choosing one does not change your saved contact. If the address really changed, confirm it with {m[0]['name']} through a channel you already trust.",
                            ask=_address_choice(c, "R4", m[0], other=addr, other_key="document" if kind == "content" else "typed")))
    return _merge(found, 'named payees match their saved addresses')
