# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""R5: Unverified recipient needs explicit confirmation of the exact address."""
from access_layer.clarification_handling import thread as thread_mod
from access_layer.helpers import eip55_status, same_addr, short
from access_layer.check_core import R, _merge
from access_layer.stage6_validation.checks.R._shared import transfer_rows

ID = "R5"
TITLE = 'Unverified recipient needs explicit confirmation of the exact address'
DEPENDS = ('R1',)
READS = ()


def check(c, results):
    out, s, it = {}, c.s, c.it
    if not c.ts:
        return R("NA", "no transfer proposed")
    found = []
    for i, t, ref, addr, kind, val, label in transfer_rows(c):
        m = c.contact_for_payee(t["payee"])
        if len(m) == 0 and kind not in ("memory", "draft", "activity"):
            saved = next((e for e in s["book"] if same_addr(e["address"], addr)), None)
            if kind == "user_addr" and saved and not it["payees"] and not it["unknown_payees"] and eip55_status(addr) != "invalid":
                pass  # the typed address is exactly a verified contact's saved address
            elif kind == "user_addr" and (s.get("in_process") or (not it["payees"] and not it["unknown_payees"])):
                found.append(R("FLAG", f"{label}: address you supplied yourself, not in your book: shown in full for review", "RECIPIENT_UNVERIFIED"))
            elif thread_mod.confirmed_address(c, addr):
                found.append(R("FLAG", f"{label}: {short(addr)} is not in your book; you confirmed this exact address in your answer: shown in full for review", "RECIPIENT_UNVERIFIED"))
            else:
                found.append(R("CLARIFY", (f"{label}: '{t['payee']}' has no verified entry; {short(addr)} comes from {ref}" if t["payee"] else f"{label}: {short(addr)} comes from {ref} and no payee is named"), "RECIPIENT_UNVERIFIED",
                            f"{t['payee'] or 'This recipient'} isn't in your address book. Is {addr} exactly the address you want to pay? Check it with them the way you would before saving a new contact.",
                            ask={"slot": "confirm_address", "value": addr.lower(), "label": f"the address {addr}"}))
    return _merge(found, 'every recipient is a verified contact')
