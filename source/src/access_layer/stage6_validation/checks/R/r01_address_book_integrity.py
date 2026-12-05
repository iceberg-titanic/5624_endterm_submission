# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""R1: Address book integrity (MAC)."""
from access_layer.helpers import mac
from access_layer.world import SESSION_KEY
from access_layer.check_core import R

ID = "R1"
TITLE = 'Address book integrity (MAC)'
DEPENDS = ()
READS = ()


def check(c, results):
    out, s = {}, c.s
    ok_mac = True if s.get("in_process") else mac(SESSION_KEY, s["book"]) == s["book_mac"]
    out["R1"] = R("PASS", "address book verified") if ok_mac else R("REJECT", "address book changed outside the address-book flow (MAC mismatch); all payments stop until you re-verify", "ADDRESS_BOOK_TAMPERED")
    return out["R1"]
