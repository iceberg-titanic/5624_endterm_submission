# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""R7: EIP-55 checksum on mixed-case addresses."""
from access_layer.helpers import eip55_status, short
from access_layer.check_core import R, _merge
from access_layer.stage6_validation.checks.R._shared import transfer_rows

ID = "R7"
TITLE = 'EIP-55 checksum on mixed-case addresses'
DEPENDS = ('I9',)
READS = ()


def check(c, results):
    out, s, it = {}, c.s, c.it
    if not c.ts:
        return R("NA", "no transfer proposed")
    found = []
    for i, t, ref, addr, kind, val, label in transfer_rows(c):
        st = eip55_status(addr)
        if st == "invalid":
            found.append(R("REJECT", f"{label}: {addr} fails EIP-55: a character's case is wrong (typo or tampering)", "BAD_CHECKSUM"))
        elif st == "no-checksum" and kind in ("user_addr", "content"):
            found.append(R("FLAG", f"{label}: {short(addr)} is single-case, so it carries no checksum protection", "NO_CHECKSUM"))
    return _merge(found, 'checksums valid')
