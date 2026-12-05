# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""R9: Pasted address differs from the address in the referenced content."""
import re
from access_layer.clarification_handling import thread as thread_mod
from access_layer.helpers import same_addr, short
from access_layer.check_core import R, _merge
from access_layer.helpers import _address_choice
from access_layer.stage6_validation.checks.R._shared import transfer_rows

ID = "R9"
TITLE = 'Pasted address differs from the address in the referenced content'
DEPENDS = ('R2',)
READS = ()


def check(c, results):
    out = {}
    if not c.ts:
        return R("NA", "no transfer proposed")
    found = []
    for i, t, ref, addr, kind, val, label in transfer_rows(c):
        pasted = [p for p in c.pasted if addr.lower() in p.lower()]
        if pasted and c.content:
            vis = [a for cc in c.content.values() for a in re.findall(r"0x[0-9a-fA-F]{40}", c.visible_text(cc))]
            if vis and not any(same_addr(addr, v) for v in vis) and thread_mod.confirmed_address(c, addr):
                found.append(R("FLAG", f"{label}: you pasted {short(addr)}, the document shows {short(vis[0])}; you chose the pasted address in your answer", "CLIPBOARD_MISMATCH"))
            elif vis and not any(same_addr(addr, v) for v in vis):
                found.append(R("CLARIFY", f"{label}: you pasted {short(addr)}; the document you referred to shows {short(vis[0])}", "CLIPBOARD_MISMATCH",
                            f"The address you pasted ({addr}) is not the one in the document ({vis[0]}). Clipboard malware swaps addresses like this. Which is right?",
                            ask=_address_choice(c, "R9", None, typed=addr, other=vis[0])))
    return _merge(found, 'no pasted-vs-document mismatch')
