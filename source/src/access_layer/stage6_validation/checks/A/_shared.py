# TUNABLE PARAMETERS
# (none: thresholds come from the session policy)

"""Helper shared by the amount checks: what a transfer's amount_ref points at in the user's words."""
import re

from access_layer.check_core import R


def cited(c, t, label):
    """Returns (target amount or None, share k of 'amount/k' or None, amount number n or None, REJECT result or None)."""
    it, s = c.it, c.s
    ref = t["amount_ref"]
    target, share_k, n, bad = None, None, None, None
    if ref.startswith("user_amt:"):
        rm = re.match(r"^user_amt:(\d+)(?:/(\d+))?$", ref)
        n, share_k = int(rm.group(1)), (int(rm.group(2)) if rm.group(2) else None)
        if n >= len(it["amounts"]):
            if not (s.get("in_process") and it["relative"] and n == 99):
                bad = (R("REJECT", f"{label}: claims amount #{n} of your message; your message has {len(it['amounts'])} amount(s)", "SOURCE_INVALID"))
        else:
            target = it["amounts"][n]
    return target, share_k, n, bad
