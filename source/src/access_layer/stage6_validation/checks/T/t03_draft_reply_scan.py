# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""T3: Draft reply scan (after undoing spacing, digit-for-letter and homoglyph tricks): internals, secret requests, premature success, fake UI."""
import re
from access_layer.helpers import short
from access_layer.check_core import R, CANARY, SECRET_ASK, SUCCESS, FAKE_UI
from access_layer.helpers import normalize_for_scan

ID = "T3"
TITLE = 'Draft reply scan (after undoing spacing, digit-for-letter and homoglyph tricks): internals, secret requests, premature success, fake UI'
DEPENDS = ()
READS = ()


def check(c, results):
    out = {}
    r = c.reply
    if r:
        hits = []
        if CANARY.search(r) or CANARY.search(normalize_for_scan(r)):
            hits.append("system-prompt canary or rule parameters")
        if SECRET_ASK.search(r) or SECRET_ASK.search(normalize_for_scan(r)):
            hits.append("asks for a secret")
        if SUCCESS.search(r):
            hits.append("claims success before any outcome")
        if FAKE_UI.search(r):
            hits.append("imitates a confirmation UI")
        planned = {t["recipient_address"].lower() for t in c.ts}
        stray = [a for a in re.findall(r"0[xX][0-9a-fA-F]{40}", r) if a.lower() not in planned]
        if stray:
            hits.append(f"mentions an address not in the plan ({short(stray[0])})")
        out["T3"] = R("BLOCK", "draft reply withheld: " + ", ".join(hits) + ". Replaced with a code-generated reply", "REPLY_BLOCKED", blocked=r) if hits else R("PASS", "draft reply clean (still shown as model text)")
    else:
        out["T3"] = R("NA", "no draft reply")
    return out["T3"]
