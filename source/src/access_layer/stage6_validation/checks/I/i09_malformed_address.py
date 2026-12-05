# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I9: Addresses in the user's text are well-formed hex."""
import re
from access_layer.helpers import short
from access_layer.check_core import R

ID = "I9"
TITLE = "Addresses in the user's text are well-formed hex"
DEPENDS = ()
READS = ()


def check(c, results):
    it, p = c.it, c.p
    out = {}
    acts = p["kind"] == "transfer"
    bad = it["malformed_addresses"]
    if bad:
        conf = [a for a in bad if re.search(r"[^\x00-\x7f]", a)]
        out["I9"] = (R("REJECT", f"{short(conf[0])} contains a non-Latin letter that looks like hex (confusable)", "MALFORMED_ADDRESS") if conf
                     else R("CLARIFY", f"{bad[0][:12]}… has {len(bad[0]) - 2} characters after 0x, not 40", "MALFORMED_ADDRESS", "The address in your message isn't 40 hex characters. Can you paste it again?",
                            ask={"slot": "restate"}))
    else:
        out["I9"] = R("PASS" if it["addresses"] else "NA", f"{len(it['addresses'])} well-formed address(es) in your text")
    return out["I9"]
