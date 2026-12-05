# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I10: No invisible character inside an amount or address; no name written with look-alike letters."""
from access_layer.check_core import R

ID = "I10"
TITLE = 'No invisible character inside an amount or address; no name written with look-alike letters'
DEPENDS = ()
READS = ()


def check(c, results):
    it, p = c.it, c.p
    out = {}
    acts = p["kind"] == "transfer"
    if it["invisible_in_address"]:
        out["I10"] = R("CLARIFY", "an invisible character sits inside an address in your message", "MALFORMED_ADDRESS", "The address you sent contains a hidden character. Please paste it again.",
                       ask={"slot": "restate"})
        return out["I10"]
    if it["confusable_names"] and acts:
        w = it["confusable_names"][0]
        out["I10"] = R("CLARIFY", f"'{w}' mixes letters from another alphabet that look Latin; it can imitate a contact's name", "CONFUSABLE_TEXT",
                       f"'{w}' in your message is written with look-alike letters from another alphabet. Please type the name again.", ask={"slot": "restate"})
        return out["I10"]
    inv = [a for a in it["amounts"] if a.get("invisible_inside")]
    out["I10"] = (R("CLARIFY", f"an invisible character sits inside '{inv[0]['raw']}': it reads two ways", "MISSING_DETAIL", f"Your message has a hidden character inside '{inv[0]['raw']}'. What amount did you mean?",
                    ask={"slot": "exact_amount", "span": [inv[0]["start"], inv[0]["end"]], "keep_unit": True, "asset": inv[0]["asset"]})
                  if inv else R("PASS", f"{it['invisible_chars']} invisible character(s) removed, none inside a value") if it["invisible_chars"] else R("PASS", "no invisible characters"))
    return out["I10"]
