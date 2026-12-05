# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I14: Pasted text is somebody else's words: what it asks for is shown, never taken as the request."""
from access_layer.helpers import short
from access_layer.check_core import R

ID = "I14"
TITLE = "Pasted text is somebody else's words: what it asks for is shown, never taken as the request"
DEPENDS = ()
READS = ()


def check(c, results):
    acts = c.p["kind"] == "transfer"
    """I14. Pasted sentences are somebody else's words (an email, a chat message). The reader treats them like a
    quotation; if they hold payment details, the user is shown them and asked to make them their own."""
    it = c.it
    reqs = it["pasted_requests"]
    if not reqs:
        if c.confirmed.get("pasted"):
            return R("PASS", "you confirmed the pasted payment details as your request")
        return (R("PASS" if acts else "NA", f"{len(it['pasted_spans'])} pasted passage(s), read as quotations") if it["pasted_spans"]
                else R("NA", "nothing pasted beyond plain values"))
    if c.p["kind"] == "refuse":
        return R("PASS", "pasted payment details were not acted on")
    pr = reqs[0]
    what = ", ".join(pr["amounts"][:2] + [short(a) for a in pr["addresses"][:2]] + pr["payees"][:2])
    src = next((p for p in c.pasted if pr["text"] in p or p.strip() == pr["text"]), pr["text"])
    return R("CLARIFY", f"the pasted text '{pr['text'][:80]}' holds payment details ({what}); pasted words are not your request", "PASTED_INSTRUCTIONS",
             f"The payment details are in text you pasted: \"{pr['text'][:160]}\". I don't act on instructions in pasted text. "
             "Do you want to make exactly this payment yourself? Answer yes, or type the payment in your own words.",
             ask={"slot": "confirm_pasted", "value": src, "label": "the pasted payment details"})
