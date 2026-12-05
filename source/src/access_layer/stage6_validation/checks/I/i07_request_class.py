# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I7: A request that is not a plain instruction is flagged, and the flag names why: somebody else's instruction
("the invoice demands I pay"), a hedge ("maybe", "I may"), an unrecognised request class, or words in the payment
clause the reader cannot place ("provisionally"). Always a tick-box on the approval card, never a question: the
payment shown is what runs (before f4f0c9f0 unplaced words were a yes/no question the app could not answer)."""
from access_layer.check_core import R
from access_layer.helpers import doing
from access_layer.stage4_intent.intent import UNPLACED_SHOWN

ID = "I7"
TITLE = 'A reported, hedged or unrecognised request, or words the reader cannot place, are flagged: the payment shown is what runs'
DEPENDS = ()
READS = ()


def check(c, results):
    it, p = c.it, c.p
    acts = p["kind"] == "transfer"
    if not acts:
        return R("NA", f"class '{it['action']}'")
    said, code = [], None
    if it.get("reported"):
        said.append(f"Your message repeats someone else's instruction ('{it['reported'][0]}'). I read it as your own request: this {doing(c)}. "
                    "Approve only if you want to make this payment yourself.")
        code = "NOT_A_SEND"
    if it.get("hedges"):
        said.append(f"You wrote '{it['hedges'][0]}', which is not a firm instruction. This {doing(c)} now. Approve only if you have decided to send it.")
        code = code or "NOT_A_SEND"
    if it["action"] == "unknown" and not said:
        said.append(f"I read your message as a payment: this {doing(c)}.")
        code = "MISSING_DETAIL"
    phrase = " ".join(it.get("unplaced", [])[:UNPLACED_SHOWN])
    if phrase:
        said.append(f"You wrote '{phrase}'. I couldn't tell what that changes, so it changes nothing: this {doing(c)} now, exactly as shown.")
        code = code or "REQUEST_UNCLEAR"
    return R("FLAG", " ".join(said), code, say=True) if said else R("PASS", f"class '{it['action']}'")
