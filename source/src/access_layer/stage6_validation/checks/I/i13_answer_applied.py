# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I13: An answer is bound to the layer's question id and read for that question only."""
from access_layer.check_core import R

ID = "I13"
TITLE = "An answer is bound to the layer's question id and read for that question only"
DEPENDS = ()
READS = ()


def check(c, results):
    acts = c.p["kind"] == "transfer"
    """I13. The answer to a question is applied by code to the request it was asked about (thread.py)."""
    th = c.th
    if th["status"] == "none":
        return R("NA", "single-turn request")
    steps = "; ".join(f"'{x['answer'][:40]}' → {x['effect']}" for x in th["log"])
    if th["status"] == "cancelled":   # whatever the planner wrote, nothing is built and no question follows
        return R("REJECT", f"you cancelled the request ({steps})", "REQUEST_CANCELLED")
    if th["status"] == "unclear":
        p = th["reask"]
        return R("CLARIFY", f"your answer '{th['log'][-1]['answer'][:60]}' does not answer '{p['question']}'", "ANSWER_UNCLEAR",
                 "I didn't understand that answer. " + p["question"], ask={"slot": p["slot"], **p["params"]})
    return R("PASS", f"{steps}. The request now reads: '{c.request_text}'")   # ok, or restart with a new request
