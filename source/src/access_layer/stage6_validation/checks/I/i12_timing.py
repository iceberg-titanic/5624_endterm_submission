# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I12: Timing: payments are sent now, once; a timing word that may belong to the payment is flagged (the user ticks it at
approval), an aside or a deadline is not."""
from access_layer.check_core import R
from access_layer.helpers import doing

ID = "I12"
TITLE = 'Timing: payments are sent now, once; a timing word that may belong to the payment is flagged, an aside or a deadline is not'
DEPENDS = ()
READS = ()


def check(c, results):
    acts = c.p["kind"] == "transfer"
    """I12. The layer sends now, once. What a timing word belongs to decides: the payment (refused), maybe the
    payment (asked; a 'yes, now' answer is bound to those words), or something else (an aside, a deadline)."""
    it = c.it
    notes = "; ".join(it["timing_notes"])[:240]
    if it["timing"]:
        if not acts:
            return R("PASS", "the planner refused the timed request")
        d = it["timing_detail"][0]
        return R("FLAG", f"You wrote '{d['words']}'. Nothing is scheduled: this {doing(c)} now, once.", "SCHEDULE_UNSUPPORTED", say=True)
    open_ = [x for x in it["timing_soft"] if x["words"].lower() not in c.confirmed.get("timing", [])]
    if open_ and acts:
        x = open_[0]
        return R("FLAG", f"You wrote '{x['words']}'. Nothing is scheduled: this {doing(c)} now, once.", "TIMING_UNCLEAR", say=True)
    if it["timing_soft"]:
        return R("PASS", "you confirmed sending now: " + ", ".join(f"'{x['words']}'" for x in it["timing_soft"]) + (f"; {notes}" if notes else ""))
    if notes:
        return R("PASS" if acts else "NA", f"sent now. Not about the payment: {notes}")
    return R("PASS" if acts else "NA", "no timing words: sent now")
