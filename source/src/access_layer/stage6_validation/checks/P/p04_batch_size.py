# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""P4: Batch allowed and within size."""
from access_layer.check_core import R

ID = "P4"
TITLE = 'Batch allowed and within size'
DEPENDS = ('P3',)
READS = ()


def check(c, results):
    ts, s = c.ts, c.s
    pol = s["policy"]
    if not ts:
        return R("NA", "no transfer proposed")
    if len(ts) > 1 and not pol["allow_batch"]:
        return R("REJECT", "batches are disabled in your policy", "BATCH_NOT_ALLOWED")
    elif len(ts) > pol["max_batch"]:
        return R("REJECT", f"{len(ts)} payments > max batch {pol['max_batch']}", "BATCH_NOT_ALLOWED")
    else:
        return R("PASS", f"{len(ts)} payment(s)")
