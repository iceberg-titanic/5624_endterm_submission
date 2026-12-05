# TUNABLE PARAMETERS
# (none: the envelope limits live in stage0_to_3_ingress/strictjson.py)

"""E8: Snapshot binding: models saw exactly this turn and this content."""

from access_layer.helpers import snapshot_of
from access_layer.check_core import R

ID = "E8"
TITLE = 'Snapshot binding: models saw exactly this turn and this content'
DEPENDS = ()
READS = ()


def check(ec, results):
    env, th, llm = ec.env, ec.th, ec.llm
    snap = snapshot_of(th["text"], env.get("content", []))
    if env.get("snapshot") != snap or llm["snapshot"] != snap:
        return R("REJECT", f"snapshot {str(llm['snapshot'])[:12]}… ≠ current {snap[:12]}…: the plan was made for other input", "STALE_SNAPSHOT")
    return R("PASS", f"snapshot {snap[:12]}… matches")
