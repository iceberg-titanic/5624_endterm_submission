# TUNABLE PARAMETERS
# (none: the envelope limits live in stage0_to_3_ingress/strictjson.py)

"""E7: Turn is authentic: intake MAC verifies and the proposal answers this turn."""

from access_layer.clarification_handling.thread import turn_mac
from access_layer.check_core import R

ID = "E7"
TITLE = 'Turn is authentic: intake MAC verifies and the proposal answers this turn'
DEPENDS = ()
READS = ()


def check(ec, results):
    env, th, llm = ec.env, ec.th, ec.llm
    t = env["turn"]
    if not env.get("in_process") and turn_mac(t) != t.get("mac"):
        return R("REJECT", "turn MAC does not verify: this text did not arrive through the authenticated input path", "FORGED_TURN")
    if th["problems"]:
        return R("REJECT", "clarification thread: " + "; ".join(th["problems"]), "FORGED_TURN")
    if llm["turn"] != t["n"]:
        return R("REJECT", f"proposal answers turn {llm['turn']}, latest user turn is {t['n']}", "FORGED_TURN")
    mode = "in-process" if env.get("in_process") else "MAC verified"
    return R("PASS", f"turn {t['n']} {mode}" + (f"; thread of {len(env['thread']['steps'])} answered question(s), every turn MAC and question seal verified" if env.get("thread") else ""))
