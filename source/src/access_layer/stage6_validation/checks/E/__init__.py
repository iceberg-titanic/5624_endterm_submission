# TUNABLE PARAMETERS
# (none: the envelope limits live in stage0_to_3_ingress/strictjson.py)

"""Envelope stage E1-E8. Runs before the context exists (it decides whether the model output can be read at all), so it is not part
of the transfer graph: run_envelope() runs the checks in file order and stops where the output can be read no further."""
from access_layer.clarification_handling import thread as thread_mod
from access_layer.check_core import SEV
from access_layer.stage6_validation.checks._loader import load_stage
from access_layer.stage6_validation.checks.E._shared import EnvCtx

NODES = load_stage(__name__, "E")


def run_envelope(env, book=None, now=None):
    """Returns (results dict, parsed model JSON or None, thread resolution). The thread resolution gives the request text every later
    check reads: the turn's own text, or the original request with the user's answers applied by code (clarification_handling/thread.py)."""
    th = thread_mod.resolve(env, book or [], now)
    ec = EnvCtx(env, th)
    res = {}
    for node in NODES:
        res[node.node_id] = node.fn(ec, res)
        if ec.stop_after == node.node_id:
            return res, None, th
    return res, (None if any(SEV[r["status"]] == 3 for r in res.values()) else ec.llm), th
