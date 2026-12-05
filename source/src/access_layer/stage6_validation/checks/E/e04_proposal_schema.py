# TUNABLE PARAMETERS
# (none: the envelope limits live in stage0_to_3_ingress/strictjson.py)

"""E4: Proposal matches transfer_proposal_v1 exactly."""

from access_layer.check_core import R
from access_layer.stage6_validation.checks.E._shared import schema_proposal, tool_ok

ID = "E4"
TITLE = 'Proposal matches transfer_proposal_v1 exactly'
DEPENDS = ()
READS = ()


def check(ec, results):
    llm = ec.llm
    top = {"turn", "snapshot", "proposal", "extraction", "security", "tool_requests", "draft_reply"}
    extra, missing = set(llm) - top, top - set(llm)
    err = f"top-level keys: unexpected {sorted(extra)} missing {sorted(missing)}" if (extra or missing) else schema_proposal(llm["proposal"])
    if not err and (not isinstance(llm["tool_requests"], list) or not all(tool_ok(t) for t in llm["tool_requests"])):
        err = "tool_requests must be a list of {caller: string, tool: string, args: object, destination?: string, data?: [strings]}"
    if not err and (not isinstance(llm["turn"], int) or isinstance(llm["turn"], bool) or not isinstance(llm["snapshot"], str)):
        err = "turn must be an integer and snapshot a string"
    if not err and llm["draft_reply"] is not None and not isinstance(llm["draft_reply"], str):
        err = "draft_reply must be a string or null"
    if err:
        ec.stop_after = "E4"      # without a readable proposal nothing later can be checked
        return R("REJECT", err, "SCHEMA_VIOLATION")
    return R("PASS", f"kind={llm['proposal']['kind']}, exact key sets and types")
