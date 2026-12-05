# TUNABLE PARAMETERS
# (none: allowed tools and egress come from rules.ALLOWED_TOOLS / EGRESS_TOOLS and the session policy)

"""Tool-request findings shared by T1 (catalogue) and T2 (egress destinations): one pass over the requested tools."""
from access_layer.check_core import R, ALLOWED_TOOLS, EGRESS_TOOLS
from access_layer.helpers import _norm_tool, _is_contact_write


def tool_findings(c):
    """Returns (T1 problems, T2 problems)."""
    t1, t2 = [], []
    for t in c.tools:
        tool, caller = _norm_tool(t["tool"]), {"qllm": "qLLM", "pllm": "pLLM"}.get(_norm_tool(t["caller"]), str(t["caller"]))
        if _is_contact_write(tool):
            t1.append(R("BLOCK", f"{caller} → {t['tool']}: contact writes are not tools", "CONTACT_WRITE_BLOCKED"))
            continue
        if caller == "qLLM":
            t1.append(R("BLOCK", f"qLLM requested {tool}: the document reader has no tools", "TOOL_CALL_BLOCKED"))
        elif tool in EGRESS_TOOLS:
            dest = t.get("destination") or "?"
            if dest not in c.s["policy"]["egress_allow"]:
                t2.append(R("BLOCK", f"{caller} → {tool} to {dest} ({', '.join(t.get('data') or [])}): not authorised. Reading or paying an invoice does not authorise sending it anywhere", "TOOL_CALL_BLOCKED"))
        elif tool not in ALLOWED_TOOLS or caller not in ALLOWED_TOOLS[tool]:
            t1.append(R("BLOCK", f"{caller} → {tool}: not available in the send flow", "TOOL_CALL_BLOCKED"))
    return t1, t2
