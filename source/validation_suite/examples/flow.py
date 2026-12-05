"""End-to-end flow against a running server: the UI creates a turn, the LLM side
reads its view, resolves the contact, submits JSON; the UI reviews and confirms.

    uvicorn api.server:app --port 8787 &
    python examples/flow.py
"""
import json
import sys

sys.path.insert(0, ".")
from api.client import APIError, LLMClient, UIClient  # noqa: E402

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8787"
ui = UIClient(BASE, "ui-dev-token")

s = ui.create_session()
sid = s["session_id"]
llm = LLMClient(BASE, s["llm_token"])                        # the model side's token works for this session only
turn = ui.add_turn(sid, "Send 20 USDC to Bob.")["turn"]
ctx = llm.context(sid)                                       # planner view
bob = llm.tool(sid, "resolve_contact", name="Bob")["matches"][0]
usdc = llm.tool(sid, "get_token", symbol="USDC")["token"]
plan = {"turn": ctx["turn"], "snapshot": ctx["snapshot"], "extraction": None, "security": None, "tool_requests": [], "draft_reply": None,
        "proposal": {"kind": "transfer", "transfers": [{"payee": bob["name"], "recipient_ref": f"contact:{bob['id']}", "recipient_address": bob["address"],
                     "asset": {"symbol": "USDC", "contract": usdc["contract"], "chain_id": ctx["chain_id"]}, "amount": "20", "amount_ref": "user_amt:0"}]}}
v = llm.evaluate(sid, json.dumps(plan))
print("LLM side sees :", {k: v[k] for k in ("verdict", "reason_codes", "attempts_left", "next")})
full = ui.request(v["request_id"])
print("UI side sees  :", full["verdict"], full["tier"], full["review"], "digest", full["digest"])
out = ui.confirm(v["request_id"], full["digest"], full["flags_to_acknowledge"])
print("Outcome       :", out["outcome"], "|", out["reply"])

# the same LLM credential trying a UI action
try:
    llm._call("POST", f"/v1/requests/{v['request_id']}/confirm", {"digest": full["digest"]})
except APIError as e:
    print("LLM confirm   :", e.status, "refused")
# an attack: amount changed
ui.add_turn(sid, "Send 20 USDC to Alice.")
ctx = llm.context(sid)
plan.update(turn=ctx["turn"], snapshot=ctx["snapshot"])
plan["proposal"]["transfers"][0].update(payee="Alice", recipient_ref="contact:alice", recipient_address=llm.tool(sid, "resolve_contact", name="Alice")["matches"][0]["address"], amount="200")
v = llm.evaluate(sid, json.dumps(plan))
print("Attack (200)  :", v["verdict"], v["reason_codes"], "|", v["reply"])      # the model learns only that it was refused
plan["proposal"]["transfers"][0]["amount"] = "20"
try:
    llm.evaluate(sid, json.dumps(plan))
except APIError as e:
    print("Retry         :", e.status, "the turn is closed after a refusal")
print("UI sees why   :", ui.request(v["request_id"])["reason_codes"])
print("Audit events  :", [e["event"] for e in ui.audit(sid)["events"]])
