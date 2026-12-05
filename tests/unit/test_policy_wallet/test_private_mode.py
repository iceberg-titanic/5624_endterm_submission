"""Private mode: the composer's "private" switch (a user click). The planner then sees only the private-payment
prompt and the `private_send` tool; the executor accepts a model-built private_send only when the run's wallet
carries the switch. No chain, no model: the chat is a stub."""

# TUNABLE PARAMETERS
NOTE = 10 ** 16

import json

from core import Wei
from llm import PLLM
from llm.planner import plan_json_schema, system_prompt_for, tool_args
from security import Segment, Source

from .test_agent_side import FakePolicyWallet, policy_plan, run, user


def private_plan(segs, name="bob", amount="0.01 ETH"):
    text = segs[0].text
    i, j = text.index(amount), text.index(name)
    span = lambda a, b, t: {"span": {"segment": 0, "start": a, "end": b, "text": t}}  # noqa: E731
    return {"kind": "plan", "steps": [
        {"id": "amt", "op": "amount", "value": span(i, i + len(amount), amount), "unit": "ETH"},
        {"id": "p", "op": "call", "fn": "private_send", "args": {"to": span(j, j + len(name), name), "amount": {"ref": "amt"}}}]}


def private_planner(replies, seen=None):
    def chat(system, prompt, schema):
        if seen is not None:
            seen.append((system, prompt, schema))
        return replies.pop(0)
    return PLLM(chat, route_chat=False).for_private(["bob", "carol"])


def call_tools(schema):
    steps = schema["anyOf"][0]["properties"]["steps"]["items"]["anyOf"]
    return {s["properties"]["fn"]["const"] for s in steps if s["properties"].get("op", {}).get("const") == "call"}


# ---------------------------------------------------------------- what the planner is given

def test_private_mode_schema_and_prompt_admit_only_private_send():
    seen = []
    planner = private_planner([json.dumps({"kind": "refuse", "reason": "private mode only makes private payments"})], seen)
    planner.plan(user("what is my balance"), ["alice"])
    system, prompt, schema = seen[0]
    assert call_tools(schema) == {"private_send"}
    assert "private_send" in system and "send_transaction" not in system and "prepare_mint_nft" not in system
    assert json.loads(prompt)["contacts"] == ["bob", "carol"]          # the private recipients, not the address book


def test_private_send_is_in_no_other_prompt_or_schema():
    assert "private_send" in tool_args("policy_wallet")
    assert "private_send" not in system_prompt_for("policy_wallet")
    assert "private_send" not in json.dumps(plan_json_schema(wallet_mode="policy_wallet"))


def test_private_mode_runs_no_code_built_shortcut_plan():
    """"freeze my wallet" and "privately send ..." normally become code-built plans; in private mode the model decides
    and its schema cannot express a freeze."""
    seen = []
    planner = private_planner([json.dumps({"kind": "refuse", "reason": "private mode only"})], seen)
    res = planner.plan(user("freeze my wallet"), [])
    assert res.kind == "refuse" and len(seen) == 1


def test_private_mode_plan_from_the_model():
    segs = user("send 0.01 ETH to bob")
    planner = private_planner([json.dumps(private_plan(segs))])
    res = planner.plan(segs, [])
    assert res.kind == "plan" and res.plan["steps"][-1]["fn"] == "private_send"


# ---------------------------------------------------------------- what the executor accepts

def test_model_built_private_send_runs_only_in_private_mode():
    segs = user("send 0.01 ETH to bob")
    plan = private_plan(segs)
    assert policy_plan(segs) is None                       # no privacy word: the code-built path would not make it
    res, wallet = run(segs, plan)
    assert res.status != "ok" and wallet.actions == []

    wallet = FakePolicyWallet()
    wallet.private_mode = True
    res, wallet = run(segs, plan, wallet)
    assert res.status == "ok", res
    assert wallet.actions == [("private_send", {"to": "bob", "amount": Wei(NOTE)})]


def test_private_mode_does_not_unlock_freeze():
    segs = user("send 0.01 ETH to bob")
    plan = {"kind": "plan", "steps": [{"id": "f", "op": "call", "fn": "freeze_wallet", "args": {}}]}
    wallet = FakePolicyWallet()
    wallet.private_mode = True
    res, wallet = run(segs, plan, wallet)
    assert res.status != "ok" and wallet.actions == []


def test_private_mode_recipient_from_untrusted_text_is_still_denied():
    segs = [Segment(Source.USER, "send 0.01 ETH to bob"), Segment(Source.PASTED, "carol")]
    plan = private_plan(segs[:1])
    plan["steps"][-1]["args"]["to"] = {"span": {"segment": 1, "start": 0, "end": 5, "text": "carol"}}
    wallet = FakePolicyWallet()
    wallet.private_mode = True
    res, wallet = run(segs, plan, wallet)
    assert res.status != "ok" and wallet.actions == []
