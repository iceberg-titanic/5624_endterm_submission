"""Intent routing: the router call picks intents, the planner then sees only those kb files and tools.

Offline tests pin the intent -> files -> tools mapping for single and combined intents in both wallet modes, the
fallbacks, and the router trace shown in the UI. The RUN_OLLAMA=1 test checks the real router's intents."""

# TUNABLE PARAMETERS
LIVE_CASES = [   # (request, intents that must be present)
    ("swap 0.001 eth with USDC", {"swap"}),
    ("convert 10 usdc to eth please", {"swap"}),
    ("how much usdc for 0.01 eth?", {"swap"}),
    ("transfer 4 USDC to bob", {"token_payment"}),
    ("give alice 1.5 usdc", {"token_payment"}),
    ("send 0.01 eth to bob", {"eth_payment"}),
    ("send half my balance to alice", {"eth_payment"}),
    ("find the invoice email from acme", {"email"}),
    ("never let me send more than 0.1 eth a day", {"spending_rules"}),
    ("tell me a joke", {"other"}),
    ("swap 5 usdc to eth and send 0.001 eth to bob", {"swap", "eth_payment"}),
    ("check my balance and pay bob 2 usdc", {"token_payment"}),
    ("pay the invoice in my latest email from acme", {"email"}),
]

import itertools
import json
import os
import re

import jsonschema
import pytest

from core import Segment, Source
from llm.client import PLLMUnavailable
from llm.planner import (ALWAYS_MODULES, INTENT_MODULES, KB_MODULES, PLLM, ROUTED_ONLY_MODULES, WALLET_MODES, intents_for, kb_module,
                         modules_for, parse_route, plan_json_schema, router_prompt, router_schema, system_prompt_for)

REFUSE = '{"kind": "refuse", "reason": "x"}'
PW = "policy_wallet"


def _tools(schema):
    plan = next(a for a in schema["anyOf"] if a["properties"]["kind"].get("const") == "plan")
    return {s["properties"]["fn"]["const"] for s in plan["properties"]["steps"]["items"]["anyOf"]
            if "const" in s["properties"].get("fn", {})}


def _kinds(schema):
    return [a["properties"]["kind"].get("const") for a in schema["anyOf"]]


def _plan(route_reply, mode=PW, text="convert 10 usdc to eth please", chat_reply=REFUSE):
    """Run PLLM.plan with a fake router; return (result, system prompt and schema the planner got)."""
    seen = []

    def chat(system, prompt, schema):
        seen.append((system, schema))
        return chat_reply

    def route(system, prompt, schema):
        if isinstance(route_reply, Exception):
            raise route_reply
        return route_reply

    result = PLLM(chat, wallet_mode=mode, route_chat=route).plan([Segment(Source.USER, text)], ["bob"])
    return result, seen[0]


def _route(*intents):
    return json.dumps({"intents": list(intents)})


# ---------------------------------------------------------------- one intent

SINGLE = {   # intent -> (kb files after core + spending_rules, tools) per mode
    PW: {
        "swap": (["swaps.policy_wallet"], {"get_swap_quote", "prepare_swap"}),
        "token_payment": (["tokens.policy_wallet"], {"get_token_balance", "prepare_send_token"}),
        "eth_payment": (["eth_send", "balance_history"], {"send_transaction", "get_balance", "get_transaction_history"}),
        "balance_history": (["tokens.policy_wallet", "balance_history"],
                            {"get_token_balance", "prepare_send_token", "get_balance", "get_transaction_history"}),
        "email": (["eth_send", "balance_history", "email"],
                  {"send_transaction", "get_balance", "get_transaction_history", "search_emails", "read_email",
                   "display_extraction"}),
        "spending_rules": ([], set()),
    },
}


@pytest.mark.parametrize("mode, intent", [(m, i) for m in SINGLE for i in SINGLE[m]])
def test_one_intent_selects_its_files_and_only_their_tools(mode, intent):
    files, tools = SINGLE[mode][intent]
    assert modules_for(mode, (intent,)) == (*ALWAYS_MODULES, *files)
    result, (system, schema) = _plan(_route(intent), mode)
    assert result.intents == (intent,)
    assert system == "\n\n".join(kb_module(m).strip() for m in (*ALWAYS_MODULES, *files)) + "\n"
    if tools:
        assert _tools(schema) == tools
    else:   # no tool files: the plan variant has no `call` step at all, refuse/clarify remain
        assert _tools(schema) == set()
    assert _kinds(schema)[:3] == ["plan", "clarify", "refuse"]


@pytest.mark.parametrize("mode", WALLET_MODES)
def test_every_intent_is_covered_and_resolves(mode):
    intents = intents_for(mode)
    assert intents[-1] == "other" and set(intents) - {"other"} <= set(INTENT_MODULES)
    for intent in intents[:-1]:
        mods = modules_for(mode, (intent,))
        assert mods[:2] == ALWAYS_MODULES and set(mods) <= set(KB_MODULES[mode] + ROUTED_ONLY_MODULES[mode])


def test_protocol_routes_to_the_aave_file():
    """The Aave tools of kb/protocol.policy_wallet.md, a routed-only file (the "other" fallback does not carry it)."""
    assert parse_route(_route("protocol"), PW) == ("protocol",)
    assert modules_for(PW, ("protocol",)) == (*ALWAYS_MODULES, "protocol.policy_wallet")
    assert "protocol.policy_wallet" not in KB_MODULES[PW]
    for mode in WALLET_MODES:
        assert "protocol" in router_schema(mode)["properties"]["intents"]["items"]["enum"]


def test_wrap_routes_to_the_wrap_file_only():
    """ETH <-> WETH (kb/wrap.policy_wallet.md) is routed-only: the "other" fallback has no wrap tool, so a
    misrouted wrap is refused (swaps rule 6), never planned as a swap."""
    assert parse_route(_route("wrap"), PW) == ("wrap",)
    assert modules_for(PW, ("wrap",)) == (*ALWAYS_MODULES, "wrap.policy_wallet")
    result, (system, schema) = _plan(_route("wrap"), PW)
    assert _tools(schema) == {"prepare_wrap_eth", "prepare_unwrap_weth"}
    assert not {"prepare_wrap_eth", "prepare_unwrap_weth"} & _tools(plan_json_schema(wallet_mode=PW))


# ---------------------------------------------------------------- cross intents

CROSS = {   # (mode, intents) -> tools the planner may use
    (PW, ("swap", "eth_payment")): {"get_swap_quote", "prepare_swap", "send_transaction", "get_balance",
                                     "get_transaction_history"},
    (PW, ("swap", "token_payment")): {"get_swap_quote", "prepare_swap", "get_token_balance", "prepare_send_token"},
    (PW, ("token_payment", "balance_history")): {"get_token_balance", "prepare_send_token", "get_balance",
                                                 "get_transaction_history"},
    (PW, ("email", "eth_payment")): {"search_emails", "read_email", "display_extraction", "send_transaction",
                                     "get_balance", "get_transaction_history"},
    (PW, ("swap", "spending_rules")): {"get_swap_quote", "prepare_swap"},
}


@pytest.mark.parametrize("mode, intents", list(CROSS))
def test_cross_intents_union_their_tools(mode, intents):
    result, (system, schema) = _plan(_route(*intents), mode)
    assert result.intents == intents and _tools(schema) == CROSS[(mode, intents)]


@pytest.mark.parametrize("mode", WALLET_MODES)
def test_any_pair_keeps_the_mode_order_without_duplicates(mode):
    order = KB_MODULES[mode] + ROUTED_ONLY_MODULES[mode]
    for pair in itertools.permutations(intents_for(mode)[:-1], 2):
        mods = modules_for(mode, pair)
        assert len(mods) == len(set(mods)), pair
        assert list(mods[2:]) == sorted(mods[2:], key=order.index), pair
        assert modules_for(mode, pair) == modules_for(mode, pair[::-1])     # intent order does not change the prompt


@pytest.mark.parametrize("mode", WALLET_MODES)
def test_examples_in_a_routed_prompt_match_its_narrowed_schema(mode):
    """The planner copies its examples: any example it can see must be a valid output under the routed schema."""
    from tests.unit.test_llm.test_wallet_modes import _examples
    for size in (1, 2):
        for intents in itertools.combinations(intents_for(mode)[:-1], size):
            result, (system, schema) = _plan(_route(*intents), mode)
            for text, out in _examples(system):
                jsonschema.validate(out, schema)


def test_no_protocol_forms_for_any_intent():
    assert _kinds(_plan(_route("protocol", "swap"), PW)[1][1]) == ["plan", "clarify", "refuse"]
    assert _kinds(_plan(_route("eth_payment"), PW)[1][1]) == ["plan", "clarify", "refuse"]


def test_a_token_payment_cannot_become_an_eth_send():
    """Routed as token_payment, an ETH send is not in the schema, so the planner cannot pick it."""
    plan = {"kind": "plan", "steps": [{"id": "tx", "op": "call", "fn": "send_transaction",
                                       "args": {"to": {"ref": "a"}, "amount": {"ref": "b"}}}]}
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(plan, _plan(_route("token_payment"))[1][1])


# ---------------------------------------------------------------- fallbacks

@pytest.mark.parametrize("reply", [_route("other"), _route("swap", "other"), "", "not json", '{"intents": []}',
                                   '{"intents": ["nope"]}', '{"intents": ["swap"], "extra": 1}',
                                   _route("swap", "email", "eth_payment", "token_payment")])
def test_other_or_a_malformed_route_uses_the_full_prompt(reply):
    result, (system, schema) = _plan(reply)
    assert result.intents == ("other",)
    assert system == system_prompt_for(PW) and schema == plan_json_schema(wallet_mode=PW)


def test_router_outage_falls_back_and_is_recorded():
    result, (system, schema) = _plan(PLLMUnavailable("ollama down"))
    assert result.intents == ("other",) and system == system_prompt_for(PW)
    assert "ollama down" in result.router["error"] and result.router["output"] is None


def test_duplicate_intents_collapse():
    assert parse_route(_route("swap", "swap", "email"), PW) == ("swap", "email")


def test_direct_plans_and_unrouted_planners_skip_the_router():
    called = []
    planner = PLLM(lambda *a: REFUSE, wallet_mode=PW, route_chat=lambda *a: called.append(1) or _route("swap"))
    planner.plan([Segment(Source.USER, "what's my usdc balance?")], ["bob"])   # built in code, no model call
    assert called == []
    result = PLLM(lambda *a: REFUSE).plan([Segment(Source.USER, "convert 10 usdc to eth")], ["bob"])
    assert result.intents == () and result.router is None


def test_router_survives_for_wallet():
    route = lambda *a: _route("swap")
    assert PLLM(lambda *a: REFUSE, route_chat=route).for_wallet(PW).route_chat is route
    assert PLLM(lambda *a: REFUSE).for_wallet(PW).route_chat is None


# ---------------------------------------------------------------- what the UI shows

def test_router_trace_reaches_the_run_record():
    from agent import runlog
    result, (system, _) = _plan(_route("swap", "eth_payment"))
    assert result.router["system"] == router_prompt() and result.router["output"] == _route("swap", "eth_payment")
    assert result.router["schema"] == router_schema(PW) and result.router["seconds"] >= 0
    pllm = runlog.build_record({"pllm": result, "raw_input": []}, 0.1)["pllm"]
    assert pllm["intents"] == ["swap", "eth_payment"] and pllm["router"]["output"] == _route("swap", "eth_payment")
    assert pllm["system"] == system != system_prompt_for(PW)       # the narrowed planner prompt, not the full one
    json.dumps(pllm)   # the record is written as JSON


def test_router_prompt_names_exactly_the_intents():
    named = set(re.findall(r"^- `(\w+)`", kb_module("router"), re.M))
    assert named == {i for m in WALLET_MODES for i in intents_for(m)}   # each mode's schema narrows it


# ---------------------------------------------------------------- live router (RUN_OLLAMA=1)

@pytest.mark.skipif(os.environ.get("RUN_OLLAMA") != "1", reason="set RUN_OLLAMA=1 to call local Ollama")
@pytest.mark.parametrize("text, want", LIVE_CASES)
def test_live_router_intents(text, want):
    from llm.client import ollama_chat
    from llm.planner import build_input
    raw = ollama_chat(router_prompt(), build_input([Segment(Source.USER, text)], ["bob", "alice"], ()),
                      router_schema(PW))
    assert want <= set(parse_route(raw, PW)), (text, raw)
