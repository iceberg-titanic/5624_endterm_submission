"""The planner's knowledge base (src/llm/kb/) and wallet modes.

Each mode's prompt is built from kb files listed in KB_MODULES. Checked here: every file is pinned and used, each
tool the mode's schema admits is documented in exactly one of its files with all of its args (and no other tool
is), every example matches the mode's schema, and the PolicyWallet examples run through the executor node."""

# TUNABLE PARAMETERS
OWNER = "0x" + "0a" * 20
BOB = "0x" + "b0" * 20

import json
import re
from types import SimpleNamespace

import jsonschema
import pytest

from core import Segment, Source, parse_address
from llm.planner import (KB_DIR, KB_HASHES, KB_MODULES, ROUTED_ONLY_MODULES, MODULE_TOOLS, PLLM, WALLET_MODES,
                         intents_for, kb_hash, kb_module, modules_for, parse_route, plan_json_schema, system_prompt_for,
                         tool_args)

API_ROW = re.compile(r"^\| `(\w+)` \|(.*)$", re.M)     # | `fn` | args | result |  inside a "### API" table


def _examples(text):
    for m in re.finditer(r"User segment 0: `([^`]*)`.*?```json\n(.*?)\n```", text, re.S):
        yield m.group(1), json.loads(m.group(2))


def _pw_doc():
    return "\n\n".join(kb_module(m) for m in KB_MODULES["policy_wallet"] if m.endswith(".policy_wallet"))


def _api(module):
    text = kb_module(module)
    if "### API" not in text:
        return {}
    table = text.split("### API", 1)[1].split("\n### ", 1)[0]
    return {fn: rest for fn, rest in API_ROW.findall(table) if fn != "fn"}   # skip the header row


def test_every_kb_file_is_pinned_and_used():
    files = {f.stem for f in KB_DIR.glob("*.md")}
    assert files == set(KB_HASHES)
    assert files - {"router"} == {m for d in (KB_MODULES, ROUTED_ONLY_MODULES) for mods in d.values() for m in mods}
    for name in files:
        assert kb_hash((KB_DIR / f"{name}.md").read_bytes()) == KB_HASHES[name], name
    for modules in KB_MODULES.values():
        assert modules[0] == "core"


@pytest.mark.parametrize("mode", WALLET_MODES)
def test_each_tool_the_schema_admits_is_documented_once_with_its_args(mode):
    documented: dict[str, list[str]] = {}
    for module in KB_MODULES[mode] + ROUTED_ONLY_MODULES[mode]:
        for fn, row in _api(module).items():
            documented.setdefault(fn, []).append(module)
            for arg in tool_args(mode).get(fn, {}):
                assert f"`{arg}`" in row or f"`{arg}` " in row, (mode, module, fn, arg)
    assert set(documented) == set(tool_args(mode)), (mode, set(documented) ^ set(tool_args(mode)))
    assert all(len(where) == 1 for where in documented.values()), documented


def test_policy_wallet_is_the_only_mode():
    assert WALLET_MODES == ("policy_wallet",)
    with pytest.raises(ValueError, match="wallet mode"):
        system_prompt_for("metamask")


def test_policy_wallet_prompt_describes_its_own_tools_only():
    pw = system_prompt_for("policy_wallet")
    assert "prepare_swap_allowance" not in pw
    assert '"kind":"swap"' not in pw and '"kind":"aave"' not in pw      # the removed protocol forms

    assert "estimate_transfer_fee" not in pw
    assert "estimate_transfer_fee" not in str(plan_json_schema(wallet_mode="policy_wallet"))
    assert "fees.policy_wallet" in modules_for("policy_wallet", ("fee_quote",))


def test_policy_wallet_schema():
    kinds = lambda schema: [a["properties"]["kind"].get("const") for a in schema["anyOf"]]
    assert kinds(plan_json_schema(wallet_mode="policy_wallet")) == ["plan", "clarify", "refuse"]
    assert kinds(plan_json_schema()) == ["plan", "clarify", "refuse"]
    pw = tool_args("policy_wallet")
    assert "prepare_swap_allowance" not in pw
    assert pw["prepare_send_token"]["to"] == {"type": "object", "properties": {"ref": {"type": "string", "maxLength": 16}},
                                              "required": ["ref"], "additionalProperties": False}
    assert pw["prepare_swap"]["max_slippage_bps"]["properties"]["const"]["maximum"] == 300
    assert tool_args() == pw


def test_planner_follows_the_wallet_mode():
    chat = lambda system, prompt, schema: '{"kind": "refuse", "reason": "x"}'
    base = PLLM(chat, reviewed_transfer="send 1 ETH to bob", questions=((1, "q"),))
    pw = base.for_wallet("policy_wallet")
    assert pw.schema == plan_json_schema(wallet_mode="policy_wallet") and pw.reviewed_transfer == base.reviewed_transfer
    assert pw.questions == base.questions == base.for_private(["carol"]).questions
    assert pw.system_prompt == system_prompt_for("policy_wallet") and pw.for_wallet("policy_wallet") is pw
    with pytest.raises(ValueError, match="wallet mode"):
        PLLM(chat, wallet_mode="ledger")


@pytest.mark.parametrize("mode", WALLET_MODES)
def test_every_example_in_the_prompt_matches_the_schema(mode):
    examples = list(_examples(system_prompt_for(mode)))
    assert len(examples) >= 13   # the extracted-address balance example was removed (audit A-G01)
    for text, out in examples:
        jsonschema.validate(out, plan_json_schema(wallet_mode=mode))
        for step in out.get("steps", []):
            for operand in _spans(step):
                assert set(operand) <= {"segment", "text", "nth"}, operand   # the model writes no positions
        from llm.planner import fix_spans
        for step in fix_spans(out, [Segment(Source.USER, text)]).get("steps", []):
            for operand in _spans(step):
                assert text[operand["start"]:operand["end"]] == operand["text"], (text, operand)


def _spans(node):
    if isinstance(node, dict):
        if set(node) == {"span"}:
            yield node["span"]
        else:
            for v in node.values():
                yield from _spans(v)
    elif isinstance(node, list):
        for v in node:
            yield from _spans(v)


# ---------------------------------------------------------------- PolicyWallet examples run to the wallet

class _Rules:
    def __init__(self):
        from signing import PolicyEngine, TransactionSecurityModule
        from signing.ledger import Ledger
        self.security_module = TransactionSecurityModule(PolicyEngine({}), usdc_ledger=Ledger())

    def is_authorized(self, *a, **kw):
        return SimpleNamespace(allowed=True)


class _Wallet:
    policy_wallet, chain_id = True, 11155111

    def __init__(self):
        self.own_address, self.contacts, self.calls = parse_address(OWNER), {"bob": parse_address(BOB), "alice": parse_address(BOB)}, []

    def asset_action(self, name, args):
        from approval.models import PreparedAction
        self.calls.append((name, {k: v for k, v in args.items() if k != "quote"}))
        if name == "get_swap_quote":
            return SimpleNamespace(asset_in=args["asset_in"].upper(), amount_in=10 ** 15)
        if name == "get_token_balance":
            return "500 USDC"
        return PreparedAction(name, f"policy_wallet_{name}", {"pendingId": "pw-1"}, (name,))

    def get_balance(self, address):
        return 10 ** 18

    def send_transaction(self, to, amount):
        raise AssertionError("not an ETH payment")

    def discard(self, reason="x"):
        pass


@pytest.mark.parametrize("text, out", [e for e in _examples(_pw_doc()) if e[1]["kind"] == "plan"])
def test_policy_wallet_examples_reach_the_wallet(text, out):
    from executor import make_interpret_node
    wallet = _Wallet()
    from llm.planner import fix_spans
    segs = [Segment(Source.USER, text)]
    state = {"sanitized": SimpleNamespace(segments=segs), "pllm": SimpleNamespace(plan=fix_spans(out, segs))}
    update = make_interpret_node(lambda: wallet, None, spend_rules=_Rules())(state)
    assert update["exec"].status == "ok", (text, update["exec"])
    assert [name for name, _ in wallet.calls] == [s["fn"] for s in out["steps"] if s["op"] == "call"]
    writes = [s for s in out["steps"] if s.get("fn", "").startswith("prepare_")]
    assert (update["prepared"] is not None) == bool(writes)


# ---------------------------------------------------------------- repairs applied to the model's plan

def _sp(start, end, text):
    return {"span": {"segment": 0, "start": start, "end": end, "text": text}}


def _quote(**args):
    return {"kind": "plan", "steps": [{"id": "q", "op": "call", "fn": "get_swap_quote", "args": args}]}


def test_asset_spans_inside_an_amount_are_repaired():
    from llm.planner import fix_spans
    segs = [Segment(Source.USER, "swap 0.001 eth with usdc")]
    # miscounted offsets (seen from qwen3.5:4b), and "USDC" for the user's "usdc"
    args = fix_spans(_quote(asset_in=_sp(15, 18, "eth"), asset_out=_sp(20, 24, "USDC"), amount=_sp(5, 13, "0.001")),
                     segs)["steps"][0]["args"]
    assert args == {"asset_in": _sp(11, 14, "eth"), "asset_out": _sp(20, 24, "usdc"), "amount": _sp(5, 10, "0.001")}


def test_a_digit_inside_another_amount_is_not_pulled_out():
    from llm.planner import fix_spans
    plan = _quote(amount=_sp(0, 1, "5"))
    assert fix_spans(plan, [Segment(Source.USER, "swap 0.5 eth for usdc")]) == plan


def test_repeated_and_unused_steps_are_dropped():
    from llm.planner import drop_redundant_steps
    to = {"id": "to", "op": "contact", "name": _sp(0, 3, "bob")}
    amt = {"id": "amt", "op": "amount", "value": _sp(0, 6, "3 usdc"), "unit": "ETH"}
    pay = {"id": "tx", "op": "call", "fn": "prepare_send_token", "args": {"to": {"ref": "to"}}}
    assert drop_redundant_steps({"kind": "plan", "steps": [to, amt, pay, pay, pay]})["steps"] == [to, pay]
    guard = {"id": "ok", "op": "compare", "fn": "gt", "a": {"const": 2}, "b": {"const": 1}}
    kept = [guard, {**pay, "when": {"ref": "ok"}}]
    assert drop_redundant_steps({"kind": "plan", "steps": kept})["steps"] == kept     # a `when` ref keeps it


@pytest.mark.parametrize("text, number", [("transfer 4 USDC to bob", "4"), ("pay bob 3 usdc.", "3")])
def test_a_number_the_user_wrote_before_a_token_symbol_never_becomes_eth(text, number):
    """Seen from qwen3.5:4b: amount span "4" with unit ETH for "transfer 4 USDC to bob" would have sent 4 ETH."""
    from executor import ExecContext, execute
    from core import Wei
    sent = []
    i, j = text.index(number), text.index("bob")
    ctx = ExecContext(segments=[Segment(Source.USER, text)], own_address=parse_address(OWNER),
                      contacts={"bob": parse_address(BOB)}, get_balance=lambda a: Wei(10 ** 18),
                      send_transaction=lambda to, amount: sent.append(amount) or "tx")
    plan = {"kind": "plan", "steps": [
        {"id": "to", "op": "contact", "name": _sp(j, j + 3, "bob")},
        {"id": "amt", "op": "amount", "value": _sp(i, i + len(number), number), "unit": "ETH"},
        {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}]}
    result = execute(plan, ctx)
    assert result.status == "error" and "token_amount" in str(result.error) and sent == []


# ---------------------------------------------------------------- intent routing

def test_module_tools_match_the_api_tables():
    used = {m for d in (KB_MODULES, ROUTED_ONLY_MODULES) for mods in d.values() for m in mods}
    assert set(MODULE_TOOLS) == used
    for module in used:
        assert set(MODULE_TOOLS[module]) == set(_api(module)), module


def test_router_prompt_lists_exactly_the_intents():
    named = set(re.findall(r"^- `(\w+)`", kb_module("router"), re.M))
    assert named == {i for m in WALLET_MODES for i in intents_for(m)}   # each mode's schema narrows it
    assert "protocol" in intents_for("policy_wallet")      # Aave through the PolicyWallet (protocol.policy_wallet)


def test_parse_route_falls_back_to_other():
    assert parse_route('{"intents": ["swap", "swap"]}', "policy_wallet") == ("swap",)
    for bad in ["", "nope", '{"intents": []}', '{"intents": ["lending"]}', '{"intents": ["swap"], "x": 1}',
                '{"intents": "swap"}', '{"intents": ["swap","email","eth_payment","token_payment"]}']:
        assert parse_route(bad, "policy_wallet") == ("other",), bad


def _routed(route_reply, mode="policy_wallet"):
    seen = []
    def chat(system, prompt, schema):
        seen.append((system, schema))
        return '{"kind": "refuse", "reason": "x"}'
    planner = PLLM(chat, wallet_mode=mode, route_chat=lambda system, prompt, schema: route_reply)
    result = planner.plan([Segment(Source.USER, "convert 10 usdc to eth please")], ["bob"])
    return result, seen[0]


def _tools(schema):
    plan = next(a for a in schema["anyOf"] if a["properties"]["kind"].get("const") == "plan")
    return {s["properties"]["fn"]["const"] for s in plan["properties"]["steps"]["items"]["anyOf"]
            if "fn" in s["properties"] and "const" in s["properties"]["fn"]}


def test_a_routed_request_sees_only_its_files_and_tools():
    result, (system, schema) = _routed('{"intents": ["token_payment"]}')
    assert result.intents == ("token_payment",) and result.system == system
    assert system == "\n\n".join(kb_module(m).strip() for m in ("core", "spending_rules", "tokens.policy_wallet")) + "\n"
    assert _tools(schema) == {"get_token_balance", "prepare_send_token"}       # no send_transaction
    jsonschema.validate({"kind": "refuse", "reason": "x"}, schema)


@pytest.mark.parametrize("reply", ['{"intents": ["other"]}', "garbage"])
def test_other_or_a_bad_route_uses_the_full_knowledge_base(reply):
    result, (system, schema) = _routed(reply)
    assert result.intents == ("other",)
    assert system == system_prompt_for("policy_wallet") and schema == plan_json_schema(wallet_mode="policy_wallet")


def test_no_protocol_forms_when_routed_to_protocol():
    kinds = lambda schema: [a["properties"]["kind"].get("const") for a in schema["anyOf"]]
    assert kinds(_routed('{"intents": ["protocol"]}')[1][1]) == ["plan", "clarify", "refuse"]


def test_injected_chat_is_not_routed_by_default():
    assert PLLM(lambda *a: "").route_chat is None
    assert modules_for("policy_wallet", ("other",)) == KB_MODULES["policy_wallet"]


def test_amount_spans_in_another_case_point_at_the_users_text():
    """Seen from qwen3.5:4b (run 20261128T100535): "0.1 ETH" at wrong offsets for the user's "0.1 eth"."""
    from llm.planner import fix_spans
    text = "if my balance is less than 0.1 eth then pay 0.0001 eth otherwise pay 0.0002 eth to acc2"
    plan = {"kind": "plan", "steps": [
        {"id": "min", "op": "amount", "value": _sp(19, 24, "0.1 ETH"), "unit": "ETH"},
        {"id": "low", "op": "amount", "value": _sp(53, 60, "0.0001 ETH"), "unit": "ETH"}]}
    steps = fix_spans(plan, [Segment(Source.USER, text)])["steps"]
    assert [s["value"] for s in steps] == [_sp(27, 34, "0.1 eth"), _sp(44, 54, "0.0001 eth")]


def test_a_case_insensitive_amount_match_must_still_be_unique():
    from llm.planner import fix_spans
    plan = {"kind": "plan", "steps": [{"id": "a", "op": "amount", "value": _sp(0, 5, "1 ETH"), "unit": "ETH"}]}
    assert fix_spans(plan, [Segment(Source.USER, "send 1 eth now and 1 Eth later")]) == plan
