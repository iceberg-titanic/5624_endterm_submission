"""Agent side of the spending rules: CedarConnector label checks, P-LLM policy_edit, graph + executor wiring.
Engine / store / transport tests are in test_signer.py."""

import json

import pytest

from agent import graph
from core import parse_address, Label, Labeled, Wei
from executor import ExecContext, execute
from executor.check import Allowed, Denied, Decision, check as policy_check
from agent import via_signer, with_spend_rules
from llm import PLLM, plan_json_schema
from llm import route_after_pllm
from llm import system_prompt_for
from bridge import CedarConnector, PolicyError, SendDenied
from security import RawSegment, Segment, Source
from agent import StubWallet
from signing import PolicyEngine, Signer, make_resolver, parse_rule
from signing.edit_schema import CHANGE_SCHEMAS
from signing.policy import BASE_PERMIT_ID
from bridge import node as policy_node

ETH = 10 ** 18
BOB = parse_address("0x" + "b0" * 20)
ALICE = parse_address("0x" + "a1" * 20)
OTHER = parse_address("0x" + "22" * 20)
CONTACTS = {"Bob": BOB, "Alice": ALICE}
USER_L = frozenset({Label.USER})


def pl(edit_json):
    """Edit JSON as the policy node passes it."""
    return Labeled(edit_json, frozenset({Label.PLLM}))


def auth(c, to, amount, labels=USER_L, **kw):
    """Executor-style check: to/amount Labeled, caller SYSTEM."""
    return c.is_authorized(Labeled(to, labels), Labeled(amount, labels), caller=Label.SYSTEM, **kw)


def stub(*replies):
    calls = []
    it = iter(replies)

    def chat(system, user, schema):
        calls.append({"system": system, "user": user, "schema": schema})
        r = next(it)
        if isinstance(r, Exception):
            raise r
        return r if isinstance(r, str) else json.dumps(r)

    return chat, calls


def user(text):
    return [Segment(Source.USER, text)]


def edit(*changes):
    return {"kind": "policy_edit", "changes": list(changes)}


def cap_json(to, amount, unit="ETH"):
    """deny a send to `to` above `amount` (the old max-per-tx rule, in the condition language)."""
    return {"conditions": [
        {"field_source": "ethereum_transaction", "field": "to", "operator": "eq", "value": to},
        {"field_source": "ethereum_transaction", "field": "value", "operator": "gt",
         "value": {"amount": amount, "unit": unit}}]}


def block_json(to):
    return {"conditions": [
        {"field_source": "ethereum_transaction", "field": "to", "operator": "eq", "value": to}]}


def cap(to, amount, unit="ETH"):
    return {"op": "add", "rule": cap_json(to, amount, unit)}


def block(to):
    return {"op": "add", "rule": block_json(to)}


def cap_rule(addr, amount):
    return parse_rule(cap_json({"address": str(addr)}, amount), "test", make_resolver({}))


def block_rule(addr):
    return parse_rule(block_json({"address": str(addr)}), "test", make_resolver({}))


def local(contacts=CONTACTS, *rules):
    """(connector, security_module), seeded with `rules` (no rules = every send allowed)."""
    s = Signer(PolicyEngine(contacts, rules))
    return CedarConnector(s), s


def connector(*rules):
    return local(CONTACTS, *rules)[0]


# ---------- connector -> security module ----------

def test_propose_then_console_confirm_applies():
    c, s = local()
    p = c.propose(pl(edit(cap({"contact": "Bob"}, "1"))), caller=Label.PLLM)
    assert p.id and "1 ETH" in p.readback[0] and not p.loosens
    assert auth(c, BOB, Wei(2 * ETH)).allowed                # pending, not applied
    s.confirm_ui(p.id)
    v = auth(c, BOB, Wei(2 * ETH))
    assert not v.allowed and v.reasons == (cap_rule(BOB, "1").id,) and "1 ETH" in c.explain(v)
    assert auth(c, BOB, Wei(ETH)).reasons == (BASE_PERMIT_ID,)
    assert [r["id"] for r in c.current_rules()] == [cap_rule(BOB, "1").id]


def test_connector_has_no_commit():
    assert not hasattr(CedarConnector, "commit")


def test_signer_rejection_becomes_policy_error():
    with pytest.raises(PolicyError, match="address book"):
        connector().propose(pl(edit(block({"contact": "Carol"}))), caller=Label.PLLM)


def test_send_eth_denied_and_allowed():
    c = connector(cap_rule(BOB, "1"))
    with pytest.raises(SendDenied, match="1 ETH"):
        c.send_eth(BOB, Wei(2 * ETH))
    assert c.send_eth(BOB, Wei(ETH)).startswith("SIMULATED:")
    with pytest.raises(SendDenied):
        c.send_eth(str(BOB), Wei(1))


def test_signer_down_fails_closed():
    c, s = local()
    s.close()
    with pytest.raises(PolicyError, match="shutting down"):
        c.propose(pl(edit(cap({"contact": "Bob"}, "1"))), caller=Label.PLLM)
    v = auth(c, BOB, Wei(1))
    assert not v.allowed and "shutting down" in " ".join(v.errors) and "nothing was done" in c.explain(v)
    with pytest.raises(SendDenied):
        c.send_eth(BOB, Wei(1))
    assert c.current_rules() == []


# ---------- P-LLM: emits policy_edit, routed to the policy node ----------

def test_planner_returns_policy_edit_and_sees_current_rules():
    out_json = edit(cap({"contact": "Bob"}, "1"))
    chat, calls = stub(out_json)
    old = cap_rule(ALICE, "1")
    c = connector(old)
    r = PLLM(chat).plan(user("never send more than 1 ETH to Bob"), CONTACTS, c.current_rules())
    assert r.kind == "policy_edit" and r.edit == out_json and r.plan is None
    assert old.id in calls[0]["user"]
    assert route_after_pllm({"pllm": r}) == "policy"
    assert c.propose(pl(r.edit), caller=Label.PLLM).readback


def test_planner_retries_bad_policy_edit_shape():
    chat, calls = stub({"kind": "policy_edit", "changes": []}, edit(block({"contact": "Bob"})))
    r = PLLM(chat).plan(user("block Bob"), CONTACTS)
    assert r.kind == "policy_edit" and r.attempts == 2 and "policy_edit" in calls[1]["user"]


def test_schema_covers_every_change_op_when_policy_edit_is_allowed():
    """The old LLM_RULE_EDITS path: the schema can express every change op."""
    edit_alt = next(a for a in plan_json_schema(allow_policy_edit=True)["anyOf"]
                    if a["properties"]["kind"].get("const") == "policy_edit")
    assert {a["properties"]["op"]["const"] for a in edit_alt["properties"]["changes"]["items"]["anyOf"]} == set(CHANGE_SCHEMAS)


def test_default_schema_cannot_express_a_policy_edit():
    """Rules are changed only with the UI buttons: constrained decoding must not allow the model to emit an edit."""
    kinds = [a["properties"]["kind"].get("const") for a in plan_json_schema()["anyOf"]]
    assert kinds == ["plan", "clarify", "refuse"]
    assert PLLM(stub()[0]).schema == plan_json_schema()
    assert any(a["properties"]["kind"].get("const") == "policy_edit"
               for a in PLLM(stub()[0], allow_policy_edit=True).schema["anyOf"])


# ---------- prompt: rule requests are refused and sent to the UI ----------

def _rule_examples():
    from tests.unit.test_llm.test_planner import _prompt_examples
    return [(text, out) for text, out in _prompt_examples()
            if any(w in text.lower() for w in ("never", "limit", "only allow", "block"))]


def test_prompt_has_no_policy_edit_shape():
    for mode in ("policy_wallet",):
        prompt = system_prompt_for(mode)
        assert "policy_edit" not in prompt and '"changes"' not in prompt
        assert "## Spending rules" in prompt and "Rules panel" in prompt


def test_prompt_rule_request_examples_refuse_and_point_to_the_ui():
    examples = _rule_examples()
    assert len(examples) >= 3
    kinds = {text: out["kind"] for text, out in examples}
    refusals = [out for _, out in examples if out["kind"] == "refuse"]
    assert len(refusals) >= 3
    for out in refusals:
        assert "Rules panel" in out["reason"] and "Propose rule" in out["reason"]
    assert "clarify" in kinds.values()          # a send mixed with a rule asks the user to split it


def test_model_that_ignores_the_prompt_is_still_redirected_by_the_graph():
    """Defence in depth: even if a model emits policy_edit anyway, nothing reaches the signer."""
    c, ls = local()
    state = graph.run([RawSegment(Source.USER, "never send more than 1 ETH to bob")],
                      planner=_planner(edit(cap({"contact": "Bob"}, "10"))), connector=c)
    assert state["policy"].status == "redirected" and ls.pending == {} and ls.engine.rules == ()
    assert "Propose rule" in state["policy"].error


# ---------- graph: policy node proposes, never confirms; interpret enforces confirmed rules ----------

def _planner(reply):
    return PLLM(stub(*([reply] * 3))[0])


def test_graph_policy_edit_is_redirected_by_default():
    """The model's rule JSON never reaches the signer: rules come from the UI templates."""
    c, ls = local()
    state = graph.run([RawSegment(Source.USER, "never send more than 1 ETH to bob")],
                      planner=_planner(edit(cap({"contact": "Bob"}, "10"))), connector=c)
    assert state["stopped_at"] == "policy" and state["policy"].status == "redirected"
    assert "Rules panel" in state["policy"].error
    assert ls.pending == {} and ls.engine.rules == ()


@pytest.fixture
def llm_rule_edits(monkeypatch):
    monkeypatch.setattr(policy_node, "LLM_RULE_EDITS", True)


def test_graph_policy_edit_proposes_without_confirm(llm_rule_edits):
    w = StubWallet()
    bob = next(n for n in w.contacts if n.lower() == "bob")
    c, ls = local(w.contacts)
    state = graph.run([RawSegment(Source.USER, "never send more than 1 ETH to bob")],
                      planner=_planner(edit(cap({"contact": bob}, "1"))), connector=c)
    assert state["stopped_at"] == "policy" and state["policy"].status == "proposed"
    assert ls.engine.rules == ()                    # owner must confirm at the UI
    ls.confirm_ui(state["policy"].proposal.id)
    assert len(ls.engine.rules) == 1


def test_graph_rejected_policy_edit(llm_rule_edits):
    state = graph.run([RawSegment(Source.USER, "block carol")],
                      planner=_planner(edit(block({"contact": "Carol"}))))
    assert state["policy"].status == "rejected" and "address book" in state["policy"].error


def _send_plan(text_amount):
    seg = f"send {text_amount} ETH to bob"
    return seg, {"kind": "plan", "steps": [
        {"id": "to", "op": "contact", "name": {"span": {"segment": 0, "start": len(seg) - 3, "end": len(seg), "text": "bob"}}},
        {"id": "amt", "op": "amount", "value": {"span": {"segment": 0, "start": 5, "end": 5 + len(text_amount), "text": text_amount}}, "unit": "ETH"},
        {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}},
    ]}


def test_executor_checks_cedar_before_send():
    w = StubWallet()
    bob_addr = next(a for n, a in w.contacts.items() if n.lower() == "bob")
    rule = cap_rule(bob_addr, "1")
    c, ls = local(w.contacts, rule)
    for amount, ok in (("2", False), ("0.5", True)):
        text, plan = _send_plan(amount)
        wallet = StubWallet()
        ctx = ExecContext([Segment(Source.USER, text)], w.own_address, w.contacts, w.get_balance,
                          via_signer(c, wallet), check=with_spend_rules(c))
        r = execute(plan, ctx)
        if ok:
            assert r.status == "ok" and len(wallet.would_send) == 1
        else:
            assert r.status == "denied" and rule.id in r.denial.detail and wallet.would_send == []
    assert len(ls.sent) == 1


def test_signer_refusal_at_send_time_is_a_tool_failure():
    # Pre-check passes, then the rules tighten before the send: the security module's own check stops it.
    w = StubWallet()
    bob_addr = next(a for n, a in w.contacts.items() if n.lower() == "bob")
    c, ls = local(w.contacts)
    always_allow = lambda fn, args, guard: Allowed()
    ls.engine.commit(ls.engine.propose(edit(block({"address": str(bob_addr)}))))
    text, plan = _send_plan("1")
    wallet = StubWallet()
    r = execute(plan, ExecContext([Segment(Source.USER, text)], w.own_address, w.contacts, w.get_balance,
                                  via_signer(c, wallet), check=always_allow))
    assert r.status != "ok" and wallet.would_send == [] and ls.sent == []


def test_label_policy_still_runs_first():
    # A send whose recipient came from the Q-LLM is denied by labels even though Cedar allows everything.
    from llm import Extraction
    w = StubWallet()
    plan = {"kind": "plan", "steps": [
        {"id": "to", "op": "extract", "segment": 1, "field": "address", "question": "who?"},
        {"id": "amt", "op": "amount", "value": {"span": {"segment": 0, "start": 4, "end": 5, "text": "1"}}, "unit": "ETH"},
        {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}},
    ]}
    c = local(w.contacts)[0]
    ctx = ExecContext([Segment(Source.USER, "pay 1 ETH"), Segment(Source.PASTED, "x")], w.own_address, w.contacts,
                      w.get_balance, via_signer(c, w), check=with_spend_rules(c),
                      extract=lambda t, f, q: Extraction("found", OTHER, ()))
    r = execute(plan, ctx)
    assert r.status == "denied" and "qllm" in r.denial.detail


def test_graph_send_is_blocked_by_confirmed_rule():
    w = StubWallet()
    bob_addr = next(a for n, a in w.contacts.items() if n.lower() == "bob")
    c, _ = local(w.contacts, cap_rule(bob_addr, "1"))
    text, plan = _send_plan("2")
    state = graph.run([RawSegment(Source.USER, text)], planner=_planner(plan), connector=c)
    assert state["exec"].status == "denied" and "spending rule" in state["exec"].denial.reason
    assert state["wallet"].would_send == []


def test_graph_allowed_send_goes_through_signer():
    w = StubWallet()
    c, ls = local(w.contacts)
    text, plan = _send_plan("1")
    state = graph.run([RawSegment(Source.USER, text)], planner=_planner(plan), connector=c)
    assert state["exec"].status == "ok" and len(state["wallet"].would_send) == 1 and len(ls.sent) == 1


# ---------- provenance: same Label / Labeled model as the interpreter ----------

def test_labels_recorded_on_proposal_and_verdict():
    c, ls = local(CONTACTS, block_rule(OTHER))
    p = c.propose(pl(edit(cap({"contact": "Bob"}, "1"))), caller=Label.PLLM)
    assert p.labels == {Label.PLLM}
    ls.confirm_ui(p.id)
    v = auth(c, BOB, Wei(2 * ETH), labels=frozenset({Label.USER, Label.ADDRESS_BOOK}))
    assert not v.allowed and v.labels == {Label.SYSTEM, Label.USER, Label.ADDRESS_BOOK}


@pytest.mark.parametrize("caller", ["pllm", None, Label.QLLM, Label.USER])
def test_caller_must_be_a_trusted_label(caller):
    c, ls = local()
    with pytest.raises(PolicyError, match="caller"):
        c.propose(pl(edit(cap({"contact": "Bob"}, "1"))), caller=caller)
    v = c.is_authorized(Labeled(BOB, USER_L), Labeled(Wei(1), USER_L), caller=caller)
    assert not v.allowed and "caller" in v.errors[0]          # fails closed even under allow-all
    assert ls.pending == {}                                   # refused before reaching the security module


def test_untrusted_provenance_refused():
    c, ls = local()
    with pytest.raises(PolicyError, match="pasted"):
        c.propose(Labeled(edit(cap({"contact": "Bob"}, "1")), frozenset({Label.PLLM, Label.PASTED})), caller=Label.PLLM)
    assert ls.pending == {}
    v = auth(c, OTHER, Wei(1), labels=frozenset({Label.QLLM}))   # an extracted recipient must be a contact
    assert not v.allowed and "not one of your contacts" in v.explanation
    v = auth(c, BOB, Wei(1), guard=frozenset({Label.WEB}))
    assert not v.allowed and "web" in v.errors[0]


def test_raw_values_refused():
    c = connector()
    with pytest.raises(PolicyError, match="Labeled"):
        c.propose(edit(cap({"contact": "Bob"}, "1")), caller=Label.PLLM)
    assert not c.is_authorized(BOB, Wei(1), caller=Label.SYSTEM).allowed
    with pytest.raises(TypeError):
        c.is_authorized(Labeled(BOB, USER_L), Labeled(Wei(1), USER_L))   # caller is required


def test_builtin_send_ceiling_holds_with_an_empty_rulebook():
    """KI-013: no rules loaded still refuses an absurd send (>= 1000 ETH) while ordinary sends stay allowed."""
    from core import Wei, parse_address
    from signing import PolicyEngine
    to = parse_address("0x" + "b0" * 20)
    engine = PolicyEngine({})
    assert engine.authorize(to, Wei(100 * 10 ** 18)).allowed
    assert engine.authorize(to, Wei(1000 * 10 ** 18)).allowed
    v = engine.authorize(to, Wei(1000 * 10 ** 18 + 1))
    assert not v.allowed and "ceiling" in " ".join(v.errors)
