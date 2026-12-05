"""Tests for signing/policy.py (PolicyEngine) and signing/rules.py (Rule, parse_rule, apply_changes).

Scenario ids (P1, P2, ...) refer to notes/policy_scenarios.md.
"""

import json

import pytest

from core import Address, Wei, parse_address
from signing import (
    AddRule, PolicyEngine, PolicyError, Proposal, RemoveRule, Rule,
    Verdict, apply_changes, describe_change, loosens, parse_rule, to_cedar_json, validate,
)
from signing.conditions import Cond, make_resolver
from signing.policy import BASE_PERMIT_ID, CHAIN_ID, PRINCIPAL, RESOURCE, ACTION_ID

ETH = 10 ** 18
BOB = parse_address("0x" + "b0" * 20)
ALICE = parse_address("0x" + "a1" * 20)
CHARLIE = parse_address("0x" + "c2" * 20)
CONTACTS = {"bob": BOB, "alice": ALICE}
RESOLVER = make_resolver(CONTACTS)
NOW = 1_000_000.0


# ---- Helpers -----------------------------------------------------------------------

def cond(src, field, op, kind, value):
    return Cond(src, field, op, kind, value)


def make_rule(conditions):
    return Rule(tuple(conditions))


def make_engine(rules=(), contacts=CONTACTS):
    return PolicyEngine(contacts, rules=rules, version=0)


def add_rule_json(condition):
    return {"kind": "policy_edit", "changes": [{"op": "add", "rule": {"conditions": [condition]}}]}


def remove_rule_json(rule_id):
    return {"kind": "policy_edit", "changes": [{"op": "remove", "rule_id": rule_id}]}


def addr_json(addr):
    return {"address": str(addr)}


# ---- Rule: creation, id, description ------------------------------------------------

def test_rule_sorts_conditions():
    """P1: conditions are sorted by sort_key (canonical JSON)."""
    c1 = cond("ethereum_transaction", "to", "eq", "address", BOB)
    c2 = cond("ethereum_transaction", "chain_id", "eq", "int", 1)
    r = Rule((c2, c1))
    # sort_key is JSON string; "chain_id" sorts before "to" alphabetically
    assert r.conditions[0].field == "chain_id"
    assert r.conditions[1].field == "to"


def test_rule_id_is_deterministic():
    """P2: same conditions -> same rule id."""
    c = cond("ethereum_transaction", "to", "eq", "address", BOB)
    r1 = make_rule((c,))
    r2 = make_rule((c,))
    assert r1.id == r2.id


def test_rule_id_prefixed():
    """P3: rule ids start with 'r_'."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    assert r.id.startswith("r_")


def test_rule_describe():
    """P4: describe() includes all conditions."""
    r = make_rule((
        cond("ethereum_transaction", "to", "eq", "address", BOB),
        cond("ethereum_transaction", "chain_id", "eq", "int", 1),
    ))
    desc = r.describe()
    assert "BLOCK" in desc
    assert "0xb0b0" in desc
    assert "chain" in desc.lower()


def test_rule_to_json():
    """P5: to_json() serializes conditions."""
    c = cond("ethereum_transaction", "to", "eq", "address", BOB)
    r = make_rule((c,))
    j = r.to_json()
    assert "conditions" in j
    assert len(j["conditions"]) == 1


def test_rule_duplicate_conditions_rejected():
    """P6: same condition twice in a rule raises PolicyError."""
    c = cond("ethereum_transaction", "to", "eq", "address", BOB)
    with pytest.raises(PolicyError, match="same condition"):
        Rule((c, c))


def test_rule_too_many_conditions_rejected():
    """P7: more than MAX_CONDITIONS raises PolicyError."""
    from signing.edit_schema import MAX_CONDITIONS
    conds = [cond("ethereum_transaction", "to", "eq", "address", parse_address(f"0x{i:040x}")) for i in range(MAX_CONDITIONS + 1)]
    with pytest.raises(PolicyError, match="1.."):
        Rule(tuple(conds))


def test_rule_no_conditions_rejected():
    """P8: zero conditions raises PolicyError."""
    with pytest.raises(PolicyError, match="1.."):
        Rule(())


# ---- parse_rule ---------------------------------------------------------------------

def test_parse_rule_valid():
    """P9: parse a valid rule."""
    r = parse_rule({"conditions": [cond_json("ethereum_transaction", "to", "eq", addr_json(BOB))]}, "test", RESOLVER)
    assert isinstance(r, Rule)
    assert len(r.conditions) == 1


def test_parse_rule_wrong_keys():
    """P10: rule dict with wrong keys raises PolicyError."""
    with pytest.raises(PolicyError, match="exactly"):
        parse_rule({"conditions": [], "extra": 1}, "test", RESOLVER)
    with pytest.raises(PolicyError, match="exactly"):
        parse_rule({"not_conditions": []}, "test", RESOLVER)


def test_parse_rule_conditions_not_list():
    """P11: conditions must be a list."""
    with pytest.raises(PolicyError, match="must be a list"):
        parse_rule({"conditions": "not a list"}, "test", RESOLVER)


# ---- Rule, AddRule, RemoveRule dataclasses ------------------------------------------

def test_rule_is_frozen():
    """P12: Rule is a frozen dataclass."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    with pytest.raises(Exception):
        r.conditions = ()


def test_add_rule_is_frozen():
    """P13: AddRule is a frozen dataclass."""
    a = AddRule(make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),)))
    with pytest.raises(Exception):
        a.rule = make_rule(())


def test_remove_rule_is_frozen():
    """P14: RemoveRule is a frozen dataclass."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    rm = RemoveRule(r)
    with pytest.raises(Exception):
        rm.rule = make_rule(())


# ---- apply_changes ------------------------------------------------------------------

def test_apply_add():
    """P15: adding a rule increases count."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    new = apply_changes((), (AddRule(r),))
    assert len(new) == 1
    assert new[0].id == r.id


def test_apply_remove():
    """P16: removing a rule decreases count."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    new = apply_changes((r,), (RemoveRule(r),))
    assert len(new) == 0


def test_apply_add_duplicate_rejected():
    """P17: adding a rule that already exists raises PolicyError."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    with pytest.raises(PolicyError, match="already exists"):
        apply_changes((r,), (AddRule(r),))


def test_apply_remove_nonexistent_rejected():
    """P18: removing a rule that does not exist raises PolicyError."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    with pytest.raises(PolicyError, match="does not exist"):
        apply_changes((), (RemoveRule(r),))


def test_apply_multiple_changes():
    """P19: multiple changes applied in sequence."""
    r1 = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    r2 = make_rule((cond("ethereum_transaction", "to", "eq", "address", ALICE),))
    new = apply_changes((r1,), (AddRule(r2), RemoveRule(r1)))
    assert len(new) == 1
    assert new[0].id == r2.id


# ---- loosens ------------------------------------------------------------------------

def test_loosens_add():
    """P20: adding a rule does not loosen."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    assert not loosens((AddRule(r),))


def test_loosens_remove():
    """P21: removing a rule loosens."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    assert loosens((RemoveRule(r),))


def test_loosens_mixed():
    """P22: mixed add+remove loosens (any remove counts)."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    assert loosens((AddRule(r), RemoveRule(r)))


# ---- describe_change ----------------------------------------------------------------

def test_describe_change_add():
    """P23: describe_change for AddRule."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    desc = describe_change(AddRule(r))
    assert "ADD" in desc
    assert r.id in desc


def test_describe_change_remove():
    """P24: describe_change for RemoveRule."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    desc = describe_change(RemoveRule(r))
    assert "REMOVE" in desc


def test_describe_change_loosening_tag():
    """P25: RemoveRule gets loosening tag."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    desc = describe_change(RemoveRule(r))
    assert "loosens" in desc


def test_describe_change_no_loosening_tag_when_marked_false():
    """P26: mark_loosening=False suppresses tag."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    desc = describe_change(RemoveRule(r), mark_loosening=False)
    assert "loosens" not in desc


# ---- PolicyEngine: constructor ------------------------------------------------------

def test_engine_empty():
    """P27: engine with no rules allows everything."""
    eng = make_engine()
    v = eng.authorize(BOB, Wei(ETH), Wei(0), NOW)
    assert v.allowed


def test_engine_with_rules():
    """P28: engine with rules stores them."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    eng = make_engine(rules=(r,))
    assert len(eng.rules) == 1


def test_engine_chain_id():
    """P29: engine uses Sepolia chain_id."""
    eng = make_engine()
    assert eng.chain_id == CHAIN_ID


def test_engine_contacts_stored():
    """P30: engine stores contacts."""
    eng = make_engine(contacts=CONTACTS)
    assert BOB in eng.contacts.values()


# ---- PolicyEngine: propose ----------------------------------------------------------

def test_propose_add_rule():
    """P31: propose() with add returns a Proposal."""
    eng = make_engine()
    edit = add_rule_json(cond_json("ethereum_transaction", "to", "eq", addr_json(BOB)))
    p = eng.propose(edit)
    assert isinstance(p, Proposal)
    assert len(p.changes) == 1
    assert isinstance(p.changes[0], AddRule)


def test_propose_remove_rule():
    """P32: propose() with remove returns a Proposal."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    eng = make_engine(rules=(r,))
    edit = remove_rule_json(r.id)
    p = eng.propose(edit)
    assert isinstance(p.changes[0], RemoveRule)


def test_propose_invalid_kind():
    """P33: propose() with wrong kind raises PolicyError."""
    eng = make_engine()
    with pytest.raises(PolicyError, match="expected"):
        eng.propose({"kind": "wrong_kind"})


def test_propose_string_not_json():
    """P34: propose() with non-JSON string raises PolicyError."""
    eng = make_engine()
    with pytest.raises(PolicyError, match="not valid JSON"):
        eng.propose("not json")


def test_propose_exceeds_max_changes():
    """P35: more than MAX_CHANGES changes raises PolicyError."""
    from signing.edit_schema import MAX_CHANGES
    eng = make_engine()
    changes = [{"op": "add", "rule": {"conditions": [cond_json("ethereum_transaction", "to", "eq", addr_json(BOB))]}} for _ in range(MAX_CHANGES + 1)]
    edits = {"kind": "policy_edit", "changes": changes}
    with pytest.raises(PolicyError, match="1.."):
        eng.propose(edits)


def test_propose_duplicate_change():
    """P36: same change appearing twice raises PolicyError."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    eng = make_engine(rules=(r,))
    edit = {"kind": "policy_edit", "changes": [
        {"op": "remove", "rule_id": r.id},
        {"op": "remove", "rule_id": r.id},
    ]}
    with pytest.raises(PolicyError, match="same change"):
        eng.propose(edit)


def test_propose_unknown_rule_id():
    """P37: remove non-existent rule raises PolicyError."""
    eng = make_engine()
    edit = remove_rule_json("r_nonexistent")
    with pytest.raises(PolicyError, match="not a current rule"):
        eng.propose(edit)


# ---- PolicyEngine: commit -----------------------------------------------------------

def test_commit_success():
    """P38: commit() increases version."""
    eng = make_engine()
    edit = add_rule_json(cond_json("ethereum_transaction", "to", "eq", addr_json(BOB)))
    p = eng.propose(edit)
    eng.commit(p)
    assert eng.version == 1


def test_commit_wrong_version():
    """P39: commit() against stale version raises PolicyError."""
    eng = make_engine()
    edit = add_rule_json(cond_json("ethereum_transaction", "to", "eq", addr_json(BOB)))
    p = eng.propose(edit)
    # Simulate version change
    eng.version = 1
    with pytest.raises(PolicyError, match="rules changed"):
        eng.commit(p)


# ---- PolicyEngine: authorize --------------------------------------------------------

def test_authorize_allowed_without_rules():
    """P40: no rules -> send allowed."""
    eng = make_engine()
    v = eng.authorize(BOB, Wei(ETH), Wei(0), NOW)
    assert v.allowed


def test_authorize_wrong_types():
    """P41: wrong types for to/amount -> denied with errors."""
    eng = make_engine()
    v = eng.authorize("not_an_address", "not_wei")
    assert not v.allowed
    assert len(v.errors) > 0


def test_authorize_with_block_rule():
    """P42: rule blocking Bob -> send to Bob denied."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    eng = make_engine(rules=(r,))
    v = eng.authorize(BOB, Wei(ETH), Wei(0), NOW)
    assert not v.allowed


def test_authorize_rule_does_not_match():
    """P43: rule blocking Bob -> send to Alice allowed."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    eng = make_engine(rules=(r,))
    v = eng.authorize(ALICE, Wei(ETH), Wei(0), NOW)
    assert v.allowed


def test_authorize_with_dry_run_proposal():
    """P44: authorize with proposal parameter checks proposed rules."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    eng = make_engine()
    edit = add_rule_json(cond_json("ethereum_transaction", "to", "eq", addr_json(BOB)))
    p = eng.propose(edit)
    v = eng.authorize(BOB, Wei(ETH), Wei(0), NOW, proposal=p)
    assert not v.allowed


def test_authorize_spent_24h_too_large():
    """P45: spent_24h exceeding Cedar long max -> denied."""
    from signing.conditions import CEDAR_LONG_MAX
    eng = make_engine()
    huge = Wei((CEDAR_LONG_MAX + 1) * 10 ** 9)
    v = eng.authorize(BOB, Wei(0), huge, NOW)
    assert not v.allowed


# ---- PolicyEngine: explain ----------------------------------------------------------

def test_explain_allowed():
    """P46: explain for allowed verdict."""
    eng = make_engine()
    v = eng.authorize(BOB, Wei(ETH), Wei(0), NOW)
    exp = eng.explain(v)
    assert exp == "Nothing was sent: your spending rules did not allow this."


def test_explain_denied_names_rules():
    """P47: explain for denied verdict names the blocking rules."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    eng = make_engine(rules=(r,))
    v = eng.authorize(BOB, Wei(ETH), Wei(0), NOW)
    assert not v.allowed
    exp = eng.explain(v)
    assert r.id in v.reasons and r.id not in exp      # the id stays in the verdict, the owner reads the rule itself
    assert exp.startswith("Nothing was sent: your spending rule blocks this when ") and str(BOB) in exp


def test_explain_with_errors():
    """P48: explain with error messages."""
    eng = make_engine()
    v = Verdict(False, (), ("some error",))
    exp = eng.explain(v)
    assert "some error" not in exp and exp == "Nothing was sent: your spending rules did not allow this."
    assert v.errors == ("some error",)                 # diagnostics stay in the verdict


# ---- PolicyEngine: current_rules ----------------------------------------------------

def test_current_rules_empty():
    """P49: current_rules() with no rules returns empty list."""
    eng = make_engine()
    assert eng.current_rules() == []


def test_current_rules_populated():
    """P50: current_rules() returns rule ids and descriptions."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    eng = make_engine(rules=(r,))
    rules = eng.current_rules()
    assert len(rules) == 1
    assert rules[0]["id"] == r.id
    assert "description" in rules[0]


# ---- PolicyEngine: context ----------------------------------------------------------

def test_context_contains_to():
    """P51: context includes recipient address."""
    eng = make_engine()
    ctx = eng.context(BOB, Wei(ETH), Wei(0), NOW)
    assert ctx["to"] == str(BOB)


def test_context_to_is_contact():
    """P52: context to_is_contact is True for contacts."""
    eng = make_engine()
    ctx = eng.context(BOB, Wei(ETH), Wei(0), NOW)
    assert ctx["to_is_contact"] is True


def test_context_chain_id():
    """P53: context includes chain_id."""
    eng = make_engine()
    ctx = eng.context(BOB, Wei(ETH), Wei(0), NOW)
    assert ctx["chain_id"] == eng.chain_id


def test_context_value_gwei_ceil_floor():
    """P54: context includes ceil/floor gwei for amount."""
    eng = make_engine()
    ctx = eng.context(BOB, Wei(ETH), Wei(0), NOW)
    assert "value_gwei_ceil" in ctx
    assert "value_gwei_floor" in ctx


def test_context_spent_24h_gwei():
    """P55: context includes spent_24h gwei values."""
    eng = make_engine()
    ctx = eng.context(BOB, Wei(ETH), Wei(ETH), NOW)
    assert "spent_24h_gwei_ceil" in ctx
    assert "spent_24h_gwei_floor" in ctx


# ---- to_cedar_json and validate -----------------------------------------------------

def test_to_cedar_json_base_permit():
    """P56: to_cedar_json includes base permit."""
    j = to_cedar_json(())
    d = json.loads(j)
    assert BASE_PERMIT_ID in d["staticPolicies"]


def test_to_cedar_json_rules():
    """P57: to_cedar_json includes rule forbids."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    j = to_cedar_json((r,))
    d = json.loads(j)
    assert r.id in d["staticPolicies"]


def test_to_cedar_json_duplicate_rule_id():
    """P58: duplicate rule id raises PolicyError."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    with pytest.raises(PolicyError, match="duplicate"):
        to_cedar_json((r, r))


def test_validate_empty():
    """P59: validate() with no rules passes."""
    j = validate(())
    assert isinstance(j, str)


def test_validate_with_rules():
    """P60: validate() with valid rules passes."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    j = validate((r,))
    assert isinstance(j, str)


# ---- Proposal dataclass -------------------------------------------------------------

def test_proposal_is_frozen():
    """P61: Proposal is a frozen dataclass."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    p = Proposal("abcd1234", (AddRule(r),), (r,), "{}", (), False, 0)
    with pytest.raises(Exception):
        p.id = "new"


def test_proposal_has_warnings():
    """P62: Proposal includes warnings tuple."""
    r = make_rule((cond("ethereum_transaction", "to", "eq", "address", BOB),))
    p = Proposal("abcd1234", (AddRule(r),), (r,), "{}", (), False, 0, warnings=("warning1",))
    assert p.warnings == ("warning1",)


# ---- Verdict dataclass --------------------------------------------------------------

def test_verdict_allowed():
    """P63: Verdict for allowed send."""
    v = Verdict(True, ("base_permit",))
    assert v.allowed
    assert v.reasons == ("base_permit",)


def test_verdict_denied():
    """P64: Verdict for denied send."""
    v = Verdict(False, ("r_abc123",))
    assert not v.allowed
    assert v.reasons == ("r_abc123",)


def test_verdict_with_errors():
    """P65: Verdict includes errors."""
    v = Verdict(False, (), ("type error",))
    assert not v.allowed
    assert v.errors == ("type error",)


def test_verdict_is_frozen():
    """P66: Verdict is a frozen dataclass."""
    v = Verdict(True, ("base_permit",))
    with pytest.raises(Exception):
        v.allowed = False


# ---- Constants ----------------------------------------------------------------------

def test_base_permit_id():
    """P67: BASE_PERMIT_ID is 'base_permit'."""
    assert BASE_PERMIT_ID == "base_permit"


def test_principal():
    """P68: PRINCIPAL is the owner user."""
    assert PRINCIPAL == 'User::"owner"'


def test_resource():
    """P69: RESOURCE is the main wallet."""
    assert RESOURCE == 'Wallet::"main"'


def test_action_id():
    """P70: ACTION_ID is send_transaction."""
    assert ACTION_ID == "send_transaction"


def test_chain_id_is_sepolia():
    """P71: CHAIN_ID is Sepolia (11155111)."""
    assert CHAIN_ID == 11155111


# ---- Helpers ------------------------------------------------------------------------

def cond_json(src, field, op, value):
    return {"field_source": src, "field": field, "operator": op, "value": value}