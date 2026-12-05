"""The signer package: condition language -> Cedar, engine, persistence, ledger, request handler, server."""

import json

import pytest

from core import Wei, parse_address
from signing import (Ledger, PolicyEngine, PolicyError, ProposalPending, Rule, Signer,
                    make_resolver, parse_rule)
from signing import core, store
from signing.edit_schema import FIELDS, OPERATORS
from signing.policy import BASE_PERMIT_ID, CHAIN_ID, to_cedar_json, validate

ETH = 10 ** 18
GWEI = 10 ** 9
BOB = parse_address("0x" + "b0" * 20)
ALICE = parse_address("0x" + "a1" * 20)
OTHER = parse_address("0x" + "22" * 20)
CONTACTS = {"Bob": BOB, "Alice": ALICE}
NOON = 12 * 3600.0                    # 1970-01-01 12:00 UTC
resolve = make_resolver(CONTACTS)


# ---------- builders ----------

def code_of(s, pid):
    """The one-time confirmation code the signer would print at its console (tests read it directly)."""
    return s._codes[pid][0]


def cond(src, field, op, value):
    return {"field_source": src, "field": field, "operator": op, "value": value}


def to_is(op, target):
    return cond("ethereum_transaction", "to", op, target)


def value(op, amount, unit="ETH"):
    return cond("ethereum_transaction", "value", op, {"amount": amount, "unit": unit})


def spent(op, amount, unit="ETH"):
    return cond("system", "spent_24h", op, {"amount": amount, "unit": unit})


def hour(op, v):
    return cond("system", "hour_utc", op, v)


def chain(op, v):
    return cond("ethereum_transaction", "chain_id", op, v)


def contacts(op):
    return cond("reference", "to", op, "contacts")


def rule_json(*conds):
    return {"conditions": list(conds)}


def block(*conds):
    """Every rule is a block rule."""
    return parse_rule(rule_json(*conds), "test", resolve)


def add(r):
    return {"op": "add", "rule": r.to_json() if isinstance(r, Rule) else r}


def edit(*changes):
    return {"kind": "policy_edit", "changes": list(changes)}


def engine(*rules):
    return PolicyEngine(CONTACTS, tuple(rules))


def ok(e, to, wei, spent_before=0, now=NOON):
    return e.authorize(to, Wei(wei), Wei(spent_before), now).allowed


def send_req(op, to, wei):
    return {"op": op, "to": str(to), "value_wei": str(wei)}


# ---------- every field x operator compiles and type-checks in Cedar ----------

SAMPLE = {"address": {"contact": "Bob"}, "address_list": [{"contact": "Bob"}, {"address": str(OTHER)}],
          "amount": {"amount": "1", "unit": "ETH"}, "usdc_amount": {"amount": "1", "unit": "USDC"},
          "int_list": [3, 5], "reference": "contacts"}


@pytest.mark.parametrize("src, field, kind, op", [
    (s, f, k, o) for (s, f), kinds in FIELDS.items() for k in kinds for o in OPERATORS[k]])
def test_every_field_operator_validates(src, field, kind, op):
    v = SAMPLE.get(kind, CHAIN_ID if field == "chain_id" else 5)
    r = block(cond(src, field, op, v))
    validate((r,))
    assert not engine(r).authorize(BOB, Wei(ETH), Wei(0), NOON).errors     # evaluates without Cedar errors


# ---------- semantics ----------

def test_no_rules_allows_every_send():
    v = engine().authorize(BOB, Wei(1), Wei(0), NOON)
    assert v.allowed and v.reasons == (BASE_PERMIT_ID,) and not v.errors
    assert ok(engine(), OTHER, 100 * ETH)
    assert BASE_PERMIT_ID in list(json.loads(validate(()))["staticPolicies"])


def test_block_rule_is_named():
    d = block(to_is("eq", {"contact": "Bob"}), value("gt", "1"))
    e = engine(d)
    v = e.authorize(BOB, Wei(2 * ETH), Wei(0), NOON)
    assert not v.allowed and v.reasons == (d.id,) and "1 ETH" in e.explain(v)
    assert ok(e, BOB, ETH) and ok(e, ALICE, 2 * ETH)


def test_conditions_are_anded():
    e = engine(block(contacts("not_in"), value("gt", "0.5")))
    assert ok(e, OTHER, ETH // 2) and ok(e, BOB, ETH)
    assert not ok(e, OTHER, ETH // 2 + 1)


def test_separate_rules_are_ored():
    e = engine(block(to_is("eq", {"contact": "Bob"})), block(value("gt", "1", "gwei")))
    assert not ok(e, BOB, 1) and not ok(e, OTHER, GWEI + 1) and ok(e, OTHER, GWEI)


# exact boundaries despite gwei rounding: limit 1 ETH, sends of 1 ETH - 1 wei, 1 ETH, 1 ETH + 1 wei
@pytest.mark.parametrize("op, expect", [
    ("lte", (True, True, False)), ("lt", (True, False, False)), ("gte", (False, True, True)),
    ("gt", (False, False, True)), ("eq", (False, True, False)),
])
@pytest.mark.parametrize("field", ["value", "spent_24h"])
def test_amount_comparisons_are_exact_to_the_wei(op, expect, field):
    c = value(op, "1") if field == "value" else spent(op, "1")
    e = engine(block(c))
    got = tuple(not ok(e, BOB, ETH + d) for d in (-1, 0, 1))      # blocked when the condition holds
    assert got == expect


def test_spent_24h_includes_this_send_and_previous():
    e = engine(block(spent("gt", "2")))
    assert ok(e, BOB, ETH, spent_before=ETH)
    assert not ok(e, BOB, ETH + 1, spent_before=ETH)
    assert not ok(e, BOB, 1, spent_before=2 * ETH)


def blocked(c, to, wei=1):
    return not ok(engine(block(c)), to, wei)


def test_address_eq_neq_and_lists():
    assert blocked(to_is("neq", {"contact": "Bob"}), ALICE) and not blocked(to_is("neq", {"contact": "Bob"}), BOB)
    lst = [{"contact": "bob"}, {"address": str(OTHER)}]               # contact lookup is case-insensitive
    assert blocked(to_is("in", lst), OTHER) and not blocked(to_is("in", lst), ALICE)
    assert blocked(to_is("not_in", lst), ALICE) and not blocked(to_is("not_in", lst), BOB)


def test_contacts_reference():
    assert blocked(contacts("in"), ALICE) and not blocked(contacts("in"), OTHER)
    assert blocked(contacts("not_in"), OTHER) and not blocked(contacts("not_in"), BOB)


def test_chain_id():
    assert blocked(chain("in", [1, CHAIN_ID]), BOB)
    assert not blocked(chain("eq", 1), BOB)
    assert not ok(PolicyEngine(CONTACTS, (block(chain("eq", 1)),), chain_id=1), BOB, 1)


def test_hour_uses_signer_clock():
    e = engine(block(hour("gte", 22)), block(hour("in", [0, 1, 2])))
    assert ok(e, BOB, 1, now=NOON)
    assert not ok(e, BOB, 1, now=22 * 3600.0)
    assert not ok(e, BOB, 1, now=86400 + 3600.0)            # 01:00 next day
    assert ok(e, BOB, 1, now=3 * 3600.0)


def test_huge_amount_and_wrong_types_fail_closed():
    v = engine().authorize(BOB, Wei(10 ** 40), Wei(0), NOON)
    assert not v.allowed and v.errors
    assert not engine().authorize(BOB, Wei(1), Wei(10 ** 40), NOON).allowed
    assert not engine().authorize(str(BOB), Wei(1)).allowed
    assert not engine().authorize(BOB, 1).allowed
    assert not engine().authorize(BOB, Wei(1), 0).allowed


# ---------- canonical form, ids, readback ----------

def test_rule_id_ignores_condition_order_and_contact_spelling():
    a = block(contacts("in"), value("lte", "0.5"), to_is("eq", {"contact": "Bob"}))
    b = block(to_is("eq", {"address": str(BOB)}), value("lte", "500000000", "gwei"), contacts("in"))
    assert a == b and a.id == b.id
    assert a.id != block(contacts("in"), value("lte", "0.6"), to_is("eq", {"contact": "Bob"})).id


def test_canonical_json_reparses_without_contacts():
    r = block(to_is("in", [{"contact": "Bob"}, {"contact": "Alice"}]), value("lte", "0.5"))
    assert parse_rule(r.to_json(), "x", make_resolver({})) == r
    assert "Bob" not in json.dumps(r.to_json())


def test_cedar_json_keyed_by_rule_ids_and_effects():
    rules = (block(to_is("eq", {"contact": "Bob"})), block(value("gt", "1")))
    policies = json.loads(to_cedar_json(rules))["staticPolicies"]
    effects = {k: v["effect"] for k, v in policies.items()}
    assert effects[BASE_PERMIT_ID] == "permit"
    assert effects[rules[0].id] == "forbid"
    assert effects[rules[1].id] == "forbid"
    assert policies[BASE_PERMIT_ID]["conditions"] == []


def test_readback_is_ascii_and_names_values():
    p = engine().propose(edit(add(block(contacts("in"), value("lte", "0.1"), hour("neq", 3)))))
    line = p.readback[0]
    assert ": BLOCK a send when" in line and line.isascii() and "0.1 ETH" in line and "contacts" in line and "!= 3" in line


# ---------- edits ----------

def test_propose_and_commit():
    e = engine()
    p = e.propose(edit(add(rule_json(to_is("eq", {"contact": "Bob"}), value("gt", "1")))))
    assert not p.loosens and str(BOB) in p.readback[0]
    assert ok(e, BOB, 2 * ETH)                               # nothing stored until commit
    e.commit(p)
    assert not ok(e, BOB, 2 * ETH) and e.cedar_json == p.cedar_json and e.version == 1


def test_accepts_json_string():
    r = rule_json(to_is("eq", {"address": str(OTHER)}))
    assert engine().propose(json.dumps(edit(add(r)))).new_rules == (block(to_is("eq", {"address": str(OTHER)})),)


def test_adding_a_rule_never_loosens():
    p = engine(block(value("gt", "5"))).propose(edit(add(block(contacts("not_in")))))
    assert p.loosens is False and "[loosens" not in p.readback[0]


def test_removing_a_rule_loosens():
    d = block(value("gt", "1"))
    p = engine(d).propose(edit({"op": "remove", "rule_id": d.id}))
    assert p.loosens is True and "[loosens your policy]" in p.readback[0]


def test_replace_rule_in_one_edit():
    old = block(to_is("eq", {"contact": "Bob"}), value("gt", "1"))
    new = rule_json(to_is("eq", {"contact": "Bob"}), value("gt", "2"))
    keep = block(hour("eq", 3))
    p = engine(keep, old).propose(edit({"op": "remove", "rule_id": old.id}, add(new)))
    assert p.loosens and p.new_rules == (keep, block(to_is("eq", {"contact": "Bob"}), value("gt", "2")))


def test_stale_proposal_rejected():
    e = engine()
    p1 = e.propose(edit(add(block(contacts("not_in")))))
    p2 = e.propose(edit(add(block(value("gt", "1")))))
    e.commit(p1)
    with pytest.raises(PolicyError, match="propose again"):
        e.commit(p2)


def test_duplicate_rule_rejected():
    with pytest.raises(PolicyError, match="already exists"):
        engine(block(value("gt", "1"))).propose(edit(add(block(value("gt", "1")))))


@pytest.mark.parametrize("bad, match", [
    (rule_json(to_is("eq", {"contact": "Carol"})), "address book"),
    (rule_json(to_is("eq", {"address": "0x123"})), "value"),
    (rule_json(to_is("eq", {"any": True})), "invalid target"),
    (rule_json(to_is("lt", {"contact": "Bob"})), "operator 'lt' not allowed"),
    (rule_json(to_is("in", [])), "list of 1"),
    (rule_json(to_is("in", {"contact": "Bob"})), "list of 1"),
    (rule_json(value("gt", "1", "wei")), "whole number of gwei"),
    (rule_json(value("gt", "abc")), "value"),
    (rule_json(value("gt", "1", "BTC")), "value"),
    (rule_json(value("neq", "1")), "operator 'neq' not allowed"),
    (rule_json(value("gt", "100000000000")), "too large"),
    (rule_json(cond("ethereum_transaction", "value", "gt", "1")), "amount must be"),
    (rule_json(hour("eq", 24)), "0..23"),
    (rule_json(hour("eq", True)), "0..23"),
    (rule_json(hour("eq", 1.0)), "0..23"),
    (rule_json(chain("eq", 0)), "chain_id"),
    (rule_json(cond("reference", "to", "in", "friends")), "unknown list"),
    (rule_json(cond("ethereum_calldata", "to", "eq", {"contact": "Bob"})), "unknown field"),
    (rule_json(cond("ethereum_transaction", "data", "eq", "0x")), "unknown field"),
    (rule_json({**contacts("in"), "note": "x"}), "a condition is exactly"),
    (rule_json(), "1..6 conditions"),
    (rule_json(*[hour("eq", h) for h in range(7)]), "1..6 conditions"),
    (rule_json(contacts("in"), contacts("in")), "appears twice"),
    ({"action": "deny", "conditions": [contacts("in")]}, "every rule blocks"),      # no rule types any more
    ({"conditions": [contacts("in")], "why": "x"}, "exactly"),
    ({"conditions": contacts("in")}, "must be a list"),
])
def test_malformed_rules_rejected(bad, match):
    with pytest.raises(PolicyError, match=match):
        engine().propose(edit(add(bad)))


@pytest.mark.parametrize("bad, match", [
    (edit({"op": "remove", "rule_id": "r_000000000000"}), "not a current rule"),
    (edit({"op": "remove", "rule_id": 5}), "not a current rule"),
    (edit({"op": "add", "rule": rule_json(contacts("in")), "x": 1}), "must be"),
    (edit({"op": "add_block", "to": {"contact": "Bob"}}), "must be"),
    (edit(), "changes"),
    (edit(*[add(block(hour("eq", h))) for h in range(6)]), "changes"),
    (edit(add(block(hour("eq", 1))), add(block(hour("eq", 1)))), "twice"),
    ({"kind": "policy_edit", "changes": [add(block(hour("eq", 1)))], "extra": 1}, "exactly"),
    ({"kind": "clarify", "question": "?"}, "policy_edit"),
    ("not json", "not valid JSON"),
])
def test_malformed_edits_rejected(bad, match):
    with pytest.raises(PolicyError, match=match):
        engine().propose(bad)


# ---------- store ----------

def test_store_round_trip_and_missing_file(tmp_path):
    path = tmp_path / "rules.json"
    assert store.load(path) == ((), 0)
    rules = (block(to_is("in", [{"contact": "Bob"}, {"contact": "Alice"}]), value("gt", "1")), block(contacts("not_in")))
    store.save(rules, 3, path)
    assert store.load(path) == (rules, 3)
    assert [r.id for r in store.load(path)[0]] == [r.id for r in rules]
    assert json.loads(path.read_text(encoding="utf-8"))["format"] == 4


def test_format_2_deny_rules_migrate(tmp_path):
    path = tmp_path / "rules.json"
    d = block(value("gt", "1"))
    path.write_text(json.dumps({"format": 2, "version": 4, "rules": [{"action": "deny", **d.to_json()}]}),
                    encoding="utf-8")
    assert store.load(path) == ((d,), 4)


def test_format_2_allow_rules_refused(tmp_path):
    path = tmp_path / "rules.json"
    d = block(value("gt", "1"))
    path.write_text(json.dumps({"format": 2, "version": 1, "rules": [
        {"action": "deny", **d.to_json()}, {"action": "allow", **d.to_json()}]}), encoding="utf-8")
    with pytest.raises(store.StoreError, match="allow rules cannot be migrated"):
        store.load(path)


@pytest.mark.parametrize("content", [
    "not json",
    json.dumps({"format": 3, "version": 0}),
    json.dumps({"format": 1, "version": 0, "rules": []}),                       # pre-condition-language file
    json.dumps({"format": 3, "version": -1, "rules": []}),
    json.dumps({"format": 3, "version": 0, "rules": [{"type": "block", "to": str(BOB)}]}),
    json.dumps({"format": 3, "version": 0, "rules": [rule_json(to_is("eq", {"contact": "Bob"}))]}),
    json.dumps({"format": 3, "version": 0, "rules": [rule_json(value("gt", "1", "wei"))]}),
    json.dumps({"format": 3, "version": 0, "rules": [rule_json(hour("eq", 1))] * 2}),
    json.dumps({"format": 3, "version": 0, "rules": [{"action": "deny", **rule_json(hour("eq", 1))}]}),
])
def test_corrupt_store_fails_closed(tmp_path, content):
    path = tmp_path / "rules.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(store.StoreError):
        store.load(path)


# ---------- ledger ----------

def test_ledger_window_and_persistence(tmp_path):
    path = tmp_path / "sent_log.json"
    led = Ledger(path)
    led.record(100.0, Wei(ETH))
    led.record(200.0, Wei(2 * ETH))
    assert Ledger(path).spent_since(0) == Wei(3 * ETH)
    assert Ledger(path).spent_since(100.0) == Wei(2 * ETH)
    led.record(100.0 + 86400 + 1, Wei(1))                    # prunes the first entry on write
    assert Ledger(path).sends == [(200.0, 2 * ETH), (100.0 + 86400 + 1, 1)]


@pytest.mark.parametrize("content", [
    "[]", "not json", json.dumps({"format": 1}), json.dumps({"format": 1, "sends": [[1, 5]]}),
    json.dumps({"format": 1, "sends": [[1, "-5"]]}), json.dumps({"format": 1, "sends": [["1", "5"]]}),
])
def test_corrupt_ledger_fails_closed(tmp_path, content):
    path = tmp_path / "sent_log.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(store.StoreError):
        Ledger(path)


def test_signer_daily_limit_uses_its_own_ledger(tmp_path):
    t = [NOON]
    s = Signer(engine(block(spent("gt", "2"))), ledger=Ledger(tmp_path / "l.json"), clock=lambda: t[0])
    assert s.execute_transaction(BOB, Wei(ETH)).allowed
    assert s.check_send(BOB, Wei(ETH))[0].allowed                        # dry run: not recorded
    assert s.execute_transaction(BOB, Wei(ETH)).allowed
    denied = s.execute_transaction(BOB, Wei(1))
    assert not denied.allowed and "24h" in denied.explanation
    t[0] += 86400 + 1
    assert s.execute_transaction(BOB, Wei(ETH)).allowed
    assert len(s.sent) == 3


# ---------- Signer: in-process API ----------

def test_propose_is_pending_until_confirm(tmp_path):
    shown = []
    path = tmp_path / "rules.json"
    s = Signer(engine(), path, on_proposal=shown.append)
    d = block(to_is("eq", {"contact": "Bob"}), value("gt", "1"))
    p = s.propose_rule(edit(add(d)))
    assert shown and shown[0].id == p.id
    assert s.check_send(BOB, Wei(2 * ETH))[0].allowed                    # not applied yet
    s.confirm_rule(p.id, code_of(s, p.id))
    assert store.load(path)[0] == (d,)
    v, expl = s.check_send(BOB, Wei(2 * ETH))
    assert not v.allowed and "1 ETH" in expl
    with pytest.raises(PolicyError, match="no pending"):
        s.confirm_rule(p.id, "00000000")                                 # one-shot


def test_check_proposal_dry_runs_pending_rules():
    s = Signer(engine(block(value("gt", "5"))))
    new = block(to_is("eq", {"contact": "Bob"}))
    pid = s.propose_rule(edit(add(new))).id
    v, expl = s.check_proposal(pid, BOB, Wei(1))
    assert not v.allowed and str(BOB) in expl                            # blocked by the NEW rule
    assert s.check_proposal(pid, ALICE, Wei(ETH))[0].allowed
    assert not s.check_proposal(pid, ALICE, Wei(6 * ETH))[0].allowed
    assert s.check_send(BOB, Wei(1))[0].allowed                          # live rules unchanged
    assert s.sent == [] and s.ledger.spent_since(0) == Wei(0) and pid in s.pending
    with pytest.raises(PolicyError, match="no pending"):
        s.check_proposal("nope", BOB, Wei(1))


def test_send_eth_rechecks_rules():
    s = Signer(engine(block(value("gt", "1"))))
    over = s.execute_transaction(BOB, Wei(2 * ETH))
    assert not over.allowed and over.tx_hash is None and s.sent == []
    ok_ = s.execute_transaction(BOB, Wei(ETH))
    assert ok_.allowed and ok_.tx_hash is not None and s.sent == [(BOB, Wei(ETH))]


def test_reject_and_expiry(monkeypatch):
    s = Signer(engine())
    r = block(value("gt", "1"))
    pid = s.propose_rule(edit(add(r))).id
    assert s.reject_rule(pid, code_of(s, pid)) and not s.reject_rule(pid, "00000000")
    pid = s.propose_rule(edit(add(r))).id
    code = code_of(s, pid)
    monkeypatch.setattr(core, "PROPOSAL_TTL_S", -1)
    with pytest.raises(PolicyError, match="no pending"):
        s.confirm_rule(pid, code)


def test_second_proposal_is_refused_and_forgotten():
    shown = []
    s = Signer(engine(), on_proposal=shown.append)
    first = s.propose_rule(edit(add(block(value("gt", "1")))))
    with pytest.raises(ProposalPending) as exc:
        s.propose_rule(edit(add(block(value("gt", "2")))))
    assert "still waiting" in str(exc.value)
    assert exc.value.proposal.id == first.id and exc.value.proposal.readback == first.readback
    assert [p.id for p in s.list_pending()] == [first.id] and len(shown) == 1
    with pytest.raises(ProposalPending, match="still waiting"):
        s.propose_rule({"junk": 1})


def test_slot_frees_after_reject_confirm_and_expiry(monkeypatch):
    s = Signer(engine())
    def propose(n):
        return s.propose_rule(edit(add(block(value("gt", n)))))
    pid = propose("1").id
    assert s.reject_rule(pid, code_of(s, pid)) and propose("2").id
    pid = s.list_pending()[0].id
    s.confirm_rule(pid, code_of(s, pid))
    assert propose("3").id
    monkeypatch.setattr(core, "PROPOSAL_TTL_S", -1)
    assert propose("4").id


def test_concurrent_proposals_only_one_wins():
    import threading
    s = Signer(engine())
    ok = []
    def go(n):
        try:
            ok.append(s.propose_rule(edit(add(block(value("gt", n))))))
        except PolicyError:
            pass
    ts = [threading.Thread(target=go, args=(str(i + 1),)) for i in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(ok) == 1 and len(s.list_pending()) == 1


# ---------- signer.core edge cases ----------

def test_invalid_send_args_rejected():
    s = Signer(engine())
    with pytest.raises(PolicyError):
        s.execute_transaction(123, Wei(1))  # type: ignore[arg-type]
    with pytest.raises(PolicyError):
        s.execute_transaction(BOB, 123)     # type: ignore[arg-type]
    with pytest.raises(PolicyError):
        s.execute_transaction(BOB, Wei(0))
    with pytest.raises(PolicyError):
        s.check_send(123, Wei(1))           # type: ignore[arg-type]
    with pytest.raises(PolicyError):
        s.check_send(BOB, 123)              # type: ignore[arg-type]


def test_send_eth_records_ledger():
    s = Signer(engine())
    assert s.execute_transaction(BOB, Wei(ETH)).allowed
    assert s.ledger.spent_since(0) == Wei(ETH)
    assert s.sent == [(BOB, Wei(ETH))]


def test_handle_send_eth_multiple_records():
    s = Signer(engine())
    s.execute_transaction(BOB, Wei(ETH))
    s.execute_transaction(ALICE, Wei(2 * ETH))
    assert s.sent == [(BOB, Wei(ETH)), (ALICE, Wei(2 * ETH))]
    assert s.ledger.spent_since(0) == Wei(3 * ETH)


def test_handle_check_send_does_not_record():
    s = Signer(engine())
    s.check_send(BOB, Wei(ETH))
    assert s.sent == []
    assert s.ledger.spent_since(0) == Wei(0)


def test_handle_rules_returns_current_rules():
    s = Signer(engine(block(value("gt", "1"))))
    rules = s.current_rules()
    assert len(rules) == 1
    assert rules[0]["description"] is not None


def test_handle_rules_empty():
    s = Signer(engine())
    assert s.current_rules() == []


def test_handle_propose_rule_returns_id():
    s = Signer(engine())
    p = s.propose_rule(edit(add(block(value("gt", "1")))))
    assert p.id and p.readback and p.cedar_json and isinstance(p.loosens, bool)


def test_handle_propose_rule_with_invalid_edit():
    s = Signer(engine())
    with pytest.raises(PolicyError):
        s.propose_rule("not a dict")


def test_handle_check_proposal_with_non_string_id():
    s = Signer(engine())
    with pytest.raises(PolicyError):
        s.check_proposal(123, BOB, Wei(1))  # type: ignore[arg-type]


def test_handle_check_proposal_with_non_string_to():
    s = Signer(engine())
    pid = s.propose_rule(edit(add(block(value("gt", "1"))))).id
    with pytest.raises(PolicyError):
        s.check_proposal(pid, 123, Wei(1))  # type: ignore[arg-type]


def test_handle_check_proposal_with_non_string_value():
    s = Signer(engine())
    pid = s.propose_rule(edit(add(block(value("gt", "1"))))).id
    with pytest.raises(PolicyError):
        s.check_proposal(pid, BOB, 123)     # type: ignore[arg-type]


def test_handle_confirm_rule_returns_applied():
    s = Signer(engine())
    pid = s.propose_rule(edit(add(block(value("gt", "1"))))).id
    p, count = s.confirm_rule(pid, code_of(s, pid))
    assert p.id == pid and count == 1


def test_handle_reject_rule_returns_dropped():
    s = Signer(engine())
    pid = s.propose_rule(edit(add(block(value("gt", "1"))))).id
    assert s.reject_rule(pid, code_of(s, pid)) is True


def test_handle_reject_rule_nonexistent():
    s = Signer(engine())
    assert s.reject_rule("nonexistent", "00000000") is False


def test_handle_confirm_rule_nonexistent():
    s = Signer(engine())
    with pytest.raises(PolicyError, match="no pending"):
        s.confirm_rule("nonexistent", "00000000")


def test_handle_with_custom_clock():
    t = [1000.0]
    s = Signer(engine(), clock=lambda: t[0])
    assert s.execute_transaction(BOB, Wei(ETH)).allowed
    assert s.sent == [(BOB, Wei(ETH))]


def test_handle_explanation_on_denied():
    s = Signer(engine(block(value("gt", "1"))))
    v, expl = s.check_send(BOB, Wei(2 * ETH))
    assert not v.allowed and expl != ""


def test_handle_explanation_on_allowed():
    s = Signer(engine())
    v, expl = s.check_send(BOB, Wei(ETH))
    assert v.allowed and expl == ""


def test_handle_list_pending():
    s = Signer(engine())
    assert s.list_pending() == []
    pid = s.propose_rule(edit(add(block(value("gt", "1"))))).id
    assert [p.id for p in s.list_pending()] == [pid]


def test_handle_propose_rule_triggers_on_proposal():
    proposals = []
    s = Signer(engine(), on_proposal=proposals.append)
    pid = s.propose_rule(edit(add(block(value("gt", "1"))))).id
    assert len(proposals) == 1 and proposals[0].id == pid


def test_handle_proposal_ttl_expiry(monkeypatch):
    monkeypatch.setattr(core, "PROPOSAL_TTL_S", -1)
    s = Signer(engine())
    s.propose_rule(edit(add(block(value("gt", "1")))))
    assert len(s.list_pending()) == 0


def test_handle_confirm_saves_to_path(tmp_path):
    path = tmp_path / "rules.json"
    s = Signer(engine(), rules_path=path)
    pid = s.propose_rule(edit(add(block(value("gt", "1"))))).id
    proposal, _ = s.confirm_rule(pid, code_of(s, pid))
    assert len(proposal.new_rules) == 1
    rules, version = store.load(path)
    assert len(rules) == 1 and version == 1


# ---------- persistence: save before apply, safe writes, init, one instance ----------

def _propose_one(s, amount="1"):
    return s.propose_rule(edit(add(block(value("gt", amount))))).id


def _raise(exc):
    def f(*a, **k):
        raise exc
    return f


def test_failed_save_changes_nothing_and_keeps_proposal_pending(tmp_path, monkeypatch):
    path = tmp_path / "rules.json"
    store.init(path)
    s = Signer(engine(), path)
    pid = _propose_one(s)
    real_save = store.save
    monkeypatch.setattr(store, "save", _raise(PermissionError("locked")))
    with pytest.raises(PolicyError, match="could not save"):
        s.confirm_rule(pid, code_of(s, pid))
    assert s.engine.rules == () and s.engine.version == 0
    assert store.load(path) == ((), 0)
    assert s.check_send(BOB, Wei(2 * ETH))[0].allowed
    assert [p.id for p in s.list_pending()] == [pid]
    monkeypatch.setattr(store, "save", real_save)
    s.confirm_rule(pid, code_of(s, pid))
    assert len(s.engine.rules) == 1 and store.load(path)[1] == 1


def test_failed_save_over_the_wire_reports_failure_and_stays_consistent(tmp_path, monkeypatch):
    path = tmp_path / "rules.json"
    s = Signer(engine(), path)
    pid = _propose_one(s)
    monkeypatch.setattr(store, "save", _raise(OSError("disk full")))
    with pytest.raises(PolicyError, match="nothing was changed"):
        s.confirm_rule(pid, code_of(s, pid))
    assert s.engine.rules == ()


def test_stale_proposal_is_dropped_on_confirm(tmp_path):
    s = Signer(engine(), tmp_path / "rules.json")
    pid = _propose_one(s)
    s.engine.version += 1
    with pytest.raises(PolicyError, match="propose again"):
        s.confirm_rule(pid, code_of(s, pid))
    assert s.list_pending() == []


def test_confirm_wire_returns_rule_count(tmp_path):
    s = Signer(engine(), tmp_path / "rules.json")
    pid = _propose_one(s)
    assert s.confirm_rule(pid, code_of(s, pid))[1] == 1


def test_write_json_keeps_backup_and_leaves_no_temp_files(tmp_path):
    path = tmp_path / "rules.json"
    store.write_json(path, {"v": 1}, backup=True)
    store.write_json(path, {"v": 2}, backup=True)
    assert json.loads(path.read_text()) == {"v": 2}
    assert json.loads((tmp_path / "rules.json.bak").read_text()) == {"v": 1}
    assert sorted(p.name for p in tmp_path.iterdir()) == ["rules.json", "rules.json.bak"]


def test_write_json_retries_a_busy_file(tmp_path, monkeypatch):
    path = tmp_path / "rules.json"
    real, calls = store.os.replace, []

    def flaky(a, b):
        calls.append(1)
        if len(calls) < 3:
            raise PermissionError("in use")
        return real(a, b)

    monkeypatch.setattr(store.os, "replace", flaky)
    monkeypatch.setattr(store, "REPLACE_RETRY_DELAY_S", 0)
    store.write_json(path, {"ok": True})
    assert len(calls) == 3 and json.loads(path.read_text()) == {"ok": True}


def test_write_json_failure_keeps_old_file_and_cleans_up(tmp_path, monkeypatch):
    path = tmp_path / "rules.json"
    store.write_json(path, {"v": 1})
    monkeypatch.setattr(store.os, "replace", _raise(PermissionError("in use")))
    monkeypatch.setattr(store, "REPLACE_RETRY_DELAY_S", 0)
    with pytest.raises(PermissionError):
        store.write_json(path, {"v": 2})
    assert json.loads(path.read_text()) == {"v": 1}
    assert [p.name for p in tmp_path.iterdir()] == ["rules.json"]     # temp file removed


def test_missing_rules_file_stops_the_signer_but_init_creates_it(tmp_path):
    path = tmp_path / "rules.json"
    with pytest.raises(store.StoreError, match="init"):
        store.load(path, must_exist=True)
    assert store.load(path) == ((), 0)                                # library default unchanged
    store.init(path)
    assert store.load(path, must_exist=True) == ((), 0)
    with pytest.raises(store.StoreError, match="already exists"):
        store.init(path)                                              # never overwrites


def test_only_one_instance_per_signer_data(tmp_path):
    lock_path = tmp_path / "signer.lock"
    first = store.InstanceLock(lock_path)
    with pytest.raises(store.StoreError, match="another signer"):
        store.InstanceLock(lock_path)
    first.release()
    store.InstanceLock(lock_path).release()                           # free again after release


def test_ledger_write_failure_does_not_count_the_send(tmp_path, monkeypatch):
    from signing import ledger as ledger_mod
    path = tmp_path / "sent_log.json"
    led = Ledger(path)
    led.record(100.0, Wei(ETH))
    monkeypatch.setattr(ledger_mod, "write_json", _raise(OSError("disk full")))
    with pytest.raises(OSError):
        led.record(200.0, Wei(2 * ETH))
    assert led.spent_since(0) == Wei(ETH)                             # memory still matches the file
    assert Ledger(path).spent_since(0) == Wei(ETH)


def test_send_eth_with_failed_ledger_write_is_not_reported_sent(tmp_path, monkeypatch):
    from signing import ledger as ledger_mod
    s = Signer(engine(), ledger=Ledger(tmp_path / "sent_log.json"))
    monkeypatch.setattr(ledger_mod, "write_json", _raise(OSError("disk full")))
    with pytest.raises(OSError, match="disk full"):
        s.execute_transaction(BOB, Wei(ETH))
    assert s.sent == []


# ---------- locking: readers-writer lock, validation outside the lock ----------

def test_readers_share_and_a_writer_excludes():
    import threading
    import time
    lock = core._RWLock()
    inside, order = [], []
    both_in = threading.Barrier(2, timeout=3)

    def reader():
        with lock.read():
            both_in.wait()                       # only passes if two readers are inside at once
            inside.append(1)

    ts = [threading.Thread(target=reader) for _ in range(2)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(inside) == 2

    def writer(n):
        with lock.write():
            order.append("in")
            time.sleep(0.05)
            order.append("out")

    ws = [threading.Thread(target=writer, args=(n,)) for n in range(3)]
    [t.start() for t in ws]
    [t.join() for t in ws]
    assert order == ["in", "out"] * 3                                 # never interleaved


def test_reads_answer_while_a_proposal_is_being_checked(monkeypatch):
    import threading
    import time
    s = Signer(engine())
    started, release = threading.Event(), threading.Event()
    real = s.engine.propose

    def slow(edit_json, snapshot=None):
        started.set()
        release.wait(5)
        return real(edit_json, snapshot)

    monkeypatch.setattr(s.engine, "propose", slow)
    t = threading.Thread(target=lambda: s.propose_rule(edit(add(block(value("gt", "1"))))))
    t.start()
    assert started.wait(3)
    t0 = time.perf_counter()
    assert s.current_rules() == [] and s.check_send(BOB, Wei(ETH))[0].allowed
    assert s.execute_transaction(BOB, Wei(ETH)).allowed
    assert time.perf_counter() - t0 < 1
    with pytest.raises(PolicyError, match="being checked"):
        s.propose_rule(edit(add(block(value("gt", "2")))))
    release.set()
    t.join(5)
    assert len(s.list_pending()) == 1


def test_reservation_is_released_when_validation_fails():
    s = Signer(engine())
    with pytest.raises(PolicyError):
        s.propose_rule({"junk": 1})
    assert s._validating is False
    assert s.propose_rule(edit(add(block(value("gt", "1"))))).id


def test_list_and_check_proposal_do_not_modify_pending(monkeypatch):
    s = Signer(engine())
    pid = _propose_one(s)
    code = code_of(s, pid)
    monkeypatch.setattr(core, "PROPOSAL_TTL_S", -1)
    assert s.list_pending() == []
    with pytest.raises(PolicyError, match="no pending"):
        s.check_proposal(pid, BOB, Wei(ETH))
    assert pid in s.pending
    with pytest.raises(PolicyError, match="no pending"):
        s.confirm_rule(pid, code)
    assert pid not in s.pending


def test_concurrent_reads_give_consistent_answers():
    import threading
    s = Signer(engine(block(value("gt", "1"))))
    results = []

    def go():
        for _ in range(30):
            results.append((s.check_send(BOB, Wei(ETH // 2))[0].allowed,
                            s.check_send(BOB, Wei(2 * ETH))[0].allowed))

    ts = [threading.Thread(target=go) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert set(results) == {(True, False)}


# ---------- fix 4: checksum; fix 2: backup rules + health check; fix 1: ledger sequence / missing / clock ----------

def _write_rules(path, version=2):
    store.save((block(value("gt", "1")),), version, path)


def test_checksum_catches_a_damaged_but_valid_json_file(tmp_path):
    path = tmp_path / "rules.json"
    _write_rules(path)
    path.write_text(path.read_text(encoding="utf-8").replace('"1000000000000000000"', '"9000000000000000000"'),
                    encoding="utf-8")                                   # still valid JSON, still a valid rule
    with pytest.raises(store.StoreError, match="checksum mismatch"):
        store.load(path)


def test_checksum_covers_version_and_missing_checksum_is_refused(tmp_path):
    path = tmp_path / "rules.json"
    _write_rules(path, version=2)
    data = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps({**data, "version": 1}), encoding="utf-8")
    with pytest.raises(store.StoreError, match="checksum mismatch"):
        store.load(path)
    del data["sha256"]
    path.write_text(json.dumps(data), encoding="utf-8")                  # format 4 must carry its checksum
    with pytest.raises(store.StoreError):
        store.load(path)


def test_format_3_still_loads_and_is_rewritten_as_4(tmp_path):
    path = tmp_path / "rules.json"
    d = block(value("gt", "1"))
    path.write_text(json.dumps({"format": 3, "version": 5, "rules": [d.to_json()]}), encoding="utf-8")
    assert store.load(path) == ((d,), 5)
    store.save((d,), 6, path)
    assert json.loads(path.read_text(encoding="utf-8"))["format"] == 4 and store.load(path) == ((d,), 6)


def test_load_error_names_the_backup(tmp_path):
    path = tmp_path / "rules.json"
    _write_rules(path, 1)
    _write_rules(path, 2)                                                 # creates rules.json.bak (version 1)
    path.write_text("garbage", encoding="utf-8")
    with pytest.raises(store.StoreError, match=r"rules\.json\.bak"):
        store.load(path)


def test_damaged_file_never_overwrites_a_good_backup(tmp_path):
    path = tmp_path / "rules.json"
    _write_rules(path, 1)
    _write_rules(path, 2)
    good_bak = (tmp_path / "rules.json.bak").read_text(encoding="utf-8")
    path.write_text("garbage", encoding="utf-8")                          # damaged while the signer runs
    _write_rules(path, 3)                                                 # next confirm saves
    assert (tmp_path / "rules.json.bak").read_text(encoding="utf-8") == good_bak
    assert store.load(path)[1] == 3


def test_health_ok_then_reports_each_problem(tmp_path):
    from signing import health, ledger as ledger_mod
    rules_p, led_p = tmp_path / "rules.json", tmp_path / "sent_log.json"
    assert len(health.problems(rules_p, led_p)) == 2                      # neither exists yet
    store.init(rules_p)
    ledger_mod.init(led_p)
    assert health.problems(rules_p, led_p) == []
    rules_p.write_text("garbage", encoding="utf-8")
    led_p.write_text("garbage", encoding="utf-8")
    out = health.problems(rules_p, led_p)
    assert len(out) == 2 and out[0].startswith("rules.json:") and out[1].startswith("sent_log.json:")
    led_p.unlink()
    assert any("missing" in line and "init" in line for line in health.problems(rules_p, led_p))


def test_health_reports_checksum_failure(tmp_path):
    from signing import health, ledger as ledger_mod
    rules_p, led_p = tmp_path / "rules.json", tmp_path / "sent_log.json"
    _write_rules(rules_p)
    ledger_mod.init(led_p)
    rules_p.write_text(rules_p.read_text(encoding="utf-8").replace('"1000000000000000000"', '"2000000000000000000"'),
                       encoding="utf-8")
    assert any("checksum" in line for line in health.problems(rules_p, led_p))


def test_ledger_sequence_numbers_and_format_1_migration(tmp_path):
    path = tmp_path / "sent_log.json"
    led = Ledger(path)
    led.record(100.0, Wei(1))
    led.record(200.0, Wei(2))
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["format"] == 2 and data["last_seq"] == 2 and [e[2] for e in data["sends"]] == [1, 2]
    old = tmp_path / "old.json"
    old.write_text(json.dumps({"format": 1, "sends": [[1.0, "5"], [2.0, "6"]]}), encoding="utf-8")
    migrated = Ledger(old)
    assert migrated.sends == [(1.0, 5), (2.0, 6)] and migrated.last_seq == 2
    migrated.record(3.0, Wei(7))
    assert json.loads(old.read_text(encoding="utf-8"))["format"] == 2


def test_ledger_detects_removed_entries(tmp_path):
    path = tmp_path / "sent_log.json"
    led = Ledger(path)
    for t in (1.0, 2.0, 3.0):
        led.record(t, Wei(1))
    data = json.loads(path.read_text(encoding="utf-8"))
    for broken in ([data["sends"][0], data["sends"][2]],          # middle removed
                   data["sends"][:2]):                              # tail removed
        path.write_text(json.dumps({**data, "sends": broken}), encoding="utf-8")
        with pytest.raises(store.StoreError, match="missing or out of order"):
            Ledger(path)


def test_ledger_init_never_overwrites(tmp_path):
    from signing import ledger as ledger_mod
    path = tmp_path / "sent_log.json"
    ledger_mod.init(path)
    assert Ledger(path).sends == [] and Ledger(path).last_seq == 0
    with pytest.raises(store.StoreError, match="already exists"):
        ledger_mod.init(path)


def test_ledger_clock_note():
    led = Ledger()
    assert led.clock_note(1000.0) is None
    led.record(1000.0, Wei(1))
    assert led.clock_note(1000.0) is None and led.clock_note(5000.0) is None
    assert "behind" in led.clock_note(400.0)                              # clock now earlier than the last send
    led.record(900.0, Wei(1))                                             # clock went back between two sends
    assert "backwards" in led.clock_note(5000.0)


def test_execute_transaction_approval_expires_at_boundary(tmp_path):
    """BUG-003: now == expires_at is expired (same boundary as approval.node and approve_browser_transfer)."""
    ap = core.create_transaction_approval(BOB, Wei(1), CHAIN_ID, now=NOON - 300.0, ttl_s=300.0)   # expires exactly at NOON
    s = Signer(engine(), ledger=Ledger(tmp_path / "l.json"), clock=lambda: NOON, require_human_approval=True)
    r = s.execute_transaction(BOB, Wei(1), human_approval=ap)
    assert not r.allowed and "approval_expired" in r.errors


def test_confirmed_rule_changes_are_audited():
    """KI-016: confirm_ui / confirm_rule report the change to the audit callback."""
    from signing import PolicyEngine, TransactionSecurityModule
    events = []
    sm = TransactionSecurityModule(PolicyEngine({}), on_audit=lambda e, d: events.append((e, d)))
    proposal = sm.propose_rule(edit(add(block(value("gt", "1")))))
    sm.confirm_ui(proposal.id)
    assert events and events[0][0] == "rule_confirmed" and events[0][1]["via"] == "ui_accept" and events[0][1]["proposal"] == proposal.id
