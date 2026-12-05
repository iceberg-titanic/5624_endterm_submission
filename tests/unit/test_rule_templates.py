"""UI rule templates (fixtures/ui/rule_templates.py): form values -> exact rule JSON the signer accepts and enforces."""

import pytest

from core import Wei, parse_address
from signing import PolicyEngine, make_resolver
from fixtures.ui import rule_templates as rt

ETH = 10 ** 18
BOB = parse_address("0x" + "b0" * 20)
ALICE = parse_address("0x" + "a1" * 20)
OTHER = parse_address("0x" + "22" * 20)
CONTACTS = {"Bob": BOB, "Alice": ALICE}
NOON = 12 * 3600.0

# SMT check: skip if cedar solver not available (binary + module)
import shutil
_cedar_bin = shutil.which("cedar")
try:
    from signing.smt import parse_output
    _smt_available = _cedar_bin is not None
except Exception:
    _smt_available = False

needs_cedar = pytest.mark.skipif(not _smt_available, reason="Cedar solver not available")


def accepted(rule):
    """The signer accepts the rule; returns (engine with it committed, readback line)."""
    e = PolicyEngine(CONTACTS, smt_enabled=False)
    p = e.propose(rt.add_edit(rule))
    e.commit(p)
    return e, p.readback[0]


def ok(e, to, wei, now=NOON, spent=0):
    return e.authorize(to, Wei(wei), Wei(spent), now).allowed


def test_max_per_tx_anyone_keeps_exact_amount_text():
    rule = rt.max_per_tx(" 1.5 ", "ETH")
    assert rule["conditions"][0]["value"] == {"amount": "1.5", "unit": "ETH"}       # copied, not converted
    e, line = accepted(rule)
    assert "1.5 ETH" in line and ok(e, BOB, 3 * ETH // 2) and not ok(e, BOB, 3 * ETH // 2 + 1)


@pytest.mark.parametrize("scope, kw, blocked, free", [
    (rt.A_CONTACT, {"contact": "Bob"}, BOB, ALICE),
    (rt.AN_ADDRESS, {"address": str(OTHER)}, OTHER, BOB),
    (rt.NOT_CONTACTS, {}, OTHER, BOB),
])
def test_max_per_tx_scopes(scope, kw, blocked, free):
    e, _ = accepted(rt.max_per_tx("1", "ETH", scope, **kw))
    assert not ok(e, blocked, 2 * ETH) and ok(e, blocked, ETH) and ok(e, free, 2 * ETH)


def test_daily_limit():
    e, line = accepted(rt.daily_limit("2", "ETH"))
    assert "24h" in line and ok(e, BOB, ETH, spent=ETH) and not ok(e, BOB, ETH + 1, spent=ETH)


def test_block_recipient():
    e, _ = accepted(rt.block_recipient(rt.A_CONTACT, contact="Alice"))
    assert not ok(e, ALICE, 1) and ok(e, BOB, 1)
    e, _ = accepted(rt.block_recipient(rt.AN_ADDRESS, address=str(OTHER)))
    assert not ok(e, OTHER, 1) and ok(e, ALICE, 1)


def test_only_recipients():
    e, _ = accepted(rt.only_recipients(["Bob"]))
    assert ok(e, BOB, 1) and not ok(e, ALICE, 1) and not ok(e, OTHER, 1)
    e, _ = accepted(rt.only_recipients(whole_book=True))
    assert ok(e, ALICE, 1) and not ok(e, OTHER, 1)
    e, _ = accepted(rt.only_recipients(addresses=[str(OTHER), " "], whole_book=True))
    assert ok(e, ALICE, 1) and ok(e, OTHER, 1) and not ok(e, parse("0x" + "33" * 20), 1)


def parse(a):
    from core import parse_address
    return parse_address(a)


def test_quiet_hours_wraps_midnight():
    e, _ = accepted(rt.quiet_hours(22, 6))
    hours = {h: ok(e, BOB, 1, now=h * 3600.0) for h in range(24)}
    assert [h for h, a in hours.items() if not a] == [0, 1, 2, 3, 4, 5, 22, 23]


def test_advanced_exact_json():
    e, _ = accepted(rt.advanced('[{"field_source": "ethereum_transaction", "field": "value", '
                                '"operator": "gte", "value": {"amount": "3", "unit": "ETH"}}]'))
    assert ok(e, BOB, 3 * ETH - 1) and not ok(e, BOB, 3 * ETH)


@pytest.mark.parametrize("make, match", [
    (lambda: rt.max_per_tx("", "ETH"), "amount"),
    (lambda: rt.max_per_tx("1", "BTC"), "unit"),
    (lambda: rt.max_per_tx("1", "ETH", rt.AN_ADDRESS, address=" "), "address"),
    (lambda: rt.block_recipient(rt.ANYONE), "recipient must be"),
    (lambda: rt.only_recipients(), "at least one"),
    (lambda: rt.only_recipients(addresses=[str(OTHER)] * 21), "at most"),
    (lambda: rt.quiet_hours(5, 5), "differ"),
    (lambda: rt.quiet_hours(1, 0), "split"),
    (lambda: rt.advanced("{"), "valid JSON"),
    (lambda: rt.advanced('{"a": 1}'), "list"),
])
def test_incomplete_forms_raise(make, match):
    with pytest.raises(rt.TemplateError, match=match):
        make()


def test_remove_edit():
    e, _ = accepted(rt.daily_limit("2", "ETH"))
    rid = e.rules[0].id
    p = e.propose(rt.remove_edit(rid))
    assert p.loosens and p.new_rules == ()


def test_replace_edit_is_one_atomic_proposal():
    e, _ = accepted(rt.max_per_tx("5", "ETH"))
    old = e.rules[0].id
    p = e.propose(rt.replace_edit(old, rt.max_per_tx("1", "ETH")))
    assert [l.split(" (")[0] for l in p.readback[:2]] == ["REMOVE", "ADD"]
    e.commit(p)
    assert len(e.rules) == 1 and e.rules[0].id != old
    assert ok(e, BOB, ETH) and not ok(e, BOB, ETH + 1)


@needs_cedar
def test_replace_edit_loosens_only_when_it_does():
    e = PolicyEngine(CONTACTS)                                      # solver on: loosens is exact
    e.commit(e.propose(rt.add_edit(rt.max_per_tx("5", "ETH"))))
    assert not e.propose(rt.replace_edit(e.rules[0].id, rt.max_per_tx("1", "ETH"))).loosens
    assert e.propose(rt.replace_edit(e.rules[0].id, rt.max_per_tx("9", "ETH"))).loosens
