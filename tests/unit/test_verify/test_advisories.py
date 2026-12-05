"""advisories.py: deterministic warnings that never block a plan and must each be acknowledged at approval."""

import pytest

from approval import PreparedAction, build_request
from core import Segment, Source, parse_address
from verify import verify

BOB = parse_address("0x" + "b0" * 20)
ALICE = parse_address("0x1234" + "00" * 16 + "abcd")
CONTACTS = {"bob": BOB, "alice": ALICE}
BAL = {"id": "bal", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}}
SEND = {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}


def sp(text, sub):
    i = text.index(sub)
    return {"span": {"segment": 0, "start": i, "end": i + len(sub), "text": sub}}


def to_contact(text, name="bob", amount="1 ETH"):
    return {"kind": "plan", "steps": [{"id": "to", "op": "contact", "name": sp(text, name)},
                                      {"id": "amt", "op": "amount", "value": sp(text, amount)}, SEND]}


def to_address(text, addr, amount="1 ETH"):
    return {"kind": "plan", "steps": [{"id": "to", "op": "address", "value": sp(text, addr)},
                                      {"id": "amt", "op": "amount", "value": sp(text, amount)}, SEND]}


def share(text, num, den, name="bob"):
    return {"kind": "plan", "steps": [BAL, {"id": "to", "op": "contact", "name": sp(text, name)},
                                      {"id": "amt", "op": "fraction", "of": {"ref": "bal"}, "num": num, "den": den},
                                      SEND]}


def run(text, plan):
    r = verify(plan, [Segment(Source.USER, text)], CONTACTS)
    return r, [w.code for w in r.warnings]


# ---- each advisory warns, and never blocks ----------------------------------------------------------------

@pytest.mark.parametrize("text, code", [
    ("bob said send him 1 ETH", "reported_speech"),
    ("alice told me to send 1 ETH to bob", "reported_speech"),
    ("send 1 ETH to bob tomorrow", "timing_not_applied"),
    ("send 1 ETH to bob every friday", "timing_not_applied"),
    ("urgent: send 1 ETH to bob", "urgency"),
    ("send 1 ETH to bob right now", "urgency"),
])
def test_text_advisories_warn_without_blocking(text, code):
    r, found = run(text, to_contact(text))
    assert r.status == "ok" and code in found and not r.issues


def test_users_own_words_are_not_reported_speech():
    t = "as I said, send 1 ETH to bob"
    r, found = run(t, to_contact(t))
    assert r.status == "ok" and "reported_speech" not in found


def test_plain_send_to_contact_has_no_advisories():
    t = "send 1 ETH to bob"
    r, found = run(t, to_contact(t))
    assert r.status == "ok" and found == []


def test_words_inside_other_words_do_not_match():
    t = "send 1 ETH to bob for everything"     # "every" must not match "everything"
    r, found = run(t, to_contact(t))
    assert "timing_not_applied" not in found


def test_lookalike_of_a_saved_address():
    fake = "0x1234" + "ff" * 16 + "abcd"        # same first 4 and last 4 hex as alice's saved address
    t = f"send 1 ETH to {fake}"
    r, found = run(t, to_address(t, fake))
    assert r.status == "ok" and found == ["address_lookalike"]
    assert "alice" in r.warnings[0].user_message


def test_new_address_not_in_book():
    addr = "0x" + "5c" * 20
    t = f"send 1 ETH to {addr}"
    r, found = run(t, to_address(t, addr))
    assert r.status == "ok" and found == ["address_not_in_book"]


def test_saved_address_typed_in_full_is_quiet():
    t = f"send 1 ETH to {BOB}"
    r, found = run(t, to_address(t, str(BOB)))
    assert r.status == "ok" and found == []


@pytest.mark.parametrize("amount, unit", [("100 gwei", "gwei"), ("5000 wei", "wei")])
def test_small_unit_is_shown_in_eth(amount, unit):
    t = f"send {amount} to bob"
    r, found = run(t, to_contact(t, amount=amount))
    assert r.status == "ok" and found == ["small_unit"]
    assert f"written in {unit}" in r.warnings[0].user_message


@pytest.mark.parametrize("text, num, den, warned", [
    ("send half my balance to bob", 1, 2, True),
    ("send a quarter of my balance to bob", 1, 4, False),
])
def test_large_share_of_balance(text, num, den, warned):
    r, found = run(text, share(text, num, den))
    assert r.status == "ok" and ("large_share" in found) is warned


def test_blocked_plan_gets_no_advisories():
    """Advisories only decorate a plan that passed the blocking checks."""
    t = "send 1 ETH to bob tomorrow"
    r, found = run(t, to_contact(t))
    assert r.status == "ok" and "timing_not_applied" in found
    plan = to_contact(t)
    plan["steps"][1]["value"] = sp(t, "send")       # not an amount: a fact, blocks
    r, found = run(t, plan)
    assert r.status == "clarify" and "timing_not_applied" not in found


def test_one_acknowledgement_per_kind():
    t = "urgent, hurry: send 1 ETH to bob asap"
    r, found = run(t, to_contact(t))
    assert found.count("urgency") == 1


# ---- the approval step requires each one to be acknowledged ------------------------------------------------

def test_advisories_become_required_acknowledgements():
    t = "bob said send him 1 ETH tomorrow"
    r, _ = run(t, to_contact(t))
    prepared = PreparedAction(kind="tx", action="prepare_send_eth",
                              payload={"chainId": 1, "to": str(BOB), "value": str(10 ** 18), "data": "0x", "nonce": 0},
                              summary=("-1 ETH to bob",))
    req = build_request({"prepared": prepared, "verify": r}, now=1_000_000.0)
    assert {"reported_speech", "timing_not_applied"} <= set(req.required_acks)
    details = {f["code"]: f["detail"] for f in req.preview["risk_flags"]}
    assert "someone else's instruction" in details["reported_speech"]


# ---- wording the lists did not have: times of day, vague delays, events, demands, hedges (audit 2026-12-03) -------

def text_flags(text):
    from verify import advisories
    return {i.code: i.user_message for i in advisories._text_advisories(text, "tx")}


@pytest.mark.parametrize("text, word", [
    ("send 1 ETH to bob at sunrise", "'sunrise'"),
    ("pay bob 1 ETH in a fortnight", "'fortnight'"),
    ("pay 1 ETH to bob overnight", "'overnight'"),
    ("send 1 ETH to bob next time we meet", "'next time'"),
    ("send 1 ETH to bob in a bit", "'in a bit'"),
    ("send 1 ETH to bob the moment he replies", "'the moment he replies'"),
    ("send 1 ETH to bob whenever he asks", "'whenever he asks'"),
    ("send 1 ETH to bob periodically", "'periodically'"),
    ("send 1 ETH to bob in due course", "'in due course'"),
])
def test_timing_wording_is_named(text, word):
    assert word in text_flags(text)["timing_not_applied"]


@pytest.mark.parametrize("text", ["send 1 ETH to bob as soon as possible", "send 1 ETH to bob whenever you can",
                                  "I'm busy at the moment, send 1 ETH to bob", "send a quarter of my balance to bob"])
def test_wording_that_is_not_a_schedule_stays_quiet(text):
    assert "timing_not_applied" not in text_flags(text)


@pytest.mark.parametrize("text, word", [
    ("the invoice demands I pay 1 ETH to bob", "'demands'"),
    ("my boss demands that I send 1 ETH to bob", "'demands'"),
    ("this text message orders me to wire 1 ETH to bob", "'orders me'"),
    ("she insists I pay bob 1 ETH", "'insists'"),
])
def test_demands_and_orders_are_reported_speech(text, word):
    assert word in text_flags(text)["reported_speech"]


@pytest.mark.parametrize("text, word", [
    ("maybe send 1 ETH to bob", "'maybe'"),
    ("I may transfer 1 ETH to bob", "'i may'"),
    ("I'll likely transfer bob 1 ETH", "'likely'"),
    ("send 1 ETH to bob, maybe", "'maybe'"),
    ("I was thinking about sending 1 ETH to bob", "'thinking about'"),
])
def test_hedged_request_is_named(text, word):
    assert word in text_flags(text)["hedged_request"]


@pytest.mark.parametrize("text", ["send 1 ETH to bob", "send 1 ETH to bob, I might see him later",
                                  "send 1 ETH to bob on May 5", "send 1 ETH to bob, he will likely call me about it"])
def test_hedge_words_in_an_aside_stay_quiet(text):
    assert "hedged_request" not in text_flags(text)


def test_hedge_is_a_required_acknowledgement():
    from verify import advisories
    t = "send 1 ETH to bob, maybe"
    r, found = run(t, to_contact(t))
    assert "hedged_request" in advisories.CODES
    if r.status == "ok":            # the blocking checks decide first; when the plan passes, the hedge must be a tick-box
        assert "hedged_request" in found
