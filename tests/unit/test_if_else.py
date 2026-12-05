"""if / otherwise plans: `when: {"not": <compare id>}` runs a step only when the compare is false.

Exactly one of the two sends runs. Checked at every layer: the executor runs the right branch, the checker
reads the negated condition back and only accepts it when the user wrote "otherwise", and the access layer
judges the branch that holds on the local balance (and the send step the executor ran)."""

# TUNABLE PARAMETERS
TEXT = "if my balance is less than 0.1 eth then pay 0.0001 eth otherwise pay 0.0002 eth to bob"
LOW, HIGH = 10 ** 16, 10 ** 18            # 0.01 ETH: the "then" branch; 1 ETH: the "otherwise" branch
THEN_WEI, ELSE_WEI = 10 ** 14, 2 * 10 ** 14

import json
from dataclasses import dataclass

import pytest

from agent import graph
from agent.wallet_stub import StubWallet
from core import RawSegment, Segment, Source, Wei, parse_address
from executor import ExecContext, execute
from llm.planner import PLLM


def _sp(text, word, nth=0):
    i = -1
    for _ in range(nth + 1):
        i = text.index(word, i + 1)
    return {"span": {"segment": 0, "start": i, "end": i + len(word), "text": word}}


def _plan(text=TEXT, then_amt="0.0001 eth", else_amt="0.0002 eth", then_when=("ref", "low"), else_when=("not", "low"),
          fn="lt"):
    return {"kind": "plan", "steps": [
        {"id": "bal", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}},
        {"id": "min", "op": "amount", "value": _sp(text, "0.1 eth"), "unit": "ETH"},
        {"id": "low", "op": "compare", "fn": fn, "a": {"ref": "bal"}, "b": {"ref": "min"}},
        {"id": "to", "op": "contact", "name": _sp(text, "bob")},
        {"id": "a1", "op": "amount", "value": _sp(text, then_amt), "unit": "ETH"},
        {"id": "a2", "op": "amount", "value": _sp(text, else_amt), "unit": "ETH"},
        {"id": "tx1", "op": "call", "fn": "send_transaction", "when": dict([then_when]),
         "args": {"to": {"ref": "to"}, "amount": {"ref": "a1"}}},
        {"id": "tx2", "op": "call", "fn": "send_transaction", "when": dict([else_when]),
         "args": {"to": {"ref": "to"}, "amount": {"ref": "a2"}}},
    ]}


def _run(plan, balance, text=TEXT):
    @dataclass
    class Wallet(StubWallet):
        def get_balance(self, address):
            return Wei(balance if address == self.own_address else 0)

    return graph.run([RawSegment(Source.USER, text)], planner=PLLM(lambda s, u, sc: json.dumps(plan)),
                     wallet_factory=Wallet)


def _sent(state):
    return [(c.step_id, c.args["amount"].value.value) for c in state["exec"].calls if c.fn == "send_transaction"]


# ---------------------------------------------------------------- whole pipeline

@pytest.mark.parametrize("balance, step, wei", [(LOW, "tx1", THEN_WEI), (HIGH, "tx2", ELSE_WEI)])
def test_exactly_the_branch_that_holds_is_sent(balance, step, wei):
    state = _run(_plan(), balance)
    assert state["verify"].status == "ok", state["verify"].issues
    assert state["exec"].status == "ok", state["exec"].denial or state["exec"].error
    assert _sent(state) == [(step, wei)]
    assert state["wallet_review"]["review"]["value_wei"] == str(wei)
    skipped = {r.id for r in state["exec"].trace if r.skipped}
    assert skipped == ({"tx2"} if step == "tx1" else {"tx1"})


def test_readback_shows_both_branches_with_their_conditions():
    readback = _run(_plan(), LOW)["verify"].readback
    assert any("0.0001 eth" in r and "only if your balance is less than 0.1 eth" in r for r in readback)
    assert any("0.0002 eth" in r and "only if your balance is at least 0.1 eth" in r for r in readback)


@pytest.mark.parametrize("balance", [LOW, HIGH])
def test_swapped_branch_amounts_are_refused(balance):
    """The plan pays the otherwise amount in the then branch (and the reverse): the access layer refuses."""
    state = _run(_plan(then_amt="0.0002 eth", else_amt="0.0001 eth"), balance)
    assert state["exec"] is None or state["exec"].status != "ok"


def test_an_otherwise_branch_the_user_did_not_ask_for_is_shown():
    """No 'otherwise' word is a guess (the word list may miss one): the user ticks it at approval."""
    text = "if my balance is less than 0.1 eth then pay 0.0001 eth and pay 0.0002 eth to bob"
    state = _run(_plan(text=text), HIGH, text=text)
    w, = [w for w in state["verify"].warnings if w.code == "unexpected_condition"]
    assert w.user_message == "Your message doesn't say 'otherwise'. This sends 0.0002 eth to bob only if your balance is at least 0.1 eth."
    assert "unexpected_condition" not in {i.code for i in state["verify"].issues}


def test_two_sends_on_the_same_branch_are_still_too_many():
    state = _run(_plan(else_when=("ref", "low")), LOW)
    assert "too_many_sends" in {i.code for i in state["verify"].issues}


def test_otherwise_of_an_equality_is_refused():
    text = "if my balance equals 0.1 eth then pay 0.0001 eth otherwise pay 0.0002 eth to bob"
    state = _run(_plan(text=text, fn="eq"), LOW, text=text)
    assert state["verify"].status != "ok"
    assert "bad_when" in {i.code for i in state["verify"].issues}


def test_a_plain_condition_still_works():
    """Regression: the access layer read an amount span with its unit ("0.1 eth") as 0 and refused every
    balance condition."""
    text = "if my balance is less than 0.1 eth then pay 0.0001 eth to bob"
    plan = _plan(text=text, else_amt="0.0001 eth")
    plan["steps"] = [s for s in plan["steps"] if s["id"] not in ("a2", "tx2")]
    state = _run(plan, LOW, text=text)
    assert state["exec"].status == "ok", state["exec"].denial
    assert _sent(state) == [("tx1", THEN_WEI)]


# ---------------------------------------------------------------- executor

def _ctx(balance=LOW):
    return ExecContext(segments=[Segment(Source.USER, TEXT)], own_address=parse_address("0x" + "0a" * 20),
                       contacts={"bob": parse_address("0x" + "b0" * 20)}, get_balance=lambda a: Wei(balance),
                       send_transaction=lambda to, amount: "tx")


@pytest.mark.parametrize("when", [{"not": "bal"}, {"not": "nope"}, {"ref": "low", "not": "low"}, {"maybe": "low"},
                                  {"not": ["low"]}])
def test_malformed_when_is_rejected(when):
    plan = _plan()
    plan["steps"][-1]["when"] = when
    result = execute(plan, _ctx(HIGH))
    assert result.status == "error"


# ---------------------------------------------------------------- access layer pieces

def test_intent_reader_finds_the_otherwise_branch():
    from access_layer.stage4_intent import intent
    it = intent.read(TEXT, [{"id": "bob", "name": "bob", "aliases": ["bob"], "address": "0x" + "b0" * 20}])
    branch = it["condition"]["otherwise"]
    assert it["amounts"][branch["then_index"]]["raw"] == "0.0001 eth"
    assert it["amounts"][branch["else_index"]]["raw"] == "0.0002 eth"
    then = intent.resolve_otherwise(it, lambda c: True)
    assert [a["raw"] for a in then["amounts"] if a["role"] == "send"] == ["0.0001 eth"]
    other = intent.resolve_otherwise(it, lambda c: False)
    assert [a["raw"] for a in other["amounts"] if a["role"] == "send"] == ["0.0002 eth"]
    assert other["condition"]["op"] == "ge" and other["condition"]["branch"] == "otherwise"
    assert intent.resolve_otherwise(it, lambda c: None) is it          # unknown balance: unchanged, rules refuse


@pytest.mark.parametrize("text", ["if my balance is less than 0.1 eth pay 0.0001 eth to bob, nothing else",
                                  "pay 0.0001 eth to bob, otherwise pay 0.0002 eth to bob"])
def test_no_otherwise_branch_without_the_full_shape(text):
    from access_layer.stage4_intent import intent
    it = intent.read(text, [{"id": "bob", "name": "bob", "aliases": ["bob"], "address": "0x" + "b0" * 20}])
    assert not (it["condition"] or {}).get("otherwise")


def test_runner_accepts_only_a_branch_pair():
    from access_layer.stage6_validation.runner import _branch_pair
    send = lambda sid, when: {"id": sid, "op": "call", "fn": "send_transaction", "when": when}
    assert _branch_pair([send("a", {"ref": "c"}), send("b", {"not": "c"})])
    assert not _branch_pair([send("a", {"ref": "c"}), send("b", {"ref": "c"})])
    assert not _branch_pair([send("a", {"ref": "c"}), send("b", {"not": "d"})])
    assert not _branch_pair([send("a", {"ref": "c"}), {"id": "b", "op": "call", "fn": "send_transaction"}])
