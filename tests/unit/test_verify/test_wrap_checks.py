"""Wrap / unwrap plans in the verifier: odd readings become approval tick boxes (warnings), never a clarify."""
import pytest

from core import Segment, Source
from verify import verify


def _wrap(fn, amount, sid="w"):
    return {"id": sid, "op": "call", "fn": fn, "args": {"amount": {"span": {"segment": 0, "text": amount}}}}


def _verify(text, *steps):
    return verify({"kind": "plan", "steps": list(steps)}, [Segment(Source.USER, text)], {}, policy_wallet=True)


def _codes(r):
    return sorted(w.code for w in r.warnings)


@pytest.mark.parametrize("text, step", [
    ("wrap 0.01 eth", _wrap("prepare_wrap_eth", "0.01")),
    ("pls wrap 0.5 ether into weth", _wrap("prepare_wrap_eth", "0.5")),
    ("convert 0.2 eth to weth", _wrap("prepare_wrap_eth", "0.2")),
    ("unwrap 0.3 weth", _wrap("prepare_unwrap_weth", "0.3")),
    ("turn my 0.01 weth back into eth", _wrap("prepare_unwrap_weth", "0.01")),
    ("wrap 0.01 into weth", _wrap("prepare_wrap_eth", "0.01")),
])
def test_matching_wraps_pass_with_no_tick_box(text, step):
    r = _verify(text, step)
    assert r.status == "ok" and r.warnings == (), r.warnings


@pytest.mark.parametrize("text, step, codes", [
    # wrong direction: the unit names the other side (verb "turn" fits both)
    ("turn my 0.01 weth back into eth", _wrap("prepare_wrap_eth", "0.01"), ["wrap_unit"]),
    ("convert 0.2 eth to weth", _wrap("prepare_unwrap_weth", "0.2"), ["wrap_unit"]),
    # wrong direction with the other verb: both boxes
    ("unwrap 0.3 weth", _wrap("prepare_wrap_eth", "0.3"), ["wrap_unit", "wrap_verb"]),
    # another token, after the amount or bound inside it
    ("wrap 5 usdc pls", _wrap("prepare_wrap_eth", "5"), ["wrap_unit"]),
    ("wrap 5 usdc pls", _wrap("prepare_wrap_eth", "5 usdc"), ["wrap_unit"]),
    # no wrap word at all
    ("send bob 0.01 eth", _wrap("prepare_wrap_eth", "0.01"), ["wrap_verb"]),
])
def test_odd_wraps_pass_with_tick_boxes(text, step, codes):
    r = _verify(text, step)
    assert r.status == "ok", r.issues
    assert _codes(r) == codes
    assert all(not w.blocking for w in r.warnings)


def test_the_unit_box_names_what_the_user_wrote():
    r = _verify("wrap 5 usdc pls", _wrap("prepare_wrap_eth", "5"))
    assert "'5 usdc'" in r.warnings[0].user_message and "5 ETH" in r.warnings[0].user_message


def test_two_wallet_actions_keep_the_first_and_say_so():
    r = _verify("wrap 0.01 eth and unwrap 0.02 weth",
                _wrap("prepare_wrap_eth", "0.01", "a"), _wrap("prepare_unwrap_weth", "0.02", "b"))
    assert r.status == "ok" and _codes(r) == ["wrap_one_action"]
    assert [s["id"] for s in r.plan["steps"]] == ["a"]


def test_no_amount_is_still_asked_for():
    r = _verify("wrap some eth", _wrap("prepare_wrap_eth", "some"))
    assert r.status == "clarify" and [i.code for i in r.issues] == ["missing_amount"]


def test_wrap_warnings_become_required_ticks_at_approval():
    from approval.request import _amount_flags
    r = _verify("unwrap 0.3 weth", _wrap("prepare_wrap_eth", "0.3"))
    flags = _amount_flags({"verify": r})
    assert {f["code"] for f in flags} == {"wrap_unit", "wrap_verb"} and all(f["high"] for f in flags)
