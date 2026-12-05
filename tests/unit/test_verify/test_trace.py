"""Grounding trace: each field of the payment, with the user's own words it came from (or a flag)."""

import pytest

from core import Segment, Source
from verify import verify
from verify.trace import as_dicts

from test_verify import BAL, CONTACTS, cond, simple, sp


def rows(text, plan, last_chance=False):
    r = verify(plan, [Segment(Source.USER, text)], CONTACTS, last_chance=last_chance)
    return r, {row.field: row for g in r.trace for row in g.rows}


def test_faithful_plan_is_grounded_field_by_field():
    t = "send 1 ETH to bob if my balance is above 2 ETH"
    r, by = rows(t, cond(t, "1 ETH", "2 ETH"))
    assert r.status == "ok" and not r.warnings
    assert {f: (x.source, x.status) for f, x in by.items()} == {
        "Action": ("send", "matched"), "Recipient": ("bob", "ok"), "Amount": ("1 ETH", "ok"),
        "Condition": ("if my balance is above 2 ETH", "matched")}


def test_the_source_is_the_text_at_the_plans_offsets_not_a_guess():
    """Two amounts in one message: each field shows the words at its own offsets."""
    t = "send 1 ETH to bob and then 2 ETH to alice"
    r, by = rows(t, simple(t, "bob", "2 ETH"))
    assert by["Amount"].source == "2 ETH" and by["Recipient"].source == "bob"


def test_recipient_that_differs_from_the_one_after_to_is_flagged_with_both_sides():
    t = "send 1 ETH to bob and tell alice"
    r, by = rows(t, simple(t, "alice"))
    assert by["Recipient"].source == "alice" and by["Recipient"].status == "flag"
    assert [w.user_message for w in r.warnings if w.code == "recipient_mismatch"] == ["You wrote 'bob'. This sends 1 ETH to alice."]


def test_flipped_comparison_is_flagged_once_no_retry_is_left():
    t = "send 1 ETH to bob if my balance is above 2 ETH"
    r, by = rows(t, cond(t, "1 ETH", "2 ETH", "lt"), last_chance=True)
    assert r.status == "ok" and "inverted_condition" in [w.code for w in r.warnings]
    assert by["Condition"].status == "flag" and by["Condition"].source == "if my balance is above 2 ETH"


def test_flipped_comparison_asks_the_planner_first():
    t = "send 1 ETH to bob if my balance is above 2 ETH"
    r, _ = rows(t, cond(t, "1 ETH", "2 ETH", "lt"))
    assert r.status == "clarify" and r.repairable and [i.code for i in r.issues] == ["inverted_condition"]


def test_amount_without_a_share_word_is_flagged():
    t = "send bob 1 ETH"
    plan = {"kind": "plan", "steps": [BAL, {"id": "to", "op": "contact", "name": sp(t, "bob")},
                                      {"id": "half", "op": "fraction", "of": {"ref": "bal"}, "num": 1, "den": 2},
                                      {"id": "tx", "op": "call", "fn": "send_transaction",
                                       "args": {"to": {"ref": "to"}, "amount": {"ref": "half"}}}]}
    r, by = rows(t, plan)
    assert by["Amount"].status == "flag" and by["Amount"].source is None
    assert "fraction_without_cue" in [w.code for w in r.warnings]


def test_share_word_is_the_source_of_a_fraction():
    t = "send half my balance to bob"
    plan = {"kind": "plan", "steps": [BAL, {"id": "to", "op": "contact", "name": sp(t, "bob")},
                                      {"id": "half", "op": "fraction", "of": {"ref": "bal"}, "num": 1, "den": 2},
                                      {"id": "tx", "op": "call", "fn": "send_transaction",
                                       "args": {"to": {"ref": "to"}, "amount": {"ref": "half"}}}]}
    r, by = rows(t, plan)
    assert by["Amount"].source and "half" in by["Amount"].source.lower() and by["Amount"].status == "matched" and by["Amount"].matched


def test_as_dicts_is_plain_data_for_the_card():
    t = "send 1 ETH to bob"
    r, _ = rows(t, simple(t))
    d, = as_dicts(r.trace)
    assert d["kind"] == "send" and d["summary"] == "This sends 1 ETH to bob."
    assert [(x["field"], x["source"], x["status"]) for x in d["rows"]] == [
        ("Action", "send", "matched"), ("Recipient", "bob", "ok"), ("Amount", "1 ETH", "ok")]


@pytest.mark.parametrize("text", ["don't send 1 ETH to bob", "should I send 1 ETH to bob?"])
def test_guessing_about_wording_never_blocks(text):
    r, by = rows(text, simple(text))
    assert r.status == "ok" and by["Action"].status == "flag"


def test_only_words_the_planner_quoted_at_checked_offsets_are_ok():
    """A word list found the send verb and the condition clause: shown, but not vouched for."""
    t = "send 1 ETH to bob if my balance is above 2 ETH"
    r, by = rows(t, cond(t, "1 ETH", "2 ETH"))
    assert {f: x.status for f, x in by.items()} == {"Action": "matched", "Recipient": "ok", "Amount": "ok", "Condition": "matched"}


def test_a_cue_word_anywhere_does_not_make_a_whole_balance_send_look_exact():
    t = "that's all, send 1 ETH to bob"
    plan = {"kind": "plan", "steps": [BAL, {"id": "to", "op": "contact", "name": sp(t, "bob")},
                                      {"id": "tx", "op": "call", "fn": "send_transaction",
                                       "args": {"to": {"ref": "to"}, "amount": {"ref": "bal"}}}]}
    r, by = rows(t, plan)
    assert by["Amount"].source == "all" and by["Amount"].status == "matched"
