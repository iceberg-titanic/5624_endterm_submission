"""Word lists changed after the public-data evaluation (fixtures/cue_corpus): timing patterns, send verbs and idioms,
reports of past actions, more negation words. Every case here is a wording class, not a sentence from the data."""

import pytest

from core import Segment, Source
from verify import advisories, build_sketch, verify
from verify.trace import as_dicts

from test_verify import CONTACTS, simple


def timing(text):
    return advisories._first(advisories._TIMING, text)


@pytest.mark.parametrize("text, word", [
    ("send 1 ETH to bob at 5pm", "5pm"),
    ("send 1 ETH to bob at 17:30", "17:30"),
    ("send 1 ETH to bob at 7:25 p.m.", "7:25 p.m."),
    ("send 1 ETH to bob in 7 days", "in 7 days"),
    ("send 1 ETH to bob in two hours", "in two hours"),
    ("send 1 ETH to bob by Friday", "by friday"),
    ("send 1 ETH to bob on November 4th", "november 4th"),
    ("send 1 ETH to bob on 3rd of May", "3rd of may"),
    ("send 1 ETH to bob next Monday", "next monday"),
    ("send 1 ETH to bob tomorrow", "tomorrow"),                 # unchanged
])
def test_timing_patterns_are_found(text, word):
    assert timing(text) == word


@pytest.mark.parametrize("text", [
    "send 1.50 ETH to bob",                       # a decimal is not a clock time
    "send 5 ETH to bob",
    "send 10 ETH to bob in one go",
    "send 2 ETH to 0x" + "ab" * 20,
    "my card was stolen this afternoon",          # past; not a scheduling word
    "send 1 ETH to bob, I have 25 left",
])
def test_timing_patterns_stay_quiet(text):
    assert timing(text) is None


def verbs(text):
    return [(v.word, v.negated, v.question, v.reported) for v in build_sketch([Segment(Source.USER, text)], CONTACTS).send_verbs]


@pytest.mark.parametrize("text, word", [
    ("make a payment of 1 ETH to bob", "make a payment"),
    ("please make the transfer to bob", "make the transfer"),
    ("resend 1 ETH to bob", "resend"),
])
def test_added_send_verbs(text, word):
    (w, negated, question, reported), = verbs(text)
    assert (w, negated, question, reported) == (word, False, False, False)


@pytest.mark.parametrize("text", [
    "my credit card was stolen",
    "let's move on to something else",
    "I'm looking forward to it",
    "can you give me the list of my contacts",
])
def test_idioms_are_not_send_verbs(text):
    assert verbs(text) == []


def test_a_real_verb_next_to_an_idiom_still_counts():
    assert [v[0] for v in verbs("pay my credit card bill, send 1 ETH to bob")] == ["pay", "send"]
    assert [v[0] for v in verbs("credit bob 1 ETH")] == ["credit"]


@pytest.mark.parametrize("text", [
    "I tried to send the money and it wasn't sent",
    "i made a transfer 7 days ago and it is still pending",
    "the transfer didn't go through",
])
def test_report_of_a_past_action_is_not_an_instruction(text):
    sk = build_sketch([Segment(Source.USER, text)], CONTACTS)
    assert sk.send_verbs and all(v.reported for v in sk.send_verbs) and not sk.wants_send


@pytest.mark.parametrize("text", ["send 1 ETH to bob", "please transfer 2 ETH to alice tomorrow", "pay bob 1 ETH, thanks"])
def test_a_plain_instruction_is_not_a_report(text):
    sk = build_sketch([Segment(Source.USER, text)], CONTACTS)
    assert sk.wants_send and not any(v.reported for v in sk.send_verbs)


def test_a_planned_send_from_a_report_gets_a_tick_box_not_a_block():
    t = "i tried to send 1 ETH to bob and it didn't go through"
    r = verify(simple(t, "bob"), [Segment(Source.USER, t)], CONTACTS)
    assert r.status == "ok" and [w.code for w in r.warnings] == ["reported_action"]
    action = next(row for g in as_dicts(r.trace) for row in g["rows"] if row["field"] == "Action")
    assert action["status"] == "flag"


@pytest.mark.parametrize("text", [
    "I refuse to send 1 ETH to bob",
    "nobody should send 1 ETH to bob",
    "neither pay bob nor alice",
    "I am unable to send 1 ETH to bob",
])
def test_added_negation_words_negate_the_verb(text):
    assert any(v[1] for v in verbs(text))
