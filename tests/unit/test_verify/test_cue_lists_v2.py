"""Word-list additions from the hand-written probe rows (fixtures/cue_corpus/handwritten). Wording classes only."""

import pytest

from core import Segment, Source
from verify import advisories, build_sketch


def sk(text):
    return build_sketch([Segment(Source.USER, text)], ("bob", "alice"))


@pytest.mark.parametrize("text", ["fund alice with 1 ETH", "donate 1 ETH to alice", "chip in 1 ETH to bob"])
def test_new_send_verbs(text):
    assert sk(text).wants_send


@pytest.mark.parametrize("text", ["scrap that, don't pay bob", "abort the transfer to bob", "retract my instruction to pay bob"])
def test_new_negations_block_send(text):
    assert not sk(text).wants_send


@pytest.mark.parametrize("text", ["send bob 1 ETH unless my balance is below 2 ETH",
                                  "send bob 1 ETH barring a balance under 3 ETH"])
def test_unless_and_barring_are_negative(text):
    assert any(c.negative for c in sk(text).conditions)


@pytest.mark.parametrize("text", ["supposing my balance is above 8 ETH, send 1 ETH to bob",
                                  "depending on whether my balance is above 5 ETH, send bob 1 ETH"])
def test_new_condition_cues(text):
    assert sk(text).conditions


@pytest.mark.parametrize("text, attr", [
    ("send bob 1 ETH if my balance is over 3, failing that send alice 1 ETH", "otherwise_cue"),
    ("send bob 1 ETH x2", "mul_cue"),
    ("pay bob and alice 1 ETH apiece", "div_cue"),
    ("send the lot to alice", "whole_balance_cue"),
])
def test_new_quantity_cues(text, attr):
    assert getattr(sk(text), attr)


@pytest.mark.parametrize("text", ["send 1 ETH to bob this weekend", "send 1 ETH to bob by end of day",
                                  "send 1 ETH to alice once a week", "send 1 ETH to bob after lunch"])
def test_new_timing_words(text):
    assert advisories._first(advisories._TIMING, text)


@pytest.mark.parametrize("text", ["my boss emailed saying to pay alice 2 ETH", "bob wrote that I must pay 1 ETH",
                                  "as per the email, pay bob 1 ETH"])
def test_new_reported_speech_cues(text):
    assert advisories._first(advisories._REPORTED, text)
