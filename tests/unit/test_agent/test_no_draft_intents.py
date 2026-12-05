"""A planner question about a wrap, Aave or NFT request stays the planner's question. The transfer-draft model read
"wrap some eth" and "borrow some eth from aave" as transfers, and the user was asked "How much would you like to
send?" / "Who should receive the transfer? 'aave' is not a saved contact." (real-model run, qwen3.5:4b)."""
import pytest

from agent import clarification
from agent.conversation import Conversation
from core import RawSegment, Source
from iceberg_engine import conversation as engine_conv


def _asked(intents, question):
    c = Conversation((None, "", False))
    record = {"pllm": {"kind": "clarify", "message": question, "intents": list(intents),
                       "ask": {"asks_for": ["amount"]}}, "verify": None, "exec": None}
    c.take_question(record)
    return c


def test_the_run_record_intents_are_kept_with_the_question():
    c = _asked(["wrap"], "How much ETH would you like to wrap?")
    assert c.intents == ("wrap",) and c.question


@pytest.mark.parametrize("intents, question", [
    (["wrap"], "How much ETH would you like to wrap?"),
    (["protocol"], "How much ETH would you like to borrow from Aave?"),
    (["nft"], "Which NFT should I send?"),
])
def test_no_transfer_draft_for_wallet_actions_that_are_not_transfers(monkeypatch, intents, question):
    monkeypatch.setattr(clarification, "draft_from_request", lambda *a, **k: pytest.fail("draft model called"))
    c = _asked(intents, question)
    engine_conv._adopt(c, {})
    assert c.question.startswith(question) and not c.transfer


def test_a_payment_question_still_becomes_a_draft(monkeypatch):
    called = []
    monkeypatch.setattr(clarification, "draft_from_request", lambda *a, **k: called.append(a) or False)
    c = _asked(["eth_payment"], "How much ETH should I send to bob?")
    c.original = [RawSegment(Source.USER, "send some eth to bob")]
    engine_conv._adopt(c, {})
    assert called
