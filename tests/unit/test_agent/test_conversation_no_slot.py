"""BUG-020: a checker block with no fillable merge slot (tool_not_requested, ...) ends the turn with a retype
message instead of opening an answer box; blocks that a typed value can fix still ask."""

import pytest

from agent.conversation import NO_SLOT_CODES, RETYPE_HINT, Conversation
from iceberg_engine import conversation as engine_conversation

MSG = "Your request does not ask me to read that data."


def record(*codes, message=MSG):
    return {"verify": {"status": "clarify", "message": message, "issues": [{"code": c} for c in codes]}}


@pytest.mark.parametrize("code", sorted(NO_SLOT_CODES))
def test_no_slot_block_is_terminal(code):
    conv = Conversation((None, "", False))
    conv.take_question(record(code))
    assert conv.question == "" and conv.ask is None
    assert conv.terminal == MSG + RETYPE_HINT


@pytest.mark.parametrize("codes", [("unknown_contact",), ("span_mismatch",), ("tool_not_requested", "unknown_contact"), ()])
def test_fillable_or_mixed_block_still_asks(codes):
    conv = Conversation((None, "", False))
    conv.take_question(record(*codes))
    assert conv.question == MSG and conv.terminal == ""


def test_terminal_state_resets_on_the_next_run():
    conv = Conversation((None, "", False))
    conv.take_question(record("tool_not_requested"))
    conv.take_question({"verify": {"status": "ok"}})
    assert conv.terminal == "" and conv.question == ""


def test_engine_closes_the_conversation_and_shows_the_notice():
    conv = Conversation((None, "", False))
    engine_conversation._C.conv = conv
    conv.take_question(record("tool_not_requested"))
    result = engine_conversation._result(conv, {}, run={"run_id": "r"})
    assert result["conversation"] is None and result["notice"] == MSG + RETYPE_HINT and result["run"] == {"run_id": "r"}
    assert engine_conversation._C.conv is None
