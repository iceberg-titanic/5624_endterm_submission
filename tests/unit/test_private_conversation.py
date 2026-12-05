"""A private request is a conversation like a normal one: every turn keeps private mode (planner and vault)."""

# TUNABLE PARAMETERS
REQUEST = "privately send 0.01 ETH"
QUESTION = "Who should receive the private payment?"
ANSWER = "bob"

import pytest

from iceberg_engine import EngineError, conversation


@pytest.fixture
def calls(monkeypatch):
    seen = []
    monkeypatch.setattr(conversation, "execute", lambda segments, event, **kw: seen.append(kw) or {"ok": True})
    monkeypatch.setattr(conversation, "_book", lambda: {"bob": "0x" + "b0" * 20})
    monkeypatch.setattr(conversation, "wants_cancel", lambda *a: False)
    monkeypatch.setattr(conversation, "view", lambda conv, book: {"can_submit": False, "notice": None})
    conversation._C.conv = None
    yield seen
    conversation._C.conv = None


def _start(private):
    return conversation.op_start({"segments": [{"source": "user", "content": REQUEST}], "private": private}, None)


def test_private_start_and_answer_both_run_private(calls):
    _start(True)
    conv = conversation._C.conv
    assert conv.private and calls[-1]["private"] is True
    conv.question = QUESTION                     # the planner asked (the real `_finish` hook sets this)
    conversation.op_reply({"revision": conv.revision, "text": ANSWER}, None)
    assert calls[-1]["private"] is True and calls[-1]["planner"] is not None   # the answered turn, still private


def test_normal_conversation_stays_public(calls):
    _start(False)
    assert calls[-1]["private"] is False and conversation._C.conv.private is False


def test_private_must_be_bool(calls):
    with pytest.raises(EngineError):
        _start("yes")
