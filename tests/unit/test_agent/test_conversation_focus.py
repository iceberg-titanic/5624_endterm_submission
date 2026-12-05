"""Checker questions name what was kept, and an unusable answer re-asks that question instead of starting over."""

# TUNABLE PARAMETERS
REQUEST = "pay 0.0000 eth to acc1 for me plz"
ANSWER = "sorry i meant 0-0.01"
ZERO = "The amount must be greater than zero, so nothing was sent."
GENERIC = "I couldn't work out the payment from your message, so nothing was sent."

import json

from agent.conversation import Conversation, field_question
from core import RawSegment, Source


def _blocked_amount():
    return {"status": "clarify", "message": ZERO, "issues": [{"code": "non_positive_amount"}],
            "grounding": [{"step": "tx", "rows": [{"field": "Recipient", "value": "acc1", "status": "ok"},
                                                  {"field": "Amount", "value": "0.0000 eth", "status": "block"}]}]}


def _lost():
    return {"status": "clarify", "message": GENERIC, "issues": [{"code": "missing_send"}], "grounding": []}


def test_blocked_amount_asks_how_much_to_the_kept_recipient():
    assert field_question(_blocked_amount()) == "How much should go to acc1? Type the amount with its unit."


def test_no_single_blocked_field_gives_no_targeted_question():
    assert field_question(_lost()) == ""
    two = _blocked_amount()
    two["grounding"][0]["rows"][0]["status"] = "block"
    assert field_question(two) == ""


def test_unusable_answer_reasks_the_targeted_question_with_the_answer_quoted():
    conv = Conversation((None, "", False))
    conv.original = [RawSegment(Source.USER, REQUEST)]
    conv.take_question({"verify": _blocked_amount()})
    assert conv.question.startswith(ZERO) and "acc1" in conv.question
    conv.answer(ANSWER)
    conv.take_question({"verify": _lost()})
    assert conv.question == f"I couldn't use your answer “{ANSWER}”, so nothing was sent. How much should go to acc1? " \
                            "Type the amount with its unit."


def test_generic_question_stays_when_nothing_was_asked_before():
    conv = Conversation((None, "", False))
    conv.original = [RawSegment(Source.USER, REQUEST)]
    conv.take_question({"verify": _lost()})
    assert conv.question == GENERIC


def test_blocked_plan_is_kept_and_reaches_the_planner_with_the_answer():
    from core import Segment
    from llm import PLLM
    plan = {"kind": "plan", "steps": [{"id": "tx", "op": "call", "fn": "send_transaction", "args": {}}]}
    conv = Conversation((None, "", False))
    conv.original = [RawSegment(Source.USER, REQUEST)]
    conv.take_question({"pllm": {"kind": "plan", "plan": plan}, "verify": _blocked_amount()})
    assert conv.last_plan == plan
    _, questions = conv.answer(ANSWER)
    conv.take_question({"pllm": {"kind": "plan", "plan": {"kind": "plan", "steps": [{"id": "x"}]}}, "verify": _lost()})
    assert conv.last_plan == plan            # a broken plan does not replace the one the question was about

    seen = {}

    def chat(system, prompt, schema):
        seen.update(json.loads(prompt))
        return '{"kind":"clarify","question":"Which exact amount of ETH should go to acc1?","asks_for":["amount"]}'

    PLLM(chat, questions=questions, previous_plan=conv.last_plan, route_chat=False).plan(
        [Segment(Source.USER, REQUEST), Segment(Source.USER, ANSWER)], ["acc1"])
    assert seen["follow_up"]["previous_plan"] == plan and "previous_plan" in seen["follow_up"]["task"]


def test_previous_plan_is_ignored_without_an_answered_question():
    from llm import PLLM
    assert PLLM(lambda *a: "", previous_plan={"steps": [1]}, route_chat=False).previous_plan is None
