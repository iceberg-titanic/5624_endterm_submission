"""Planner input budgets and schema string bounds; hidden segments carry no length."""

import json

from core import Segment, Source
from llm import PLLM, build_input
from llm import planner as planner_mod
from llm.planner import MAX_RULES_IN_PROMPT, MAX_USER_CHARS, plan_json_schema


def never_called(system, user, schema):
    raise AssertionError("the model must not be called")


def test_long_user_text_clarifies_without_calling_model():
    r = PLLM(never_called).plan([Segment(Source.USER, "send 1 ETH to bob " + "x" * MAX_USER_CHARS)], ["bob"])
    assert r.kind == "clarify" and r.attempts == 0 and "at most" in r.message


def test_long_pasted_text_does_not_count_against_user_budget():
    calls = []
    chat = lambda s, u, sc: calls.append(u) or json.dumps({"kind": "clarify", "question": "?"})
    r = PLLM(chat).plan([Segment(Source.USER, "pay this"), Segment(Source.PASTED, "y" * 20_000)], [])
    assert r.kind == "clarify" and len(calls) == 1 and "yyyy" not in calls[0]


def test_too_many_rules_fail_closed_without_calling_model():
    rules = [{"id": f"r_{i:012x}", "description": "Block every send to 0x" + "1" * 40} for i in range(MAX_RULES_IN_PROMPT + 1)]
    r = PLLM(never_called).plan([Segment(Source.USER, "send 1 ETH to bob")], ["bob"], rules)
    assert r.kind == "failed" and r.attempts == 0


def test_input_that_cannot_fit_the_context_fails_closed(monkeypatch):
    monkeypatch.setattr(planner_mod, "PLANNER_NUM_CTX", 2048)
    r = PLLM(never_called).plan([Segment(Source.USER, "send 1 ETH to bob")], ["bob"])
    assert r.kind == "failed" and "context" in r.error and "too long" in r.message


def _strings(schema, path=""):
    """Yield (path, schema) for every free string in a JSON schema (const/enum strings are fixed)."""
    if isinstance(schema, dict):
        if schema.get("type") == "string" and "const" not in schema and "enum" not in schema:
            yield path, schema
        for k, v in schema.items():
            yield from _strings(v, f"{path}/{k}")
    elif isinstance(schema, list):
        for i, v in enumerate(schema):
            yield from _strings(v, f"{path}/{i}")


def test_every_free_string_in_the_schema_has_max_length():
    for allow_edit in (False, True):
        free = list(_strings(plan_json_schema(allow_edit)))
        assert free
        for path, s in free:
            assert isinstance(s.get("maxLength"), int) and s["maxLength"] <= 300, path


def test_hidden_segments_carry_no_length():
    msg = json.loads(build_input([Segment(Source.USER, "pay"), Segment(Source.DOCUMENT, "z" * 777)], []))
    assert msg["hidden_segments"] == [{"segment": 1, "source": "document"}]
    assert "777" not in json.dumps(msg)
