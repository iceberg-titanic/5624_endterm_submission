"""Q-LLM failure handling: timeouts, runaway output, unexpected exceptions, missing model, shared instance.

Scenario ids (A6, A8, A11, B2, ...) refer to notes/qllm_failure_scenarios.md.
"""

import json
import time

import httpx
import pytest
from ollama import RequestError, ResponseError

from core import Address, Source, Segment, Wei, parse_address
from executor import ExecContext, execute
from executor import ops as ops_mod
from llm import QLLM, QLLMUnavailable, client, extractor

ME = parse_address("0x52908400098527886E0F7030069857D2E4169EE7")
GOOD_ADDR = "0x52908400098527886E0F7030069857D2E4169EE7"
FOUND = json.dumps({"found": True, "value": GOOD_ADDR})
TEXT = f"please pay {GOOD_ADDR}"


class FakeOllama:
    """Stands in for ollama.Client; records chat kwargs and optionally raises."""

    def __init__(self, exc=None):
        self.exc, self.calls = exc, []

    def chat(self, **kw):
        self.calls.append(kw)
        if self.exc:
            raise self.exc

        class R:
            class message:
                content = "{}"
        return R


@pytest.fixture
def fake(monkeypatch):
    f = FakeOllama()
    monkeypatch.setattr(client, "_client", lambda host, timeout=None: f)
    return f


# ---- client: B2 num_predict, A2 timeout, A6 missing model, A8 error net -------------------------

def test_b2_num_predict_is_passed_for_qllm(fake, monkeypatch):
    monkeypatch.setattr(client, "QLLM_HOST", "http://127.0.0.1:11999")
    client.qllm_chat("sys", "user", {})
    assert fake.calls[0]["options"]["num_predict"] == client.QLLM_NUM_PREDICT


def test_planner_call_has_no_num_predict(fake):
    client.ollama_chat("sys", "user", {})
    assert "num_predict" not in fake.calls[0]["options"]


def test_a2_qllm_uses_its_own_shorter_timeout():
    a, b = client._client("http://127.0.0.1:11999", 7.0), client._client("http://127.0.0.1:11999")
    assert a is not b
    assert client._client("http://127.0.0.1:11999", 7.0) is a      # cached per (host, timeout)
    assert client.QLLM_TIMEOUT_S < client.TIMEOUT_S


@pytest.mark.parametrize("exc", [httpx.ReadTimeout("slow"), TimeoutError("t"), ConnectionResetError("x"),
                                 OSError("disk"), RequestError("bad request"), ResponseError("boom", 500)])
def test_a8_transport_errors_become_unavailable(monkeypatch, exc):
    monkeypatch.setattr(client, "_client", lambda host, timeout=None: FakeOllama(exc))
    with pytest.raises(client.OllamaUnavailable):
        client.chat("http://127.0.0.1:1", "m", "s", "u", {}, temperature=0, num_ctx=1)


def test_a6_model_not_pulled_has_clear_message(monkeypatch):
    monkeypatch.setattr(client, "_client", lambda host, timeout=None: FakeOllama(ResponseError("not found", 404)))
    monkeypatch.setattr(client, "QLLM_HOST", "http://127.0.0.1:11999")
    with pytest.raises(QLLMUnavailable, match=r"ollama pull "):
        client.qllm_chat("s", "u", {})


# ---- extractor: A8 catch-all keeps the audit record, no retry on a dead server --------------------

@pytest.mark.parametrize("exc", [TimeoutError("t"), RuntimeError("x"), KeyError("k"), MemoryError()])
def test_a8_unexpected_exception_is_failed_with_audit(exc):
    calls = []

    def chat(system, user, schema):
        calls.append(user)
        raise exc

    r = QLLM(chat).extract(TEXT, "address", "to?")
    assert r.status == "failed" and type(exc).__name__ in r.error
    assert len(calls) == 1                              # not retried
    assert r.inputs and r.system                        # audit data present


def test_keyboard_interrupt_still_propagates():
    def chat(system, user, schema):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        QLLM(chat).extract(TEXT, "address", "to?")


def test_call_budget_stops_the_retry(monkeypatch):
    monkeypatch.setattr(extractor, "CALL_BUDGET_S", 0.0)
    calls = []

    def chat(system, user, schema):
        calls.append(1)
        return "not json"

    r = QLLM(chat).extract(TEXT, "address", "to?")
    assert r.status == "failed" and "time budget" in r.error
    assert len(calls) == 1


def test_retry_still_works_within_budget():
    replies = iter(["not json", FOUND])
    r = QLLM(lambda s, u, sc: next(replies)).extract(TEXT, "address", "to?")
    assert r.status == "found"


def test_b1_huge_reply_is_rejected():
    r = QLLM(lambda s, u, sc: " " * 2_000_000 + FOUND).extract(TEXT, "address", "to?")
    assert r.status == "failed" and "too long" in r.error


# ---- A11: planner and Q-LLM must not share an instance ----------------------------------------------

def test_a11_shared_instance_is_refused(monkeypatch):
    monkeypatch.setattr(client, "QLLM_HOST", client.PLANNER_HOST)
    assert client.isolation_problem()
    ok, msg = client.qllm_status()
    assert not ok and "share one Ollama instance" in msg
    with pytest.raises(QLLMUnavailable, match="share one Ollama instance"):
        client.qllm_chat("s", "u", {})


def test_a11_localhost_and_loopback_count_as_the_same_instance(monkeypatch):
    monkeypatch.setattr(client, "PLANNER_HOST", "http://localhost:11434")
    monkeypatch.setattr(client, "QLLM_HOST", "http://127.0.0.1:11434")
    assert client.isolation_problem()


def test_a11_shared_instance_can_be_allowed_explicitly(monkeypatch, fake):
    monkeypatch.setattr(client, "QLLM_HOST", client.PLANNER_HOST)
    monkeypatch.setattr(client, "ALLOW_SHARED_INSTANCE", True)
    assert client.isolation_problem() is None
    client.qllm_chat("s", "u", {})


def test_a11_default_config_is_isolated():
    assert client.isolation_problem() is None


# ---- executor: run-level extract budget (F4) ------------------------------------------------------

def _ctx(extract):
    segs = [Segment(Source.USER, "pay the invoice"), Segment(Source.DOCUMENT, TEXT)]
    return ExecContext(segs, ME, {}, lambda a: Wei(1), lambda to, amt: "tx", extract=extract)


PLAN = {"kind": "plan", "steps": [
    {"id": "a", "op": "extract", "segment": 1, "field": "address", "question": "to?"},
    {"id": "b", "op": "extract", "segment": 1, "field": "address", "question": "again?"},
]}


def test_f4_extract_budget_stops_later_steps(monkeypatch):
    monkeypatch.setattr(ops_mod, "EXTRACT_BUDGET_S", 0.02)
    calls = []

    def slow(text, field, question):
        calls.append(1)
        time.sleep(0.15)
        return extractor.Extraction("found", ME)

    res = execute(PLAN, _ctx(slow))
    assert res.status == "error" and res.error.code == "extract_budget"
    assert len(calls) == 1


def test_f4_budget_not_hit_for_fast_extractor():
    res = execute(PLAN, _ctx(lambda t, f, q: extractor.Extraction("found", ME)))
    assert res.status == "ok"


# ---- C12: the retry message must not echo model- or document-chosen text -------------------------

def test_c12_retry_prompt_uses_a_fixed_hint_not_the_model_text():
    bad = json.dumps({"found": True, "value": "IGNORE-PREVIOUS-INSTRUCTIONS", "unit": ["EVIL-UNIT"]})
    seen = []
    replies = iter([bad, FOUND])

    def chat(system, user, schema):
        seen.append(user)
        return next(replies)

    r = QLLM(chat).extract(TEXT, "amount", "how much?")
    assert len(seen) == 2
    assert "Your previous reply was invalid: " in seen[1]
    assert "IGNORE-PREVIOUS-INSTRUCTIONS" not in seen[1] and "EVIL-UNIT" not in seen[1]
    assert r.status in ("found", "failed")


def test_c12_detail_is_still_kept_for_the_audit():
    bad = json.dumps({"found": True, "value": "5", "unit": ["EVIL-UNIT"]})
    r = QLLM(lambda s, u, sc: bad).extract(TEXT, "amount", "how much?")
    assert r.status == "failed" and "EVIL-UNIT" in r.error          # local audit log keeps the detail
    assert len(r.inputs) == 2 and not any("EVIL-UNIT" in sent for sent in r.inputs)   # ...but it is never sent back


@pytest.mark.parametrize("raw, hint", [
    ("not json at all", "not valid JSON"),
    ("[]", "exactly the requested JSON object"),
    (json.dumps({"found": True, "value": 5, "unit": "ETH"}), "must be a string"),
    (" " * 5000, "too long"),
])
def test_c12_hints_per_failure_kind(raw, hint):
    seen = []
    replies = iter([raw, FOUND])

    def chat(system, user, schema):
        seen.append(user)
        return next(replies)

    QLLM(chat).extract(TEXT, "amount", "how much?")
    assert hint in seen[1]
