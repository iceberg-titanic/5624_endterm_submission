"""Native-UI conversation ops (src/iceberg_engine/conversation.py) without the model or a real run.

`execute` is replaced by a fake that records what would run and feeds a chosen run record to the
`before_save` hook, so nothing is written under runs/ or signer_data/."""
import json

import pytest

import iceberg_engine
from iceberg_engine import conversation as conv_ops


@pytest.fixture
def engine(monkeypatch):
    runs = []
    reply = {"record": {"run_id": "r1", "exec": {"status": "ok"}}}

    def fake_execute(segments, event, *, label=None, planner=None, before_save=None, private=False):
        record = json.loads(json.dumps(reply["record"]))
        if before_save:
            before_save(record)
        runs.append({"segments": [(s.source.value, s.content) for s in segments], "planner": planner})
        return {"record": record}

    monkeypatch.setattr(conv_ops, "execute", fake_execute)
    monkeypatch.setattr(conv_ops, "_require_security_module", lambda: object())
    monkeypatch.setattr(conv_ops._C, "conv", None)
    monkeypatch.setattr(iceberg_engine._auth, "check", lambda op: None)   # role checks: tests/test_iceberg_engine_auth.py
    # No local model in tests: only the exact (code-only) paths resolve; anything else runs as usual.
    from llm.client import PLLMUnavailable

    def no_model(*_a, **_k):
        raise PLLMUnavailable("no model in tests")

    monkeypatch.setattr("llm.client.ollama_chat", no_model)
    ids = iter(range(1, 1000))

    def call(op, **params):
        out = json.loads(iceberg_engine.dispatch(json.dumps({"id": next(ids), "op": op, "params": params}), lambda _: None))
        if out["kind"] == "error":
            return out["error"]
        return out["result"]

    return call, runs, reply


def user(text):
    return [{"source": "user", "content": text}]


def test_draft_fills_over_turns_and_runs_the_reviewed_command(engine):
    call, runs, _ = engine
    r = call("conv.start", segments=user("send to bob"))
    c = r["conversation"]
    assert r["run"] is None and not runs
    assert c["question"]["text"] == "How much would you like to send?"
    assert [f["value"] for f in c["draft"]["fields"]] == [None, None, "bob"]

    # the answer completes the draft: it runs at once, as the exact reviewed command (no submit click)
    r = call("conv.reply", revision=c["revision"], text="0.2 eth")
    assert runs[-1]["segments"] == [("user", "send 0.2 ETH to bob")]
    assert runs[-1]["planner"].reviewed_transfer == "send 0.2 ETH to bob"
    assert r["conversation"]["prepared"] and not r["conversation"]["can_submit"]
    assert r["run"]["record"]["conversation"]["fields"]["amount"]["value"] == "0.2"


@pytest.mark.parametrize("request_text", [
    "Can you send 0.5 ETH to Alice?",
    "Could you please pay 0.5 ETH to Alice?",
    "Would you send 0.5 ETH to Alice?",
    "Could you send to Alice?",
])
def test_polite_transfer_matches_direct_command(engine, request_text):
    call, runs, _ = engine
    direct = "send 0.5 ETH to Alice" if "0.5" in request_text else "send to Alice"
    expected = call("conv.start", segments=user(direct))
    baseline_runs = len(runs)
    actual = call("conv.start", segments=user(request_text))
    assert bool(actual["run"]) == bool(expected["run"])
    assert actual["conversation"]["question"] == expected["conversation"]["question"]
    assert actual["conversation"]["can_submit"] == expected["conversation"]["can_submit"]
    assert len(runs) - baseline_runs == int(bool(expected["run"]))


def test_stale_revision_and_incomplete_submit_are_refused(engine):
    call, runs, _ = engine
    c = call("conv.start", segments=user("send to bob"))["conversation"]
    assert call("conv.reply", revision=c["revision"] + 1, text="1 eth")["code"] == "stale"
    assert call("conv.submit", revision=c["revision"])["code"] == "not_ready"
    assert not runs


def test_contact_confirmation_and_option(engine):
    call, _, _ = engine
    c = call("conv.start", segments=user("send 1 ETH to bobb"))["conversation"]
    assert c["question"]["confirmation"] == "bob" and "alice" in c["question"]["options"]
    c = call("conv.reply", revision=c["revision"], text="", selected="alice")["conversation"]
    assert c["command"] == "send 1 ETH to alice"


def test_planner_question_answer_goes_to_the_planner_with_the_request(engine):
    call, runs, reply = engine
    reply["record"] = {"run_id": "r1", "pllm": {"kind": "clarify", "message": "Which asset?",
                                                "ask": {"asks_for": ["asset"], "suggests": {}}}, "exec": {}}
    r = call("conv.start", segments=user("send 5 to bob tomorrow"))
    c = r["conversation"]
    assert c["draft"] is None and c["question"]["text"] == "Which asset?" and "prefill" not in c
    reply["record"] = {"run_id": "r2", "exec": {"status": "ok"}}
    r = call("conv.reply", revision=c["revision"], text="USDC")
    # the whole answer, as typed, is its own turn; the planner knows which question it answers
    assert runs[-1]["segments"] == [("user", "send 5 to bob tomorrow"), ("user", "USDC")]
    assert runs[-1]["planner"].questions == ((1, "Which asset?"),)
    assert r["conversation"]["turns"][-1] == {"user": "USDC", "result": "Answered: Which asset?"}
    assert not r["conversation"]["open"]


def test_answer_the_old_merge_could_not_place_still_reaches_the_planner(engine):
    """Before: "send 1 eth and 2 eth to bob" + "0.5" asked the user to retype the request."""
    call, runs, reply = engine
    reply["record"] = {"run_id": "r1", "pllm": {"kind": "clarify", "message": "How much?",
                                                "ask": {"asks_for": ["amount"]}}, "exec": {}}
    c = call("conv.start", segments=user("send 1 eth and 2 eth to bob"))["conversation"]
    r = call("conv.reply", revision=c["revision"], text="0.5")
    assert r["run"] is not None and len(runs) == 2
    assert runs[-1]["segments"] == [("user", "send 1 eth and 2 eth to bob"), ("user", "0.5")]


def test_second_answer_keeps_every_earlier_turn(engine):
    call, runs, reply = engine
    reply["record"] = {"run_id": "r1", "pllm": {"kind": "clarify", "message": "What do you give up?",
                                                "ask": {"asks_for": ["asset", "amount"]}}, "exec": {}}
    c = call("conv.start", segments=user("buy me 10 usdc"))["conversation"]
    reply["record"] = {"run_id": "r2", "pllm": {"kind": "clarify", "message": "How much ETH?",
                                                "ask": {"asks_for": ["amount"]}}, "exec": {}}
    c = call("conv.reply", revision=c["revision"], text="eth")["conversation"]
    reply["record"] = {"run_id": "r3", "exec": {"status": "ok"}}
    call("conv.reply", revision=c["revision"], text="0.01")
    assert runs[-1]["segments"] == [("user", "buy me 10 usdc"), ("user", "eth"), ("user", "0.01")]
    assert runs[-1]["planner"].questions == ((1, "What do you give up?"), (2, "How much ETH?"))


def test_interpreter_question_answer_goes_to_the_planner_with_the_request(engine):
    """Before: an interpreter question pre-filled the reply box and the reply replaced the request."""
    call, runs, reply = engine
    reply["record"] = {"run_id": "r1", "interpreter": {"verdict": "CLARIFY", "reply": "Is this a payment?"},
                       "exec": {"status": "denied"}}
    c = call("conv.start", segments=user("move 1 eth over to bob"))["conversation"]
    assert c["open"] and c["question"]["text"] == "Is this a payment?" and "prefill" not in c
    reply["record"] = {"run_id": "r2", "exec": {"status": "ok"}}
    call("conv.reply", revision=c["revision"], text="yes, send it")
    assert runs[-1]["segments"] == [("user", "move 1 eth over to bob"), ("user", "yes, send it")]
    assert runs[-1]["planner"].questions == ((1, "Is this a payment?"),)


def test_checker_question_answer_goes_to_the_planner(engine):
    call, runs, reply = engine
    reply["record"] = {"run_id": "r1", "verify": {"status": "clarify", "message": "Is 1 ETH the amount?"}, "exec": {}}
    c = call("conv.start", segments=user("send 1 eth to bob or alice"))["conversation"]
    reply["record"] = {"run_id": "r2", "exec": {"status": "ok"}}
    call("conv.reply", revision=c["revision"], text="0.5")
    assert runs[-1]["segments"] == [("user", "send 1 eth to bob or alice"), ("user", "0.5")]
    assert runs[-1]["planner"].questions == ((1, "Is 1 ETH the amount?"),)


def scripted(monkeypatch, *answers):
    """The local model, answering each call with the next of `answers` (a dict, sent as JSON). Returns the calls:
    (the schema's required keys, the payload the model was sent)."""
    queue, calls = list(answers), []

    def model(system, user_text, schema):
        calls.append((tuple(schema.get("required", ())), json.loads(user_text)))
        return json.dumps(queue.pop(0))

    monkeypatch.setattr("llm.client.ollama_chat", model)
    return calls


def turn(intent="update", changes=(), action="transfer"):
    return {"intent": intent, "action": action,
            "changes": [{"field": f, "value": v, "quote": q} for f, v, q in changes]}


def test_cancel_ends_and_later_replies_are_refused(engine, monkeypatch):
    call, _, _ = engine
    c = call("conv.start", segments=user("send to bob"))["conversation"]
    scripted(monkeypatch, turn("cancel"))   # the draft interpreter decides a cancel; no word list does
    r = call("conv.reply", revision=c["revision"], text="cancel")
    assert r["conversation"] is None
    assert call("conv.reply", revision=c["revision"], text="1 eth")["code"] == "no_conversation"


@pytest.mark.parametrize("text", ["cancel this", "ok forget it", "nvm", "Cancel the payment please.", "stop", "never mind!"])
def test_cancel_phrasings_of_a_planner_question_are_decided_by_the_model(engine, monkeypatch, text):
    call, runs, reply = engine
    reply["record"] = {"run_id": "r1", "pllm": {"kind": "clarify", "message": "Which asset?",
                                                "ask": {"asks_for": ["asset"]}}, "exec": {}}
    c = call("conv.start", segments=user("send 5 to bob tomorrow"))["conversation"]   # scheduled: never a draft
    calls = scripted(monkeypatch, {"cancel": True})
    r = call("conv.reply", revision=c["revision"], text=text)
    assert r["conversation"] is None and r["ended"] == "cancelled" and len(runs) == 1
    assert calls[0][1]["reply"] == text


def test_plain_no_to_a_planner_question_is_an_answer_not_a_cancel(engine, monkeypatch):
    call, runs, reply = engine
    monkeypatch.setattr("llm.client.ollama_chat", lambda *a: pytest.fail("model called"))
    reply["record"] = {"run_id": "r1", "pllm": {"kind": "clarify", "message": "Is that 5 USDC?",
                                                "ask": {"asks_for": ["asset"]}}, "exec": {}}
    c = call("conv.start", segments=user("send 5 to bob tomorrow"))["conversation"]
    reply["record"] = {"run_id": "r2", "exec": {"status": "ok"}}
    r = call("conv.reply", revision=c["revision"], text="no")
    assert "ended" not in r and runs[-1]["segments"][-1] == ("user", "no")


def test_longer_cancel_reply_is_decided_by_the_model(engine, monkeypatch):
    call, runs, reply = engine
    asked = []

    def model(system, user_text, schema):
        asked.append(json.loads(user_text)["reply"])
        return json.dumps({"cancel": "after all" in user_text})

    monkeypatch.setattr("llm.client.ollama_chat", model)
    reply["record"] = {"run_id": "r1", "pllm": {"kind": "clarify", "message": "How much?",
                                                "ask": {"asks_for": ["amount"]}}, "exec": {}}
    c = call("conv.start", segments=user("send eth to bob tomorrow"))["conversation"]
    r = call("conv.reply", revision=c["revision"], text="actually don't send anything after all")
    assert r.get("ended") == "cancelled", (r, asked)
    assert asked == ["actually don't send anything after all"]


def test_answer_without_a_cancel_word_never_asks_the_model(engine, monkeypatch):
    call, runs, reply = engine
    monkeypatch.setattr("llm.client.ollama_chat", lambda *a: pytest.fail("model called"))
    reply["record"] = {"run_id": "r1", "pllm": {"kind": "clarify", "message": "Which asset?",
                                                "ask": {"asks_for": ["asset"]}}, "exec": {}}
    c = call("conv.start", segments=user("send 5 to bob tomorrow"))["conversation"]
    reply["record"] = {"run_id": "r2", "exec": {"status": "ok"}}
    r = call("conv.reply", revision=c["revision"], text="USDC")
    assert "ended" not in r and runs[-1]["segments"] == [("user", "send 5 to bob tomorrow"), ("user", "USDC")]


def test_typing_an_offered_option_picks_it_without_the_model(engine):
    call, _, _ = engine
    c = call("conv.start", segments=user("send 1 ETH to bobb"))["conversation"]
    assert "alice" in c["question"]["options"]
    c = call("conv.reply", revision=c["revision"], text="Alice")["conversation"]
    assert c["command"] == "send 1 ETH to alice"


def test_restated_request_in_an_answer_reaches_the_planner_as_typed(engine):
    call, runs, reply = engine
    reply["record"] = {"run_id": "r1", "pllm": {"kind": "clarify", "message": "Did you mean 0.01 ETH to alice?",
                                                "ask": {"asks_for": ["amount"]}}, "exec": {}}
    c = call("conv.start", segments=user("send 0..01 to alce"))["conversation"]
    reply["record"] = {"run_id": "r2", "exec": {"status": "ok"}}
    call("conv.reply", revision=c["revision"], text="yes i meant 0.01 eth to alice")
    assert runs[-1]["segments"] == [("user", "send 0..01 to alce"), ("user", "yes i meant 0.01 eth to alice")]


def test_planner_question_about_one_transfer_becomes_a_draft_with_the_suggestion(engine, monkeypatch):
    """The request's values are kept; the question is about the one value that is wrong, and offers the contact the
    planner suggested. Any wording that accepts it (read by the model, quoted from the reply) runs the transfer."""
    call, runs, reply = engine
    reply["record"] = {"run_id": "r1", "pllm": {"kind": "clarify", "message": "'alce' is not a contact. Did you mean alice?",
                                                "ask": {"asks_for": ["recipient"], "suggests": {"recipient": "alice"}}},
                       "exec": {}}
    scripted(monkeypatch, turn("new_request", changes=[("amount", "0.5", "0.5"), ("asset", "ETH", "eth"),
                                                       ("recipient", "alce", "alce")]))
    c = call("conv.start", segments=user("transfer 0.5 eth over to alce"))["conversation"]
    assert c["question"]["text"] == "Did you mean the saved contact alice?" and c["question"]["confirmation"] == "alice"
    assert [f["value"] for f in c["draft"]["fields"]] == ["0.5", "ETH", None]
    reply["record"] = {"run_id": "r2", "exec": {"status": "ok"}}
    scripted(monkeypatch, turn(), {"answer": "accept"})   # the turn reading, then accept / decline / neither
    r = call("conv.reply", revision=c["revision"], text="yep thats her")
    assert runs[-1]["segments"] == [("user", "send 0.5 ETH to alice")]
    assert runs[-1]["planner"].reviewed_transfer == "send 0.5 ETH to alice"


def test_declining_the_suggestion_with_a_new_value_uses_that_value(engine, monkeypatch):
    call, runs, reply = engine
    reply["record"] = {"run_id": "r1", "pllm": {"kind": "clarify", "message": "Did you mean alice?",
                                                "ask": {"asks_for": ["recipient"], "suggests": {"recipient": "alice"}}},
                       "exec": {}}
    scripted(monkeypatch, turn("new_request", changes=[("amount", "0.5", "0.5"), ("asset", "ETH", "eth"),
                                                       ("recipient", "alce", "alce")]))
    c = call("conv.start", segments=user("transfer 0.5 eth over to alce"))["conversation"]
    reply["record"] = {"run_id": "r2", "exec": {"status": "ok"}}
    scripted(monkeypatch, turn(changes=[("recipient", "bob", "bob")]), {"answer": "decline"})
    call("conv.reply", revision=c["revision"], text="oh sorry no i meant bob")
    assert runs[-1]["segments"] == [("user", "send 0.5 ETH to bob")]


def test_a_declined_suggestion_is_not_offered_again(engine, monkeypatch):
    call, runs, reply = engine
    reply["record"] = {"run_id": "r1", "pllm": {"kind": "clarify", "message": "Did you mean alice?",
                                                "ask": {"asks_for": ["recipient"], "suggests": {"recipient": "alice"}}},
                       "exec": {}}
    scripted(monkeypatch, turn("new_request", changes=[("amount", "0.5", "0.5"), ("asset", "ETH", "eth"),
                                                       ("recipient", "alce", "alce")]))
    c = call("conv.start", segments=user("transfer 0.5 eth over to alce"))["conversation"]
    scripted(monkeypatch, turn("unclear"), {"answer": "decline"})
    c = call("conv.reply", revision=c["revision"], text="nope, not her")["conversation"]
    assert c["question"]["confirmation"] is None and "‘alce’ is not a saved contact" in c["question"]["text"]
    assert len(runs) == 1


def test_stage6_question_keeps_the_conversation_open_as_a_draft(engine, monkeypatch):
    """Stage 6 asked about "0,02": the question is about the amount only, with the value the model read for it."""
    call, runs, reply = engine
    reply["record"] = {"run_id": "r1", "interpreter": {"verdict": "CLARIFY", "reply": "Did you mean 0.02 eth or 2 eth?"},
                       "exec": {"status": "denied"}}
    scripted(monkeypatch, turn("new_request", changes=[("amount", "0.02", "0,02"), ("asset", "ETH", "eth"),
                                                       ("recipient", "bob", "bob")]))
    c = call("conv.start", segments=user("please transfer 0,02 eth to bob"))["conversation"]
    assert c["question"]["text"] == "‘0,02’ is not an amount I can read. Did you mean 0.02?"
    reply["record"] = {"run_id": "r2", "exec": {"status": "ok"}}
    scripted(monkeypatch, turn(changes=[("amount", "0.02", "0.02")]), {"answer": "neither"})
    call("conv.reply", revision=c["revision"], text="i meant 0.02")
    assert runs[-1]["segments"] == [("user", "send 0.02 ETH to bob")]


def test_a_question_after_the_draft_runs_goes_to_the_planner_with_the_command(engine, monkeypatch):
    call, runs, reply = engine
    c = call("conv.start", segments=user("send to bob"))["conversation"]
    reply["record"] = {"run_id": "r1", "interpreter": {"verdict": "CLARIFY", "reply": "Is bob the right contact?"},
                       "exec": {"status": "denied"}}
    c = call("conv.reply", revision=c["revision"], text="0.2 eth")["conversation"]
    assert c["draft"] is None and c["question"]["text"] == "Is bob the right contact?"
    reply["record"] = {"run_id": "r2", "exec": {"status": "ok"}}
    call("conv.reply", revision=c["revision"], text="yes")
    assert runs[-1]["segments"] == [("user", "send 0.2 ETH to bob"), ("user", "yes")]


def test_complete_request_runs_at_once_and_leaves_nothing_open(engine):
    call, runs, _ = engine
    r = call("conv.start", segments=user("send 0.2 ETH to bob"))
    assert runs[-1]["segments"] == [("user", "send 0.2 ETH to bob")] and runs[-1]["planner"] is None
    assert r["run"] is not None and r["conversation"]["draft"] is None and not r["conversation"]["open"]


def test_non_transfer_request_runs_without_a_model_pre_pass(engine):
    call, runs, _ = engine
    r = call("conv.start", segments=user("what is my balance"))
    assert len(runs) == 1 and r["run"] is not None and not r["conversation"]["open"]


def test_fee_clarification_reruns_whole_request_after_recipient_reply(engine):
    call, runs, reply = engine
    request = "If the total network fee is 20 gwei, send 0.01 ETH to bob.\n\nOtherwise send 0.005 ETH."
    reply["record"] = {"run_id": "r1", "verify": {"status": "clarify",
                       "message": "Who should receive the fallback payment?",
                       "issues": [{"code": "fee_input_required"}]}}
    conv = call("conv.start", segments=user(request))["conversation"]
    assert "prefill" not in conv
    conv = call("conv.reply", revision=conv["revision"], text="bobb")["conversation"]
    assert len(runs) == 1

    reply["record"] = {"run_id": "r2", "exec": {"status": "ok"}}
    call("conv.reply", revision=conv["revision"], text="bob")
    assert len(runs) == 2
    assert runs[-1]["segments"] == [("user", request[:-1] + " to bob.")]


def test_run_stop_only_flags_a_running_request(engine):
    """run.stop with nothing running does nothing; while a request holds the run lock it flags it, and the next
    stage check ends that request with the `stopped` error. A new request starts unflagged."""
    call, _, _ = engine
    S = iceberg_engine._S
    S.stop.clear()
    assert call("run.stop") == {"stopping": False} and not S.stop.is_set()
    with S.run_lock:
        assert call("run.stop") == {"stopping": True}
    with pytest.raises(iceberg_engine.EngineError) as e:
        iceberg_engine.stopped()
    assert e.value.code == "stopped"
    call("conv.start", segments=user("send 0.01 eth to alice"))
    assert not S.stop.is_set()
