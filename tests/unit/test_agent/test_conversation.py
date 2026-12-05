import pytest

from agent.conversation import Conversation


def test_snapshot_and_verified_amount():
    c = Conversation((11155111, "owner", True))
    row = {"hash": "abc", "to": "recipient", "amountRaw": "1000001"}
    page = {"items": [dict(row)]}
    c.remember("original", page)
    page["items"].clear()
    verified = {**row, "asset": "USDC", "decimals": 6}
    c.use_transfer(verified, "original", 0, "Repeat this transfer")
    assert c.command() == "send 1.000001 USDC to recipient"
    with pytest.raises(ValueError):
        c.use_transfer({**verified, "amountRaw": "999"}, "original", 0, "repeat")


def test_clarify_carries_what_it_asks_for():
    """The planner's clarify says which fields the answer gives (agent.answer_merge reads them); a malformed
    `asks_for` / `suggests` is dropped, not a reason to reject the question."""
    from core import Segment, Source
    from llm import PLLM

    def answer(system, prompt, schema):
        clarify = next(v for v in schema["anyOf"] if v["properties"]["kind"].get("const") == "clarify")
        assert clarify["required"] == ["kind", "question", "asks_for"]
        assert clarify["properties"]["suggests"]["required"] == []
        assert "private" not in prompt
        return ('{"kind":"clarify","question":"Did you mean alice?","asks_for":["recipient","colour"],'
                '"suggests":{"recipient":"alice","x":"y"}}')

    result = PLLM(answer).plan([Segment(Source.USER, "send 1 eth to alce"), Segment(Source.PASTED, "private")], ["alice"])
    assert result.kind == "clarify" and result.message == "Did you mean alice?"
    assert result.ask == {"asks_for": ["recipient"], "suggests": {"recipient": "alice"}}
    bare = PLLM(lambda *_: '{"kind":"clarify","question":"How much?","asks_for":"amount"}').plan(
        [Segment(Source.USER, "send eth to bob")], ["bob"])
    assert bare.kind == "clarify" and bare.ask == {"asks_for": [], "suggests": {}}


def test_answer_is_its_own_user_turn_after_the_request_and_attachments():
    from security import RawSegment, Source
    c = Conversation((None, "", False))
    c.original = [RawSegment(Source.USER, "pay 5 to alce"), RawSegment(Source.PASTED, "invoice")]
    c.attachments = [c.original[1]]
    c.take_question({"pllm": {"kind": "clarify", "message": "Which asset, and did you mean alice?",
                              "ask": {"asks_for": ["asset", "recipient"]}}})
    segments, questions = c.answer("usdc, alice")
    assert [(s.source, s.content) for s in segments] == [
        (Source.USER, "pay 5 to alce"), (Source.PASTED, "invoice"), (Source.USER, "usdc, alice")]
    assert questions == ((2, "Which asset, and did you mean alice?"),)
    assert c.question == "" and c.ask is None
    c.take_question({"pllm": {"kind": "clarify", "message": "How much USDC?", "ask": {"asks_for": ["amount"]}}})
    segments, questions = c.answer("5")
    assert [s.content for s in segments][-2:] == ["usdc, alice", "5"]
    assert questions == ((2, "Which asset, and did you mean alice?"), (3, "How much USDC?"))
    c.replace_request("pay 5 usdc to alice", "pay 5 usdc to alice")     # a request filled in code (fee-fallback slot) starts over
    assert c.answers == [] and c.questions == []


def test_planner_reads_the_request_question_and_answer_as_turns_and_paste_stays_hidden():
    import json
    from core import Segment, Source
    from llm import PLLM

    def answer(system, prompt, schema):
        payload = json.loads(prompt)
        f = payload["follow_up"]
        assert f["turns"] == [{"turn": 1, "segment": 0, "user_said": "send to Alice"},
                              {"turn": 2, "you_asked": "Which asset?", "segment": 2, "user_answered": "ETH"}]
        assert f["task"]
        assert payload["user_segments"][-1]["text"] == "ETH"
        assert "private invoice" not in prompt
        return '{"kind":"clarify","question":"What amount?","asks_for":["amount"]}'

    planner = PLLM(answer, questions=[(2, "Which asset?")], route_chat=False)
    result = planner.plan([Segment(Source.USER, "send to Alice"), Segment(Source.PASTED, "private invoice"),
                           Segment(Source.USER, "ETH")], ["alice"])
    assert result.message == "What amount?"


def test_interpreter_question_is_answered_like_any_other():
    from security import RawSegment, Source
    c = Conversation((None, "", False))
    c.original = [RawSegment(Source.USER, "send 1 eth and 2 eth to bob")]
    c.take_question({"interpreter": {"verdict": "CLARIFY", "reply": "Is this a payment?"}, "verify": {"status": "ok"}})
    assert c.question == "Is this a payment?" and c.ask == {}
    segments, questions = c.answer("yes, 1 eth only")
    assert [s.content for s in segments] == ["send 1 eth and 2 eth to bob", "yes, 1 eth only"]
    assert questions == ((1, "Is this a payment?"),)


def test_reviewed_eth_runs_through_graph_without_model():
    from agent.graph import run
    from llm import PLLM
    from security import RawSegment, Source

    request = "send 0.02 ETH to alice"
    state = run([RawSegment(Source.USER, request)],
                planner=PLLM(lambda *_: pytest.fail("unexpected model call"), reviewed_transfer=request))
    assert state["verify"].status == "ok"
    assert state["exec"].status == "ok"
    recipient, amount = state["wallet"].would_send[0]
    assert recipient == state["wallet"].contacts["alice"]
    assert amount.value == 2 * 10**16


def test_exact_transfer_and_address_changes():
    from agent.clarification import commit, explicit_transfer

    book = {"alice": "0x" + "1" * 40}
    conversation = Conversation((None, "", False))
    text = "Send 1 ETH to Alice."
    commit(conversation, "transfer", text, explicit_transfer(text, conversation.scope), book)
    assert conversation.command() == "send 1 ETH to alice"
    for text in ("send 0 ETH", "send 0.0000001 USDC", "send 1 ETH to 0x" + "0" * 40):
        with pytest.raises(ValueError):
            commit(conversation, "transfer", text, explicit_transfer(text, conversation.scope), book)
    assert conversation.command() == "send 1 ETH to alice"
    with pytest.raises(ValueError, match="saved contact changed"):
        conversation.check_recipient({"alice": "0x" + "2" * 40})


def test_clarification_confirm_edit_pause_and_stale_revision():
    from json import dumps
    from agent.clarification import commit, explicit_transfer, interpret_turn, question_for

    book = {"Bob": "0x" + "1" * 40}
    c = Conversation((None, "", False))
    text = "send 0.5 ethereum to bobaa"
    commit(c, "transfer", text, explicit_transfer(text, c.scope), book)
    q = question_for(c, book)
    assert q.confirmation == "Bob"
    assert c.command() is None
    result = {"intent": "pause", "action": "transfer",
              "changes": [{"field": "amount", "value": "0.2", "quote": "0.2"},
                          {"field": "recipient", "value": "Bob", "quote": "Bob"}]}   # Bob restated, not typed
    assert interpret_turn(c, "yes, but make it 0.2 and hold off", book, _chat(result, "accept"), question=q) == "updated"
    assert c.command() == "send 0.2 ETH to Bob"
    assert c.paused
    with pytest.raises(ValueError, match="clarification has changed"):
        interpret_turn(c, "yes", book, lambda *_: "", question=q)


def test_model_values_have_evidence_and_cannot_override_a_selected_option():
    from json import dumps
    from agent.clarification import commit, explicit_transfer, interpret_turn, question_for

    c = Conversation((None, "", False))
    text = "send 0.5 to bob"
    book = {"bob": "0x" + "1" * 40}
    commit(c, "transfer", text, explicit_transfer(text, c.scope), book)
    q = question_for(c, book)
    result = {"intent": "update", "action": "transfer",
              "changes": [{"field": "asset", "value": "USDC", "quote": "USDC"}]}
    assert interpret_turn(c, "use USDC", book, lambda *_: dumps(result), question=q, selected="ETH") == "unclear"
    assert c.summary() == {"amount": "0.5", "recipient": "bob"}
    result["changes"] = [{"field": "amount", "value": "5", "quote": "5"}]
    with pytest.raises(ValueError):
        interpret_turn(c, "change to 0.05", book, lambda *_: dumps(result), question=q)


def test_quote_uses_registry_and_invalid_pair_keeps_prior_draft():
    from agent.clarification import commit, interpret_turn, question_for

    c = Conversation((None, "", False))
    commit(c, "swap_quote", "quote 1 USDC", {"amount": ("1", {}), "asset_in": ("USDC", {})}, {}, fresh=True)
    q = question_for(c, {})
    assert q.field == "asset_out"
    with pytest.raises(ValueError, match="two different assets"):
        interpret_turn(c, "", {}, lambda *_: pytest.fail("unexpected model call"), question=q, selected="USDC")
    assert c.command() is None
    assert interpret_turn(c, "", {}, lambda *_: pytest.fail("unexpected model call"), question=q, selected="WETH") == "updated"
    assert c.command() == "quote swap 1 USDC for WETH"


def test_declining_contact_keeps_other_fields():
    from agent.clarification import commit, explicit_transfer, interpret_turn, question_for

    book = {"bob": "0x" + "1" * 40, "alice": "0x" + "2" * 40}
    c = Conversation((None, "", False))
    text = "send 0.5 ethereum to bobaa"
    commit(c, "transfer", text, explicit_transfer(text, c.scope), book)
    q = question_for(c, book)
    assert q.confirmation == "bob"
    declined = _chat({"intent": "unclear", "action": "transfer", "changes": []}, "decline")
    assert interpret_turn(c, "no", book, declined, question=q) == "updated"
    q = question_for(c, book)
    assert q.field == "recipient"
    assert q.confirmation is None       # bob was turned down: not offered again
    assert c.summary() == {"amount": "0.5", "asset": "ETH"}


@pytest.mark.parametrize("initial, field, reply", [
    ("send to bob", "amount", "0.2 eth"),
    ("send 1 to bob", "asset", "0.2 Ethereum"),
])
def test_quantity_reply_fills_both_fields(initial, field, reply):
    from agent.clarification import commit, explicit_transfer, interpret_turn, question_for

    c = Conversation((None, "", False))
    book = {"bob": "0x" + "1" * 40}
    commit(c, "transfer", initial, explicit_transfer(initial, c.scope), book)
    question = question_for(c, book)
    assert question.field == field
    assert interpret_turn(c, reply, book, lambda *_: pytest.fail("unexpected model call"),
                          question=question) == "updated"
    assert c.command() == "send 0.2 ETH to bob"
    assert c.fields["amount"]["span"] == [0, 3]


def test_quantity_reply_conflicts_with_selected_asset():
    from agent.clarification import commit, explicit_transfer, interpret_turn, question_for

    c = Conversation((None, "", False))
    initial = "send 1"
    commit(c, "transfer", initial, explicit_transfer(initial, c.scope), {})
    question = question_for(c, {})
    with pytest.raises(ValueError, match="selected asset and the asset you typed differ"):
        interpret_turn(c, "0.2 ETH", {}, lambda *_: pytest.fail("unexpected model call"),
                       question=question, selected="USDC")
    assert c.summary() == {"amount": "1"}


ADDRESS = "0x8ba1f109551bD432803012645Ac136ddd64DBA72"


def _draft_asking_for_recipient(text="send 0.1 eth to dave"):
    from agent.clarification import commit, explicit_transfer, question_for

    book = {"bob": "0x" + "1" * 40}
    c = Conversation((None, "", False))
    commit(c, "transfer", text, explicit_transfer(text, c.scope), book)
    q = question_for(c, book)
    assert q.field == "recipient" and c.summary() == {"amount": "0.1", "asset": "ETH"}
    return c, q, book


@pytest.mark.parametrize("reply", [ADDRESS, f"to {ADDRESS}", f"send it to {ADDRESS}.", f"  {ADDRESS} "])
def test_typed_address_answers_the_recipient_question_without_the_model(reply):
    from agent.clarification import interpret_turn

    c, q, book = _draft_asking_for_recipient()
    assert interpret_turn(c, reply, book, lambda *_: pytest.fail("unexpected model call"), question=q) == "updated"
    assert c.command() == f"send 0.1 ETH to {ADDRESS}" and c.fields["recipient"]["address"] == ADDRESS.lower()
    assert not c.unresolved


def test_model_repeating_the_unknown_name_does_not_lose_the_typed_address():
    """The local model answers an address reply with the unknown name still in the draft ("dave"): that name is not
    in the reply, the reply holds one address, so the address is the recipient. A negated address is not taken."""
    from json import dumps
    from agent.clarification import interpret_turn

    said = dumps({"intent": "new_request", "action": "transfer",
                  "changes": [{"field": "recipient", "value": "dave", "quote": "dave"}]})
    c, q, book = _draft_asking_for_recipient()
    assert interpret_turn(c, f"use {ADDRESS} please", book, lambda *_: said, question=q) == "updated"
    assert c.command() == f"send 0.1 ETH to {ADDRESS}"
    c, q, book = _draft_asking_for_recipient()
    with pytest.raises(ValueError, match="one clear value"):
        interpret_turn(c, f"not {ADDRESS}", book, lambda *_: said, question=q)
    assert c.command() is None


def test_zero_address_is_not_accepted_as_the_recipient():
    from agent.clarification import interpret_turn

    c, q, book = _draft_asking_for_recipient()
    with pytest.raises(ValueError, match="nonzero"):
        interpret_turn(c, "0x" + "0" * 40, book, lambda *_: pytest.fail("unexpected model call"), question=q)


ACC = {"acc1": "0x407697FE71722158746C676b225F39CbFC13a460", "acc2": "0xE05acfce115b7aA0C4C7500862892346E30B321a"}


def _chat(main, answer="neither"):
    """The local model: `main` for the turn reading, `answer` for the accept / decline / neither question."""
    from json import dumps
    return lambda system, user, schema: dumps({"answer": answer} if "answer" in schema["required"] else main)


def _read(*changes, intent="new_request", answer="neither"):
    return _chat({"intent": intent, "action": "transfer",
                  "changes": [{"field": f, "value": v, "quote": q} for f, v, q in changes]}, answer)


def test_planner_question_becomes_a_draft_that_keeps_the_request_values():
    """'ac2' is not a contact; the planner asks "Did you mean 'acc2'?" (its suggests). The draft keeps 0.03 ETH from
    the request and asks about the recipient only, offering acc2."""
    from agent.clarification import draft_from_request, question_for
    c = Conversation((None, "", False))
    text = "pls transfer 0.03 eth to ac2"
    assert draft_from_request(c, text, ACC, _read(("amount", "0.03", "0.03"), ("asset", "ETH", "eth"),
                                                  ("recipient", "ac2", "ac2")),
                              ask={"asks_for": ["recipient"], "suggests": {"recipient": "acc2"}},
                              question="Did you mean 'acc2'?")
    q = question_for(c, ACC)
    assert (q.field, q.confirmation) == ("recipient", "acc2") and c.summary() == {"amount": "0.03", "asset": "ETH"}
    assert c.unresolved == {"recipient": "ac2"}


def test_a_suggestion_must_be_a_saved_contact_or_the_typed_digits():
    from agent.clarification import draft_from_request, question_for
    c = Conversation((None, "", False))
    assert draft_from_request(c, "pls transfer 0..03 eth to acc2", ACC,
                              _read(("amount", "0.3", "0..03"), ("asset", "ETH", "eth"), ("recipient", "acc2", "acc2")))
    q = question_for(c, ACC)
    assert q.field == "amount" and q.confirmation is None        # 0.3 is not what was typed: not offered
    c = Conversation((None, "", False))
    assert draft_from_request(c, "pls transfer 0..03 eth to acc2", ACC,
                              _read(("amount", "0.03", "0..03"), ("asset", "ETH", "eth"), ("recipient", "acc2", "acc2")))
    assert question_for(c, ACC).confirmation == "0.03"


def test_stage6_slot_keeps_a_value_that_reads_as_valid_open_with_its_question():
    """Stage 6 asks whether 1.000 is one or a thousand: the amount stays open with that question."""
    from agent.clarification import draft_from_request, question_for
    c = Conversation((None, "", False))
    asked = "Did you mean 1 USDC or 1000 USDC?"
    assert draft_from_request(c, "please pay 1.000 usdc to acc1", ACC,
                              _read(("amount", "1.000", "1.000"), ("asset", "USDC", "usdc"), ("recipient", "acc1", "acc1")),
                              ask={"slot": "exact_amount", "span": [10, 15], "keep_unit": True}, question=asked)
    q = question_for(c, ACC)
    assert (q.field, q.text) == ("amount", asked) and c.summary() == {"asset": "USDC", "recipient": "acc1"}


def test_no_draft_when_the_request_is_not_one_action_or_nothing_is_open():
    from agent.clarification import draft_from_request
    c = Conversation((None, "", False))
    assert not draft_from_request(c, "send 1 eth and 2 eth to acc1", ACC, _read(intent="unclear"))
    assert not draft_from_request(c, "please pay 1 eth to acc1", ACC,
                                  _read(("amount", "1", "1"), ("asset", "ETH", "eth"), ("recipient", "acc1", "acc1")))
    assert not draft_from_request(c, "please pay 1 eth to acc1 tomorrow", ACC, lambda *_: pytest.fail("model called"))
    assert not c.transfer and c.fields == {}


@pytest.mark.parametrize("reply", ["yep thats the one", "sure, go with that", "yes", "ok"])
def test_any_wording_that_accepts_the_suggestion_takes_it(reply):
    from agent.clarification import commit, explicit_transfer, interpret_turn, question_for
    c = Conversation((None, "", False))
    commit(c, "transfer", "send 0.1 eth to ac2", explicit_transfer("send 0.1 eth to ac2", c.scope), ACC)
    q = question_for(c, ACC)
    assert q.confirmation == "acc2"
    assert interpret_turn(c, reply, ACC, _read(intent="update", answer="accept"), question=q) == "updated"
    assert c.command() == "send 0.1 ETH to acc2"


def test_no_with_a_new_value_turns_the_suggestion_down_and_uses_the_value():
    """"oh sorry no i meant pay 0.1 eth": the model says the reply declines the suggested amount and gives 0.1."""
    from agent.clarification import draft_from_request, interpret_turn, question_for
    c = Conversation((None, "", False))
    assert draft_from_request(c, "could u pay 0..01 eth to acc1", ACC,
                              _read(("amount", "0.01", "0..01"), ("asset", "ETH", "eth"), ("recipient", "acc1", "acc1")))
    q = question_for(c, ACC)
    assert q.confirmation == "0.01"
    said = "oh sorry no i meant pay 0.1 eth"
    assert interpret_turn(c, said, ACC, _read(("amount", "0.1", "0.1"), ("asset", "ETH", "eth"), intent="update",
                                              answer="decline"), question=q) == "updated"
    assert c.command() == "send 0.1 ETH to acc1"


def test_value_typed_for_the_asked_field_replaces_it_whatever_the_accept_reading_says():
    """qwen3.5:4b answered "accept" for "acc1 actually" to "Did you mean acc2?": the typed acc1 decides, and the
    accept / decline question is not asked at all."""
    from agent.clarification import commit, explicit_transfer, interpret_turn, question_for
    c = Conversation((None, "", False))
    commit(c, "transfer", "send 0.1 eth to ac2", explicit_transfer("send 0.1 eth to ac2", c.scope), ACC)
    q = question_for(c, ACC)
    asked = []
    read = _read(("recipient", "acc1", "acc1"), intent="update", answer="accept")
    chat = lambda system, user, schema: asked.append(schema) or read(system, user, schema)
    assert interpret_turn(c, "acc1 actually", ACC, chat, question=q) == "updated"
    assert c.command() == "send 0.1 ETH to acc1"
    assert not any("answer" in s["required"] for s in asked)
    assert "acc2" in c.declined["recipient"]


def test_cancel_reading_stands_when_the_reply_also_turns_the_suggestion_down():
    from agent.clarification import commit, explicit_transfer, interpret_turn, question_for
    c = Conversation((None, "", False))
    commit(c, "transfer", "send 0.1 eth to ac2", explicit_transfer("send 0.1 eth to ac2", c.scope), ACC)
    q = question_for(c, ACC)
    assert interpret_turn(c, "actually don't pay anyone", ACC, _read(intent="cancel", answer="decline"),
                          question=q) == "cancel"


def test_model_corrected_value_becomes_the_suggestion_when_a_stage_asks():
    """qwen3.5:4b read "landlrd" as "landlord" with the quote "landlord", which is not in the request: the draft keeps
    the typed values, leaves the recipient open and offers landlord."""
    from agent.clarification import draft_from_request, question_for
    book = {**ACC, "landlord": "0x" + "5" * 40}
    c = Conversation((None, "", False))
    read = _read(("amount", "0.02", "0.02"), ("asset", "ETH", "eth"), ("recipient", "landlord", "landlord"))
    assert draft_from_request(c, "i want to pay landlrd 0.02 eth", book, read, ask={"blocked": "recipient"},
                              question="'landlrd' isn't one of your contacts")
    q = question_for(c, book)
    assert q.field == "recipient" and q.confirmation == "landlord"
    assert c.summary() == {"amount": "0.02", "asset": "ETH"}


@pytest.mark.parametrize("reply", ["0.04", " 0.04. "])
def test_bare_value_for_the_asked_field_needs_no_model(reply):
    from agent.clarification import commit, explicit_transfer, interpret_turn, question_for
    c = Conversation((None, "", False))
    commit(c, "transfer", "send eth to acc1", explicit_transfer("send eth to acc1", c.scope), ACC)
    q = question_for(c, ACC)
    assert q.field == "amount"
    assert interpret_turn(c, reply, ACC, lambda *_: pytest.fail("model called"), question=q) == "updated"
    assert c.command() == "send 0.04 ETH to acc1"


def test_stage6_and_checker_asks_name_the_value():
    from agent.clarification import asked_value
    assert asked_value({"slot": "exact_amount", "span": [0, 3]}, "transfer") == ("amount", (), True)
    assert asked_value({"slot": "unit", "end": 3}, "transfer") == ("asset", (), True)
    assert asked_value({"slot": "contact", "candidates": [{"name": "Bob A"}, {"name": "Bob B"}]}, "transfer") == \
        ("recipient", ("Bob A", "Bob B"), True)
    assert asked_value({"slot": "confirm_address", "value": "0x"}, "transfer") == (None, (), False)
    assert asked_value({"asks_for": ["recipient"]}, "transfer") == ("recipient", (), False)


@pytest.mark.parametrize("reply, answer", [("ok", "accept"), ("no", "decline"), ("what's my balance?", "neither")])
def test_restated_suggestion_is_ignored_and_the_suggestion_answer_decides(reply, answer):
    """qwen3.5:4b's turn reading restates the suggestion as a change quoted "acc2" (not in the reply) for "ok", "no"
    and even "what's my balance?": it is dropped; the narrow accept / decline / neither question decides."""
    from agent.clarification import commit, explicit_transfer, interpret_turn, question_for
    c = Conversation((None, "", False))
    commit(c, "transfer", "send 0.03 eth to ac2", explicit_transfer("send 0.03 eth to ac2", c.scope), ACC)
    q = question_for(c, ACC)
    got = interpret_turn(c, reply, ACC, _read(("recipient", "acc2", "acc2"), intent="update", answer=answer), question=q)
    assert got == ("unclear" if answer == "neither" else "updated")
    assert (c.command() == "send 0.03 ETH to acc2") is (answer == "accept")
    after = question_for(c, ACC)
    assert (after and after.confirmation) == {"accept": None, "decline": None, "neither": "acc2"}[answer]


@pytest.mark.parametrize("text, read, typed, offered", [
    ("can you send 0..01 eth to acc1", ("amount", "0.01", "0.01"), "0..01", "0.01"),   # quote normalized
    ("please pay acc1 0,02 eth", ("amount", "0,02", "0.02"), "0,02", "0.02"),          # value and quote swapped
])
def test_request_read_finds_the_typed_amount_when_the_quote_is_not_exact(text, read, typed, offered):
    from agent.clarification import draft_from_request, question_for
    c = Conversation((None, "", False))
    assert draft_from_request(c, text, ACC, _read(read, ("asset", "ETH", "eth"), ("recipient", "acc1", "acc1")))
    assert c.unresolved == {"amount": typed} and question_for(c, ACC).confirmation == offered


def test_planner_asks_for_does_not_reopen_a_value_the_draft_reads_as_valid():
    """The planner asked "Who is alice?" about a saved contact: alice is kept; the draft asks only for the amount."""
    from agent.clarification import draft_from_request, question_for
    c = Conversation((None, "", False))
    book = {**ACC, "alice": "0x" + "3" * 40}
    assert draft_from_request(c, "can u pay alice", book, _read(("recipient", "alice", "alice")),
                              ask={"asks_for": ["recipient"]}, question="Who is alice?")
    assert c.summary() == {"recipient": "alice"} and question_for(c, book).field == "amount"


def test_checker_blocked_field_stays_open_with_its_question():
    from agent.clarification import draft_from_request, question_for
    c = Conversation((None, "", False))
    assert draft_from_request(c, "please pay 5 eth to acc1", ACC,
                              _read(("amount", "5", "5"), ("asset", "ETH", "eth"), ("recipient", "acc1", "acc1")),
                              ask={"blocked": "amount"}, question="5 ETH is over your limit. How much should be sent?")
    assert question_for(c, ACC).text == "5 ETH is over your limit. How much should be sent?"


def test_cancel_that_gives_new_values_changes_the_draft():
    from agent.clarification import commit, explicit_transfer, interpret_turn
    c = Conversation((None, "", False))
    commit(c, "transfer", "send 0.03 eth to acc1", explicit_transfer("send 0.03 eth", c.scope), ACC)
    said = "cancel the 0.03, make it 0.05 to acc2"
    assert interpret_turn(c, said, ACC, _read(("amount", "0.05", "0.05"), ("recipient", "acc2", "acc2"),
                                              intent="cancel")) == "updated"
    assert c.command() == "send 0.05 ETH to acc2"


def test_correction_negating_the_old_value_in_its_own_clause_is_applied():
    from agent.clarification import commit, explicit_transfer, interpret_turn, question_for
    book = {**ACC, "bob": "0x" + "4" * 40, "alice": "0x" + "3" * 40}
    c = Conversation((None, "", False))
    commit(c, "transfer", "send to bob", explicit_transfer("send to bob", c.scope), book)
    said = "don't send to bob, send 0.2 eth to alice instead"
    assert interpret_turn(c, said, book, _read(("recipient", "alice", "alice"), ("amount", "0.2", "0.2"),
                                               ("asset", "ETH", "eth"), intent="update"),
                          question=question_for(c, book)) == "updated"
    assert c.command() == "send 0.2 ETH to alice"
    c2 = Conversation((None, "", False))
    commit(c2, "transfer", "send to bob", explicit_transfer("send to bob", c2.scope), book)
    assert interpret_turn(c2, "don't send 0.2 eth", book, _read(("amount", "0.2", "0.2"), ("asset", "ETH", "eth"),
                                                                intent="update"),
                          question=question_for(c2, book)) == "unclear"
