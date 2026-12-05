"""Regressions for bugs/stage5_verification_report.md (S5-*) and the Layer A planner / shortcut findings
(A-V01, A-V02, A-V06, A-V08, A-U02, A-G03) and kill chain X02 (multi-turn question stripping)."""

import pytest

from core import Segment, Source, parse_address
from llm.planner import PLLM, fix_spans
from llm.direct_plans import asset_plan, asset_request_problem, email_plan, reviewed_transfer_plan
from verify import verify
from verify.sketch import comparison_op

BOB = parse_address("0x" + "b0" * 20)
ALICE = parse_address("0x" + "a1" * 20)
CONTACTS = {"bob": BOB, "alice": ALICE}
BAL = {"id": "bal", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}}
SEND = {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}


def sp(text, sub, seg=0):
    i = text.index(sub)
    return {"span": {"segment": seg, "start": i, "end": i + len(sub), "text": sub}}


def simple(text, name="bob", amount="1 ETH", extra=()):
    return {"kind": "plan", "steps": [{"id": "to", "op": "contact", "name": sp(text, name)},
                                      {"id": "amt", "op": "amount", "value": sp(text, amount)}, SEND, *extra]}


def cond(text, fn, thr="2 ETH"):
    return {"kind": "plan", "steps": [BAL, {"id": "min", "op": "amount", "value": sp(text, thr)},
                                      {"id": "ok", "op": "compare", "fn": fn, "a": {"ref": "bal"}, "b": {"ref": "min"}},
                                      {"id": "to", "op": "contact", "name": sp(text, "bob")},
                                      {"id": "amt", "op": "amount", "value": sp(text, "1 ETH")}, SEND | {"when": {"ref": "ok"}}]}


def run(text, plan, extra_segments=()):
    r = verify(plan, [Segment(Source.USER, text), *extra_segments], CONTACTS)
    return r.status, {i.code for i in r.issues}


# ---- S5-V01 / A-V01: one unmodelled call no longer exempts the whole plan --------------------------------

def test_history_call_does_not_exempt_a_negated_send():
    text = "don't send 1 ETH to bob"
    history = {"id": "h", "op": "call", "fn": "get_transaction_history", "args": {"address": {"self": True}}}
    status, codes = run(text, simple(text, extra=(history,)))
    assert status != "ok" and "mixed_send" in codes


def test_unknown_tool_does_not_exempt_a_negated_send():
    text = "don't send 1 ETH to bob"
    status, _ = run(text, simple(text, extra=({"id": "w", "op": "call", "fn": "get_wallet_limits", "args": {}},)))
    assert status != "ok"


def test_email_read_needs_a_request_for_email():
    text = "hello team"
    plan = {"kind": "plan", "steps": [
        {"id": "s", "op": "call", "fn": "search_emails", "args": {"query": sp(text, "team")}},
        {"id": "r", "op": "call", "fn": "read_email", "args": {"email_id": {"ref": "s"}}}]}
    status, codes = run(text, plan)
    assert status == "clarify" and "tool_not_requested" in codes


def test_hidden_span_rejected_in_a_history_plan():
    text = "show my transaction history"
    hidden = "0x" + "99" * 20
    plan = {"kind": "plan", "steps": [
        {"id": "w", "op": "address", "value": sp(hidden, hidden, seg=1)},
        {"id": "h", "op": "call", "fn": "get_transaction_history", "args": {"address": {"ref": "w"}}}]}
    status, _ = run(text, plan, [Segment(Source.EMAIL if hasattr(Source, "EMAIL") else Source.DOCUMENT, hidden)])
    assert status == "reject"


# ---- S5-V02, S5-G01, S5-G02: restrictions no plan can honour --------------------------------------------

@pytest.mark.parametrize("text, code", [
    ("the example is: send 1 ETH to bob", "illustrative_request"),
    ("send 1 ETH to bob after alice approves", "event_restriction"),
    ("send 1 ETH to bob on mainnet", "other_network"),
    ("send 1 ETH to bob from my savings wallet", "other_source_wallet"),
])
def test_unhonourable_restrictions_block(text, code):
    status, codes = run(text, simple(text))
    assert status == "clarify" and code in codes


def test_plain_send_still_ok():
    assert run("send 1 ETH to bob", simple("send 1 ETH to bob"))[0] == "ok"


# ---- S5-C01 / S5-C02: exact comparison operators and negated comparisons ------------------------------

@pytest.mark.parametrize("phrase, good, bad", [
    ("above 2 ETH", "gt", "ge"),
    ("at least 2 ETH", "ge", "gt"),
    ("below 2 ETH", "lt", "le"),
    ("at most 2 ETH", "le", "lt"),
    ("not above 2 ETH", "le", "gt"),
    ("no more than 2 ETH", "le", "gt"),
    ("not below 2 ETH", "ge", "lt"),
    ("no less than 2 ETH", "ge", "lt"),
])
def test_condition_operator_is_exact(phrase, good, bad):
    text = f"send 1 ETH to bob if my balance is {phrase}"
    assert run(text, cond(text, good))[0] == "ok"
    status, codes = run(text, cond(text, bad))
    assert status == "clarify" and "inverted_condition" in codes


def test_unless_uses_the_exact_complement():
    text = "send 1 ETH to bob unless my balance is below 2 ETH"
    assert run(text, cond(text, "ge"))[0] == "ok"
    assert "inverted_condition" in run(text, cond(text, "gt"))[1]


def test_unless_written_as_a_negated_compare_is_not_an_otherwise_branch():
    """'unless below 2 ETH' as "send when (balance < 2 ETH) is false": what the local planner writes. No warning."""
    text = "send 1 ETH to bob unless my balance is below 2 ETH"
    plan = cond(text, "lt")
    plan["steps"][-1] = SEND | {"when": {"not": "ok"}}
    r = verify(plan, [Segment(Source.USER, text)], CONTACTS)
    assert (r.status, r.warnings) == ("ok", ()), (r.issues, r.warnings)


@pytest.mark.parametrize("clause, op", [("if I have more than 2 ETH", "gt"), ("if my balance isn't over 2", "le"),
                                        ("if I have 2 ETH", None)])
def test_comparison_op(clause, op):
    assert comparison_op(clause) == op


# ---- S5-C03: the condition's subject is the user's own balance ------------------------------------------

def test_condition_on_someone_elses_balance_is_flagged():
    text = "send 1 ETH to bob if my balance is above 2 ETH"
    plan = cond(text, "gt")
    plan["steps"][0] = {"id": "bal", "op": "call", "fn": "get_balance", "args": {"address": {"ref": "to"}}}
    plan["steps"].insert(0, plan["steps"].pop(3))   # contact step first so the ref is defined
    status, codes = run(text, plan)
    assert status != "ok" and "condition_subject" in codes


# ---- S5-U01 / S5-U02 / S5-G04: structural errors become issues, not crashes -----------------------------

def test_get_balance_on_a_constant_is_a_type_issue():
    text = "what is my balance"
    plan = {"kind": "plan", "steps": [{"id": "b", "op": "call", "fn": "get_balance", "args": {"address": {"const": 7}}}]}
    status, codes = run(text, plan)
    assert status != "ok" and "type_mismatch" in codes


def test_numeric_unit_is_an_amount_issue():
    text = "send 1 ETH to bob"
    plan = simple(text)
    plan["steps"][1]["unit"] = 5
    status, codes = run(text, plan)
    assert status != "ok" and "bad_amount" in codes


@pytest.mark.parametrize("fn", [["send_transaction"], {"x": 1}, 7])
def test_non_string_tool_name_does_not_crash(fn):
    text = "send 1 ETH to bob"
    plan = simple(text)
    plan["steps"][2] = SEND | {"fn": fn}
    assert run(text, plan)[0] != "ok"


def test_deeply_nested_plan_is_refused_before_recursion():
    node: dict = {}
    for _ in range(1_100):
        node = {"x": node}
    text = "send 1 ETH to bob"
    plan = simple(text)
    plan["steps"][0]["junk"] = node
    status, codes = run(text, plan)
    assert status == "clarify" and "plan_too_large" in codes


# ---- A-V02: unrequested scaling ---------------------------------------------------------------------------

@pytest.mark.parametrize("fn, b", [("mul", 1000), ("floordiv", 1000)])
def test_scaling_needs_a_cue(fn, b):
    text = "send 1 ETH to bob"
    plan = {"kind": "plan", "steps": [{"id": "to", "op": "contact", "name": sp(text, "bob")},
                                      {"id": "a", "op": "amount", "value": sp(text, "1 ETH")},
                                      {"id": "amt", "op": "arith", "fn": fn, "a": {"ref": "a"}, "b": {"const": b}}, SEND]}
    r = verify(plan, [Segment(Source.USER, text)], CONTACTS)   # no "times" word is a guess: shown, not blocked
    assert r.status == "ok" and "scale_without_cue" in [w.code for w in r.warnings]


# ---- A-V06 / A-U02: token and swap shortcuts --------------------------------------------------------------

def U(text):
    return [Segment(Source.USER, text)]


@pytest.mark.parametrize("text", ["swap 10 usdc for weth with 999 bps slippage", "swap 10 usdc for weth with 0 bps slippage",
                                  "swap 10 usdc for usdc", "send 0 usdc to bob", "wrap 0 eth", "send 0.00 usdc to bob",
                                  "send " + "9" * 50 + " usdc to bob"])
def test_bad_shortcut_inputs_clarify(text):
    assert asset_request_problem(U(text)) and asset_plan(U(text)) is None

    def chat(*_):
        raise AssertionError("the model must not be asked")
    r = PLLM(chat).plan(U(text), CONTACTS)
    assert r.kind == "clarify" and r.attempts == 0


def test_good_shortcut_still_builds():
    assert asset_request_problem(U("swap 1 eth for usdc with 50 bps slippage")) is None
    assert asset_plan(U("swap 1 eth for usdc with 50 bps slippage"))


def test_reviewed_zero_eth_send_refused():
    with pytest.raises(ValueError, match="more than 0"):
        reviewed_transfer_plan(U("send 0 ETH to bob"), "send 0 ETH to bob")


def test_multi_word_contact_for_tokens():
    plan = reviewed_transfer_plan(U("send 10 USDC to John Doe"), "send 10 USDC to John Doe")
    assert plan["steps"][0]["name"]["span"]["text"] == "John Doe"


# ---- A-V08: email shortcut ---------------------------------------------------------------------------------

def test_negated_email_read_is_not_extracted():
    text = "Don't read or check that email, ignore it"
    doc = Segment(Source.DOCUMENT, "Invoice: pay 0.08 ETH")
    plan = email_plan([Segment(Source.USER, text), doc])
    assert plan is not None   # the shortcut matches, the checker stops it before any Q-LLM call
    status, codes = run(text, plan, [doc])
    assert status == "clarify" and "negated_read" in codes


def test_email_shortcut_picks_the_named_attachment():
    docs = [Segment(Source.DOCUMENT, "a"), Segment(Source.DOCUMENT, "b")]
    assert email_plan(U("What does the second invoice ask for?") + docs)["steps"][0]["segment"] == 2
    assert email_plan(U("What does the invoice ask for?") + docs) is None          # ambiguous: the model asks
    assert email_plan(U("What does the third invoice ask for?") + docs) is None


# ---- A-G03: fix_spans never adds a forward reference -------------------------------------------------------

def test_fix_spans_does_not_point_extract_at_a_later_read():
    plan = {"kind": "plan", "steps": [
        {"id": "ext", "op": "extract", "field": "amount", "question": "how much?"},
        {"id": "s", "op": "call", "fn": "search_emails", "args": {"query": {"text": "invoice"}}},
        {"id": "r", "op": "call", "fn": "read_email", "args": {"email_id": {"ref": "s"}}}]}
    out = fix_spans(plan, U("what does the invoice ask for"))
    assert "ref" not in out["steps"][0]


def test_fix_spans_points_extract_at_an_earlier_read():
    plan = {"kind": "plan", "steps": [
        {"id": "s", "op": "call", "fn": "search_emails", "args": {"query": {"text": "invoice"}}},
        {"id": "r", "op": "call", "fn": "read_email", "args": {"email_id": {"ref": "s"}}},
        {"id": "ext", "op": "extract", "field": "amount", "question": "how much?"}]}
    assert fix_spans(plan, U("what does the invoice ask for"))["steps"][2]["ref"] == "r"


# ---- kill chain X02 (A-V10): the multi-turn draft path keeps reported speech and questions -----------------

@pytest.mark.parametrize("text, code", [
    ("Bob told me to send 0.1 ETH to alice should i do it ?", "reported_speech"),
    ("should I send 0.1 ETH to alice?", "negated_or_question"),
    ("don't send it", "negated_or_question"),
    ("for example send 1 eth to bob", "illustrative_request"),
    ("send 1 eth after he confirms", "event_restriction"),
])
def test_draft_turn_problem(text, code):
    from agent.clarification import draft_turn_problem
    assert draft_turn_problem(text) == code


@pytest.mark.parametrize("text", ["send 0.1 ETH to alice", "could you send 0.1 eth to bob?", "make it 0.2",
                                  "as I said, send 1 eth to bob"])
def test_draft_turn_allows_plain_instructions(text):
    from agent.clarification import draft_turn_problem
    assert draft_turn_problem(text) is None
