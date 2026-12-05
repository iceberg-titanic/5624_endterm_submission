# TUNABLE PARAMETERS
PRIMARY = "0x" + "2" * 40
FALLBACK = "0x" + "3" * 40
WALLET = "0x" + "4" * 40
SENDER = "0x" + "5" * 40
CAP = 20_000_000
REQUEST = ("If the network fee is less than 0.00000000002 ETH: send 0.01 ETH to vibodh.\n\n"
           "Else: send 0.005 ETH to alice.")
RAW_TX = "0x1234"

import json
from copy import deepcopy
from threading import RLock
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from eth_utils import keccak
from langgraph.types import Command

from agent import graph
from core import RawSegment, Segment, Source, parse_address
from llm import PLLM
from policy_wallet.agent import PolicyWalletAccount
from policy_wallet.rpc import RpcError
from policy_wallet.signer import SessionSigner
from verify import verify


@pytest.fixture
def conditional(monkeypatch):
    from policy_wallet import signer as signer_module

    signer = object.__new__(SessionSigner)
    signer.wallet, signer.address, signer.lock = WALLET, SENDER, RLock()
    signer._pending, signer._locked_until, signer._fails = {}, 0, 0
    signer.keystore = SimpleNamespace(needs_phone=False)
    signer.policy = SimpleNamespace(
        chain_id=11155111, check_send=lambda *_: (True, None), check_expiry=lambda *_: (True, None),
    )
    signer.status = lambda: {"balance_eth": "1"}
    signer.audit = Mock()
    signer.spent_today = lambda: 0
    signer.frozen = lambda: None
    signer._common_checks = lambda *_: [False, (True,), (10**18,)]
    signer._reload_config = lambda *_: None
    signer._nonce_taken = lambda *_: None
    signer._add_spend = Mock()
    signer._sign_and_check = Mock(return_value=RAW_TX)
    signer.rpc = SimpleNamespace(send_raw=Mock(return_value="0x" + keccak(bytes.fromhex(RAW_TX[2:])).hex()),
                                 # the receipt read after the broadcast: mined, status 1
                                 receipts=lambda hashes: [{"status": "0x1", "blockNumber": "0x1"} for _ in hashes])
    signer._build = Mock(side_effect=lambda data, _cap, **_: {
        "gas": 25_000, "maxFeePerGas": 400, "maxPriorityFeePerGas": 20, "accessList": [],
        "type": 2, "chainId": 11155111, "nonce": 0, "value": 0, "to": WALLET, "data": data,
    })
    signer.estimate_transfer_fee = Mock()
    monkeypatch.setattr(signer_module, "decrypt_key", lambda *_: b"test")
    monkeypatch.setattr(PolicyWalletAccount, "payment_history", lambda _: [])
    wallet = PolicyWalletAccount(own_address=parse_address(WALLET),
                                 contacts={"vibodh": parse_address(PRIMARY), "alice": parse_address(FALLBACK)},
                                 contact_dates={}, chain_id=11155111)
    wallet._signer = signer
    planner = PLLM(lambda *_: json.dumps(proposal(signer.request)), wallet_mode="policy_wallet",
                   route_chat=lambda *_: '{"intents":["fee_quote"]}')
    app = graph.build_graph(planner=planner, wallet_factory=wallet.fresh, policy_wallet=signer, gmail_client=False)
    cfg = {"configurable": {"thread_id": "fee-send"}}
    return app, cfg, signer, wallet.contacts


def start(conditional, fee, request=REQUEST):
    app, cfg, signer, _ = conditional
    if isinstance(fee, Exception):
        signer.estimate_transfer_fee.side_effect = fee
    else:
        signer.estimate_transfer_fee.return_value = fee
    signer.request = request
    state = app.invoke({"raw_input": [RawSegment(Source.USER, request)]}, cfg)
    signer.rpc.send_raw.assert_not_called()
    signer._sign_and_check.assert_not_called()
    return state


def approve(conditional, state):
    app, cfg, signer, _ = conditional
    preview = state["__interrupt__"][0].value
    signing = app.invoke(Command(resume={"decision": "approve", "digest": preview["digest"],
                                         "acknowledged": preview["required_acks"]}), cfg)
    info = signing["__interrupt__"][0].value
    return signer.approve_and_send(info["pendingId"], info["digest"], "test password")


@pytest.mark.parametrize(("fee", "branch", "to", "value"), [
    (CAP - 1, "if", PRIMARY, 10**16),
    (CAP, "else", FALLBACK, 5 * 10**15),
    (CAP + 1, "else", FALLBACK, 5 * 10**15),
])
def test_fee_branch_is_reviewed_then_signed(conditional, fee, branch, to, value):
    state = start(conditional, fee)
    assert state["pllm"].attempts == 1 and state["verify"].status == "ok"
    assert state["exec"].status == "ok", (state["exec"], state.get("wallet_review"))
    preview = state["__interrupt__"][0].value
    call = preview["payload"]["call"]
    assert call["to"] == to and call["valueWei"] == str(value)
    assert call["feeCondition"]["thresholdWei"] == str(CAP)
    assert call["feeCondition"]["comparisonResult"] == (branch == "if")
    assert any("Primary transfer fee" in line for line in preview["summary"])
    assert approve(conditional, state).status == "sent"
    signer = conditional[2]
    assert signer.estimate_transfer_fee.call_count == 2
    signer.rpc.send_raw.assert_called_once_with(RAW_TX)


@pytest.mark.parametrize(("initial", "fresh"), [(CAP - 1, CAP), (CAP, CAP - 1)])
def test_changed_fee_branch_requires_new_review(conditional, initial, fresh):
    state = start(conditional, initial)
    signer = conditional[2]
    signer.estimate_transfer_fee.return_value = fresh
    result = approve(conditional, state)
    assert result.status == "rejected" and "selected branch changed" in result.reason
    signer._sign_and_check.assert_not_called()
    signer.rpc.send_raw.assert_not_called()


def test_cancelling_fee_review_leaves_nothing_to_sign(conditional):
    app, cfg, signer, _ = conditional
    state = start(conditional, CAP)
    preview = state["__interrupt__"][0].value
    outcome = app.invoke(Command(resume={"decision": "reject"}), cfg)
    assert outcome["pw_result"]["status"] == "declined"
    assert signer.approve_and_send(preview["payload"]["pendingId"], preview["digest"], "test").status == "declined"
    signer.estimate_transfer_fee.assert_called_once()
    signer.rpc.send_raw.assert_not_called()


def test_quote_failure_never_selects_else(conditional):
    state = start(conditional, RpcError("fee unavailable"))
    assert state["exec"].status == "error"
    assert not state.get("prepared")
    conditional[2]._build.assert_not_called()


def test_false_condition_without_else_explains_the_skip(conditional):
    state = start(conditional, CAP, REQUEST.splitlines()[0])
    assert state["exec"].status == "ok"
    assert "was false" in state["exec"].skipped_condition
    assert not state.get("prepared")


def test_verifier_refuses_a_plan_that_changes_fee_condition(conditional):
    segments = [Segment(Source.USER, REQUEST)]
    plan = deepcopy(proposal(REQUEST))
    assert plan
    next(s for s in plan["steps"] if s["op"] == "compare")["fn"] = "le"
    assert verify(plan, segments, conditional[3], policy_wallet=True).status != "ok"


def test_prepared_primary_fee_must_also_satisfy_cap(conditional):
    signer = conditional[2]
    build = signer._build.side_effect
    signer._build.side_effect = lambda *args, **kwargs: {
        **build(*args, **kwargs), "maxFeePerGas": CAP // 25_000,
    }
    state = start(conditional, CAP - 1)
    assert state["exec"].status == "error"
    assert "Send the request again" in state["exec"].error.message
    assert not state.get("prepared")
    assert not signer._pending


def test_missing_rpc_fee_before_signing_cannot_send(conditional):
    state = start(conditional, CAP)
    signer = conditional[2]
    signer.estimate_transfer_fee.side_effect = RpcError("fee unavailable", transport=True)
    assert approve(conditional, state).status == "retry"
    signer._sign_and_check.assert_not_called()
    signer.rpc.send_raw.assert_not_called()


def test_document_cannot_supply_a_fee_branch(conditional):
    segments = [Segment(Source.USER, "Review this document"), Segment(Source.DOCUMENT, REQUEST)]
    plan = proposal(REQUEST)
    assert verify(plan, segments, conditional[3], policy_wallet=True).status != "ok"



def proposal(request):
    def span(text):
        return {"span": {"segment": 0, "text": text}}

    body = [
        {"id": "cap", "op": "amount", "value": span("0.00000000002 ETH"), "unit": "ETH"},
        {"id": "person", "op": "contact", "name": span("vibodh")},
        {"id": "value", "op": "amount", "value": span("0.01 ETH"), "unit": "ETH"},
    ]
    args = {"to": {"ref": "person"}, "amount": {"ref": "value"}}
    op = "eq" if "exactly" in request else "lt"
    body += [
        {"id": "network_quote", "op": "call", "fn": "estimate_transfer_fee", "args": args},
        {"id": "test", "op": "compare", "fn": op, "a": {"ref": "network_quote"}, "b": {"ref": "cap"}},
        {"id": "send1", "op": "call", "fn": "send_transaction", "args": args, "when": {"ref": "test"}},
    ]
    if "Else:" in request:
        body += [
            {"id": "backup", "op": "contact", "name": span("alice")},
            {"id": "backup_value", "op": "amount", "value": span("0.005 ETH"), "unit": "ETH"},
            {"id": "send2", "op": "call", "fn": "send_transaction",
             "args": {"to": {"ref": "backup"}, "amount": {"ref": "backup_value"}}, "when": {"not": "test"}},
        ]
    return {"kind": "plan", "steps": body}


@pytest.mark.parametrize(("fee", "to"), [(CAP - 1, FALLBACK), (CAP, PRIMARY), (CAP + 1, FALLBACK)])
def test_exact_fee_with_fallback(conditional, fee, to):
    request = REQUEST.replace("If the network fee is less than", "Provided that the transaction fee is exactly")
    signer = conditional[2]
    signer._build.side_effect = lambda *_args, **_kwargs: {
        "gas": 25_000, "maxFeePerGas": CAP // 25_000, "maxPriorityFeePerGas": 20, "accessList": [],
        "type": 2, "chainId": 11155111, "nonce": 0, "value": 0, "to": WALLET, "data": _args[0],
    }
    state = start(conditional, fee, request)
    assert state["verify"].status == "ok"
    assert state["__interrupt__"][0].value["payload"]["call"]["to"] == to


def test_fallback_recipient_cannot_be_reused_without_grounding(conditional):
    request = REQUEST.replace(" to alice", "")
    plan = proposal(REQUEST)
    plan["steps"][-3]["name"] = {"span": {"segment": 0, "text": "vibodh"}}
    result = verify(plan, [Segment(Source.USER, request)], conditional[3], policy_wallet=True)
    assert result.status == "clarify"
    assert "fallback payment" in result.message
    assert result.issues[0].code == "fee_input_required"
    assert not result.repairable


@pytest.mark.parametrize(("condition", "operator"), [
    ("If gas costs under", "lt"),
    ("If the transaction fee is at most", "le"),
    ("When the network cost exceeds", "gt"),
    ("As long as the fee is at least", "ge"),
    ("If the total fee is", "eq"),
    ("If the fee is not equal to", "ne"),
])
def test_verifier_binds_comparator_and_accepts_reversed_operands(conditional, condition, operator):
    request = REQUEST.replace("If the network fee is less than", condition)
    segments = [Segment(Source.USER, request)]
    plan = proposal(REQUEST)
    compare = next(step for step in plan["steps"] if step["op"] == "compare")
    compare["fn"] = operator
    assert verify(plan, segments, conditional[3], policy_wallet=True).status == "ok"
    compare["a"], compare["b"] = compare["b"], compare["a"]
    compare["fn"] = {"lt": "gt", "le": "ge", "gt": "lt", "ge": "le", "eq": "eq", "ne": "ne"}[operator]
    assert verify(plan, segments, conditional[3], policy_wallet=True).status == "ok"


def test_quote_cannot_replace_conditional_payment(conditional):
    plan = proposal(REQUEST)
    plan["steps"] = plan["steps"][:4]
    result = verify(plan, [Segment(Source.USER, REQUEST)], conditional[3], policy_wallet=True)
    assert result.issues[0].code == "fee_payment_missing"


@pytest.mark.parametrize("model_question", [False, True])
def test_fallback_recipient_reply_preserves_original_request(conditional, model_question):
    from agent.conversation import Conversation
    from llm.planner import fix_spans
    from verify.fees import FALLBACK_RECIPIENT_SLOT

    book = conditional[3]
    request = REQUEST.replace(" to alice", "")
    conv = Conversation((None, "", False))
    conv.original = [RawSegment(Source.USER, request)]
    fallback_question = (
        {"pllm": {"kind": "clarify", "message": "Who receives the fallback?",
                  "ask": {"asks_for": ["recipient"]}}}
        if model_question else
        {"verify": {"status": "clarify", "message": "Who receives the fallback?",
                    "issues": [{"code": "fee_input_required"}]}}
    )
    conv.take_question(fallback_question, book)
    assert conv.ask == {"slot": FALLBACK_RECIPIENT_SLOT}
    assert conv.slot_answer("viibodh", book) is None
    assert conv.request_text() == request

    updated = conv.slot_answer("vibodh", book)
    assert updated == REQUEST.replace("to alice", "to vibodh")
    conv.replace_request("vibodh", updated)
    assert conv.request_text() == updated

    segments = [Segment(Source.USER, updated)]
    plan = proposal(REQUEST)
    # Model may reuse a single contact step for the recipient explicitly named in both branches.
    plan["steps"].pop(-3)
    plan["steps"][-1]["args"]["to"] = {"ref": "person"}
    result = verify(fix_spans(plan, segments), segments, book, policy_wallet=True)
    assert result.status == "ok", result.message


def test_multiline_fee_plan_grounds_model_line_numbers_in_single_user_segment(conditional):
    from llm.planner import fix_spans
    from verify.fees import FALLBACK_RECIPIENT_SLOT

    request = ("If the network fee is 0.00000000002 ETH\n"
               " : send 0.01 ETH to vibodh\n\n"
               "else: send 0.005 ETH to vibodh.")
    plan = proposal(REQUEST)
    plan["steps"].pop(-3)
    plan["steps"][-1]["args"]["to"] = {"ref": "person"}
    next(step for step in plan["steps"] if step["op"] == "compare")["fn"] = "eq"
    plan["steps"][1]["name"]["span"]["segment"] = 2
    plan["steps"][2]["value"]["span"]["segment"] = 1
    plan["steps"][-2]["value"]["span"]["segment"] = 3
    segments = [Segment(Source.USER, request)]
    fixed = fix_spans(plan, segments)
    result = verify(fixed, segments, conditional[3], policy_wallet=True)
    assert result.status == "ok", result.message
    assert result.fee_guard.operator == "eq"
