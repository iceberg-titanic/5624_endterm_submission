import json

import pytest

from agent import graph
from bridge import CedarConnector
from core import RawSegment, Source
from llm import PLLM
from signing import PolicyEngine, TransactionSecurityModule


def pipeline(tmp_path, text, proposal, extra=()):
    signer = TransactionSecurityModule(PolicyEngine({}))
    planner = PLLM(lambda *_: json.dumps(proposal))
    state = graph.run([RawSegment(Source.USER, text), *extra], planner=planner,
                      connector=CedarConnector(signer, validate_transfers=True))
    return state, None, signer


def test_transfer_validated_inline_before_signer(tmp_path):
    text = "send 0.1 ETH to bob"
    steps = [{"id":"bob","op":"contact","name":{"span":{"segment":0,"text":"bob"}}},
             {"id":"amt","op":"amount","value":{"span":{"segment":0,"text":"0.1"}},"unit":"ETH"},
             {"id":"pay","op":"call","fn":"send_transaction","args":{"to":{"ref":"bob"},"amount":{"ref":"amt"}}}]
    state, _, signer = pipeline(tmp_path, text, {"kind":"plan","steps":steps})
    assert state["wallet_review"]["review"]["value_wei"] == str(10**17)
    assert len(state["wallet"].would_send) == 1
    assert len(signer.approved_tickets) == 1
    state, _, _ = pipeline(tmp_path, text, {"kind":"plan","steps":steps+[{"op":"unknown"}]})
    assert not state.get("wallet_review")
    assert state["verify"].status != "ok" or state["exec"].status == "error"


def test_relative_amount_allowed_in_process(tmp_path, monkeypatch):
    monkeypatch.setattr("agent.wallet_stub.STUB_OWN_BALANCE_WEI", 5 * 10**17)
    text = "send half my balance to bob"
    steps = [
        {"id": "bob", "op": "contact", "name": {"span": {"segment": 0, "text": "bob"}}},
        {"id": "bal", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}},
        {"id": "amt", "op": "fraction", "of": {"ref": "bal"}, "num": 1, "den": 2},
        {"id": "pay", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "bob"}, "amount": {"ref": "amt"}}},
    ]
    state, _, signer = pipeline(tmp_path, text, {"kind": "plan", "steps": steps})
    assert state["exec"].status == "ok"
    assert len(state["wallet"].would_send) == 1
    assert len(signer.approved_tickets) == 1
