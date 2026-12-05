# TUNABLE PARAMETERS
RECIPIENT = "0x" + "2" * 40
SENDER = "0x" + "3" * 40
WALLET = "0x" + "4" * 40
REQUEST = "Could you tell me the Ethereum network fee for sending 0.01 ETH to bob?"
PLAN = {"kind": "plan", "steps": [
    {"op": "contact", "id": "to", "name": {"span": {"segment": 0, "text": "bob"}}},
    {"op": "amount", "id": "amount", "value": {"span": {"segment": 0, "text": "0.01 ETH"}}, "unit": "ETH"},
    {"op": "call", "id": "fee", "fn": "estimate_transfer_fee",
     "args": {"to": {"ref": "to"}, "amount": {"ref": "amount"}}},
]}

from copy import deepcopy
import json
from unittest.mock import Mock

import pytest

from agent import graph
from core import RawSegment, Source, Wei, parse_address
from llm import PLLM
from policy_wallet import abi
from policy_wallet.agent import PolicyWalletAccount
from policy_wallet.rpc import Rpc, RpcError
from policy_wallet.signer import SessionSigner


def run(monkeypatch, *, request=REQUEST, plan=PLAN, replies=None):
    rpc = Rpc("http://127.0.0.1:1/")
    batch = Mock(return_value=replies or [hex(30_000), {"baseFeePerGas": hex(15 * 10**9)}, hex(2 * 10**9)])
    monkeypatch.setattr(rpc, "batch", batch)
    send = Mock(side_effect=AssertionError("quote must never broadcast"))
    monkeypatch.setattr(rpc, "send_raw", send)
    signer = object.__new__(SessionSigner)
    signer.rpc, signer.address, signer.wallet = rpc, SENDER, WALLET
    signer._pending = {}
    wallet = PolicyWalletAccount(own_address=parse_address(WALLET), contacts={name: parse_address(RECIPIENT) for name in ("bob", "vibodh")},
                                 contact_dates={}, chain_id=11155111)
    wallet._signer = signer
    planner = PLLM(lambda *_: json.dumps(deepcopy(plan)), wallet_mode="policy_wallet",
                   route_chat=lambda *_: '{"intents":["fee_quote"]}')
    state = graph.run([RawSegment(Source.USER, request)], planner=planner, wallet_factory=lambda: wallet)
    send.assert_not_called()
    assert not signer._pending
    assert not state.get("prepared")
    return state, batch


def test_fee_quote_uses_real_planner_tool_and_read_only_rpc(monkeypatch):
    state, batch = run(monkeypatch)
    assert state["verify"].status == "ok"
    assert state["pllm"].intents == ("fee_quote",)
    result = state["exec"]
    assert result.status == "ok"
    call, = result.calls
    assert call.fn == "estimate_transfer_fee"
    assert call.result.value == Wei(960_000_000_000_000)
    batch.assert_called_once_with([
        ("eth_estimateGas", [{"from": SENDER, "to": WALLET, "value": "0x0",
                             "data": abi.encode_call("execute", RECIPIENT, 10**16)}]),
        ("eth_getBlockByNumber", ["latest", False]),
        ("eth_maxPriorityFeePerGas", []),
    ])


@pytest.mark.parametrize("response", [
    [hex(30_000), {}, hex(2 * 10**9)],
    [hex(30_000), {"baseFeePerGas": "bad input"}, hex(2 * 10**9)],
    [hex(30_000), {"baseFeePerGas": hex(15 * 10**9)}, RpcError("fee unavailable")],
])
def test_unavailable_fee_quote_fails_without_preparing(monkeypatch, response):
    state, _ = run(monkeypatch, replies=response)
    assert state["exec"].status == "error"
    assert state["exec"].error.code == "tool_failed"


@pytest.mark.parametrize("error, says", [
    (RpcError("execution reverted", data="0x" + abi.selector("RecipientNotAllowed(address)").hex() + "00" * 32), "allow-list"),
    (RpcError("insufficient funds for gas * price + value"), "Admin → Gas"),
    (RpcError("connection refused", unreached=True), "could not be reached"),
])
def test_refused_fee_quote_is_explained(monkeypatch, error, says):
    state, _ = run(monkeypatch, replies=[error, {"baseFeePerGas": hex(15 * 10**9)}, hex(2 * 10**9)])
    assert state["exec"].status == "error"
    msg = state["exec"].error.message
    assert msg.startswith("I couldn't estimate the network fee:") and says in msg and "Rpc" not in msg


def test_fee_quote_uses_rpc_handler_batch_protocol(monkeypatch):
    rpc = Rpc("http://127.0.0.1:8000/rpc")
    replies = {
        "eth_estimateGas": hex(30_000),
        "eth_getBlockByNumber": {"baseFeePerGas": hex(15 * 10**9)},
        "eth_maxPriorityFeePerGas": hex(2 * 10**9),
    }

    def reply(requests):
        assert [request["method"] for request in requests] == list(replies)
        assert all(request["jsonrpc"] == "2.0" for request in requests)
        return [
            {"jsonrpc": "2.0", "id": request["id"], "result": replies[request["method"]]}
            for request in reversed(requests)
        ]

    post = Mock(side_effect=reply)
    monkeypatch.setattr(rpc, "_post", post)
    assert rpc.estimate_transfer_fee_inputs(SENDER, WALLET, abi.encode_call("execute", RECIPIENT, 10**16)) == (
        30_000, 32 * 10**9,
    )
    post.assert_called_once()


@pytest.mark.parametrize("request_text", [
    "what is the network fee if I send 0.01 ETH to bob",
    "Before I decide, could you quote the fee for paying bob 0.01 ETH?",
])
def test_quote_paraphrases_reach_planner(monkeypatch, request_text):
    state, batch = run(monkeypatch, request=request_text)
    assert state["pllm"].attempts == 1
    assert state["exec"].status == "ok"
    batch.assert_called_once()
