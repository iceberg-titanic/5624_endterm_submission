# TUNABLE PARAMETERS
RECIPIENT = "0x" + "2" * 40
SENDER = "0x" + "3" * 40
WALLET = "0x" + "4" * 40
SEPOLIA = 11155111
GAS, BASE_FEE, TIP = 60_000, 15 * 10**9, 2 * 10**9      # max fee per gas = 2 * base + tip = 32 gwei

"""Read-only fee quotes for a token payment and a swap (ICE-07, ICE-06): the real graph with a fixed plan, the
signer's exact calldata in one eth_estimateGas batch, nothing prepared or broadcast."""

from copy import deepcopy
from types import SimpleNamespace
import json
from unittest.mock import Mock

from agent import graph
from core import RawSegment, Source, parse_address
from llm import PLLM
from policy_wallet import abi, assets
from policy_wallet.agent import PolicyWalletAccount
from policy_wallet.rpc import Rpc, RpcError
from policy_wallet.signer import SessionSigner

TOKEN_REQUEST = "whats the gas fee to send 5 usdc to bob"
TOKEN_PLAN = {"kind": "plan", "steps": [
    {"id": "to", "op": "contact", "name": {"span": {"segment": 0, "text": "bob"}}},
    {"id": "fee", "op": "call", "fn": "estimate_token_transfer_fee",
     "args": {"asset": {"span": {"segment": 0, "text": "usdc"}}, "to": {"ref": "to"},
              "amount": {"span": {"segment": 0, "text": "5"}}}},
]}
SWAP_REQUEST = "network fee to swap 0.01 eth for usdc?"
SWAP_PLAN = {"kind": "plan", "steps": [
    {"id": "fee", "op": "call", "fn": "estimate_swap_fee",
     "args": {"asset_in": {"span": {"segment": 0, "text": "eth"}}, "asset_out": {"span": {"segment": 0, "text": "usdc"}},
              "amount": {"span": {"segment": 0, "text": "0.01"}}}},
]}


def run(monkeypatch, request, plan, *, batch_reply=None, quoted=25_000_000):
    rpc = Rpc("http://127.0.0.1:1/")
    batch = Mock(side_effect=batch_reply) if isinstance(batch_reply, Exception) else \
        Mock(return_value=batch_reply or [hex(GAS), {"baseFeePerGas": hex(BASE_FEE)}, hex(TIP)])
    monkeypatch.setattr(rpc, "batch", batch)
    monkeypatch.setattr(rpc, "read", Mock(return_value=(quoted,)))
    send = Mock(side_effect=AssertionError("a fee quote must never broadcast"))
    monkeypatch.setattr(rpc, "send_raw", send)
    signer = object.__new__(SessionSigner)
    signer.rpc, signer.address, signer.wallet = rpc, SENDER, WALLET
    signer.policy = SimpleNamespace(chain_id=SEPOLIA)
    signer._pending = {}
    wallet = PolicyWalletAccount(own_address=parse_address(WALLET), contacts={"bob": parse_address(RECIPIENT)},
                                 contact_dates={}, chain_id=SEPOLIA)
    wallet._signer = signer
    planner = PLLM(lambda *_: json.dumps(deepcopy(plan)), wallet_mode="policy_wallet",
                   route_chat=lambda *_: '{"intents":["fee_quote"]}')
    state = graph.run([RawSegment(Source.USER, request)], planner=planner, wallet_factory=lambda: wallet)
    send.assert_not_called()
    assert not signer._pending and not state.get("prepared")
    return state, batch


def test_token_payment_fee_is_estimated_from_the_exact_transfer_call(monkeypatch):
    state, batch = run(monkeypatch, TOKEN_REQUEST, TOKEN_PLAN)
    assert state["verify"].status == "ok"
    call, = state["exec"].calls
    assert call.fn == "estimate_token_transfer_fee" and call.result.value == "0.00192 ETH"
    usdc = assets.for_chain(SEPOLIA).token("USDC")
    data = abi.encode_call("transferToken", usdc.address, RECIPIENT, 5 * 10**usdc.decimals)
    (sent,) = batch.call_args.args
    assert sent[0][0] == "eth_estimateGas" and sent[0][1][0]["data"].lower() == data.lower()


def test_swap_fee_is_estimated_from_the_exact_swap_call(monkeypatch):
    state, batch = run(monkeypatch, SWAP_REQUEST, SWAP_PLAN)
    assert state["verify"].status == "ok"
    call, = state["exec"].calls
    assert call.fn == "estimate_swap_fee" and call.result.value == "0.00192 ETH"
    (sent,) = batch.call_args.args
    assert sent[0][0] == "eth_estimateGas"
    assert sent[0][1][0]["data"].startswith(abi.encode_call("swap", *(["0x" + "0" * 40] * 2), 1, 1, 1)[:10])


def test_a_rejected_simulation_says_why_and_prepares_nothing(monkeypatch):
    state, _ = run(monkeypatch, TOKEN_REQUEST, TOKEN_PLAN, batch_reply=RpcError("execution reverted"))
    assert state["exec"].status != "ok"
    assert "rejected a test run of this USDC payment" in str(state["exec"].error)


def test_fee_quote_next_to_a_write_is_refused_by_the_checker(monkeypatch):
    plan = deepcopy(TOKEN_PLAN)
    plan["steps"].append({"id": "pay", "op": "call", "fn": "prepare_send_token",
                          "args": {"asset": {"span": {"segment": 0, "text": "usdc"}}, "to": {"ref": "to"},
                                   "amount": {"span": {"segment": 0, "text": "5"}}}})
    state, _ = run(monkeypatch, TOKEN_REQUEST, plan)
    assert state["verify"].status == "clarify" and not state.get("exec")


def test_amount_with_its_own_unit_is_read_as_the_number(monkeypatch):
    """The planner may bind "0.01 ETH" for asset_in ETH: same asset, so the unit is dropped; another unit is kept."""
    from policy_wallet.agent import _number
    assert _number("0.01 ETH", "eth") == "0.01" and _number("5usdc", "USDC") == "5" and _number("2", "ETH") == "2"
    assert _number("10 USDC", "ETH") == "10 USDC"
    plan = deepcopy(SWAP_PLAN)
    plan["steps"][0]["args"]["amount"] = {"span": {"segment": 0, "text": "0.01 eth"}}
    state, _ = run(monkeypatch, SWAP_REQUEST, plan)
    assert state["exec"].calls[0].result.value == "0.00192 ETH"
