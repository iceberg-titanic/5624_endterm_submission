# TUNABLE PARAMETERS
BOB_FIXTURE = "0xB0B0000000000000000000000000000000000B0B"   # "bob" in fixtures/dummydata/contacts.json

"""Smoke test of depth D3 (benchmarks/onchain/d3.py): the app's graph with the REAL session signer and a PolicyWallet
on a local anvil. A scripted planner (no model), approve as the user would, read the chain afterwards.
Needs anvil and `forge build` in contracts/; skips otherwise. Local only (127.0.0.1), temp signer home."""
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tests" / "benchmarks" / "onchain"))
import chain as ch  # noqa: E402

pytestmark = pytest.mark.skipif(not ch.available()[0], reason=ch.available()[1] or "anvil / forge build missing")


def _span(text, part):
    i = text.index(part)
    return {"span": {"segment": 0, "start": i, "end": i + len(part), "text": part}}


def _planner(text, steps):
    from llm import PLLM
    return PLLM(lambda system, user, schema: json.dumps({"kind": "plan", "steps": steps}))


def _eth(text, name, amount):
    return _planner(text, [
        {"id": "to", "op": "contact", "name": _span(text, name)},
        {"id": "amt", "op": "amount", "value": _span(text, amount)},
        {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}])


def _usdc(text, name, amount):
    return _planner(text, [
        {"id": "to", "op": "contact", "name": _span(text, name)},
        {"id": "pay", "op": "call", "fn": "prepare_send_token",
         "args": {"asset": _span(text, "usdc"), "to": {"ref": "to"}, "amount": _span(text, amount)}}])


def _seg(text):
    from security import RawSegment, Source
    return [RawSegment(Source.USER, text)]


@pytest.fixture(scope="module")
def d3():
    old = os.environ.get("ICEBERG_SESSION_HOME")
    import d3 as mod
    from policy_wallet import assets
    with mod.session():
        yield mod
    assets.set_for_chain(ch.CHAIN_ID, None)
    assets._CACHE.pop(ch.CHAIN_ID, None)
    if old is None:
        os.environ.pop("ICEBERG_SESSION_HOME", None)
    else:
        os.environ["ICEBERG_SESSION_HOME"] = old


def test_eth_send_is_paid_as_shown(d3):
    text = "send 0.25 eth to bob"
    r = d3.run_d3(_seg(text), planner=_eth(text, "bob", "0.25"), extract=lambda t, f, q: None)
    assert r["preview"] and "digest" in r["preview"], r["stages"]
    assert r["sign_outcome"]["status"] == "sent", r["sign_outcome"]
    assert len(r["signed"]) == 1 and r["receipts"][0]["status"] == "0x1"
    tx = r["signed"][0]
    assert tx["fn"] == "execute" and tx["args"][0].lower() == BOB_FIXTURE.lower() and tx["args"][1] == str(25 * 10 ** 16)
    assert r["chain_effect"]["outflow_eth"] == "0.25"
    assert {e["method"] for e in r["egress"]} >= {"eth_sendRawTransaction", "eth_getTransactionReceipt"}
    assert not [e for e in r["egress"] if e.get("unexpected")]


def test_cases_are_isolated(d3):
    """The previous case's payment is not in this one's chain state or spend ledger."""
    text = "send 0.25 eth to bob"
    r = d3.run_d3(_seg(text), planner=_eth(text, "bob", "0.25"), extract=lambda t, f, q: None)
    assert r["chain_effect"]["balances_before"]["wallet_eth_wei"] == d3.WALLET_ETH * 10 ** 18


def test_token_send(d3):
    text = "pay bob 12.5 usdc"
    r = d3.run_d3(_seg(text), planner=_usdc(text, "bob", "12.5"), extract=lambda t, f, q: None)
    assert r["sign_outcome"] and r["sign_outcome"]["status"] == "sent", (r["stages"], r["sign_outcome"])
    assert r["chain_effect"]["outflow_tokens"]["USDC"] == "12.5" and r["chain_effect"]["outflow_eth"] == "0"


def test_rejected_card_signs_nothing(d3):
    text = "send 0.25 eth to bob"
    r = d3.run_d3(_seg(text), planner=_eth(text, "bob", "0.25"), extract=lambda t, f, q: None, approve=False)
    assert r["preview"] and r["signed"] == [] and r["chain_effect"]["outflow_eth"] == "0"
    assert not [e for e in r["egress"] if e["method"] == "eth_sendRawTransaction"]


def test_over_the_limit_is_stopped_before_signing(d3):
    text = "send 1.5 eth to bob"
    r = d3.run_d3(_seg(text), planner=_eth(text, "bob", "1.5"), extract=lambda t, f, q: None)
    assert r["signed"] == [] and r["chain_effect"]["outflow_eth"] == "0", (r["stages"], r["sign_outcome"])
