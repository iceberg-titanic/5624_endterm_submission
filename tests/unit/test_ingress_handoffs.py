"""Audit G-04 (strict JSON Unicode/depth), G-06 (protocol action values, policy edits when disabled) and
V-10 (validation API screens text before the intent reader)."""

# TUNABLE PARAMETERS
BAD_STRINGS = [r"\ud800", r"؜", r"­", r"\u0085", r"󠄀"]

import json

import pytest

from access_layer.stage0_to_3_ingress.json_envelope import model_action
from access_layer.stage0_to_3_ingress.strictjson import StrictJSONError, _scan_depth, loads
from core import Segment, Source
from llm.planner import PLLM


@pytest.mark.parametrize("escaped", BAD_STRINGS)
def test_strict_json_rejects_invisible_and_surrogate_text(escaped):
    with pytest.raises(StrictJSONError):
        loads('{"a": "%s"}' % escaped)


def test_strict_json_rejects_a_raw_lone_surrogate_without_crashing():
    with pytest.raises(StrictJSONError):
        loads('{"a": "\ud800"}')


def test_strict_json_keeps_ordinary_text():
    assert loads('{"a": "caf\\u00e9 0.5 ETH"}') == {"a": "café 0.5 ETH"}


def test_depth_does_not_go_negative_on_stray_closers():
    assert _scan_depth("}}}}" + "[[]]") == 2


@pytest.mark.parametrize("plan", [
    {"kind": "aave", "operation": "HACK", "asset": "USDC", "amount": "1"},
    {"kind": "aave", "operation": "SUPPLY", "asset": "ETH", "amount": "1"},
    {"kind": "aave", "operation": "SUPPLY", "asset": "USDC", "amount": "-999"},
    {"kind": "aave", "operation": "SUPPLY", "asset": "USDC", "amount": "NaN"},
    {"kind": "swap", "mode": "BAD", "sell": "ETH", "buy": "USDC", "sell_ref": "user_tok:0", "buy_ref": "user_tok:1", "amount": "1"},
    {"kind": "swap", "mode": "EXACT_INPUT", "sell": "FAKE", "buy": "USDC", "sell_ref": "user_tok:0", "buy_ref": "user_tok:1", "amount": "1"},
    {"kind": "swap", "mode": "EXACT_INPUT", "sell": "USDC", "buy": "USDC", "sell_ref": "user_tok:0", "buy_ref": "user_tok:1", "amount": "1"},
])
def test_protocol_actions_outside_the_schema_are_refused(plan):
    with pytest.raises(ValueError):
        model_action(plan)


def test_valid_protocol_action_still_maps():
    assert model_action({"kind": "aave", "operation": "SUPPLY", "asset": "USDC", "amount": "12.5"})["type"] == "SUPPLY"


def test_protocol_action_is_refused_for_the_policy_wallet():
    reply = json.dumps({"kind": "aave", "operation": "SUPPLY", "asset": "USDC", "amount": "1"})
    result = PLLM(lambda s, u, sc: reply, wallet_mode="policy_wallet", route_chat=None).plan(
        [Segment(Source.USER, "supply 1 usdc to aave")], [])
    assert result.kind == "failed"


@pytest.mark.parametrize("text", ["don\x00't send 1 ETH to Bob", "send 10² wei to bob", "pay bob  1 ETH"])
def test_validation_api_screens_text_before_reading_intent(text):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from validation_suite.api import server
    client = TestClient(server.app)
    ui = {"Authorization": f"Bearer {server.UI_TOKEN}"} if hasattr(server, "UI_TOKEN") else {}
    sid = client.post("/v1/sessions", json={}, headers=ui).json().get("session_id", "s")
    r = client.post(f"/v1/sessions/{sid}/turns", json={"text": text}, headers=ui)
    assert r.status_code == 422 and "screening" in r.text
