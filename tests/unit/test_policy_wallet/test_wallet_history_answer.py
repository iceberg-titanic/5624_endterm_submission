"""'show my transaction history' in PolicyWallet mode: answered from the signer's own log (no RPC). Before, the tool had
no backend once MetaMask's wallet service was gone, and every history request failed with history_unavailable."""
# TUNABLE PARAMETERS
WALLET = "0x" + "c1" * 20
BOB = "0x407697FE71722158746C676b225F39CbFC13a460"

import json

import pytest

from core import parse_address


def _write(path, *events):
    path.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")


def _pair(pid, ts, **prepared):
    return [{"ts": ts, "event": "prepared", "pendingId": pid, **prepared},
            {"ts": ts, "event": "sent", "pendingId": pid, "kind": prepared["kind"], "sentTx": "0x" + pid[-1] * 64}]


@pytest.fixture()
def account(tmp_path, monkeypatch):
    from policy_wallet.agent import PolicyWalletAccount
    monkeypatch.setenv("ICEBERG_SESSION_HOME", str(tmp_path))
    _write(tmp_path / "audit.jsonl",
           *_pair("p1", "2026-12-01T10:00:00+00:00", kind="send", to=BOB, valueWei=str(10 ** 16)),
           *_pair("p2", "2026-12-02T10:00:00+00:00", kind="wrap", function="wrap", amount=str(5 * 10 ** 16)),
           {"ts": "2026-12-03T10:00:00+00:00", "event": "prepared", "pendingId": "p3", "kind": "send", "to": BOB,
            "valueWei": "1"})                                   # prepared, never sent: not history
    return PolicyWalletAccount(own_address=parse_address(WALLET), contacts={"bob": parse_address(BOB)},
                               contact_dates={}, chain_id=11155111)


def test_own_history_lists_sent_actions_newest_first(account):
    h = account.transaction_history(parse_address(WALLET))
    assert [r["kind"] for r in h.page["items"]] == ["wrap", "send"]
    text = str(h)
    assert text.index("0.05 ETH -> 0.05 WETH") < text.index("0.01 ETH")
    assert BOB in text and "newest" not in text          # all of them shown
    assert "2026-12-02 10:00 UTC · wrap" in text


def test_another_address_has_no_history_here(account):
    with pytest.raises(ValueError, match="own transaction history"):
        account.transaction_history(parse_address(BOB))


def test_the_planned_history_request_runs_in_policy_wallet_mode(account):
    """The plan the direct planner writes for 'show my transaction history' (llm.direct_plans) through the graph."""
    from agent import graph
    from core import RawSegment, Source
    from llm import PLLM
    plan = {"kind": "plan", "steps": [{"id": "history", "op": "call", "fn": "get_transaction_history",
                                       "args": {"address": {"self": True}}}]}
    planner = PLLM(lambda *_: json.dumps(plan), wallet_mode="policy_wallet",
                   route_chat=lambda *_: '{"intents":["balance_history"]}')
    state = graph.run([RawSegment(Source.USER, "show my transaction history")], planner=planner,
                      wallet_factory=lambda: account)
    result = state["exec"]
    assert result.status == "ok", result
    assert "0.01 ETH" in str(result.calls[-1].result.value)
    assert not state.get("prepared")
