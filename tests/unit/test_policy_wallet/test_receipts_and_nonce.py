"""What the chain did with a broadcast payment (signer receipt wait, reconcile, nonce release) and the two local
ledgers that must follow it: the signer's daily spend (spend.json) and the Cedar 24h ledger (policy_wallet.flow).

  revert                    -> "failed", never "sent"; nothing stays charged
  no receipt in the wait    -> "pending" (charged), settled by reconcile(): "sent", or "failed" and uncharged
  "unknown", never arrived  -> refused at prepare while it may still land; then released: nonce reused, uncharged
  "unknown", but it landed  -> settled as "sent", charged once; the next payment takes the next nonce

Real local chain (anvil), temp signer home. Skips like test_session_signer when anvil is missing.
"""

# TUNABLE PARAMETERS
ONE_ETH = 10 ** 18
HALF_ETH = 5 * 10 ** 17

import json
from types import SimpleNamespace

import pytest

from .test_session_signer import BOB, approve, chain, make_signer, pytestmark, setup  # noqa: F401


def _nonce(setup) -> int:
    return setup["rpc"].nonce(setup["session"].address)


def _drain(setup, leave_wei: int) -> None:
    """The owner takes the wallet's ETH out directly (only the chain knows), so a prepared payment will revert."""
    owner, wallet = setup["owner"], setup["wallet"]
    owner.call(wallet, "execute", owner.acct.address, setup["rpc"].balance(wallet) - leave_wei)


@pytest.fixture()
def held_blocks(setup):
    """anvil stops mining on its own until mine() is called: a broadcast stays in the pool with no receipt."""
    rpc = setup["rpc"]
    rpc.call("evm_setAutomine", [False])
    try:
        yield lambda: rpc.call("evm_mine", [])
    finally:
        rpc.call("evm_setAutomine", [True])
        rpc.call("evm_mine", [])


def _ledger(tmp_path):
    from signing.ledger import Ledger
    return Ledger(tmp_path / "sent_log.json")


def _amounts(ledger) -> list[int]:
    """Amounts in memory, checked against the file (a new Ledger object reads what a restart would)."""
    from signing.ledger import Ledger
    assert [v for _, v in Ledger(ledger.path).sends] == [v for _, v in ledger.sends]
    return [v for _, v in ledger.sends]


def _pw_sign(signer, ledger, monkeypatch, prepared, send=approve) -> dict:
    """policy_wallet.flow's pw_sign node around a real approval: the outcome it reports, with the Cedar ledger kept."""
    from approval.models import ApprovalResult, digest
    from policy_wallet import flow

    def ui(_value):
        send(signer, prepared)
        return "done"
    with monkeypatch.context() as m:
        m.setattr(flow, "interrupt", ui)
        node = flow.make_sign_node(signer, SimpleNamespace(security_module=SimpleNamespace(ledger=ledger)))
        return node({"prepared": prepared, "approval": ApprovalResult("approve", digest(prepared), "ok")})["pw_result"]


def _lost_reply(real_rpc, deliver: bool, seen: dict):
    """A send_raw whose answer is unusable: delivered and then the reply is lost, or never delivered and a wrong
    hash comes back. Both make the signer report "unknown"."""
    from policy_wallet.rpc import RpcError

    def send_raw(raw):
        seen["raw"] = raw
        if not deliver:
            return "0x" + "ab" * 32
        real_rpc.call("eth_sendRawTransaction", [raw])
        raise RpcError("RPC unreachable: timed out", transport=True)
    return send_raw


def _unknown(signer, setup, monkeypatch, deliver: bool):
    """approve() for one payment with a lost / wrong RPC reply."""
    def send(signer, prepared):
        with monkeypatch.context() as m:
            m.setattr(signer.rpc, "send_raw", _lost_reply(setup["rpc"], deliver, {}))
            return approve(signer, prepared)
    return send


def _events(pid: str) -> list[str]:
    from policy_wallet.config import Paths
    lines = [json.loads(line) for line in Paths.audit.read_text(encoding="utf-8").splitlines()]
    return [e["event"] for e in lines if e.get("pendingId") == pid]


# ---------------------------------------------------------------- bug A: a reverted payment

def test_reverted_payment_is_failed_and_nothing_stays_charged(setup, monkeypatch, tmp_path):
    signer, ledger = make_signer(setup["rpc"]), _ledger(tmp_path)
    p = signer.prepare_send(BOB, ONE_ETH)
    _drain(setup, HALF_ETH)                      # after the approval card was built
    before = setup["rpc"].balance(BOB)
    out = _pw_sign(signer, ledger, monkeypatch, p)
    assert out["status"] == "failed" and "failed on-chain" in out["reason"] and "TransferFailed" in out["reason"]
    assert setup["rpc"].wait_receipt(out["tx_hash"])["status"] == "0x0" and setup["rpc"].balance(BOB) == before
    assert signer.spent_today() == 0 and _amounts(ledger) == []
    assert approve(signer, p).status == "failed"                         # final: cannot be signed again
    assert "failed" in _events(p.payload["pendingId"]) and "confirmed" not in _events(p.payload["pendingId"])
    # the payment list (engine) says failed, not sent
    from iceberg_engine import payments
    from policy_wallet import config
    rows = payments._local_payments(config, {"contacts": []})
    assert [(r["tx"], r["status"]) for r in rows] == [(out["tx_hash"], "failed")]
    # the reverted transaction used its nonce: the next payment takes the next one and works
    setup["owner"].send(setup["wallet"], value=2 * ONE_ETH)
    again = signer.prepare_send(BOB, HALF_ETH)
    assert again.payload["nonce"] == p.payload["nonce"] + 1
    assert approve(signer, again).status == "sent" and signer.spent_today() == HALF_ETH


def test_successful_payment_is_sent_only_with_a_receipt(setup, monkeypatch, tmp_path):
    signer, ledger = make_signer(setup["rpc"]), _ledger(tmp_path)
    p = signer.prepare_send(BOB, HALF_ETH)
    out = _pw_sign(signer, ledger, monkeypatch, p)
    assert out["status"] == "sent" and out["mined"] is True and out["block"] > 0
    assert signer.spent_today() == HALF_ETH and _amounts(ledger) == [HALF_ETH]
    assert _events(p.payload["pendingId"])[-2:] == ["sent", "confirmed"]
    assert signer.unsettled() is False and signer.reconcile() == []     # nothing left to ask the chain


# ---------------------------------------------------------------- no receipt yet: pending, settled later

def test_no_receipt_in_the_wait_is_pending_then_settled_as_sent(setup, monkeypatch, tmp_path, held_blocks):
    from policy_wallet import signer as signer_module
    monkeypatch.setattr(signer_module, "RECEIPT_WAIT_S", 0)
    signer, ledger = make_signer(setup["rpc"]), _ledger(tmp_path)
    p = signer.prepare_send(BOB, HALF_ETH)
    pid, before = p.payload["pendingId"], setup["rpc"].balance(BOB)
    out = _pw_sign(signer, ledger, monkeypatch, p)
    assert out["status"] == "pending" and "not confirmed yet" in out["reason"] and "mined" not in out
    assert signer.spent_today() == HALF_ETH and _amounts(ledger) == [HALF_ETH]      # counted while it may land
    assert signer.unsettled() and signer.reconcile() == []                          # still no receipt: unchanged
    assert signer.prepare_send(BOB, HALF_ETH).payload["nonce"] == p.payload["nonce"] + 1   # its nonce is reserved
    held_blocks()
    assert signer.reconcile() == [pid]
    assert signer.outcome(pid)["status"] == "sent" and signer.outcome(pid)["mined"] is True
    assert signer.spent_today() == HALF_ETH and _amounts(ledger) == [HALF_ETH]
    assert setup["rpc"].balance(BOB) - before == HALF_ETH
    assert _events(pid)[-3:] == ["sent", "pending", "confirmed"] and not signer.unsettled()


def test_pending_payment_that_reverts_is_failed_and_uncharged(setup, monkeypatch, tmp_path, held_blocks):
    from policy_wallet import signer as signer_module
    monkeypatch.setattr(signer_module, "RECEIPT_WAIT_S", 0)
    signer, ledger = make_signer(setup["rpc"]), _ledger(tmp_path)
    p = signer.prepare_send(BOB, ONE_ETH)
    pid, before = p.payload["pendingId"], setup["rpc"].balance(BOB)
    setup["rpc"].call("evm_setAutomine", [True])
    _drain(setup, HALF_ETH)
    setup["rpc"].call("evm_setAutomine", [False])
    assert _pw_sign(signer, ledger, monkeypatch, p)["status"] == "pending"
    assert signer.spent_today() == ONE_ETH and _amounts(ledger) == [ONE_ETH]
    held_blocks()
    # the next prepare settles it first, so the failed payment no longer counts against the daily limit
    with pytest.raises(Exception, match="would fail"):       # the wallet is still empty: refused before any card
        signer.prepare_send(BOB, ONE_ETH)
    out = signer.outcome(pid)
    assert out["status"] == "failed" and "TransferFailed" in out["reason"]
    assert signer.spent_today() == 0 and _amounts(ledger) == [0] and ledger.spent_since(0).value == 0
    assert setup["rpc"].balance(BOB) == before and _events(pid)[-2:] == ["pending", "failed"]


# ---------------------------------------------------------------- bug B: "unknown" and the nonce

def test_unknown_that_never_arrived_is_released_and_the_next_payment_works(setup, monkeypatch, tmp_path):
    from policy_wallet import signer as signer_module
    from policy_wallet.signer import PolicyWalletRefused
    signer, ledger = make_signer(setup["rpc"]), _ledger(tmp_path)
    p = signer.prepare_send(BOB, HALF_ETH)
    pid, nonce, before = p.payload["pendingId"], _nonce(setup), setup["rpc"].balance(BOB)
    out = _pw_sign(signer, ledger, monkeypatch, p, send=_unknown(signer, setup, monkeypatch, deliver=False))
    assert out["status"] == "unknown" and signer.spent_today() == HALF_ETH and _amounts(ledger) == [HALF_ETH]
    # right away it may still land: refused when the request is prepared, before any password, saying what to do
    with pytest.raises(PolicyWalletRefused, match="may still be on its way") as refused:
        signer.prepare_send(BOB, HALF_ETH)
    assert out["tx_hash"] in str(refused.value) and "ask again" in str(refused.value)
    assert signer.outcome(pid)["status"] == "unknown" and signer.spent_today() == HALF_ETH
    # after UNKNOWN_RELEASE_S the node still does not know it and the nonce is unused: released
    monkeypatch.setattr(signer_module, "UNKNOWN_RELEASE_S", 0)
    p2 = signer.prepare_send(BOB, HALF_ETH)
    assert p2.payload["nonce"] == p.payload["nonce"] == nonce
    assert signer.outcome(pid)["status"] == "dropped" and "never reached the network" in signer.outcome(pid)["reason"]
    assert signer.spent_today() == 0 and _amounts(ledger) == [0]          # both ledgers uncharged
    assert _pw_sign(signer, ledger, monkeypatch, p2)["status"] == "sent"
    assert signer.spent_today() == HALF_ETH and _amounts(ledger) == [0, HALF_ETH]
    assert setup["rpc"].balance(BOB) - before == HALF_ETH and _nonce(setup) == nonce + 1
    # the released entry is not counted again when its (byte-identical) successor is mined, and nothing is stuck
    assert signer.reconcile() == [] and signer.outcome(pid)["status"] == "dropped"
    p3 = signer.prepare_send(BOB, HALF_ETH)
    assert p3.payload["nonce"] == nonce + 1 and approve(signer, p3).status == "sent"
    assert signer.spent_today() == 2 * HALF_ETH and setup["rpc"].balance(BOB) - before == 2 * HALF_ETH


def test_unknown_that_landed_is_settled_and_never_paid_twice(setup, monkeypatch, tmp_path):
    from policy_wallet import signer as signer_module
    monkeypatch.setattr(signer_module, "UNKNOWN_RELEASE_S", 0)     # even with no grace: a mined one is never released
    signer, ledger = make_signer(setup["rpc"]), _ledger(tmp_path)
    p = signer.prepare_send(BOB, HALF_ETH)
    pid, nonce, before = p.payload["pendingId"], _nonce(setup), setup["rpc"].balance(BOB)
    out = _pw_sign(signer, ledger, monkeypatch, p, send=_unknown(signer, setup, monkeypatch, deliver=True))
    assert out["status"] == "unknown" and signer.spent_today() == HALF_ETH       # charged once, as before
    assert approve(signer, p).status == "unknown"                                # one approval, one signature
    p2 = signer.prepare_send(BOB, HALF_ETH)                                      # reconciles first
    assert signer.outcome(pid)["status"] == "sent" and signer.outcome(pid)["tx_hash"] == out["tx_hash"]
    assert p2.payload["nonce"] == nonce + 1
    assert signer.spent_today() == HALF_ETH and _amounts(ledger) == [HALF_ETH]   # still once
    assert setup["rpc"].balance(BOB) - before == HALF_ETH
    assert _events(pid)[-3:] == ["unknown", "sent", "confirmed"]
    from policy_wallet.config import Paths
    from policy_wallet.history import activity
    assert [h["tx"] for h in activity(Paths.audit)] == [out["tx_hash"]]          # now in the payment list
    assert approve(signer, p2).status == "sent" and setup["rpc"].balance(BOB) - before == 2 * HALF_ETH


def test_second_payment_with_the_nonce_of_an_unknown_in_flight_is_refused(setup, monkeypatch, tmp_path, held_blocks):
    """Two payments prepared side by side share a nonce. The first is broadcast with its reply lost and not mined
    yet: signing the second would replace it or lose to it."""
    from policy_wallet import signer as signer_module
    monkeypatch.setattr(signer_module, "UNKNOWN_RELEASE_S", 0)
    monkeypatch.setattr(signer_module, "RECEIPT_WAIT_S", 0)
    signer = make_signer(setup["rpc"])
    p1, p2 = signer.prepare_send(BOB, HALF_ETH), signer.prepare_send(BOB, HALF_ETH)
    assert p1.payload["nonce"] == p2.payload["nonce"]
    before = setup["rpc"].balance(BOB)
    assert _unknown(signer, setup, monkeypatch, deliver=True)(signer, p1).status == "unknown"
    second = approve(signer, p2)
    assert second.status == "rejected" and "nothing was signed" in second.reason.lower()
    assert signer.outcome(p1.payload["pendingId"])["status"] == "pending"        # the node has it: it was broadcast
    p3 = signer.prepare_send(BOB, HALF_ETH)                                      # a new request takes the next nonce
    assert p3.payload["nonce"] == p1.payload["nonce"] + 1
    held_blocks()
    assert signer.reconcile() == [p1.payload["pendingId"]]
    assert signer.outcome(p1.payload["pendingId"])["status"] == "sent"
    assert setup["rpc"].balance(BOB) - before == HALF_ETH and signer.spent_today() == HALF_ETH


def test_rpc_failure_while_reconciling_changes_nothing(setup, monkeypatch):
    from policy_wallet import signer as signer_module
    from policy_wallet.rpc import RpcError
    monkeypatch.setattr(signer_module, "UNKNOWN_RELEASE_S", 0)
    signer = make_signer(setup["rpc"])
    p = signer.prepare_send(BOB, HALF_ETH)
    assert _unknown(signer, setup, monkeypatch, deliver=False)(signer, p).status == "unknown"

    def down(*_):
        raise RpcError("RPC unreachable", transport=True)
    with monkeypatch.context() as m:
        m.setattr(signer.rpc, "tx_states", down)
        assert signer.reconcile() == []
    assert signer.outcome(p.payload["pendingId"])["status"] == "unknown" and signer.spent_today() == HALF_ETH
    with monkeypatch.context() as m:        # one item of the batch failed: no decision either
        m.setattr(signer.rpc, "tx_states", lambda sender, hashes: (0, RpcError("x"), [None], [None]))
        assert signer.reconcile() == []
    assert signer.outcome(p.payload["pendingId"])["status"] == "unknown"
