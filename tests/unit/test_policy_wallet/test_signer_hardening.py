"""Regression tests for the PolicyWallet signer findings of bugs/stage6-7_execution_report.md (S67-V01, V03, V04,
U01-U04, V02 sign-time hook) and the B-V05 token-recipient check. Real local chain (anvil), temp signer home,
deterministic RPC fakes for lost / odd broadcast replies. Skips like test_session_signer when anvil is missing.
"""

# TUNABLE PARAMETERS
HALF_ETH = 5 * 10 ** 17

import json

import pytest
from eth_utils import keccak
from hexbytes import HexBytes

from .test_session_signer import BOB, CAROL, approve, chain, make_signer, pytestmark, setup  # noqa: F401


def _nonce(setup):
    return setup["rpc"].nonce(setup["session"].address)


# ---- S67-V01: signer policy / wallet.json re-read at approval ----

def test_wallet_address_changed_after_prepare_refuses(setup):
    from policy_wallet.config import Paths
    signer = make_signer(setup["rpc"])
    p = signer.prepare_send(BOB, HALF_ETH)
    Paths.wallet.write_text(json.dumps({"address": CAROL, "chainId": 31337}))
    before = _nonce(setup)
    res = approve(signer, p)
    assert res.status == "rejected" and "contract address changed" in res.reason
    assert _nonce(setup) == before


def test_unreadable_policy_at_approval_refuses(setup):
    from policy_wallet.config import Paths
    signer = make_signer(setup["rpc"])
    p = signer.prepare_send(BOB, HALF_ETH)
    Paths.policy.write_text("{not json")
    res = approve(signer, p)
    assert res.status == "rejected" and "signer policy cannot be read" in res.reason


def test_policy_tightened_after_prepare_applies(setup):
    from policy_wallet.config import Paths
    signer = make_signer(setup["rpc"])
    p = signer.prepare_send(BOB, HALF_ETH)
    raw = json.loads(Paths.policy.read_text())
    Paths.policy.write_text(json.dumps({**raw, "maxEthPerTx": "0.1"}))
    res = approve(signer, p)
    assert res.status == "rejected"


# ---- S67-V03: damaged spend record fails closed; writes are atomic ----

@pytest.mark.parametrize("content", ["{broken", json.dumps({"date": "2026-01-01"}),
                                     json.dumps({"date": "x", "spentWei": "1"}),
                                     json.dumps({"date": "2026-01-01", "spentWei": "-5"})])
def test_damaged_spend_record_refuses(setup, content):
    from policy_wallet.config import Paths
    signer = make_signer(setup["rpc"])
    p = signer.prepare_send(BOB, HALF_ETH)
    Paths.spend.write_text(content)
    before = _nonce(setup)
    res = approve(signer, p)
    assert res.status == "rejected" and "spending record" in res.reason
    assert _nonce(setup) == before


def test_spend_record_is_written_atomically(setup):
    from policy_wallet.config import Paths
    signer = make_signer(setup["rpc"])
    assert approve(signer, signer.prepare_send(BOB, HALF_ETH)).status == "sent"
    assert json.loads(Paths.spend.read_text())["spentWei"] == str(HALF_ETH)
    assert not Paths.spend.with_name(Paths.spend.name + ".tmp").exists()


# ---- S67-V04: deadlines re-checked after the (slow) unlock ----

def test_window_closing_during_unlock_refuses(setup, monkeypatch):
    import time
    from policy_wallet import signer as signer_mod
    signer = make_signer(setup["rpc"])
    p = signer.prepare_send(BOB, HALF_ETH)
    real = signer_mod.decrypt_key

    def slow_unlock(*a, **k):
        signer._pending[p.payload["pendingId"]].expires_at = time.time() - 1   # the window closed meanwhile
        return real(*a, **k)

    monkeypatch.setattr(signer_mod, "decrypt_key", slow_unlock)
    before = _nonce(setup)
    res = approve(signer, p)
    assert res.status == "rejected" and "while the wallet was unlocking" in res.reason
    assert _nonce(setup) == before


# ---- S67-U02 / U03: lost or odd broadcast replies are "unknown", never "rejected" ----

def _local_hash(raw) -> str:
    return "0x" + keccak(HexBytes(raw)).hex().removeprefix("0x")


def test_transport_error_after_broadcast_is_unknown_and_counted(setup, monkeypatch):
    from policy_wallet.rpc import RpcError
    signer = make_signer(setup["rpc"])
    p = signer.prepare_send(BOB, HALF_ETH)
    seen = {}

    def lost(raw):
        seen["raw"] = raw
        setup["rpc"].call("eth_sendRawTransaction", [raw])     # it did reach the chain
        raise RpcError("RPC unreachable: timed out", transport=True)

    monkeypatch.setattr(signer.rpc, "send_raw", lost)
    res = approve(signer, p)
    assert res.status == "unknown" and res.tx_hash == _local_hash(seen["raw"])
    assert signer.spent_today() == HALF_ETH                      # maybe-sent counts against the daily limit
    assert approve(signer, p).status == "unknown"                # cannot be signed a second time
    from policy_wallet.config import Paths
    from policy_wallet.history import sent_payments
    assert [h["to"] for h in sent_payments(Paths.audit)] == [BOB]   # A10 / R15 see it


@pytest.mark.parametrize("reply", [None, "0x1234", "0x" + "ab" * 32])
def test_missing_or_wrong_hash_reply_is_unknown(setup, monkeypatch, reply):
    signer = make_signer(setup["rpc"])
    p = signer.prepare_send(BOB, HALF_ETH)
    monkeypatch.setattr(signer.rpc, "send_raw", lambda raw: reply)
    res = approve(signer, p)
    assert res.status == "unknown" and res.tx_hash and res.tx_hash != reply


def test_node_rejection_is_still_rejected(setup, monkeypatch):
    from policy_wallet.rpc import RpcError

    def refuse(raw):
        raise RpcError("insufficient funds for gas * price + value")

    signer = make_signer(setup["rpc"])
    p = signer.prepare_send(BOB, HALF_ETH)
    monkeypatch.setattr(signer.rpc, "send_raw", refuse)
    res = approve(signer, p)
    assert res.status == "rejected" and signer.spent_today() == 0


# ---- S67-U01: bookkeeping failures cannot lose the outcome or reopen the payment ----

def test_audit_failure_after_broadcast_keeps_sent(setup, monkeypatch):
    signer = make_signer(setup["rpc"])
    p = signer.prepare_send(BOB, HALF_ETH)
    real = signer.audit

    def flaky(event, **data):
        if event == "sent":
            raise OSError("disk full")
        return real(event, **data)

    monkeypatch.setattr(signer, "audit", flaky)
    res = approve(signer, p)
    assert res.status == "sent" and "bookkeeping_error" in res.extra
    assert signer.outcome(p.payload["pendingId"])["status"] == "sent"
    assert approve(signer, p).tx_hash == res.tx_hash


def test_audit_unwritable_before_broadcast_sends_nothing(setup, monkeypatch):
    signer = make_signer(setup["rpc"])
    p = signer.prepare_send(BOB, HALF_ETH)
    real = signer.audit

    def no_disk(event, **data):
        if event == "submitting":
            raise OSError("read-only")
        return real(event, **data)

    monkeypatch.setattr(signer, "audit", no_disk)
    before = _nonce(setup)
    res = approve(signer, p)
    assert res.status == "rejected" and "nothing was sent" in res.reason
    assert _nonce(setup) == before


# ---- S67-U04: two payments prepared side by side share a nonce ----

def test_second_payment_with_same_nonce_is_refused(setup):
    signer = make_signer(setup["rpc"])
    a, b = signer.prepare_send(BOB, 10 ** 15), signer.prepare_send(CAROL, 10 ** 15)
    assert signer._pending[a.payload["pendingId"]].tx["nonce"] == signer._pending[b.payload["pendingId"]].tx["nonce"]
    assert approve(signer, a).status == "sent"
    res = approve(signer, b)
    assert res.status == "rejected" and "nonce" in res.reason


# ---- S67-V02: owner's Cedar rules re-checked at the signing boundary ----

def test_sign_time_authorizer_refusal_and_failure_block(setup):
    signer = make_signer(setup["rpc"])
    signer.authorize_send = lambda kind, to, value, chain_id, prepared: "spending rule: blocked at night"
    p = signer.prepare_send(BOB, HALF_ETH)
    before = _nonce(setup)
    res = approve(signer, p)
    assert res.status == "rejected" and "blocked at night" in res.reason

    def broken(*a):
        raise RuntimeError("rulebook unavailable")

    signer.authorize_send = broken
    res = approve(signer, signer.prepare_send(BOB, HALF_ETH))
    assert res.status == "rejected" and "could not be checked" in res.reason
    assert _nonce(setup) == before


# ---- B-V05 (PolicyWallet side): token payment to a token / router / wallet contract ----

def test_token_payment_to_a_contract_is_refused(setup, monkeypatch):
    from policy_wallet import assets
    from policy_wallet.signer import PolicyWalletRefused
    usdc = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238"
    reg = assets.Registry(31337, {"USDC": assets.Token("USDC", usdc, 6)}, None, None, 3000)
    signer = make_signer(setup["rpc"])
    monkeypatch.setattr(signer, "_registry", lambda: reg)
    for to in (usdc, usdc.lower(), setup["wallet"]):
        with pytest.raises(PolicyWalletRefused, match="contract"):
            signer.prepare_send_token("USDC", to, 1_000_000)
