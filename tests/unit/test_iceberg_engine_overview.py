"""Account home overview (pw.overview): one request per wallet, each naming its own wallet, all at the same served block.

The RPC Handler gives every wallet its own Tor circuit, so one batch for the whole account would show an outside
provider all of the account's addresses together."""

# TUNABLE PARAMETERS
WALLETS = [("alpha", "0x" + "11" * 20), ("bravo", "0x" + "22" * 20), ("charlie", "0x" + "33" * 20)]
SERVED = (1234, 1_700_000_000)

import threading

import pytest

from policy_wallet import rpc as rpc_module


@pytest.fixture
def overview(monkeypatch):
    """pw.overview with the chain replaced: records which RPC object (wallet) and block each read used."""
    from iceberg_engine import admin, auth, payments
    made, reads, closed = [], [], []
    lock = threading.Lock()

    class FakeRpc:
        def __init__(self, pid):
            self.wallet = pid
            with lock:
                made.append(pid)

        def close(self):
            with lock:
                closed.append(self.wallet)

    def summaries(r, rpc, signer_policy, wallets, served):
        with lock:
            reads.append((r.wallet, list(wallets), served))
        if r.wallet == "bravo":
            raise rpc_module.RpcError("down")
        return [{"balance_eth": "1", "wallet_address": wallets[0]}]

    monkeypatch.setattr(auth, "role", lambda: "admin")
    monkeypatch.setattr(admin, "_pw", lambda: (None, None, None, rpc_module, None))
    monkeypatch.setattr(admin, "_rpc", lambda pid: FakeRpc(pid))
    monkeypatch.setattr(admin, "_served_block", lambda: SERVED)
    monkeypatch.setattr(payments, "_wallets", lambda: [{"id": pid, "wallet": addr} for pid, addr in WALLETS]
                        + [{"id": "no-contract", "wallet": None}])
    monkeypatch.setattr(payments, "_last_payment", lambda pid: None)
    monkeypatch.setattr(payments, "_wallet_summaries", summaries)
    return payments, made, reads, closed


def test_each_wallet_is_read_alone_under_its_own_name_at_one_block(overview):
    payments, made, reads, closed = overview
    out = payments.op_overview({}, None)
    assert sorted(made) == sorted(pid for pid, _ in WALLETS)           # one RPC (so one wallet header) per wallet
    for pid, address in WALLETS:
        assert (pid, [address], SERVED) in reads                        # only its own address, the shared block
    assert len(reads) == len(WALLETS)
    assert sorted(closed) == sorted(made)                               # connections are not left open


def test_a_failed_wallet_does_not_hide_the_others_and_order_is_kept(overview):
    payments, *_ = overview
    rows = payments.op_overview({}, None)["wallets"]
    assert [r["id"] for r in rows] == ["alpha", "bravo", "charlie", "no-contract"]
    assert rows[0]["balance_eth"] == "1" and rows[2]["balance_eth"] == "1"
    assert rows[1]["error"] == "unreadable" and "balance_eth" not in rows[1]
    assert "error" not in rows[3]                                       # no contract yet: nothing to read
