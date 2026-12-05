"""history_cache: the chain-history caches survive a restart, only sealed, never as a plain file. Fake RPC, temp dir."""

# TUNABLE PARAMETERS
ACCOUNT = "0x" + "ac" * 20
CHAIN = 11155111

import secrets

import pytest

import at_rest
from iceberg_engine import chain_details, history_cache
from iceberg_engine import payments_chain as pc
from policy_wallet import rpc as rpcm

from tests.unit.test_iceberg_engine_payments_chain import DEPLOY, TIP, WALLET, FakeRpc, Profiles, _exec_log


@pytest.fixture
def files(tmp_path, monkeypatch):
    monkeypatch.setattr(history_cache, "_path", lambda pid, kind: tmp_path / history_cache.FILES[kind])
    monkeypatch.setattr(at_rest, "sealed_path", lambda path: True)
    pc._CACHE.clear()
    pc._TIMES.clear()
    yield tmp_path
    at_rest.lock()
    pc._CACHE.clear()
    pc._TIMES.clear()


def _login():
    at_rest.unlock(ACCOUNT, secrets.token_bytes(at_rest.DATA_KEY_BYTES))


def test_nothing_is_written_when_no_account_is_logged_in(files):
    at_rest.lock()
    assert not history_cache.save("w1", "payments", WALLET, CHAIN, {"from": 1, "to": 2, "logs": []})
    assert not list(files.iterdir())


def test_the_file_is_sealed_and_reads_back_only_for_its_wallet_chain_and_account(files):
    _login()
    data = {"from": 1, "to": 2, "logs": [{"transactionHash": "0x" + "11" * 32}]}
    assert history_cache.save("w1", "payments", WALLET, CHAIN, data)
    text = (files / history_cache.FILES["payments"]).read_text(encoding="utf-8")
    assert at_rest.is_sealed(text) and WALLET[2:] not in text.lower() and "11" * 32 not in text
    assert history_cache.load("w1", "payments", WALLET, CHAIN) == data
    assert history_cache.load("w1", "payments", "0x" + "bb" * 20, CHAIN) is None
    assert history_cache.load("w1", "payments", WALLET, 1) is None
    _login()                                           # another account's key: Locked reads as missing
    assert history_cache.load("w1", "payments", WALLET, CHAIN) is None


def test_after_a_restart_only_blocks_since_the_last_check_are_asked_for(files):
    _login()
    tx = "0x" + "11" * 32
    pc.chain("w1", WALLET, CHAIN, FakeRpc([_exec_log(20_000, tx, 10 ** 18)]), rpcm, Profiles(DEPLOY), [], {})
    pc._CACHE.clear()                                  # the app restarts: memory is gone, the sealed file is not
    pc._TIMES.clear()
    asked = []

    class Recording(FakeRpc):
        def _one(self, method, params):
            asked.append((method, params))
            return super()._one(method, params)

    r2 = Recording([_exec_log(20_000, tx, 10 ** 18)])
    out = pc.chain("w1", WALLET, CHAIN, r2, rpcm, Profiles(DEPLOY), [], {})
    assert min(a for a, _ in r2.ranges) == TIP - pc.CONFIRMATIONS + 1
    assert not [p for m, p in asked if m == "eth_getBlockByNumber"]      # the event's block time was saved too
    [row] = out["rows"]
    assert row["tx"] == tx and row["time"]


def test_the_allowlist_state_reads_back_as_the_scan_keeps_it(files):
    _login()
    bob = "0x" + "b0" * 20
    history_cache.save("w1", "allowlist", WALLET, CHAIN, {"from": DEPLOY, "to": 9_000, "last": {bob: [8_000, 2, True]}})
    assert chain_details._from_disk("w1", WALLET, CHAIN) == {"from": DEPLOY, "to": 9_000, "last": {bob: (8_000, 2, True)}}
