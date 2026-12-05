"""Cloud key page keys (iceberg_engine.payments pw.cloud.* / pw.gas_account.*): the gas key is a wallet of the
logged-in account; the request sender is a wallet of another PC account (the gas account), whose sealed files open
only after its account password unlocks it for this page. No chain: the RPC is faked."""

# TUNABLE PARAMETERS
PASSWORD = "correct horse battery"       # wallet passwords
ACCOUNT_PASSWORD = "account password 1"  # PC account passwords
MY_KEY = "0x" + "11" * 32                # MetaMask keys of the two accounts (only their addresses are used)
GAS_KEY = "0x" + "22" * 32
CHAIN = 31337

import json

import pytest

from tests.unit.test_iceberg_engine_auth import _session, call, eng  # noqa: F401 - the shared engine fixture


def _address(key):
    from eth_account import Account
    return Account.from_key(key).address


class _Rpc:
    def __init__(self, *a, **k):
        pass

    def chain_id(self):
        return 11155111

    def balance(self, address):
        return 10**15     # 0.001 ETH: below CLOUD_KEY_MIN_WEI


def _as(address, fn):
    """Run `fn` with PC account `address` unlocked, so the files it writes are sealed for that account."""
    import at_rest
    from iceberg_engine import accounts
    key = accounts.verify_login(address, ACCOUNT_PASSWORD)["data_key"]
    at_rest.unlock(address, key)
    return fn()


@pytest.fixture
def setup(eng, monkeypatch):  # noqa: F811
    import at_rest
    from iceberg_engine import accounts, auth
    from policy_wallet import profiles, rpc
    monkeypatch.setattr(rpc, "Rpc", _Rpc)
    me, gas = _address(MY_KEY), _address(GAS_KEY)
    accounts.create(me, ACCOUNT_PASSWORD, "Me")
    accounts.create(gas, ACCOUNT_PASSWORD, "Gas")
    gas1 = _as(gas, lambda: profiles.create("Gas1", PASSWORD, CHAIN, admin=gas)["id"])
    mine = _as(me, lambda: profiles.create("Mine", PASSWORD, CHAIN, admin=me)["id"])   # logged in as me from here
    _session(eng, monkeypatch, mine)
    monkeypatch.setattr(auth._A, "account", me)
    yield {"me": me, "gas": gas, "gas1": gas1, "mine": mine}
    at_rest.lock()


def test_choices_before_and_after_unlock(eng, setup):  # noqa: F811
    w = call(eng, "pw.cloud.wallets")
    assert [x["id"] for x in w["own"]] == [setup["mine"]]
    assert [a["address"] for a in w["accounts"]] == [setup["gas"]]           # not my own account
    assert w["gas_account"] is None and w["gas_wallets"] == []                # Gas1 is sealed until unlocked
    w = call(eng, "pw.gas_account.unlock", address=setup["gas"], password=ACCOUNT_PASSWORD)
    assert w["gas_account"]["label"] == "Gas"
    assert [x["id"] for x in w["gas_wallets"]] == [setup["gas1"]] and w["gas_wallets"][0]["session_address"]
    assert call(eng, "pw.gas_account.lock")["gas_wallets"] == []


def test_unlock_refuses_wrong_password_and_own_account(eng, setup):  # noqa: F811
    assert "error" in call(eng, "pw.gas_account.unlock", address=setup["gas"], password="wrong password 1")
    out = call(eng, "pw.gas_account.unlock", address=setup["me"], password=ACCOUNT_PASSWORD)
    assert "your own account" in out["error"]["message"]


def test_keys_need_the_unlock(eng, setup):  # noqa: F811
    out = call(eng, "pw.cloud.keys", relay={"id": setup["gas1"], "password": PASSWORD})
    assert "Unlock the gas account" in out["error"]["message"]
    call(eng, "pw.gas_account.unlock", address=setup["gas"], password=ACCOUNT_PASSWORD)
    call(eng, "pw.gas_account.lock")
    out = call(eng, "pw.cloud.keys", relay={"id": setup["gas1"], "password": PASSWORD})
    assert "Unlock the gas account" in out["error"]["message"]


def test_status_and_both_keys(eng, setup):  # noqa: F811
    from eth_account import Account
    w = call(eng, "pw.gas_account.unlock", address=setup["gas"], password=ACCOUNT_PASSWORD)
    st = call(eng, "pw.cloud.status", kind="gas", id=setup["gas1"], chain_id=11155111)
    assert st["low"] is True and st["balance_eth"] and st["session_address"] == w["gas_wallets"][0]["session_address"]
    assert "chain 11155111" in call(eng, "pw.cloud.status", kind="own", id=setup["mine"], chain_id=1)["note"]
    out = call(eng, "pw.cloud.keys", gas={"id": setup["mine"], "password": PASSWORD},
               relay={"id": setup["gas1"], "password": PASSWORD})
    assert Account.from_key(out["relay_key"]).address == st["session_address"]
    assert Account.from_key(out["gas_key"]).address == w["own"][0]["session_address"]


def test_wallets_cross_slots_are_refused(eng, setup):  # noqa: F811
    call(eng, "pw.gas_account.unlock", address=setup["gas"], password=ACCOUNT_PASSWORD)
    out = call(eng, "pw.cloud.keys", relay={"id": setup["mine"], "password": PASSWORD})
    assert "Gas's wallets" in out["error"]["message"]                         # my wallet cannot send requests
    out = call(eng, "pw.cloud.keys", gas={"id": setup["gas1"], "password": PASSWORD})
    assert "your own wallets" in out["error"]["message"]                      # nor can the gas account deposit


def test_gas_wallet_owned_by_me_is_refused(eng, setup):  # noqa: F811
    import at_rest
    from policy_wallet import profiles
    # a wallet in the gas account's files whose on-chain owner is my MetaMask account
    twin = _as(setup["gas"], lambda: profiles.create("Twin", PASSWORD, CHAIN, admin=setup["gas"])["id"])
    (profiles.folder(twin) / "wallet.json").write_text(
        at_rest.seal(json.dumps({"address": "0x" + "c1" * 20, "chainId": CHAIN, "owner": setup["me"]})), encoding="utf-8")
    _as(setup["me"], lambda: None)
    call(eng, "pw.gas_account.unlock", address=setup["gas"], password=ACCOUNT_PASSWORD)
    w = call(eng, "pw.cloud.wallets")
    assert twin not in [x["id"] for x in w["gas_wallets"]]                    # owned by me: not the gas account's


def test_wrong_wallet_password_and_idle_lock(eng, setup, monkeypatch):  # noqa: F811
    from iceberg_engine import payments
    call(eng, "pw.gas_account.unlock", address=setup["gas"], password=ACCOUNT_PASSWORD)
    out = call(eng, "pw.cloud.keys", relay={"id": setup["gas1"], "password": "wrong password!"})
    assert out["error"]["code"] == "bad_password"
    monkeypatch.setattr(payments, "GAS_ACCOUNT_IDLE_S", -1)
    assert call(eng, "pw.cloud.wallets")["gas_account"] is None
