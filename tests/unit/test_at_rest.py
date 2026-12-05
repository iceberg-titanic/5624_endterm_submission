"""Account files on this PC are encrypted with the logged-in PC account's data key (src/at_rest.py)."""

# TUNABLE PARAMETERS
PASSWORD = "alice-secret-pw"
OTHER = "bob-secret-pw-1"
ALICE = "0x" + "a1" * 20
BOB = "0x" + "b2" * 20

import json

import pytest

import at_rest


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    monkeypatch.setattr(at_rest, "KDF_N", 2 ** 10)


def test_sealed_text_opens_only_for_its_account():
    key, wrapped = at_rest.new_wrapped_key(ALICE, PASSWORD)
    at_rest.unlock(ALICE, key)
    sealed = at_rest.seal('{"address": "0xabc"}')
    assert at_rest.is_sealed(sealed) and "0xabc" not in sealed
    assert at_rest.unseal(sealed) == '{"address": "0xabc"}'
    at_rest.unlock(BOB, at_rest.new_wrapped_key(BOB, OTHER)[0])
    with pytest.raises(at_rest.Locked):
        at_rest.unseal(sealed)
    at_rest.lock()
    with pytest.raises(at_rest.Locked):
        at_rest.unseal(sealed)
    assert at_rest.unwrap_key(ALICE, PASSWORD, wrapped) == key
    with pytest.raises(ValueError):
        at_rest.unwrap_key(ALICE, "wrong-password", wrapped)


def test_plain_text_passes_through_and_nothing_is_sealed_when_locked():
    assert at_rest.seal("plain") == "plain" and at_rest.unseal("plain") == "plain"


def test_tampered_envelope_is_refused():
    at_rest.unlock(ALICE, at_rest.new_wrapped_key(ALICE, PASSWORD)[0])
    sealed = at_rest.seal("secret")
    env = json.loads(sealed[len(at_rest.MAGIC):])
    env["c"] = env["c"][:-4] + ("AAAA" if not env["c"].endswith("AAAA") else "BBBB")
    with pytest.raises(at_rest.Locked):
        at_rest.unseal(at_rest.MAGIC + json.dumps(env))


def test_only_account_files_are_sealed(tmp_path, monkeypatch):
    from agent import runlog
    from policy_wallet import config
    monkeypatch.setenv("ICEBERG_SESSION_ROOT", str(tmp_path / "pw"))
    monkeypatch.setattr(runlog, "RUNS_DIR", tmp_path / "runs")
    assert at_rest.sealed_path(config.root() / "profiles" / "w" / "wallet.json")
    assert at_rest.sealed_path(tmp_path / "runs" / "r.json")
    assert not at_rest.sealed_path(config.root() / "accounts.json")
    assert not at_rest.sealed_path(tmp_path / "rules.json")          # the shared default rules template


def test_wallet_book_and_rpc_files_are_encrypted_on_disk(tmp_path, monkeypatch):
    from agent import wallet_stub
    from policy_wallet import config, profiles
    monkeypatch.setenv("ICEBERG_SESSION_ROOT", str(tmp_path / "pw"))
    at_rest.unlock(ALICE, at_rest.new_wrapped_key(ALICE, PASSWORD)[0])
    d = config.root() / "profiles" / "w1"
    d.mkdir(parents=True)
    profiles._write_json(d / "profile.json", {"label": "W", "admin": ALICE})
    profiles._write_json(d / "wallet.json", {"address": BOB})
    assert BOB not in (d / "wallet.json").read_text(encoding="utf-8")
    assert profiles._read_json(d / "wallet.json") == {"address": BOB}

    folder = config.root() / "admin" / ALICE.lower()
    folder.mkdir(parents=True)
    wallet_stub.add_contact(folder, "robert", BOB)
    raw = (folder / wallet_stub.WALLET_BOOK_FILE).read_text(encoding="utf-8")
    assert at_rest.is_sealed(raw) and BOB.lower() not in raw.lower()
    assert str(wallet_stub.load_address_book(folder / wallet_stub.WALLET_BOOK_FILE)["robert"]).lower() == BOB.lower()

    at_rest.lock()                                    # logged out: the wallet is not listed, the book unreadable
    assert [w["id"] for w in profiles.list_profiles()] == []
    with pytest.raises(OSError):
        wallet_stub.load_address_book(folder / wallet_stub.WALLET_BOOK_FILE)


def test_locked_audit_history_refuses_payment_checks(tmp_path):
    from policy_wallet import history
    at_rest.unlock(ALICE, at_rest.new_wrapped_key(ALICE, PASSWORD)[0])
    audit = tmp_path / "audit.jsonl"
    audit.write_text(at_rest.seal_line(json.dumps({"kind": "send", "event": "prepared", "to": BOB})) + "\n",
                     encoding="utf-8")
    assert history.sent_payments(audit) == []         # readable (only a prepared line, no payment yet)
    at_rest.lock()
    with pytest.raises(history.HistoryUnavailable):
        history.sent_payments(audit)
    assert history.activity(audit) == []              # the list view just shows nothing
