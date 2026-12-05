"""Per-wallet address book (agent.wallet_stub, pw.book.* ops) and the payment history the validator reads from a
wallet's audit.jsonl (policy_wallet.history). Local files only, no chain."""

# TUNABLE PARAMETERS
BOB = "0x407697FE71722158746C676b225F39CbFC13a460"
ERIN = "0x5e1F2a3b4c5D6E7F8091A2B3c4d5E6F708192a3B"    # not in the shared demo book

import json
from dataclasses import dataclass

import pytest

from agent import wallet_stub
from core import parse_address


def _audit(path, *lines):
    path.write_text("".join(json.dumps(l) + "\n" for l in lines), encoding="utf-8")


def _sent(pid, to, wei, ts="2026-11-26T10:15:06+00:00", kind="send"):
    return [{"ts": ts, "event": "prepared", "pendingId": pid, "kind": kind, "txHash": "0x" + "1" * 64, "to": to, "valueWei": str(wei)},
            {"ts": ts, "event": "sent", "pendingId": pid, "kind": kind, "txHash": "0x" + "1" * 64, "sentTx": "0x" + "2" * 64}]


# ---- history ----

def test_history_counts_only_sends_that_were_prepared_and_sent(tmp_path):
    from policy_wallet.history import sent_payments
    a = tmp_path / "audit.jsonl"
    _audit(a,
           *_sent("pw-1", BOB, 10 ** 15),
           {"event": "prepared", "pendingId": "pw-2", "kind": "send", "to": ERIN, "valueWei": "1"},   # never approved
           {"event": "declined", "pendingId": "pw-2", "kind": "send"},
           {"event": "sent", "pendingId": "pw-9", "kind": "send", "sentTx": "0xdead"},                 # no prepared line
           *_sent("pw-3", ERIN, 1, kind="private"))
    a.write_text(a.read_text(encoding="utf-8") + "not json\n", encoding="utf-8")
    assert sent_payments(a) == [{"tx": "0x" + "2" * 64, "to": BOB, "contact_id": None, "asset": "ETH", "amount": "0.001",
                                 "confirmed_at": "2026-11-26T10:15:06+00:00", "authorised": True}]
    assert sent_payments(tmp_path / "missing.jsonl") == []


def _transfer(monkeypatch, history):
    """Run 'send 0.001 ETH to bob' through validation with a wallet whose payment history is `history`."""
    from agent import graph
    from bridge import CedarConnector
    from core import RawSegment, Source
    from llm import PLLM
    from signing import PolicyEngine, TransactionSecurityModule

    @dataclass
    class Paid(wallet_stub.StubWallet):
        def payment_history(self):
            return history

    steps = [{"id": "bob", "op": "contact", "name": {"span": {"segment": 0, "text": "bob"}}},
             {"id": "amt", "op": "amount", "value": {"span": {"segment": 0, "text": "0.001"}}, "unit": "ETH"},
             {"id": "pay", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "bob"}, "amount": {"ref": "amt"}}}]
    planner = PLLM(lambda *_: json.dumps({"kind": "plan", "steps": steps}))
    connector = CedarConnector(TransactionSecurityModule(PolicyEngine({})), validate_transfers=True)
    state = graph.run([RawSegment(Source.USER, "send 0.001 ETH to bob")], planner=planner,
                      wallet_factory=lambda: Paid(contacts={"bob": parse_address(BOB)}), connector=connector)
    return state["wallet_review"]["review"]["flags"]


def test_a_past_payment_clears_the_first_time_recipient_flag(monkeypatch):
    assert any("haven't paid this address before" in f for f in _transfer(monkeypatch, []))
    old = [{"tx": "0x" + "2" * 64, "to": BOB, "contact_id": "bob", "asset": "ETH", "amount": "0.5",
            "confirmed_at": "2026-01-01T00:00:00+00:00", "authorised": True}]
    assert not any("haven't paid this address before" in f for f in _transfer(monkeypatch, old))


def test_policy_wallet_account_reads_its_own_audit_log(tmp_path, monkeypatch):
    from policy_wallet.agent import PolicyWalletAccount
    monkeypatch.setenv("ICEBERG_SESSION_HOME", str(tmp_path))
    _audit(tmp_path / "audit.jsonl", *_sent("pw-1", BOB, 10 ** 15))
    account = PolicyWalletAccount(own_address=parse_address("0x" + "c1" * 20), contacts={"bob": parse_address(BOB)})
    [h] = account.payment_history()
    assert h["contact_id"] == "bob" and h["amount"] == "0.001"


# ---- address book ----

@pytest.fixture
def wallet_dir(tmp_path, monkeypatch):
    """An active profile `w1` under a temp signer root, with no book of its own yet."""
    root = tmp_path / "root"
    folder = root / "profiles" / "w1"
    folder.mkdir(parents=True)
    (folder / "profile.json").write_text('{"label": "W1"}', encoding="utf-8")
    (root / "active.json").write_text('{"id": "w1"}', encoding="utf-8")
    monkeypatch.setenv("ICEBERG_SESSION_ROOT", str(root))
    monkeypatch.delenv("ICEBERG_SESSION_HOME", raising=False)
    return folder


def test_a_wallet_without_a_book_uses_the_shared_one_and_its_first_edit_copies_it(wallet_dir):
    shared = wallet_stub.load_address_book(wallet_stub.ADDRESS_BOOK_PATH)
    assert wallet_stub.book_path() == wallet_stub.ADDRESS_BOOK_PATH
    book = wallet_stub.add_contact(wallet_dir, "erin", ERIN)
    assert wallet_stub.book_path() == wallet_dir / wallet_stub.WALLET_BOOK_FILE
    assert book == {**shared, "erin": parse_address(ERIN)}
    assert wallet_stub.load_address_book() == book and wallet_stub.StubWallet().contacts == book
    assert wallet_stub.load_address_book(wallet_stub.ADDRESS_BOOK_PATH) == shared      # the shared file is untouched
    wallet_stub.remove_contact(wallet_dir, "erin")
    assert "erin" not in wallet_stub.load_address_book()


def _typo(addr):
    """One hex letter changed in a checksummed address: still 40 hex characters, wrong checksum."""
    i = next(i for i in range(2, 42) if addr[i] in "abcdef")
    return addr[:i] + ("a" if addr[i] != "a" else "b") + addr[i + 1:]


@pytest.mark.parametrize("name,address,why", [
    ("erin", "0x123", "0x followed by 40 hex"),
    ("erin", _typo(ERIN), "checksum"),
    ("9lives", ERIN, "starts with a letter"),
    ("BOB", ERIN, "looks like"),                                                     # case-insensitive twin of 'bob'
])
def test_bad_contacts_are_refused(wallet_dir, name, address, why):
    assert "bob" in wallet_stub.load_address_book()                                 # from the shared demo book
    with pytest.raises(ValueError, match=why):
        wallet_stub.add_contact(wallet_dir, name, address)


def test_an_address_is_saved_under_one_name_only_and_the_book_is_capped(wallet_dir, monkeypatch):
    wallet_stub.add_contact(wallet_dir, "erin", ERIN.lower())                        # all-lowercase: no checksum to check
    with pytest.raises(ValueError, match="already saved as 'erin'"):
        wallet_stub.add_contact(wallet_dir, "erin2", ERIN)
    monkeypatch.setattr(wallet_stub, "MAX_CONTACTS", len(wallet_stub.load_address_book()))
    with pytest.raises(ValueError, match="(?i)at most"):
        wallet_stub.add_contact(wallet_dir, "zed", "0x" + "ab" * 20)
    with pytest.raises(ValueError, match="No such contact"):
        wallet_stub.remove_contact(wallet_dir, "nobody")


def test_engine_ops_edit_the_active_wallets_book(wallet_dir):
    import iceberg_engine
    call = lambda op, **p: iceberg_engine.OPS[op](p, lambda e: None)
    st = call("pw.status")
    assert st["book"]["editable"] and not st["book"]["own"] and not st["use"]
    out = call("pw.book.add", name="erin", address=ERIN)
    assert set(out) == {"book"} and out["book"]["own"]                               # no wallet read, no RPC
    assert {"name": "erin", "address": ERIN} in out["book"]["contacts"]
    with pytest.raises(iceberg_engine.EngineError, match="already saved"):
        call("pw.book.add", name="erin2", address=ERIN)
    out = call("pw.book.remove", name="erin")
    assert all(c["name"] != "erin" for c in out["book"]["contacts"])


def test_admin_page_names_come_from_the_session_book_or_the_admin_book(wallet_dir, monkeypatch):
    """A session sees names from its own book; the admin sees its own book for every wallet it shows."""
    from iceberg_engine import admin, auth, payments
    wallet_stub.add_contact(wallet_dir, "erin", ERIN)
    monkeypatch.setattr(payments, "_P", payments._State())
    payments._P.use, payments._P.login = True, "w1"
    assert any(e["name"] == "erin" for e in admin._address_book("w1")[0])
    payments._P.use, payments._P.login = False, None
    monkeypatch.setattr(auth._A, "admin", "0x" + "ad" * 20)
    assert not any(e["name"] == "erin" for e in admin._address_book("w1")[0])
    auth.admin_folder().mkdir(parents=True, exist_ok=True)
    wallet_stub.add_contact(auth.admin_folder(), "zed", "0x" + "ab" * 20)
    assert any(e["name"] == "zed" for e in admin._address_book("w1")[0])


# ---- contact change dates (gate rule R12, cooling period) ----

def test_adding_a_contact_dates_it_and_keeps_the_others_dates(wallet_dir):
    wallet_stub.add_contact(wallet_dir, "erin", ERIN)
    first = json.loads((wallet_dir / wallet_stub.WALLET_BOOK_FILE).read_text(encoding="utf-8"))["changed_at"]
    first["alice"] = "2020-01-01T00:00:00Z"                     # pretend alice was saved long ago
    path = wallet_dir / wallet_stub.WALLET_BOOK_FILE
    data = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps({**data, "changed_at": first}), encoding="utf-8")
    wallet_stub.remove_contact(wallet_dir, "erin")
    wallet_stub.add_contact(wallet_dir, "erin", ERIN)
    dates = wallet_stub.load_contact_dates(path)
    assert dates[str(wallet_stub.load_address_book(path)["alice"]).lower()] == "2020-01-01T00:00:00Z"
    assert dates[ERIN.lower()] >= first["erin"]                 # re-added: a new date


def test_an_undated_contact_gets_the_files_modification_time(tmp_path):
    import os
    path = tmp_path / "contacts.json"
    path.write_text(json.dumps({"contacts": {"erin": ERIN}}), encoding="utf-8")
    os.utime(path, (1_700_000_000, 1_700_000_000))
    assert wallet_stub.load_contact_dates(path) == {ERIN.lower(): "2023-11-14T22:13:20Z"}


def _cooling(changed_at):
    """R12's findings for 'send 0.001 ETH to erin' when erin's book date is `changed_at` (None = unknown)."""
    from types import SimpleNamespace as NS
    from access_layer.stage6_validation import runner
    from core import Segment, Source, Wei

    class W:
        own_address = parse_address("0x" + "c1" * 20)
        contacts = {"erin": parse_address(ERIN)}
        contact_dates = {} if changed_at is None else {ERIN.lower(): changed_at}
        def get_balance(self, a): return NS(value=10 ** 19)
        def payment_history(self): return []

    plan = {"kind": "plan", "steps": [
        {"id": "to", "op": "contact", "name": {"span": {"segment": 0, "text": "erin"}}},
        {"id": "amt", "op": "amount", "value": {"span": {"segment": 0, "text": "0.001"}}, "unit": "ETH"},
        {"id": "pay", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}]}
    out = runner.validate_transfer([Segment(Source.USER, "send 0.001 ETH to erin")], plan,
                                   [(parse_address(ERIN), Wei(10 ** 15))], [], W(), 11155111)
    return [r for r in out["review"]["raised"] if r["code"] == "COOLING_CONTACT"]


def test_cooling_period_flags_only_new_or_undated_contacts():
    from datetime import datetime, timedelta, timezone
    recent = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    assert _cooling("2020-01-01T00:00:00Z") == []
    assert _cooling(recent) and _cooling(None)


def test_history_warns_on_malformed_lines_and_caps(tmp_path, caplog):
    """BUG-004: skipped JSONL lines and the entry/byte caps are logged; the return value is unchanged."""
    import logging
    from policy_wallet import history
    a = tmp_path / "audit.jsonl"
    _audit(a, *_sent("p1", BOB, 10 ** 15))
    with open(a, "a", encoding="utf-8") as fh:
        fh.write("{not json\n")
    with caplog.at_level(logging.WARNING, logger="policy_wallet.history"):
        assert len(history.sent_payments(a)) == 1
    assert "malformed" in caplog.text

    caplog.clear()
    b = tmp_path / "many.jsonl"
    _audit(b, *[l for i in range(history.MAX_HISTORY + 2) for l in _sent(f"p{i}", BOB, 1)])
    with caplog.at_level(logging.WARNING, logger="policy_wallet.history"):
        assert len(history.sent_payments(b)) == history.MAX_HISTORY
    assert "most recent" in caplog.text

    caplog.clear()
    c = tmp_path / "big.jsonl"
    c.write_text(("x" * 100 + "\n") * 50, encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="policy_wallet.history"):
        history.activity.__globals__["MAX_AUDIT_BYTES"] = 1000
        try:
            history.activity(c)
        finally:
            history.activity.__globals__["MAX_AUDIT_BYTES"] = 4 * 1024 * 1024
    assert "older payment history" in caplog.text
