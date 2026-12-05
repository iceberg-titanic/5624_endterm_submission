"""Native-engine PolicyWallet payments (iceberg_engine.payments): the paused graph kept between ops, the password
going only to the signer, retries, declines and a changed active wallet. No chain: fake signer, small graph."""

# TUNABLE PARAMETERS
PASSWORD = "correct horse battery"

import pytest

from policy_wallet.signer import Result
from tests.unit.test_policy_wallet.test_agent_side import FakeSigner, make_flow, _start

KEY = ("p1", "/wallets/p1", "http://rpc", 1, 2, 3)


class Signer(FakeSigner):
    """FakeSigner with the real return type: a wrong password keeps the payment open."""

    def approve_and_send(self, pid, dig, password):
        self.passwords.append(password)
        if password != PASSWORD:
            return Result("bad_password", "wrong password (2 attempt(s) left)")
        self.outcomes[pid] = {"status": "sent", "tx_hash": "0xabc", "valueWei": "1000", "kind": "send"}
        return Result("sent", tx_hash="0xabc")


@pytest.fixture
def pay(monkeypatch):
    import iceberg_engine
    from iceberg_engine import payments
    monkeypatch.setattr(payments, "_key", lambda: KEY)
    signer = Signer()
    monkeypatch.setattr(payments._P, "signer", signer)
    monkeypatch.setattr(payments._P, "signer_key", KEY)
    monkeypatch.setattr(payments._P, "flow", None)
    app, connector, _ = make_flow(signer)
    state, config = _start(app)
    flow = payments.hold(app, config, state["__interrupt__"][0].value, "20261126T000000-abcdef")
    return iceberg_engine, payments, signer, app, config, flow


def call(engine, op, **params):
    return engine.OPS[op](params, lambda e: None)


def test_approve_signs_with_the_password_and_never_keeps_it(pay):
    engine, payments, signer, app, config, flow = pay
    out = call(engine, "pw.approve", flow=flow["id"], digest=flow["preview"]["digest"], acknowledged=[], password=PASSWORD)
    assert out["flow"]["stage"] == "done" and out["flow"]["result"]["status"] == "sent"
    assert signer.passwords == [PASSWORD]
    for snapshot in app.get_state_history(config):
        assert PASSWORD not in repr(snapshot.values)
    assert PASSWORD not in repr(payments._P.flow) and payments._P.flow["graph"] is None
    assert call(engine, "pw.dismiss", flow=flow["id"])["flow"] is None


def test_wrong_password_keeps_the_payment_open_then_retry(pay):
    engine, payments, signer, _, _, flow = pay
    out = call(engine, "pw.approve", flow=flow["id"], digest=flow["preview"]["digest"], acknowledged=[], password="nope")
    assert out["flow"]["stage"] == "sign" and "wrong password" in out["flow"]["error"]
    with pytest.raises(engine.EngineError):   # the preview step is consumed: approving twice is refused
        call(engine, "pw.approve", flow=flow["id"], digest=flow["preview"]["digest"], acknowledged=[], password=PASSWORD)
    out = call(engine, "pw.retry", flow=flow["id"], password=PASSWORD)
    assert out["flow"]["result"]["status"] == "sent"


def test_decline_before_and_after_a_wrong_password(pay):
    engine, payments, signer, _, _, flow = pay
    out = call(engine, "pw.decline", flow=flow["id"])
    assert out["flow"]["result"]["status"] == "declined" and signer.cancelled == ["pw-1"]

    signer2 = Signer()
    payments._P.signer = signer2
    app2, _, _ = make_flow(signer2)
    state, config2 = _start(app2)
    flow2 = payments.hold(app2, config2, state["__interrupt__"][0].value, "r2")
    call(engine, "pw.approve", flow=flow2["id"], digest=flow2["preview"]["digest"], acknowledged=[], password="bad")
    out = call(engine, "pw.decline", flow=flow2["id"])
    assert out["flow"]["result"]["status"] == "declined" and signer2.cancelled == ["pw-1"]


def test_refusals(pay):
    engine, payments, signer, _, _, flow = pay
    with pytest.raises(engine.EngineError, match="no longer waiting"):
        call(engine, "pw.approve", flow="0" * 32, digest="x", acknowledged=[], password=PASSWORD)
    with pytest.raises(engine.EngineError, match="password"):
        call(engine, "pw.approve", flow=flow["id"], digest="x", acknowledged=[], password="")
    with pytest.raises(engine.EngineError, match="Acknowledge"):
        call(engine, "pw.approve", flow=flow["id"], digest="x", acknowledged=["extra"], password=PASSWORD)
    assert signer.passwords == [] and payments._P.flow["stage"] == "preview"


def test_wrong_digest_is_refused_by_the_graph(pay):
    engine, _, signer, _, _, flow = pay
    out = call(engine, "pw.approve", flow=flow["id"], digest="0" * 64, acknowledged=[], password=PASSWORD)
    assert out["flow"]["result"]["status"] != "sent" and signer.passwords == [] and signer.cancelled == ["pw-1"]


def test_active_wallet_change_drops_the_payment(pay, monkeypatch):
    engine, payments, signer, _, _, flow = pay
    monkeypatch.setattr(payments, "_key", lambda: ("p2", "/wallets/p2", "http://rpc", 1, 2, 3))
    with pytest.raises(engine.EngineError, match="active PolicyWallet changed"):
        call(engine, "pw.approve", flow=flow["id"], digest=flow["preview"]["digest"], acknowledged=[], password=PASSWORD)
    assert signer.passwords == [] and payments._P.flow is None


def test_profile_change_cancels_in_the_old_wallet(pay):
    _, payments, signer, _, _, _ = pay
    payments.on_profile_change()
    assert signer.cancelled == ["pw-1"] and payments._P.flow is None and payments._P.signer is None


def test_streamed_run_reports_the_preview_as_an_interrupt_chunk():
    """execute() streams with stream_mode='updates' and picks the preview out of the __interrupt__ chunk."""
    from security import RawSegment, Source
    app, _, _ = make_flow(Signer())
    config = {"configurable": {"thread_id": "s1"}}
    chunks = list(app.stream({"raw_input": [RawSegment(Source.USER, "send 1000 wei to bob")]}, config,
                             stream_mode="updates"))
    interrupts = [c["__interrupt__"] for c in chunks if "__interrupt__" in c]
    assert len(interrupts) == 1 and interrupts[0][0].value["payload"]["pendingId"] == "pw-1"


def test_run_lock_blocks_resume_while_a_run_is_going(pay):
    engine, _, signer, _, _, flow = pay
    assert engine._S.run_lock.acquire(blocking=False)
    try:
        with pytest.raises(engine.EngineError, match="still running"):
            call(engine, "pw.approve", flow=flow["id"], digest=flow["preview"]["digest"], acknowledged=[], password=PASSWORD)
    finally:
        engine._S.run_lock.release()
    assert signer.passwords == []


# ---------------------------------------------------------------- record saved once, with the outcome

def _held(payments, saved):
    signer = payments._P.signer
    app, _, _ = make_flow(signer)
    state, config = _start(app)
    return payments.hold(app, config, state["__interrupt__"][0].value, "r-save", lambda res, egress=None: saved.append(res) or "runs/r.json")


def test_record_is_saved_once_when_the_payment_is_sent(pay):
    engine, payments, *_ = pay
    payments._P.flow = None
    saved = []
    flow = _held(payments, saved)
    assert saved == []                                  # nothing written while waiting for approval
    out = call(engine, "pw.approve", flow=flow["id"], digest=flow["preview"]["digest"], acknowledged=[], password=PASSWORD)
    assert [r["status"] for r in saved] == ["sent"] and saved[0]["tx_hash"] == "0xabc"
    assert out["flow"]["saved"] is True and PASSWORD not in repr(saved)
    call(engine, "pw.dismiss", flow=flow["id"])
    assert len(saved) == 1


def test_record_is_saved_when_declined_or_replaced(pay):
    engine, payments, *_ = pay
    payments._P.flow = None
    saved = []
    flow = _held(payments, saved)
    call(engine, "pw.decline", flow=flow["id"])
    assert [r["status"] for r in saved] == ["declined"]
    saved2 = []
    _held(payments, saved2)
    payments.drop_on_plain_run()                        # a new request replaces the waiting payment
    assert [r["status"] for r in saved2] == ["declined"] and "replaced" in saved2[0]["reason"]


def test_record_is_saved_when_the_active_wallet_changes(pay, monkeypatch):
    engine, payments, *_ = pay
    payments._P.flow = None
    saved = []
    flow = _held(payments, saved)
    monkeypatch.setattr(payments, "_key", lambda: ("p2", "/wallets/p2", "http://rpc", 9))
    with pytest.raises(engine.EngineError):
        call(engine, "pw.decline", flow=flow["id"])
    assert [r["status"] for r in saved] == ["declined"] and payments._P.flow is None


# ---------------------------------------------------------------- admin edits keep the lockout

def _files(tmp_path, monkeypatch, per_tx="0.05", address="0x" + "c1" * 20):
    import json
    monkeypatch.setenv("ICEBERG_SESSION_HOME", str(tmp_path))
    pol = {"chainId": 11155111, "maxEthPerTx": per_tx, "dailyLimitEth": "0.1"}
    (tmp_path / "signer_policy.json").write_text(json.dumps(pol))
    (tmp_path / "wallet.json").write_text(json.dumps({"address": address}))
    _bump(tmp_path / "signer_policy.json", tmp_path / "wallet.json")


_TICK = [0]


def _bump(*paths):
    """Two quick writes of equal size can share an mtime on Windows; an Admin edit comes seconds apart."""
    import os
    _TICK[0] += 1
    for path in paths:
        os.utime(path, ns=(10 ** 18 + _TICK[0] * 10 ** 9,) * 2)


def _signer_on_files():
    import threading
    from types import SimpleNamespace
    from policy_wallet.config import Paths
    from policy_wallet.signer_policy import SignerPolicy
    return SimpleNamespace(lock=threading.RLock(), policy=SignerPolicy.load(Paths.policy), wallet="0x" + "C1" * 20,
                           _locked_until=123.0, _pending={"p": 1})


def test_policy_edit_is_reread_in_place(tmp_path, monkeypatch):
    """A limit edit in Admin reaches the cached signer without a rebuild: the lockout and the waiting payment stay."""
    from iceberg_engine import payments
    _files(tmp_path, monkeypatch)
    signer = _signer_on_files()
    monkeypatch.setattr(payments._P, "files", payments._file_stamps())
    monkeypatch.setattr(payments._P, "status", (0.0, {}))
    payments._reload_files(signer)
    assert payments._P.status is not None                # unchanged files: nothing re-read
    _files(tmp_path, monkeypatch, per_tx="0.02")
    payments._reload_files(signer)
    assert signer.policy.max_wei_per_tx == 2 * 10 ** 16
    assert signer._locked_until == 123.0 and signer._pending == {"p": 1} and payments._P.status is None


def test_new_contract_address_cancels_the_waiting_payment(pay, tmp_path, monkeypatch):
    """The waiting payment was prepared and shown for the old contract: it is cancelled; the lockout stays."""
    _, payments, signer, _, _, _ = pay
    _files(tmp_path, monkeypatch)
    signer.lock, signer.wallet, signer._locked_until = __import__("threading").RLock(), "0x" + "C1" * 20, 123.0
    monkeypatch.setattr(payments._P, "files", payments._file_stamps())
    _files(tmp_path, monkeypatch, address="0x" + "d2" * 20)
    payments._reload_files(signer)
    assert signer.cancelled == ["pw-1"] and payments._P.flow is None
    assert signer.wallet.lower() == "0x" + "d2" * 20 and signer._locked_until == 123.0


def test_unreadable_policy_refuses_instead_of_keeping_old_limits(tmp_path, monkeypatch):
    from iceberg_engine import EngineError, payments
    _files(tmp_path, monkeypatch)
    signer = _signer_on_files()
    monkeypatch.setattr(payments._P, "files", payments._file_stamps())
    (tmp_path / "signer_policy.json").write_text("{not json")
    _bump(tmp_path / "signer_policy.json")
    with pytest.raises(EngineError, match="signer policy cannot be read"):
        payments._reload_files(signer)
    assert signer.policy.max_wei_per_tx == 5 * 10 ** 16      # untouched; the next call tries again


# ---------------------------------------------------------------- one wallet read per 15 s

def test_wallet_status_is_cached_and_invalidated(monkeypatch):
    from iceberg_engine import payments

    reads = []
    fake = type("S", (), {"status": lambda self: reads.append(1) or {"wallet": "0x" + "c1" * 20, "chain_id": 11155111}})()
    monkeypatch.setattr(payments, "_signer", lambda: fake)
    monkeypatch.setattr(payments._P, "status", None)
    payments._wallet_status()
    payments._wallet_status()
    assert len(reads) == 1
    payments._invalidate()
    payments._wallet_status()
    assert len(reads) == 2
    payments._wallet_status(force=True)
    assert len(reads) == 3


def test_login_logout_and_admin_edits_forget_the_cached_status(pay, monkeypatch):
    engine, payments, *_ = pay
    from iceberg_engine import admin
    for clear in (lambda: payments._logout("logged out"), payments.on_profile_change):
        monkeypatch.setattr(payments._P, "status", (0.0, {"cached": True}))
        clear()
        assert payments._P.status is None
    monkeypatch.setattr(payments._P, "status", (0.0, {"cached": True}))
    monkeypatch.setattr(admin, "_pw", lambda: (None, None, type("P", (), {"freeze": staticmethod(lambda pid: None)}), None, None))
    monkeypatch.setattr(admin, "_id", lambda params: "p1")
    monkeypatch.setattr(admin, "_mine", lambda pid: {"id": pid})   # the logged-in admin's wallet (tested in test_iceberg_engine_admin)
    admin.op_freeze({"id": "p1"}, None)
    assert payments._P.status is None


# ---------------------------------------------------------------- the wallet read is timed on its own

def test_wallet_read_is_timed_before_sanitize_and_rate_limits_are_reported(monkeypatch):
    """Logged in, the RPC read happens before the first stage: it gets its own `wallet` event (so sanitize is
    not charged for it), and a rate-limit wait during it reaches the UI as a note."""
    import bridge
    import iceberg_engine
    from agent import runlog
    from policy_wallet import rpc
    signer = Signer()
    app, _, _ = make_flow(signer)

    def build(planner, connector, gmail, nft_image=None, private=False):
        rpc._notify("rpc.example", 1.5, 1)       # what Rpc._post does before sleeping on an HTTP 429
        return app, {"configurable": {"thread_id": "w1"}}

    monkeypatch.setattr(iceberg_engine._payments, "enabled", lambda: True)
    monkeypatch.setattr(iceberg_engine._payments, "build", build)
    monkeypatch.setattr(bridge, "CedarConnector", lambda *a, **k: None)
    monkeypatch.setattr(iceberg_engine, "_require_security_module", lambda: type("SM", (), {"approved_tickets": []})())
    monkeypatch.setattr(runlog, "build_record", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("stop here")))
    events = []
    from security import RawSegment, Source
    with pytest.raises(RuntimeError, match="stop here"):
        iceberg_engine.execute([RawSegment(Source.USER, "send 1000 wei to bob")], events.append)
    stages = [e.get("stage") or "note" for e in events]
    assert stages[:4] == ["start", "note", "wallet", "sanitize"], stages
    assert "rpc.example is rate-limiting" in events[1]["note"] and "retry 1 in 1.5s" in events[1]["note"]
    rpc._notify("rpc.example", 1.0, 2)           # the listener ends with the run
    assert len(events) == len(stages)


def test_rpc_reports_each_rate_limit_wait_to_the_listener_on_its_thread(monkeypatch):
    import http.server
    import json
    import threading
    from policy_wallet import rpc
    answers = [429, 200]

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            code = answers.pop(0)
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": "0x1"}).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(rpc, "RATE_LIMIT_BACKOFF_S", 0.01)
    seen = []
    try:
        r = rpc.Rpc(f"http://127.0.0.1:{server.server_port}")
        t = threading.Thread(target=lambda: rpc._notify("other-thread", 9, 9))
        with rpc.rate_limit_listener(lambda host, wait, n: seen.append((host, n))):
            assert r.call("eth_chainId", []) == "0x1"
            t.start()
            t.join()
        assert seen == [("127.0.0.1", 1)]        # another thread's retries are not this run's
    finally:
        server.shutdown()


# ---------------------------------------------------------------- what the chain did with a broadcast payment

class Chain(Signer):
    """A signer whose broadcast is not mined when the approval answers ("pending"); reconcile() then settles it."""

    def __init__(self, becomes="failed"):
        super().__init__()
        self.becomes, self.asked, self.late = becomes, 0, []

    def approve_and_send(self, pid, dig, password):
        self.outcomes[pid] = {"status": "pending", "reason": "Broadcast, but not confirmed yet", "tx_hash": "0xabc",
                              "valueWei": "1000", "kind": "send"}
        return Result("pending", "Broadcast, but not confirmed yet", tx_hash="0xabc")

    def unsettled(self):
        return any(o["status"] == "pending" for o in self.outcomes.values())

    def reconcile(self):
        self.asked += 1
        changed = [pid for pid, o in self.outcomes.items() if o["status"] == "pending"]
        for pid in changed:
            self.outcomes[pid] = {**self.outcomes[pid], "status": self.becomes, "mined": True,
                                  "reason": "Not paid: the transaction was mined but failed on-chain"}
        return changed

    def settle_logged(self, pid, kind, tx):
        self.late.append((pid, kind, tx))
        return "confirmed"


@pytest.fixture
def chain_pay(pay, monkeypatch):
    engine, payments, _, _, _, _ = pay
    signer = Chain()
    monkeypatch.setattr(payments._P, "signer", signer)
    monkeypatch.setattr(payments._P, "use", True)
    monkeypatch.setattr(payments._P, "settled", 0.0)
    monkeypatch.setattr(payments._P, "waiting", [])
    saved = []
    flow = _held(payments, saved)
    return engine, payments, signer, flow, saved


def test_pending_payment_is_not_reported_as_sent_and_is_settled_on_a_status_read(chain_pay):
    engine, payments, signer, flow, saved = chain_pay
    out = call(engine, "pw.approve", flow=flow["id"], digest=flow["preview"]["digest"], acknowledged=[], password=PASSWORD)
    assert out["flow"]["stage"] == "done" and out["flow"]["result"]["status"] == "pending"
    assert [r["status"] for r in saved] == ["pending"]                 # the run record: written once, not "sent"
    assert payments._settle(force=True) is True and signer.asked == 1
    result = payments._public(payments._P.flow)["result"]
    assert result["status"] == "failed" and "failed on-chain" in result["reason"]      # the open card follows
    assert payments._settle(force=True) is False and signer.asked == 1                 # nothing open: no RPC request


def test_settle_waits_between_rounds_and_for_a_running_request(chain_pay, monkeypatch):
    engine, payments, signer, flow, _ = chain_pay
    call(engine, "pw.approve", flow=flow["id"], digest=flow["preview"]["digest"], acknowledged=[], password=PASSWORD)
    monkeypatch.setattr(payments._P, "settled", payments.time.monotonic())
    assert payments._settle() is False and signer.asked == 0           # asked the chain less than STATUS_CACHE_S ago
    assert engine._S.run_lock.acquire(blocking=False)
    try:
        assert payments._settle(force=True) is False and signer.asked == 0     # a request is running: not now
    finally:
        engine._S.run_lock.release()
    assert payments._settle(force=True) is True and signer.asked == 1


def test_payment_rows_follow_the_signers_receipt_lines(tmp_path, monkeypatch, chain_pay):
    import json
    from types import SimpleNamespace
    _, payments, signer, _, _ = chain_pay
    bob = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
    lines = []
    for pid, tx in (("a", "0xA1"), ("b", "0xB2"), ("c", "0xC3"), ("d", "0xD4"), ("e", "0xE5")):
        lines += [{"event": "prepared", "pendingId": pid, "kind": "send", "to": bob, "valueWei": str(10 ** 17)},
                  {"event": "sent", "pendingId": pid, "kind": "send", "sentTx": tx}]
    lines += [{"event": "confirmed", "pendingId": "a", "kind": "send", "sentTx": "0xA1"},
              {"event": "failed", "pendingId": "b", "kind": "send", "sentTx": "0xB2"},
              {"event": "pending", "pendingId": "c", "kind": "send", "sentTx": "0xC3"},
              {"event": "pending", "pendingId": "d", "kind": "send", "sentTx": "0xD4"},
              {"event": "dropped", "pendingId": "d", "kind": "send", "sentTx": "0xD4"}]     # e: logged before receipts
    audit = tmp_path / "audit.jsonl"
    audit.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    config = SimpleNamespace(Paths=SimpleNamespace(audit=audit))
    rows = payments._local_payments(config, {"contacts": []})
    assert {r["tx"]: r["status"] for r in rows} == {"0xA1": "confirmed", "0xB2": "failed", "0xC3": "pending",
                                                    "0xD4": "failed", "0xE5": "sent"}
    # "c" is pending in the log and this signer does not know it (an earlier run of the app): its receipt is read
    assert payments._P.waiting == [("c", "send", "0xC3")]
    assert payments._settle(force=True) is True and signer.late == [("c", "send", "0xC3")] and signer.asked == 1


def test_a_run_builds_its_cedar_connector(monkeypatch):
    """execute() up to the Gmail client: the connector it builds must match CedarConnector's signature (a stale
    positional argument once failed every request with a TypeError before anything else ran)."""
    import iceberg_engine
    from signing.core import TransactionSecurityModule

    class Stop(Exception):
        pass

    def stop():
        raise Stop

    monkeypatch.setattr(iceberg_engine._payments, "enabled", lambda: True)
    monkeypatch.setattr(iceberg_engine, "_require_security_module", lambda: TransactionSecurityModule({}))
    monkeypatch.setattr(iceberg_engine._gmail, "client", stop)
    with pytest.raises(Stop):
        iceberg_engine.execute([], lambda e: None)
