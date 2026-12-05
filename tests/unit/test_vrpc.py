"""Verified RPC demo (src/iceberg_engine/vrpc.py): a separate section like the cloud key page.

Against a fake handler on loopback: status, the no-key checks, anchor recovery, and a real demo transfer signed
with this section's own key. Also: what each role may call, and that nothing here touches the core flow's
settings or wallet data.
"""

# TUNABLE PARAMETERS
PASSWORD = "demo key password"

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

SEPOLIA = 11155111
SENDER = "0x" + "11" * 20
TO = "0x" + "22" * 20
BLOCK = "0x" + "bb" * 32
ROOT = "0x" + "3f" * 32


class FakeHandler:
    """Answers the handler's JSON-RPC methods; records every call. `answers[method]` is a value or a function."""

    def __init__(self):
        self.calls, self.answers = [], {}
        fake = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.calls.append((req["method"], req["params"]))
                answer = fake.answers.get(req["method"], RuntimeError(f"unexpected {req['method']}"))
                if callable(answer):
                    answer = answer(req["params"])
                reply = {"jsonrpc": "2.0", "id": req["id"]}
                reply.update({"error": {"code": -32000, "message": str(answer)}} if isinstance(answer, Exception) else {"result": answer})
                body = json.dumps(reply).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/rpc"

    def methods(self):
        return [m for m, _ in self.calls]


@pytest.fixture()
def section(tmp_path, monkeypatch):
    from iceberg_engine import vrpc
    fake = FakeHandler()
    monkeypatch.setattr(vrpc, "URL", fake.url)
    monkeypatch.setenv(vrpc.DIR_ENV, str(tmp_path / "verified_rpc"))
    monkeypatch.delenv(vrpc.BIN_ENV, raising=False)
    monkeypatch.delenv(vrpc.WSL_BIN_ENV, raising=False)
    monkeypatch.delenv(vrpc.WORK_DIR_ENV, raising=False)
    monkeypatch.setattr(vrpc, "_V", vrpc._State())
    fake.answers.update({
        "crawler_walletStatus": {"chain_id": SEPOLIA, "serving_local": True, "served_head": {"number": 100}, "peers": 6,
                                 "stable_peers": 4, "proof_peers": 3},
        "crawler_checkpointStatus": {"state": "current", "age_s": 600, "limit_s": 98304, "candidate": None},
        "crawler_balStatus": {"local_reads": 10, "would_be_rpc_fallbacks": 0, "peer_data": {"answered": 3, "sent_to_provider": 0},
                              "local_execution": {"calls": 1, "estimates": 2, "access_lists": 0}, "execution_rpc_enabled": False},
    })
    yield vrpc, fake, tmp_path
    fake.server.shutdown()


def call(op, **params):
    from iceberg_engine import OPS
    return OPS[op](params, lambda e: None)


def test_status_without_a_build_and_with_a_running_handler(section, tmp_path):
    vrpc, fake, _ = section
    fake.server.shutdown()                       # nothing answers
    out = call("vrpc.status")
    assert out["built"] is False and out["reachable"] is False and out["started_here"] is False
    with pytest.raises(Exception, match="not built"):
        call("vrpc.start")


def test_status_reports_the_verified_head_anchor_and_counters(section):
    vrpc, fake, _ = section
    out = call("vrpc.status")
    assert out["reachable"] and out["serving"] and out["head"]["number"] == 100 and out["proof_peers"] == 3
    assert out["anchor"]["state"] == "current"
    assert out["counters"] == {"local_reads": 10, "local_executions": 3, "peer_answers": 3, "needed_provider": 0,
                               "sent_to_provider": 0, "execution_rpc_enabled": False}


def test_a_handler_this_app_did_not_start_is_not_stopped_from_here(section, monkeypatch):
    vrpc, fake, tmp = section
    exe = tmp / "verified_rpc" / "target" / "release" / ("eth-p2p-crawler.exe" if vrpc.os.name == "nt" else "eth-p2p-crawler")
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"")
    with pytest.raises(Exception, match="not started by this app"):
        call("vrpc.stop")


FAKE_TOR = """
import sys, time
mode = sys.argv[1]
if mode == "fail":
    print("Dec 05 [err] Could not bind to 127.0.0.1:9160: Address already in use.", flush=True)
    sys.exit(1)
print("Dec 05 [notice] Bootstrapped 5% (conn): Connecting to a relay", flush=True)
if mode == "ok":
    print("Dec 05 [notice] Bootstrapped 100% (done): Done", flush=True)
time.sleep(120)
"""


@pytest.fixture()
def processes(section, monkeypatch):
    """Records every process started; "FAKE_TOR" runs a stand-in Tor (argv[1] of the script: ok, slow or fail) and
    the handler is this Python, which exits at once on the handler's arguments."""
    vrpc, fake, tmp = section
    fake.server.shutdown()                       # no handler answers (closed: refused at once, not a timeout)
    fake.server.server_close()
    (tmp / "verified_rpc").mkdir(parents=True, exist_ok=True)
    script = tmp / "fake_tor.py"
    script.write_text(FAKE_TOR, encoding="utf-8")
    monkeypatch.setenv(vrpc.BIN_ENV, sys.executable)
    monkeypatch.setattr(vrpc, "_tor_binary", lambda: vrpc.Path("FAKE_TOR"))
    monkeypatch.setattr(vrpc, "_tor_reachable", lambda: False)
    monkeypatch.setattr(vrpc, "_reachable", lambda: None)   # Windows takes ~2 s to refuse a closed loopback port
    started, real = [], vrpc.subprocess.Popen
    mode = {"tor": "ok"}

    def popen(args, **kw):
        started.append({"args": list(args), "cwd": kw.get("cwd"), "env": kw.get("env")})
        if args[0] == "FAKE_TOR":
            args = [sys.executable, str(script), mode["tor"]]
        return real(args, **kw)

    monkeypatch.setattr(vrpc.subprocess, "Popen", popen)
    yield vrpc, tmp, started, mode
    vrpc.shutdown()                              # this test's Tor and handler, by their own handles


def _settle(vrpc):
    vrpc._V.starter.join(30)
    assert not vrpc._V.starter.is_alive()


def test_start_starts_this_sections_own_tor_then_the_handler_and_stop_ends_both(processes, monkeypatch):
    """Its own Tor (torrc, ports 9160/9161, data folder under this section), the handler only after
    "Bootstrapped 100%", with its own profile, no Tor override and no CRAWLER_* variable from this environment."""
    vrpc, tmp, started, _ = processes
    monkeypatch.setenv("CRAWLER_TOR_ENABLED", "false")   # e.g. meant for the core flow's handler
    out = call("vrpc.start")
    assert out["starting"] is True
    _settle(vrpc)
    tor, handler = started
    section = tmp / "verified_rpc"
    assert tor["args"] == ["FAKE_TOR", "-f", str(section / "packaging" / "tor" / "torrc"), "--DataDirectory",
                           str(section / vrpc.STATE / vrpc.TOR_DATA), "--__OwningControllerProcess", str(vrpc.os.getpid())]
    assert vrpc.TOR_SOCKS == ("127.0.0.1", 9160)
    assert handler["args"][1:] == ["--config-path", str((section / vrpc.PROFILE).resolve()), "--owner-pid", str(vrpc.os.getpid())]
    assert str(handler["cwd"]) == str(section)
    assert not any(k.upper().startswith("CRAWLER_") for k in handler["env"]) and "PATH" in {k.upper() for k in handler["env"]}
    vrpc._V.process.wait(30)
    out = call("vrpc.status")
    assert out["exited"] is True and out["starting"] is False
    assert out["tor"]["state"] == "ready" and out["tor"]["started_here"] is True and out["tor"]["running_here"] is True
    assert out["tor"]["socks"] == "127.0.0.1:9160" and out["tor"]["percent"] == 100
    tor_process = vrpc._V.tor_process
    call("vrpc.stop")
    assert vrpc._V.process is None and vrpc._V.tor_process is None and tor_process.poll() is not None
    assert call("vrpc.status")["tor"]["state"] == "stopped"
    assert "Bootstrapped 100%" in (section / vrpc.STATE / vrpc.TOR_LOG).read_text(encoding="utf-8")
    assert (section / vrpc.STATE / vrpc.LOG_FILE).exists()


def test_installed_app_reads_the_install_folder_and_writes_only_the_work_folder(processes, monkeypatch):
    """Installed app (src/iceberg_frontend/src/paths.rs): the profile and torrc come from the read-only install folder;
    Tor's data, the logs and the handler's working folder (its profile's relative .state/ paths) are the work folder."""
    vrpc, tmp, started, _ = processes
    work = tmp / "data" / "verified-rpc"
    monkeypatch.setenv(vrpc.WORK_DIR_ENV, str(work))
    call("vrpc.start")
    _settle(vrpc)
    tor, handler = started
    section = tmp / "verified_rpc"
    assert tor["args"][1:5] == ["-f", str(section / "packaging" / "tor" / "torrc"), "--DataDirectory", str(work / vrpc.STATE / vrpc.TOR_DATA)]
    assert handler["args"][1:3] == ["--config-path", str((section / vrpc.PROFILE).resolve())]
    assert str(tor["cwd"]) == str(work) and str(handler["cwd"]) == str(work)
    vrpc._V.process.wait(30)
    call("vrpc.stop")
    assert (work / vrpc.STATE / vrpc.LOG_FILE).exists() and (work / vrpc.STATE / vrpc.TOR_LOG).exists()
    assert not (section / ".state").exists()
    assert vrpc._key_path() == work / vrpc.STATE / vrpc.DEMO_KEY_FILE


def test_when_tor_fails_the_handler_is_not_started(processes):
    """Fail closed: the profile has no direct fallback, and the page is told why."""
    vrpc, _, started, mode = processes
    mode["tor"] = "fail"
    call("vrpc.start")
    _settle(vrpc)
    assert [p["args"][0] for p in started] == ["FAKE_TOR"]
    out = call("vrpc.status")
    assert out["tor"]["state"] == "failed" and "Could not bind" in out["tor"]["detail"]
    assert out["started_here"] is False and out["tor"]["running_here"] is False


def test_stop_while_tor_connects_cancels_the_start(processes):
    vrpc, _, started, mode = processes
    mode["tor"] = "slow"
    call("vrpc.start")
    for _ in range(200):
        if (vrpc._V.tor or {}).get("percent") == 5:
            break
        vrpc.time.sleep(0.05)
    tor_process = vrpc._V.tor_process
    assert call("vrpc.status")["tor"]["state"] == "connecting"
    call("vrpc.stop")
    assert not vrpc._V.starter.is_alive() and tor_process.poll() is not None
    assert [p["args"][0] for p in started] == ["FAKE_TOR"] and vrpc._V.process is None


def test_start_waits_while_a_background_renewal_uses_the_sections_tor(processes, monkeypatch):
    """A renewal's own Tor holds the port and data folder: the page waits, then starts its own."""
    vrpc, tmp, started, _ = processes
    state = tmp / "verified_rpc" / vrpc.STATE
    state.mkdir(parents=True, exist_ok=True)
    marker = state / vrpc.RENEWAL_MARKER
    marker.write_text("1234")
    renewal_tor = {"up": True}
    monkeypatch.setattr(vrpc, "_tor_reachable", lambda: renewal_tor["up"])
    call("vrpc.start")
    for _ in range(100):
        if (vrpc._V.tor or {}).get("state") == "waiting_renewal":
            break
        vrpc.time.sleep(0.05)
    out = call("vrpc.status")
    assert out["starting"] is True and out["tor"]["state"] == "waiting_renewal" and started == []
    renewal_tor["up"] = False                    # the renewal stops its Tor, then removes the marker
    marker.unlink()
    _settle(vrpc)
    assert [p["args"][0] for p in started] == ["FAKE_TOR", sys.executable]


def test_a_left_over_renewal_marker_is_ignored(section):
    vrpc, _, tmp = section
    state = tmp / "verified_rpc" / vrpc.STATE
    state.mkdir(parents=True)
    marker = state / vrpc.RENEWAL_MARKER
    marker.write_text("1234")
    assert vrpc._renewal_tor_running() is True
    old = vrpc.time.time() - vrpc.RENEWAL_MARKER_FRESH_S - 5
    vrpc.os.utime(marker, (old, old))
    assert vrpc._renewal_tor_running() is False


def test_a_wsl_build_runs_with_tor_off_and_says_so(section, monkeypatch):
    vrpc, fake, tmp = section
    fake.server.shutdown()
    fake.server.server_close()
    monkeypatch.setenv(vrpc.WSL_BIN_ENV, "/opt/eth-p2p-crawler")
    started = []

    class Done:
        def poll(self):
            return 0

    monkeypatch.setattr(vrpc.subprocess, "Popen", lambda args, **kw: started.append(list(args)) or Done())
    out = call("vrpc.start")
    assert len(started) == 1 and started[0][0] == "wsl.exe"
    assert started[0][-4:] == ["--config-path", vrpc.PROFILE, "--tor-enabled", "false"]
    assert out["tor"]["state"] == "off_wsl" and out["starting"] is False
    vrpc._V.process = None                       # nothing to stop: the stand-in is not a process


def test_the_tor_executable_is_found_but_never_the_apps_tor_process(section, monkeypatch):
    vrpc, _, tmp = section
    for env in (vrpc.TOR_BIN_ENV, vrpc.CORE_TOR_BIN_ENV, vrpc.TOR_ROOT_ENV):
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setattr(vrpc.shutil, "which", lambda name: None)
    with pytest.raises(Exception, match="No Tor client found"):
        vrpc._tor_binary()
    name = "tor.exe" if vrpc.os.name == "nt" else "tor"
    bundled = tmp / "tor" / "tor" / name           # tor/tor/ in the Iceberg folder (the section folder's parent)
    bundled.parent.mkdir(parents=True)
    bundled.write_bytes(b"")
    assert vrpc._tor_binary() == bundled
    own = tmp / "own-tor"
    own.write_bytes(b"")
    monkeypatch.setenv(vrpc.CORE_TOR_BIN_ENV, str(own))
    assert vrpc._tor_binary() == own
    monkeypatch.setenv(vrpc.TOR_BIN_ENV, str(tmp / "missing"))
    with pytest.raises(Exception, match="does not exist"):
        vrpc._tor_binary()


def test_verified_read_counts_what_was_answered_locally(section):
    vrpc, fake, _ = section
    reads = iter([10, 13])
    fake.answers.update({"eth_getBalance": "0xde0b6b3a7640000", "eth_getTransactionCount": "0x5", "eth_getCode": "0x6080",
                         "crawler_balStatus": lambda p: {"local_reads": next(reads), "would_be_rpc_fallbacks": 0}})
    out = call("vrpc.read", address=SENDER)
    assert out == {"address": SENDER, "balance_wei": str(10 ** 18), "nonce": 5, "code_bytes": 2, "answered_locally": 3,
                   "needed_provider": 0}
    with pytest.raises(Exception, match="must be an address"):
        call("vrpc.read", address="bob")


def _fees(fake):
    fake.answers.update({"eth_getBlockByNumber": {"baseFeePerGas": hex(10)}, "eth_maxPriorityFeePerGas": hex(2),
                         "eth_estimateGas": hex(21_000)})


def test_review_of_a_public_transfer_signs_nothing(section):
    vrpc, fake, _ = section
    _fees(fake)
    fake.answers.update({"eth_getTransactionCount": "0x7",
                         "crawler_prepareOperation": lambda p: {"operation": "eth_transfer_v1", "blockHash": BLOCK,
                                                                "gasEstimate": 21000, "signingHash": "0x" + "cd" * 32,
                                                                "dependencies": {"local": 3}},
                         "crawler_validateTransferReview": True})
    out = call("vrpc.review", sender=SENDER, to=TO)
    assert out["operation"] == "eth_transfer_v1" and out["still_valid"] is True
    sender, draft = fake.calls[[m for m, _ in fake.calls].index("crawler_prepareOperation")][1]
    assert sender == SENDER and draft["value"] == "0x1" and draft["to"] == TO and draft["nonce"] == "0x7"
    assert "eth_sendRawTransaction" not in fake.methods()


def test_anchor_authorization_needs_the_candidate_that_was_shown(section):
    vrpc, fake, _ = section
    candidate = {"token": "ab" * 16, "root": ROOT, "slot": 11713728}
    fake.answers.update({"crawler_checkpointFromEndpoints": candidate,
                         "crawler_checkpointStatus": {"state": "expired", "candidate": candidate},
                         "crawler_authorizeCheckpoint": {"root": ROOT, "slot": 11713728, "lineage": "operator-authorized"}})
    assert call("vrpc.anchor.endpoints")["candidate"]["root"] == ROOT
    with pytest.raises(Exception, match="no longer the one waiting"):
        call("vrpc.anchor.authorize", token="ab" * 16, root="0x" + "4e" * 32)
    assert "crawler_authorizeCheckpoint" not in fake.methods()
    assert call("vrpc.anchor.authorize", token="ab" * 16, root=ROOT)["authorized"]["root"] == ROOT
    assert fake.calls[-1] == ("crawler_authorizeCheckpoint", ["ab" * 16])


def _send_ready(vrpc, fake):
    """A demo key, fees and a handler whose review matches whatever is drafted."""
    _fees(fake)
    created = call("vrpc.key.create", password=PASSWORD)
    fake.answers.update({
        "eth_getBalance": hex(10 ** 17), "eth_getTransactionCount": "0x0",
        "crawler_prepareOperation": lambda p: {"operation": "eth_transfer_v1", "blockHash": BLOCK, "gasEstimate": 21000,
                                               "signingHash": vrpc._unsigned_hash(p[1]), "sender": p[0]},
        "crawler_validateTransferReview": True,
        "eth_sendRawTransaction": "0x" + "ee" * 32,
    })
    return created["address"]


def test_a_demo_transfer_is_reviewed_rechecked_signed_by_the_demo_key_and_relayed(section):
    from eth_account import Account
    vrpc, fake, tmp = section
    address = _send_ready(vrpc, fake)
    assert call("vrpc.key.status")["address"].lower() == address.lower()
    with pytest.raises(Exception, match="already has a demo key"):
        call("vrpc.key.create", password=PASSWORD)
    review = call("vrpc.send.review", to=TO, wei=1000)
    assert review["operation"] == "eth_transfer_v1" and "eth_sendRawTransaction" not in fake.methods()
    with pytest.raises(Exception, match="Wrong password"):
        call("vrpc.send.approve", token=review["token"], password="wrong password!")
    assert "eth_sendRawTransaction" not in fake.methods()
    # One approval per review: the failed one used it up.
    with pytest.raises(Exception, match="review is gone"):
        call("vrpc.send.approve", token=review["token"], password=PASSWORD)
    review = call("vrpc.send.review", to=TO, wei=1000)
    out = call("vrpc.send.approve", token=review["token"], password=PASSWORD)
    assert out["hash"] == "0x" + "ee" * 32
    raw = fake.calls[-1][1][0]
    assert fake.methods()[-2:] == ["crawler_validateTransferReview", "eth_sendRawTransaction"]
    assert Account.recover_transaction(raw).lower() == address.lower()
    fake.answers["eth_getTransactionReceipt"] = {"status": "0x1", "blockNumber": "0x64"}
    assert call("vrpc.send.status", hash=out["hash"]) == {"hash": out["hash"], "state": "confirmed", "block": 100}


def test_a_demo_transfer_is_refused_when_the_review_differs_lapses_or_is_too_large(section, monkeypatch):
    vrpc, fake, _ = section
    _send_ready(vrpc, fake)
    with pytest.raises(Exception, match="dust only"):
        call("vrpc.send.review", to=TO, wei=vrpc.MAX_DEMO_SEND_WEI + 1)
    fake.answers["crawler_prepareOperation"] = {"operation": "eth_transfer_v1", "blockHash": BLOCK, "signingHash": "0x" + "00" * 32}
    with pytest.raises(Exception, match="different transaction"):
        call("vrpc.send.review", to=TO, wei=1000)
    fake.answers["crawler_prepareOperation"] = lambda p: {"operation": "eth_transfer_v1", "blockHash": BLOCK,
                                                           "signingHash": vrpc._unsigned_hash(p[1])}
    review = call("vrpc.send.review", to=TO, wei=1000)
    fake.answers["crawler_validateTransferReview"] = False
    with pytest.raises(Exception, match="no longer valid"):
        call("vrpc.send.approve", token=review["token"], password=PASSWORD)
    fake.answers["crawler_validateTransferReview"] = True
    review = call("vrpc.send.review", to=TO, wei=1000)
    vrpc._V.review["at"] -= vrpc.REVIEW_TTL_S + 1
    with pytest.raises(Exception, match="expired"):
        call("vrpc.send.approve", token=review["token"], password=PASSWORD)
    assert "eth_sendRawTransaction" not in fake.methods()


def test_who_may_call_what(monkeypatch):
    """Like the cloud key page: everyone sees the status, the handler and the no-key checks; anything that changes
    the anchor, the renewal task or moves the demo key's funds needs a login."""
    from iceberg_engine import auth, vrpc
    monkeypatch.setattr(auth._A, "admin", None)
    monkeypatch.setattr(auth._A, "account", None)
    monkeypatch.setattr(auth, "role", lambda: None)
    for op in vrpc.PUBLIC_OPS:
        auth.check(op)
    for op in vrpc.LOGGED_IN_OPS:
        with pytest.raises(Exception, match="Log in"):
            auth.check(op)
    for role in ("session", "admin"):
        monkeypatch.setattr(auth, "role", lambda role=role: role)
        for op in vrpc.OPS:
            auth.check(op)


def test_the_section_leaves_the_core_flow_alone(section, monkeypatch, tmp_path):
    """Nothing here reads or changes the app's RPC setting, its handler (127.0.0.1:8000) or any wallet data."""
    from policy_wallet import config
    vrpc, fake, _ = section
    core = tmp_path / "signer_root"
    core.mkdir()
    monkeypatch.setenv("ICEBERG_SESSION_ROOT", str(core))
    before = config.rpc_url()
    _send_ready(vrpc, fake)
    review = call("vrpc.send.review", to=TO, wei=1000)
    call("vrpc.send.approve", token=review["token"], password=PASSWORD)
    call("vrpc.status")
    assert config.rpc_url() == before == config.DEFAULT_RPC_URL
    assert list(core.iterdir()) == []
    assert vrpc.URL != config.LOCAL_RPC_HANDLER_URL and ":8000" not in vrpc.URL
    assert str(vrpc._key_path()).startswith(str(tmp_path / "verified_rpc"))
