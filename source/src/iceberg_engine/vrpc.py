# TUNABLE PARAMETERS
SECTION_DIR = "verified_rpc"                   # the section's folder (its own RPC Handler copy), next to src/
DIR_ENV = "ICEBERG_VERIFIED_RPC_DIR"           # overrides the folder (read only: profile, torrc, renewal scripts)
WORK_DIR_ENV = "ICEBERG_VERIFIED_RPC_WORK_DIR" # where it writes STATE and runs (default: the folder); the installed app
                                              # sets it to <data dir>/verified-rpc because its install folder is read only
BIN_ENV = "ICEBERG_VERIFIED_RPC_BIN"           # overrides the binary (default <dir>/target/release/eth-p2p-crawler)
WSL_BIN_ENV = "ICEBERG_VERIFIED_RPC_WSL_BIN"   # a Linux path: run a WSL build instead (machines without a native build)
WSL_USER = "root"
PROFILE = "config.verified.sepolia.toml"       # 127.0.0.1:8020, P2P 30323/30324, .state/verified-sepolia
URL = "http://127.0.0.1:8020/rpc"
TOR_SOCKS = ("127.0.0.1", 9160)               # this section's own Tor client: the profile's tor_socks_addr and the torrc
TOR_PROBE_S = 1.0
TORRC = "packaging/tor/torrc"                  # under the section folder (ports 9160/9161; never the core's 9150/9151)
TOR_BIN_ENV = "ICEBERG_VERIFIED_RPC_TOR_BIN"   # overrides the Tor executable
CORE_TOR_BIN_ENV = "ICEBERG_TOR_BIN"           # then the app's setting (only to find the same executable, never its process)
TOR_ROOT_ENV = "ICEBERG_TOR_ROOT"              # then tor/tor/tor[.exe] or tor/tor[.exe] under this folder or the Iceberg folder
TOR_BIN_CANDIDATES = ("tor/tor/tor", "tor/tor")
TOR_BOOTSTRAP_TIMEOUT_S = 300                  # as the app's Tor; then the start fails (the handler is never started without Tor)
TOR_STOP_GRACE_S = 3
RENEWAL_MARKER = "tor.renewal"                 # under STATE: a background renewal's own Tor is running
RENEWAL_MARKER_FRESH_S = 900                   # a marker older than this is left over (the renewal task stops at 10 min)
STATE = ".state/verified-sepolia"
TOR_DATA = "tor"                               # under STATE: this section's Tor data folder (kept: same guards, fast start)
TOR_LOG = "tor.log"                            # under STATE, truncated at each start
LOG_FILE = "handler.log"                       # under STATE
STATUS_TIMEOUT_S = 3
CALL_TIMEOUT_S = 30
CANDIDATE_TIMEOUT_S = 90                       # three recovery endpoints, up to three rounds
STOP_GRACE_S = 8                               # a stop waits this long for a clean exit, then kills
SEPOLIA = 11155111
DEMO_KEY_FILE = "demo_key.json"                # under STATE: this section's own key, encrypted with its password
MAX_DEMO_SEND_WEI = 10 ** 16                   # 0.01 ETH: the demo moves dust, never a real amount
REVIEW_TTL_S = 120                             # a reviewed demo send must be approved within this time
MAX_WAIT_RECEIPT_S = 3

"""Verified RPC demo: a separate section of Iceberg, like the cloud key demo (not its core flow).

It runs its own copy of the RPC Handler from verified_rpc/ (its own ports, peers and state), started and stopped
only from the "Verified RPC · demo" page. Nothing here reads or writes the core flow's handler (rpc-handler/,
127.0.0.1:8000), its Tor client (9150/9151), its RPC setting, any PolicyWallet, signer, spending rule, ledger or
audit file. Start first starts this section's own Tor client (TORRC, 9160/9161, its own data folder) and starts the
handler only once Tor reports "Bootstrapped 100%"; when Tor fails the handler is not started (the profile has no
direct fallback). A WSL build cannot reach a Tor client on Windows, so it runs with Tor off and the page says so.
The handler gets no CRAWLER_* variable from this environment: its settings are the profile's alone. The demo
transaction uses this section's own key (DEMO_KEY_FILE), so the core wallets are never touched.

    vrpc.status                     {}                  process, verified head, peers, anchor, counters, renewal
    vrpc.start / vrpc.stop          {}                  this section's handler only
    vrpc.read                       {address}           balance, nonce and code size through the verified handler
    vrpc.review                     {sender, to}        strict review of a 1-wei transfer from a public account
                                                        (nothing is signed or sent; no key exists for it)
    vrpc.anchor.endpoints           {}                  recovery candidate: three operators, unanimous
    vrpc.anchor.authorize           {token, root}       authorize the candidate shown (both must match)
    vrpc.renewal.status|install|remove {}               the scheduled background renewal (Windows Task Scheduler)
    vrpc.key.status / vrpc.key.create {password}        this section's demo key
    vrpc.send.review                {to, wei}           build and strictly review a demo transfer
    vrpc.send.approve               {token, password}   re-check the review, sign with the demo key, relay to peers
    vrpc.send.status                {hash}              receipt through the verified handler

The handler refuses any raw transaction without a live local review, so a send is only relayed after review.
"""

import atexit
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import EngineError, _str

_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")
_HASH = re.compile(r"0x[0-9a-fA-F]{64}")
_TOKEN = re.compile(r"[0-9a-f]{32}")
_ROOT = re.compile(r"0x[0-9a-f]{64}")
_CREATE_NO_WINDOW = 0x08000000


class _State:
    def __init__(self):
        self.lock = threading.Lock()
        self.process: subprocess.Popen | None = None   # started by this engine (None: stopped, or attached)
        self.log = None
        self.review: dict | None = None                # the demo send waiting for approval
        self.tor_process: subprocess.Popen | None = None   # this section's Tor, started by this engine
        self.tor: dict | None = None                   # Tor's state for the page (None: never started here)
        self.starter: threading.Thread | None = None   # waits for Tor, then starts the handler
        self.cancel: threading.Event | None = None     # set by stop: the starter gives up


_V = _State()


# ---------------------------------------------------------------- where the section is

def section_dir() -> Path:
    configured = os.environ.get(DIR_ENV)
    return Path(configured) if configured else Path(__file__).resolve().parents[2] / SECTION_DIR


def work_dir() -> Path:
    """The writable folder: the handler runs here, so the profile's relative .state/ paths land under it."""
    configured = os.environ.get(WORK_DIR_ENV)
    return Path(configured) if configured else section_dir()


def _profile_arg(how: str) -> str:
    """The profile as the handler is given it: relative for WSL (it runs in the folder, and stop() matches it by this
    text), else the full path, because the handler runs in work_dir(), which may not hold the profile."""
    return PROFILE if how == "wsl" else str((section_dir() / PROFILE).resolve())


def _binary() -> tuple[list[str], str] | None:
    """The command prefix that runs this section's handler, and how ("native" or "wsl"); None when not built."""
    wsl = os.environ.get(WSL_BIN_ENV)
    if wsl:
        return ["wsl.exe", "-u", WSL_USER, "--cd", _wsl_path(section_dir()), "--", wsl], "wsl"
    configured = os.environ.get(BIN_ENV)
    name = "eth-p2p-crawler.exe" if os.name == "nt" else "eth-p2p-crawler"
    path = Path(configured) if configured else section_dir() / "target" / "release" / name
    return ([str(path)], "native") if path.is_file() else None


def _wsl_path(path: Path) -> str:
    text = str(path.resolve())
    return f"/mnt/{text[0].lower()}{text[2:].replace(chr(92), '/')}" if len(text) > 2 and text[1] == ":" else text


# ---------------------------------------------------------------- talking to this section's handler

def _call(method: str, params: list | None = None, timeout: float = CALL_TIMEOUT_S):
    """One JSON-RPC call to this section's handler (never another RPC). A refusal becomes EngineError("refused")."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(URL, data=body, headers={"Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # loopback: never through a proxy
    try:
        with opener.open(req, timeout=timeout) as resp:
            reply = json.loads(resp.read())
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise EngineError("unavailable", f"The Verified RPC handler does not answer ({type(e).__name__}). Start it first.") from None
    if not isinstance(reply, dict):
        raise EngineError("unavailable", "The Verified RPC handler sent a malformed reply.")
    if "error" in reply:
        err = reply["error"] if isinstance(reply["error"], dict) else {"message": str(reply["error"])}
        raise EngineError("refused", str(err.get("message", "refused"))[:600])
    return reply.get("result")


def _reachable() -> dict | None:
    try:
        status = _call("crawler_walletStatus", [], STATUS_TIMEOUT_S)
    except EngineError:
        return None
    return status if isinstance(status, dict) and status.get("chain_id") == SEPOLIA else None


# ---------------------------------------------------------------- this section's Tor client

_BOOTSTRAP = re.compile(r"Bootstrapped (\d{1,3})%(?: \([^)]*\))?: (.*)")
_TOR_ERR = re.compile(r"\[err\] (.*)")


def _tor_reachable() -> bool:
    """A Tor client answers on this section's SOCKS port (on this computer: a WSL build cannot reach it)."""
    try:
        with socket.create_connection(TOR_SOCKS, timeout=TOR_PROBE_S):
            return True
    except OSError:
        return False


def _tor_binary() -> Path:
    """This section's Tor executable. The same executable as the app's may be used; its process never is."""
    for env in (TOR_BIN_ENV, CORE_TOR_BIN_ENV):
        configured = os.environ.get(env)
        if configured:
            if not Path(configured).is_file():
                raise EngineError("unavailable", f"{env} points to {configured}, which does not exist.")
            return Path(configured)
    exe = ".exe" if os.name == "nt" else ""
    roots = [Path(r) for r in (os.environ.get(TOR_ROOT_ENV), section_dir().resolve().parent) if r]
    for root in roots:
        for candidate in TOR_BIN_CANDIDATES:
            path = root.joinpath(*(candidate + exe).split("/"))
            if path.is_file():
                return path
    found = shutil.which("tor")
    if found:
        return Path(found)
    raise EngineError("unavailable", f"No Tor client found: unpack the verified Tor Expert Bundle so tor/tor/tor{exe} "
                                     f"exists in the Iceberg folder, or set {TOR_BIN_ENV}.")


def _renewal_tor_running() -> bool:
    """A background renewal has started its own Tor on this section's ports (it removes the marker after stopping it)."""
    try:
        age = time.time() - (work_dir() / STATE / RENEWAL_MARKER).stat().st_mtime
    except OSError:
        return False
    return age < RENEWAL_MARKER_FRESH_S


def _tor_set(**fields) -> None:
    if _V.tor is not None:
        _V.tor.update(fields)


def _read_tor(process: subprocess.Popen, log) -> None:
    """Copies Tor's output to its log and keeps the page's progress line current."""
    with log:
        for line in process.stdout:
            log.write(line)
            log.flush()
            boot, err = _BOOTSTRAP.search(line), _TOR_ERR.search(line)
            if boot:
                _tor_set(percent=max(int(boot.group(1)), (_V.tor or {}).get("percent", 0)), detail=boot.group(2).strip()[:200])
            elif err:
                _tor_set(detail=err.group(1).strip()[:300])
    if _V.tor_process is process:   # not stopped from here: it exited by itself
        _tor_set(state="exited", detail=f"Tor exited (code {process.wait()}). {(_V.tor or {}).get('detail', '')}".strip())


def _spawn_tor() -> tuple[subprocess.Popen, threading.Thread]:
    binary = _tor_binary()
    state = work_dir() / STATE
    data = state / TOR_DATA
    data.mkdir(parents=True, exist_ok=True)
    log = open(state / TOR_LOG, "w", encoding="utf-8", errors="replace")
    command = [str(binary), "-f", str(section_dir().joinpath(*TORRC.split("/"))), "--DataDirectory", str(data),
               "--__OwningControllerProcess", str(os.getpid())]   # Tor exits when this engine (the app) exits
    try:
        process = subprocess.Popen(command, cwd=work_dir(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace",
                                   creationflags=_CREATE_NO_WINDOW if os.name == "nt" else 0)
    except OSError as e:
        log.close()
        raise EngineError("unavailable", f"Could not start {binary}: {e}") from None
    _V.tor_process = process
    reader = threading.Thread(target=_read_tor, args=(process, log), daemon=True, name="vrpc-tor-log")
    reader.start()
    return process, reader


def _stop_tor() -> None:
    """Stops this section's Tor if this engine started it (by its own process handle, never by name)."""
    process, _V.tor_process = _V.tor_process, None
    if process is None:
        return
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(TOR_STOP_GRACE_S)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(5)
    _tor_set(state="stopped", started_here=False)


# ---------------------------------------------------------------- process

def _running() -> bool:
    return _V.process is not None and _V.process.poll() is None


def _starting() -> bool:
    return _V.starter is not None and _V.starter.is_alive()


def _spawn_handler(command: list[str], args: list[str]) -> None:
    state = work_dir() / STATE
    state.mkdir(parents=True, exist_ok=True)
    # Only the profile configures it: a CRAWLER_* variable (the handler reads them over its config file) set for the
    # core flow's handler, or anywhere else in this environment, must not change this one.
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("CRAWLER_")}
    _V.log = open(state / LOG_FILE, "ab")
    _V.process = subprocess.Popen(command + args, cwd=work_dir(), env=env, stdin=subprocess.DEVNULL, stdout=_V.log,
                                  stderr=subprocess.STDOUT, creationflags=_CREATE_NO_WINDOW if os.name == "nt" else 0)


def _start_with_tor(command: list[str], cancel: threading.Event) -> None:
    """Starts this section's Tor, waits for 100 %, then starts the handler. Fails closed: no Tor, no handler."""
    try:
        if _renewal_tor_running() and _tor_reachable():
            _tor_set(state="waiting_renewal", detail="A background renewal is using this section's Tor; waiting for it to finish.")
            while _renewal_tor_running() and _tor_reachable():
                if cancel.wait(1):
                    return
        mine = _V.tor_process
        if mine is not None and mine.poll() is None:
            _tor_set(state="ready", percent=100, started_here=True, detail="")   # still running from the last start
        elif _tor_reachable():
            # Already answering on this section's port: Tor started by hand for this section (README).
            _tor_set(state="ready", percent=100, started_here=False, detail="already running on this section's port")
        else:
            process, reader = _spawn_tor()
            _tor_set(state="connecting", started_here=True)
            deadline = time.monotonic() + TOR_BOOTSTRAP_TIMEOUT_S
            while (_V.tor or {}).get("percent", 0) < 100:
                if process.poll() is not None:
                    with _V.lock:
                        if _V.tor_process is process:
                            _V.tor_process = None
                    reader.join(2)   # its last lines say why
                    _tor_set(state="failed", started_here=False,
                             detail=f"Tor exited (code {process.returncode}): {(_V.tor or {}).get('detail', '')} "
                                    f"See {SECTION_DIR}/{STATE}/{TOR_LOG}.")
                    return
                if time.monotonic() > deadline:
                    with _V.lock:
                        _stop_tor()
                    _tor_set(state="failed", detail=f"Tor did not connect within {TOR_BOOTSTRAP_TIMEOUT_S} s. "
                                                    f"See {SECTION_DIR}/{STATE}/{TOR_LOG}.")
                    return
                if cancel.wait(0.25):
                    return
            _tor_set(state="ready")
        with _V.lock:
            if cancel.is_set():
                return
            _spawn_handler(command, ["--config-path", _profile_arg("native"), "--owner-pid", str(os.getpid())])
    except EngineError as e:
        _tor_set(state="failed", detail=str(e))
    except OSError as e:
        _tor_set(state="failed", detail=f"{type(e).__name__}: {e}")


def op_start(params: dict, event) -> dict:
    with _V.lock:
        if _running() or _starting() or _reachable() is not None:
            return op_status({}, event)
        found = _binary()
        if found is None:
            raise EngineError("not_built", f"The Verified RPC handler is not built: cargo build --release --locked in "
                                           f"{SECTION_DIR}/ (or set {BIN_ENV} or {WSL_BIN_ENV}).")
        command, how = found
        if how == "wsl":
            # A WSL build cannot reach a Tor client on Windows: Tor off, and the page says what that exposes.
            _V.tor = {"state": "off_wsl", "percent": 0, "detail": "", "started_here": False}
            _spawn_handler(command, ["--config-path", PROFILE, "--tor-enabled", "false"])
        else:
            _V.tor = {"state": "starting", "percent": 0, "detail": "", "started_here": False}
            _V.cancel = threading.Event()
            _V.starter = threading.Thread(target=_start_with_tor, args=(command, _V.cancel), daemon=True, name="vrpc-start")
            _V.starter.start()
    return op_status({}, event)


def _stop_process() -> None:
    process, _V.process = _V.process, None
    found = _binary()
    if found is not None and found[1] == "wsl":
        # Ctrl-C inside WSL: it saves its state and journal, as on any clean shutdown.
        subprocess.run(["wsl.exe", "-u", WSL_USER, "--", "pkill", "-INT", "-f", f"--config-path {PROFILE}"],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       creationflags=_CREATE_NO_WINDOW if os.name == "nt" else 0, timeout=20, check=False)
    elif process is not None and process.poll() is None and os.name != "nt":
        process.send_signal(2)   # SIGINT: a clean shutdown
    if process is not None:
        try:
            process.wait(STOP_GRACE_S)
        except subprocess.TimeoutExpired:
            process.kill()   # Windows native, or a hung one: SQLite's journal recovers the state at the next start
            process.wait(5)
    if _V.log is not None:
        _V.log.close()
        _V.log = None


def _cancel_start() -> None:
    """Makes a start that is still waiting for Tor give up, and waits for it (without holding the lock it takes)."""
    with _V.lock:
        cancel, starter = _V.cancel, _V.starter
    if cancel is not None:
        cancel.set()
    if starter is not None and starter is not threading.current_thread():
        starter.join(TOR_STOP_GRACE_S + 10)


def op_stop(params: dict, event) -> dict:
    with _V.lock:
        if (_V.process is None and not _starting() and _reachable() is not None
                and (_binary() or (None, ""))[1] != "wsl"):
            raise EngineError("refused", "That handler was not started by this app; stop it where it was started.")
    _cancel_start()
    with _V.lock:
        _stop_process()
        _stop_tor()
    return op_status({}, event)


def shutdown() -> None:
    """The engine exits: stop this section's handler and Tor if this engine started them."""
    _cancel_start()
    with _V.lock:
        if _V.process is not None:
            _stop_process()
        _stop_tor()


atexit.register(shutdown)


# ---------------------------------------------------------------- status

def _renewal_report() -> dict | None:
    try:
        return json.loads((work_dir() / STATE / "beacon_checkpoint.renewal.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def op_status(params: dict, event) -> dict:
    found = _binary()
    tor = dict(_V.tor) if _V.tor is not None else None
    if tor is not None:
        tor["socks"] = f"{TOR_SOCKS[0]}:{TOR_SOCKS[1]}"
        tor["running_here"] = _V.tor_process is not None and _V.tor_process.poll() is None
    out = {"built": found is not None, "how": found[1] if found else None, "started_here": _running(),
           "starting": _starting(), "exited": _V.process is not None and _V.process.poll() is not None, "url": URL,
           "tor": tor, "renewal": _renewal_report(), "reachable": False}
    wallet = _reachable()
    if wallet is None:
        return out
    out.update(reachable=True, serving=wallet.get("serving_local") is True, head=wallet.get("served_head"),
               peers=wallet.get("peers"), stable_peers=wallet.get("stable_peers"), proof_peers=wallet.get("proof_peers"))
    try:
        out["anchor"] = _call("crawler_checkpointStatus", [], STATUS_TIMEOUT_S)
        bal = _call("crawler_balStatus", [], STATUS_TIMEOUT_S) or {}
        execution = bal.get("local_execution") or {}
        out["counters"] = {
            "local_reads": bal.get("local_reads", 0),
            "local_executions": sum(execution.get(k, 0) for k in ("calls", "estimates", "access_lists")),
            "peer_answers": (bal.get("peer_data") or {}).get("answered", 0),
            "needed_provider": bal.get("would_be_rpc_fallbacks", 0),
            "sent_to_provider": (bal.get("peer_data") or {}).get("sent_to_provider", 0),
            "execution_rpc_enabled": bal.get("execution_rpc_enabled"),
        }
    except EngineError:
        pass
    return out


# ---------------------------------------------------------------- try it, no key

def _address(params: dict, key: str) -> str:
    value = _str(params, key, max_len=42).strip()
    if not _ADDRESS.fullmatch(value):
        raise EngineError("bad_request", f"{key} must be an address (0x and 40 hex characters)")
    return value


def _counters() -> dict:
    bal = _call("crawler_balStatus", [], STATUS_TIMEOUT_S) or {}
    return {"local": bal.get("local_reads", 0), "provider": bal.get("would_be_rpc_fallbacks", 0)}


def op_read(params: dict, event) -> dict:
    """A balance, nonce and code size, each answered from verified state (or refused: never from a provider)."""
    address = _address(params, "address")
    before = _counters()
    balance = int(_call("eth_getBalance", [address, "latest"]), 16)
    nonce = int(_call("eth_getTransactionCount", [address, "latest"]), 16)
    code = _call("eth_getCode", [address, "latest"])
    after = _counters()
    return {"address": address, "balance_wei": str(balance), "nonce": nonce, "code_bytes": max(0, (len(code) - 2) // 2),
            "answered_locally": after["local"] - before["local"], "needed_provider": after["provider"] - before["provider"]}


def _fees() -> tuple[int, int]:
    block = _call("eth_getBlockByNumber", ["latest", False])
    base = int(block["baseFeePerGas"], 16)
    tip = int(_call("eth_maxPriorityFeePerGas", []), 16)
    return 2 * base + tip, tip


def _draft(sender: str, to: str, wei: int, nonce: int) -> dict:
    max_fee, tip = _fees()
    gas = int(_call("eth_estimateGas", [{"from": sender, "to": to, "value": hex(wei)}, "latest"]), 16)
    return {"chainId": hex(SEPOLIA), "nonce": hex(nonce), "gas": hex(max(gas, 21_000)), "maxFeePerGas": hex(max_fee),
            "maxPriorityFeePerGas": hex(tip), "to": to, "value": hex(wei), "accessList": [], "input": "0x"}


def _review_out(reply: dict, draft: dict) -> dict:
    return {"operation": reply.get("operation"), "block": reply.get("blockHash"), "gas_estimate": reply.get("gasEstimate"),
            "dependencies": reply.get("dependencies"), "signing_hash": reply.get("signingHash"),
            "max_cost_wei": str(int(draft["gas"], 16) * int(draft["maxFeePerGas"], 16) + int(draft["value"], 16))}


def op_review(params: dict, event) -> dict:
    """The strict review of a 1-wei transfer from any public account: executed against verified state, nothing
    signed or sent (no key exists for it here)."""
    sender, to = _address(params, "sender"), _address(params, "to")
    draft = _draft(sender, to, 1, int(_call("eth_getTransactionCount", [sender, "pending"]), 16))
    reply = _call("crawler_prepareOperation", [sender, draft])
    ok = _call("crawler_validateTransferReview", [sender, reply["signingHash"], reply["blockHash"]])
    return {**_review_out(reply, draft), "still_valid": ok is True}


# ---------------------------------------------------------------- anchor and renewal

def op_anchor_endpoints(params: dict, event) -> dict:
    return {"candidate": _call("crawler_checkpointFromEndpoints", [], CANDIDATE_TIMEOUT_S)}


def op_anchor_authorize(params: dict, event) -> dict:
    """Authorizes the candidate that was shown: the token AND the root must match the waiting one."""
    token = _str(params, "token", max_len=64)
    root = _str(params, "root", max_len=66).lower()
    if not (_TOKEN.fullmatch(token) and _ROOT.fullmatch(root)):
        raise EngineError("bad_request", "token and root are required")
    waiting = ((_call("crawler_checkpointStatus", [], STATUS_TIMEOUT_S) or {}).get("candidate") or {})
    if waiting.get("token") != token or str(waiting.get("root", "")).lower() != root:
        raise EngineError("refused", "That checkpoint is no longer the one waiting. Ask for a candidate again.")
    return {"authorized": _call("crawler_authorizeCheckpoint", [token], STATUS_TIMEOUT_S)}


def _renewal(action: str) -> dict:
    if os.name != "nt":
        # The same folders the page uses, so an installed app's renewal writes its data folder, never the install folder.
        script = section_dir().resolve() / "packaging" / "checkpoint-renewal" / "unix_timer.sh"
        env = " ".join(f"{k}='{v}'" for k, v in ((DIR_ENV, section_dir().resolve()), (WORK_DIR_ENV, work_dir().resolve()),
                                                 (BIN_ENV, os.environ.get(BIN_ENV, ""))) if v)
        raise EngineError("refused", f"On this system run in a terminal: {env} bash '{script}' {action}")
    script = section_dir() / "packaging" / "checkpoint-renewal" / "windows_task.ps1"
    env = {**os.environ, DIR_ENV: str(section_dir().resolve()), WORK_DIR_ENV: str(work_dir().resolve())}
    if os.environ.get(WSL_BIN_ENV):
        env["ICEBERG_RENEWAL_WSL_BIN"] = os.environ[WSL_BIN_ENV]
    elif action == "install":
        env[TOR_BIN_ENV] = str(_tor_binary())   # the task starts this section's own Tor for each renewal
    out = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), action],
                         capture_output=True, text=True, timeout=60, creationflags=_CREATE_NO_WINDOW, env=env)
    text = (out.stdout + out.stderr).strip()
    if out.returncode != 0:
        raise EngineError("refused", text[-600:] or f"windows_task.ps1 {action} failed")
    return {"output": text[-1200:], "renewal": _renewal_report()}


def op_renewal_status(params: dict, event) -> dict:
    return _renewal("status")


def op_renewal_install(params: dict, event) -> dict:
    return _renewal("install")


def op_renewal_remove(params: dict, event) -> dict:
    return _renewal("remove")


# ---------------------------------------------------------------- the demo key and a real demo transfer

def _key_path() -> Path:
    return work_dir() / STATE / DEMO_KEY_FILE


def _password(params: dict) -> str:
    password = params.get("password")
    if not isinstance(password, str) or not 8 <= len(password) <= 256:
        raise EngineError("bad_request", "The demo key's password has 8 to 256 characters.")
    return password


def op_key_status(params: dict, event) -> dict:
    try:
        address = "0x" + json.loads(_key_path().read_text(encoding="utf-8"))["address"].removeprefix("0x")
    except (OSError, ValueError, KeyError, AttributeError):
        return {"address": None}
    out = {"address": address, "balance_wei": None}
    try:
        out["balance_wei"] = str(int(_call("eth_getBalance", [address, "latest"], STATUS_TIMEOUT_S), 16))
    except EngineError:
        pass
    return out


def op_key_create(params: dict, event) -> dict:
    from eth_account import Account
    password = _password(params)
    path = _key_path()
    if path.exists():
        raise EngineError("refused", "This section already has a demo key.")
    account = Account.create()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(Account.encrypt(account.key, password)), encoding="utf-8")
    tmp.replace(path)
    return {"address": account.address, "balance_wei": "0"}


def _unsigned_hash(draft: dict) -> str:
    from eth_account.typed_transactions import TypedTransaction
    tx = {"type": 2, "chainId": SEPOLIA, "nonce": int(draft["nonce"], 16), "to": draft["to"], "value": int(draft["value"], 16),
          "gas": int(draft["gas"], 16), "maxFeePerGas": int(draft["maxFeePerGas"], 16),
          "maxPriorityFeePerGas": int(draft["maxPriorityFeePerGas"], 16), "data": "0x", "accessList": []}
    return "0x" + TypedTransaction.from_dict(tx).hash().hex().removeprefix("0x")


def op_send_review(params: dict, event) -> dict:
    """Builds a transfer from the demo key and has the handler review it. Nothing is signed yet."""
    sender = op_key_status({}, event).get("address")
    if not sender:
        raise EngineError("refused", "Create the demo key first.")
    to = _address(params, "to")
    wei = params.get("wei")
    if not isinstance(wei, int) or isinstance(wei, bool) or not 0 < wei <= MAX_DEMO_SEND_WEI:
        raise EngineError("bad_request", f"wei must be between 1 and {MAX_DEMO_SEND_WEI} (0.01 ETH): this demo moves dust only.")
    draft = _draft(sender, to, wei, int(_call("eth_getTransactionCount", [sender, "pending"]), 16))
    reply = _call("crawler_prepareOperation", [sender, draft])
    if str(reply.get("signingHash", "")).lower() != _unsigned_hash(draft).lower():
        raise EngineError("refused", "The handler reviewed a different transaction. Nothing was signed.")
    token = secrets.token_hex(16)
    with _V.lock:
        _V.review = {"token": token, "sender": sender, "draft": draft, "reply": reply, "at": time.monotonic()}
    return {"token": token, "to": to, "wei": str(wei), **_review_out(reply, draft)}


def op_send_approve(params: dict, event) -> dict:
    """Re-checks the review, signs with the demo key and hands the bytes to the handler, which relays them to
    Ethereum peers only with that live review."""
    from eth_account import Account
    token = _str(params, "token", max_len=64)
    password = _password(params)
    with _V.lock:
        review, _V.review = _V.review, None          # one approval per review, whatever happens next
    if review is None or review["token"] != token:
        raise EngineError("refused", "That review is gone. Review the transfer again.")
    if time.monotonic() - review["at"] > REVIEW_TTL_S:
        raise EngineError("refused", "The review expired. Review the transfer again.")
    reply, draft, sender = review["reply"], review["draft"], review["sender"]
    if _call("crawler_validateTransferReview", [sender, reply["signingHash"], reply["blockHash"]]) is not True:
        raise EngineError("refused", "The review is no longer valid. Nothing was signed.")
    try:
        key = Account.decrypt(json.loads(_key_path().read_text(encoding="utf-8")), password)
    except (OSError, ValueError, KeyError):
        raise EngineError("refused", "Wrong password for the demo key. Nothing was signed.") from None
    tx = {"type": 2, "chainId": SEPOLIA, "nonce": int(draft["nonce"], 16), "to": draft["to"], "value": int(draft["value"], 16),
          "gas": int(draft["gas"], 16), "maxFeePerGas": int(draft["maxFeePerGas"], 16),
          "maxPriorityFeePerGas": int(draft["maxPriorityFeePerGas"], 16), "data": "0x", "accessList": []}
    signed = Account.sign_transaction(tx, key)
    raw = getattr(signed, "raw_transaction", None) or signed.rawTransaction
    tx_hash = _call("eth_sendRawTransaction", ["0x" + bytes(raw).hex()])
    return {"hash": tx_hash}


def op_send_status(params: dict, event) -> dict:
    tx_hash = _str(params, "hash", max_len=66)
    if not _HASH.fullmatch(tx_hash):
        raise EngineError("bad_request", "hash must be a transaction hash")
    receipt = _call("eth_getTransactionReceipt", [tx_hash], MAX_WAIT_RECEIPT_S + STATUS_TIMEOUT_S)
    if not receipt:
        return {"hash": tx_hash, "state": "pending"}
    return {"hash": tx_hash, "state": "confirmed" if receipt.get("status") == "0x1" else "failed",
            "block": int(receipt["blockNumber"], 16) if receipt.get("blockNumber") else None}


OPS = {
    "vrpc.status": op_status,
    "vrpc.start": op_start,
    "vrpc.stop": op_stop,
    "vrpc.read": op_read,
    "vrpc.review": op_review,
    "vrpc.anchor.endpoints": op_anchor_endpoints,
    "vrpc.anchor.authorize": op_anchor_authorize,
    "vrpc.renewal.status": op_renewal_status,
    "vrpc.renewal.install": op_renewal_install,
    "vrpc.renewal.remove": op_renewal_remove,
    "vrpc.key.status": op_key_status,
    "vrpc.key.create": op_key_create,
    "vrpc.send.review": op_send_review,
    "vrpc.send.approve": op_send_approve,
    "vrpc.send.status": op_send_status,
}
# Open to everyone, like the cloud key page: status, the handler process, and the no-key checks.
PUBLIC_OPS = frozenset({"vrpc.status", "vrpc.start", "vrpc.stop", "vrpc.read", "vrpc.review"})
# Anything that changes this section's trust anchor, its renewal task or moves its demo key's funds: logged in.
LOGGED_IN_OPS = frozenset(OPS) - PUBLIC_OPS
