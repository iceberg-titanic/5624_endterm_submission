"""Minimal Ethereum JSON-RPC client (stdlib only), so the signer adds no HTTP framework dependency.

Every call goes to the configured RPC URL. By default that is the local RPC Handler (rpc-handler/, started with
the app on 127.0.0.1:8000), which answers from verified local state and Ethereum peers and asks its own provider
only for what those cannot. EXTERNAL when another URL is chosen (admin panel, POLICY_WALLET_RPC_URL): that
provider sees the wallet address, the session address and signed transactions.
"""

# TUNABLE PARAMETERS
# (timeouts live in config.py: RPC_TIMEOUT_S, RECEIPT_TIMEOUT_S)
RECEIPT_POLL_S = 2
USER_AGENT = "iceberg-signer"
RATE_LIMIT_RETRIES = 4         # HTTP 429 from a public RPC: retry this many times before giving up
RATE_LIMIT_BACKOFF_S = 1.5     # first wait; doubles each retry (Retry-After header used if smaller than the cap)
RATE_LIMIT_MAX_WAIT_S = 10     # never wait longer than this for one retry
DEFAULT_TIP_WEI = 1_000_000_000  # priority fee used if the RPC has no eth_maxPriorityFeePerGas
CONNECT_TIMEOUT_S = 3.0        # per address when opening a connection; the next address is tried after this
CONNECT_RETRY_WAITS_S = (0.5, 1.0)  # connection never opened (request not sent): wait, then retry; one entry per retry
WALLET_HEADER = "X-Iceberg-Wallet"  # names the active wallet to a local RPC Handler, which gives it its own Tor circuit
SOURCE_HEADER = "X-Iceberg-Source"  # a local RPC Handler's reply: where each answer came from, in request order
SOURCE_LABELS = ("verified", "provisional", "provider")   # light-client verified / provider-chosen block / provider's own
RECORD_MAX_ITEMS = 200         # requests kept by one record_requests() (a payment makes ~10-30)

import collections
import contextlib
import contextvars
import io
import ipaddress
import itertools
import http.client
import json
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from . import abi
from .config import RECEIPT_TIMEOUT_S, RPC_TIMEOUT_S, active_profile


_listener = threading.local()   # per thread: one engine request must not see another's retries


@contextlib.contextmanager
def rate_limit_listener(fn):
    """While active, `fn(host, wait_s, attempt)` is called on this thread before each rate-limit wait, so a caller
    can tell the user why it is slow. Errors in `fn` are ignored: it never changes what the RPC call does."""
    previous = getattr(_listener, "fn", None)
    _listener.fn = fn
    try:
        yield
    finally:
        _listener.fn = previous


# One payment's requests, not another op's. A context variable rather than a thread-local: LangGraph runs graph nodes
# in worker threads with a copy of the caller's context, so the list (shared, appended to) follows them there.
_recorder: contextvars.ContextVar[list | None] = contextvars.ContextVar("iceberg_rpc_recorder", default=None)


@contextlib.contextmanager
def record_requests(sink: list):
    """While active, every JSON-RPC request this thread sends (each item of a batch) is appended to `sink` as
    {"method", "about", "source"}: `about` names the addresses, contract function or hash it carries (never signed
    bytes or call data), `source` is where the answer came from as a local RPC Handler reports it (SOURCE_LABELS),
    "remote" for any other RPC (that host got the request), or None if the handler did not say. Requests whose
    connection never opened are not listed: nothing of them left."""
    token = _recorder.set(sink)
    try:
        yield sink
    finally:
        _recorder.reset(token)


def _function(method: str, params) -> str | None:
    """The PolicyWallet function a call or estimate runs, from its selector; None for anything else."""
    first = params[0] if isinstance(params, list) and params else None
    if method in ("eth_call", "eth_estimateGas", "eth_createAccessList") and isinstance(first, dict):
        return abi.function_name(first.get("data") or first.get("input") or "")
    return None


def _about(method: str, params) -> str:
    """What one request tells whoever answers it, in a few words."""
    p = params if isinstance(params, list) else []
    first = p[0] if p else None
    if method in ("eth_call", "eth_estimateGas", "eth_createAccessList") and isinstance(first, dict):
        fn = _function(method, params)
        what = f"{fn}() on {first.get('to')}" if fn else f"call to {first.get('to') or 'a new contract'}"
        return f"{what} from {first['from']}" if first.get("from") else what
    if method == "eth_sendRawTransaction":
        return "the signed transaction"
    if method == "eth_getLogs" and isinstance(first, dict):
        return f"event logs of {first.get('address')}"
    if method in ("eth_getBlockByNumber", "eth_getBlockByHash", "eth_getBlockReceipts", "eth_feeHistory"):
        return f"block {first}" if isinstance(first, str) else ""
    if isinstance(first, str):   # an address (balance, nonce, code, proof) or a transaction hash (receipt)
        return first
    return ""


def _record(message, labels: list[str] | None, remote: bool) -> None:
    sink = _recorder.get()
    if sink is None:
        return
    items = message if isinstance(message, list) else [message]
    for i, item in enumerate(items):
        if len(sink) >= RECORD_MAX_ITEMS:
            return
        method = str(item.get("method", "?"))
        if method.startswith("crawler_"):   # the local handler's own status calls: answered by it, sent nowhere
            continue
        source = "remote" if remote else (labels[i] if labels is not None and i < len(labels) else None)
        sink.append({"method": method, "about": _about(method, item.get("params")), "source": source,
                     "fn": _function(method, item.get("params"))})


def _notify(host: str, wait: float, attempt: int) -> None:
    fn = getattr(_listener, "fn", None)
    if fn is None:
        return
    try:
        fn(host, wait, attempt)
    except Exception:   # noqa: BLE001 - a display hook must not break signing or reads
        pass


class RpcError(Exception):
    def __init__(self, message: str, data: str | None = None, transport: bool = False, unreached: bool = False):
        super().__init__(message)
        self.data = data
        # True: the request may have reached the node but no usable answer came back (HTTP error, timeout,
        # connection drop, malformed reply). For eth_sendRawTransaction that means "maybe broadcast".
        self.transport = transport
        # True: the connection (DNS, TCP, TLS) never opened after every retry, so the request was NOT sent.
        # For eth_sendRawTransaction that means "certainly not broadcast". Never set together with transport.
        self.unreached = unreached

    @property
    def revert(self) -> str | None:
        return abi.revert_name(self.data)


class Unreached(OSError):
    """Opening the connection failed (DNS, TCP or TLS): nothing of the request left this computer."""


_GOOD_ADDRESS: dict[tuple[str, int], str] = {}   # (host, port) -> the IP that last accepted a connection


def _connect(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None, *args, **kwargs):
    """socket.create_connection, but each resolved address gets CONNECT_TIMEOUT_S, and the address that last
    worked is tried first. Stdlib tries the addresses in DNS order with the full timeout each, so one
    unreachable address (e.g. a provider IP the local network blocks) costs ~21 s on every call."""
    host, port = address
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    good = _GOOD_ADDRESS.get((host, port))
    infos.sort(key=lambda info: info[4][0] != good)
    io_timeout = timeout if isinstance(timeout, (int, float)) else None
    error: OSError | None = None
    for family, kind, proto, _, sockaddr in infos:
        sock = socket.socket(family, kind, proto)
        try:
            sock.settimeout(CONNECT_TIMEOUT_S if io_timeout is None else min(CONNECT_TIMEOUT_S, io_timeout))
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            sock.settimeout(io_timeout)
            _GOOD_ADDRESS[(host, port)] = sockaddr[0]
            return sock
        except OSError as e:
            error = e
            sock.close()
    raise error or OSError(f"{host} did not resolve")


def _opening(connect):
    """Run `connect` (TCP, plus the TLS handshake for https); any failure there becomes Unreached. The request
    is written only after connect() returns, so a failure here means the node received nothing."""
    try:
        connect()
    except Unreached:
        raise
    except OSError as e:
        raise Unreached(str(e) or type(e).__name__) from e


class _HTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _connect

    def connect(self):
        _opening(super().connect)


class _HTTPSConnection(http.client.HTTPSConnection):   # TLS and SNI still use the host name
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _connect

    def connect(self):
        _opening(super().connect)


class _HTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_HTTPConnection, req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_HTTPSConnection, req, context=self._context)


# The empty ProxyHandler stops urllib from using proxies named in the environment or the Windows registry.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _HTTPHandler, _HTTPSHandler)


def is_loopback(host: str | None) -> bool:
    """True for a numeric loopback address or `localhost` (names that resolve to this computer only)."""
    try:
        return host == "localhost" or ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


class Rpc:
    def __init__(self, url: str, *, timeout: float = RPC_TIMEOUT_S, retry: bool = True, wallet: str | None = None):
        """`wallet` is the profile id whose data these requests are about, when it may not be the active one: a local
        RPC Handler gives each wallet its own Tor circuit, so reading one wallet as another would link the two."""
        if not url.startswith(("http://", "https://")):
            raise ValueError("RPC URL must be http(s)")
        self.url, self.wallet = url, wallet
        self.timeout, self.retry = timeout, retry
        self._ids = itertools.count(1)
        # One kept-alive connection: a new TCP + TLS handshake per request costs 1-20 s on some networks, a reused
        # connection ~0.2 s. One request at a time (the lock); a closed or stale connection is replaced.
        self._conn: http.client.HTTPConnection | None = None
        self._conn_lock = threading.Lock()
        # Answers of a local RPC Handler by source (SOURCE_LABELS), from its SOURCE_HEADER; other RPCs send none.
        # "provider": its provider's answer, not checked here. "provisional": checked against a block the provider
        # named, before the light client confirmed it.
        self.sources: collections.Counter = collections.Counter()

    def close(self) -> None:
        with self._conn_lock:
            self._drop()

    def _drop(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            with contextlib.suppress(Exception):
                conn.close()

    def _keepalive(self) -> bool:
        """Reuse a connection unless the system routes this URL through a proxy (urllib handles that on its own).
        A loopback URL (the local RPC Handler) is never sent through a proxy: that would hand every wallet request
        to the proxy, so it always takes this direct path."""
        parts = urllib.parse.urlsplit(self.url)
        return is_loopback(parts.hostname) or parts.scheme not in urllib.request.getproxies()

    def _headers(self) -> dict:
        """Request headers for both send paths. Some hosted RPCs refuse urllib's default User-Agent; send a generic one
        (no user or machine details). The wallet header goes to a local RPC Handler only: to a remote RPC it would be
        one more identifier for the provider to link requests by."""
        headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
        if is_loopback(self._host()) and (wallet := self.wallet or active_profile()):
            headers[WALLET_HEADER] = wallet
        return headers

    def _exchange(self, body: bytes, labels: list | None = None) -> bytes:
        """POST `body` on the kept-alive connection; the reply body. Raises what urllib would (HTTPError for a status
        of 400+, URLError for a socket failure), so _post treats both paths alike. A reused connection the server
        had already closed (nothing of this request was handled) is replaced once and the request sent again: safe
        for every call, eth_sendRawTransaction included (same signed bytes, same nonce)."""
        parts = urllib.parse.urlsplit(self.url)
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        headers = self._headers()
        with self._conn_lock:
            for attempt in (0, 1):
                reused = self._conn is not None
                if self._conn is None:
                    if parts.scheme == "https":
                        self._conn = _HTTPSConnection(parts.hostname, parts.port, timeout=self.timeout,
                                                      context=ssl.create_default_context())
                    else:
                        self._conn = _HTTPConnection(parts.hostname, parts.port, timeout=self.timeout)
                try:
                    self._conn.request("POST", target, body, headers)
                    resp = self._conn.getresponse()
                    data = resp.read()
                except (http.client.RemoteDisconnected, ConnectionResetError, ConnectionAbortedError,
                        BrokenPipeError) as e:
                    self._drop()
                    if reused and attempt == 0:
                        continue
                    raise urllib.error.URLError(e) from None
                except OSError as e:     # includes Unreached and timeouts, as urllib reports them
                    self._drop()
                    raise urllib.error.URLError(e) from None
                except Exception:
                    self._drop()
                    raise
                if resp.will_close:
                    self._drop()
                if is_loopback(parts.hostname):
                    for label in (resp.getheader(SOURCE_HEADER) or "").split(","):
                        if label.strip() in SOURCE_LABELS:
                            self.sources[label.strip()] += 1
                        if labels is not None:   # in request order; an unknown entry keeps its place
                            labels.append(label.strip() if label.strip() in SOURCE_LABELS else None)
                if resp.status >= 400:
                    raise urllib.error.HTTPError(self.url, resp.status, resp.reason, resp.headers, io.BytesIO(data))
                return data
        raise AssertionError("unreachable")

    def _host(self) -> str:
        """Host and port only: RPC URLs often carry an API key in the path or query."""
        return urllib.parse.urlsplit(self.url).hostname or "?"

    def call(self, method: str, params: list):
        return self._unwrap(self._post({"jsonrpc": "2.0", "id": next(self._ids), "method": method,
                                        "params": params}))

    def batch(self, calls: list[tuple[str, list]]) -> list:
        """Several calls in ONE HTTP request (JSON-RPC batch). Returns, in order, each result or the RpcError
        for that item (returned, not raised, so the caller decides which failures matter). Falls back to one
        request per call if the provider refuses batches."""
        if len(calls) == 1:
            try:
                return [self.call(*calls[0])]
            except RpcError as e:
                return [e]
        ids = [next(self._ids) for _ in calls]
        reply = self._post([{"jsonrpc": "2.0", "id": i, "method": m, "params": p} for i, (m, p) in zip(ids, calls)])
        if not isinstance(reply, list):          # batch refused as a whole: do them one by one
            out = []
            for m, p in calls:
                try:
                    out.append(self.call(m, p))
                except RpcError as e:
                    out.append(e)
            return out
        by_id = {item.get("id"): item for item in reply if isinstance(item, dict)}
        out = []
        for i in ids:
            if i not in by_id:
                out.append(RpcError(f"RPC {self._host()} dropped an item of a batch request"))
                continue
            try:
                out.append(self._unwrap(by_id[i]))
            except RpcError as e:
                out.append(e)
        return out

    @staticmethod
    def _unwrap(payload):
        if not isinstance(payload, dict):
            raise RpcError("RPC sent a malformed reply", transport=True)
        if "error" in payload:
            err = payload["error"] or {}
            if not isinstance(err, dict):   # some public RPCs send a plain string here
                raise RpcError(str(err))
            data = err.get("data")
            if isinstance(data, dict):
                data = data.get("data")
            raise RpcError(str(err.get("message", "RPC error")), data if isinstance(data, str) else None)
        return payload.get("result")

    def _post(self, message):
        body = json.dumps(message).encode()
        req = urllib.request.Request(self.url, data=body, headers=self._headers())
        # A 429 means the provider refused the request before handling it, and a connection that never opened
        # carried nothing, so resending the same body is safe in both cases, including eth_sendRawTransaction
        # (same signed bytes, same nonce). A timeout AFTER the connection opened is never retried here.
        limited = unopened = 0
        local = is_loopback(self._host())
        while True:
            labels: list = []
            try:
                if self._keepalive():
                    payload = json.loads(self._exchange(body, labels))
                else:
                    with _OPENER.open(req, timeout=self.timeout) as resp:
                        payload = json.loads(resp.read())
                _record(message, labels if local else None, remote=not local)
                break
            except urllib.error.HTTPError as e:
                if not self.retry or e.code != 429 or limited == RATE_LIMIT_RETRIES:
                    _record(message, labels if local else None, remote=not local)   # it reached the host all the same
                    hint = " (rate limited: use a less busy RPC, e.g. a free Alchemy/Infura key)" if e.code == 429 else ""
                    raise RpcError(f"RPC {self._host()} answered HTTP {e.code}{hint}", transport=True) from None
                wait = self._retry_wait(e, limited)
                limited += 1
                _notify(self._host(), wait, limited)
                time.sleep(wait)
            except urllib.error.URLError as e:
                never = isinstance(e.reason, Unreached)
                if self.retry and never and unopened < len(CONNECT_RETRY_WAITS_S):
                    time.sleep(CONNECT_RETRY_WAITS_S[unopened])
                    unopened += 1
                    continue
                if not never:   # the connection opened, so the request went out before the failure
                    _record(message, None, remote=not local)
                raise RpcError(f"RPC {self._host()} unreachable: {e.reason}"
                               + (f" ({unopened + 1} tries)" if never else "")
                               + " (set POLICY_WALLET_RPC_URL to a Sepolia RPC)",
                               transport=not never, unreached=never) from None
            except (OSError, ValueError) as e:
                raise RpcError(f"RPC {self._host()} unreachable: {type(e).__name__}", transport=True) from None
        return payload

    # ---- helpers ----
    @staticmethod
    def _retry_wait(e: urllib.error.HTTPError, attempt: int) -> float:
        wait = RATE_LIMIT_BACKOFF_S * (2 ** attempt)
        try:
            wait = float(e.headers.get("Retry-After", wait))
        except (TypeError, ValueError):
            pass
        return max(0.0, min(wait, RATE_LIMIT_MAX_WAIT_S))

    def chain_id(self) -> int:
        return int(self.call("eth_chainId", []), 16)

    def balance(self, address: str) -> int:
        return int(self.call("eth_getBalance", [address, "latest"]), 16)

    def nonce(self, address: str) -> int:
        return int(self.call("eth_getTransactionCount", [address, "pending"]), 16)

    @staticmethod
    def read_req(to: str, name: str, *args) -> tuple[str, list]:
        return "eth_call", [{"to": to, "data": abi.encode_call(name, *args)}, "latest"]

    @staticmethod
    def decode_read(to: str, name: str, out) -> tuple:
        if isinstance(out, RpcError):
            raise out
        if out in (None, "0x", ""):
            # A call to an address with no code returns nothing: wrong address, or deployed on another chain.
            raise RpcError(f"no PolicyWallet contract at {to} on this chain (empty reply to {name}())")
        return abi.decode_return(name, out)

    def read(self, to: str, name: str, *args) -> tuple:
        return self.decode_read(to, name, self.call(*self.read_req(to, name, *args)))

    def read_many(self, to: str, *reads: tuple) -> list[tuple]:
        """Several view calls on one contract in one HTTP request. reads: (name, *args) tuples."""
        outs = self.batch([self.read_req(to, name, *args) for name, *args in reads])
        return [self.decode_read(to, name, out) for (name, *_), out in zip(reads, outs)]

    def estimate_gas(self, sender: str, to: str, data: str) -> int:
        return int(self.call("eth_estimateGas", [{"from": sender, "to": to, "data": data, "value": "0x0"}]), 16)

    def fees(self) -> tuple[int, int]:
        """(maxFeePerGas, maxPriorityFeePerGas): 2 x base fee + tip, like viem's default."""
        block, tip = self.batch([("eth_getBlockByNumber", ["latest", False]), ("eth_maxPriorityFeePerGas", [])])
        return self._fees(block, tip)

    @staticmethod
    def _fees(block, tip) -> tuple[int, int]:
        if isinstance(block, RpcError):
            raise block
        base = int((block or {}).get("baseFeePerGas", "0x0"), 16)
        tip = DEFAULT_TIP_WEI if isinstance(tip, RpcError) else int(tip, 16)
        return Rpc._maximum_fee(base, tip), tip

    @staticmethod
    def _maximum_fee(base: int, tip: int) -> int:
        return 2 * base + tip

    def estimate_transfer_fee_inputs(self, sender: str, to: str, data: str) -> tuple[int, int]:
        """Gas units and maximum wei per gas from one read-only RPC batch."""
        gas, block, tip = self.batch([
            ("eth_estimateGas", [{"from": sender, "to": to, "data": data, "value": "0x0"}]),
            ("eth_getBlockByNumber", ["latest", False]),
            ("eth_maxPriorityFeePerGas", []),
        ])
        gas_units, max_fee, _ = self._strict_fee_inputs(gas, block, tip)
        return gas_units, max_fee

    @staticmethod
    def _strict_fee_inputs(gas, block, tip) -> tuple[int, int, int]:
        for reply in (gas, block, tip):
            if isinstance(reply, RpcError):
                raise reply
        if not isinstance(block, dict) or not isinstance(block.get("baseFeePerGas"), str):
            raise RpcError("the network did not return a current base fee")
        try:
            gas_units = int(gas, 16)
            base_fee = int(block["baseFeePerGas"], 16)
            priority_fee = int(tip, 16)
        except (TypeError, ValueError):
            raise RpcError("the network returned malformed fee inputs") from None
        if gas_units <= 0 or base_fee < 0 or priority_fee < 0:
            raise RpcError("the network returned invalid fee inputs")
        max_fee = Rpc._maximum_fee(base_fee, priority_fee)
        if max_fee <= 0:
            raise RpcError("the network returned a zero maximum fee")
        return gas_units, max_fee, priority_fee

    def tx_inputs(self, sender: str, to: str, data: str, *, strict_fees: bool = False) -> tuple:
        """(gas estimate or its RpcError, maxFeePerGas, tip, pending nonce) in ONE HTTP request."""
        gas, block, tip, nonce = self.batch([
            ("eth_estimateGas", [{"from": sender, "to": to, "data": data, "value": "0x0"}]),
            ("eth_getBlockByNumber", ["latest", False]),
            ("eth_maxPriorityFeePerGas", []),
            ("eth_getTransactionCount", [sender, "pending"]),
        ])
        if isinstance(nonce, RpcError):
            raise nonce
        if strict_fees:
            gas_units, max_fee, priority_fee = self._strict_fee_inputs(gas, block, tip)
            return gas_units, max_fee, priority_fee, int(nonce, 16)
        max_fee, tip = self._fees(block, tip)
        return (gas if isinstance(gas, RpcError) else int(gas, 16)), max_fee, tip, int(nonce, 16)

    def send_raw(self, raw_hex: str) -> str:
        return self.call("eth_sendRawTransaction", [raw_hex])

    def receipts(self, tx_hashes: list[str]) -> list:
        """The receipt of each transaction, in ONE HTTP request: a dict, None (not mined, or not known to this
        node) or the RpcError of that item."""
        res = self.batch([("eth_getTransactionReceipt", [h]) for h in tx_hashes])
        return [v if isinstance(v, (dict, RpcError)) else None for v in res]

    def tx_states(self, sender: str, tx_hashes: list[str]) -> tuple:
        """What the node knows about transactions `sender` broadcast, in ONE HTTP request:
        (latest nonce, pending nonce, [receipt per hash], [transaction per hash]). A receipt or transaction is a
        dict, None (not mined / not known to this node) or the RpcError of that item; a nonce is an int or its
        RpcError."""
        res = self.batch([("eth_getTransactionCount", [sender, "latest"]),
                          ("eth_getTransactionCount", [sender, "pending"]),
                          *(("eth_getTransactionReceipt", [h]) for h in tx_hashes),
                          *(("eth_getTransactionByHash", [h]) for h in tx_hashes)])

        def count(v):
            try:
                return v if isinstance(v, RpcError) else int(v, 16)
            except (TypeError, ValueError):
                return RpcError("the network returned a malformed nonce")

        def item(v):
            return v if isinstance(v, (dict, RpcError)) else None
        n = len(tx_hashes)
        return count(res[0]), count(res[1]), [item(v) for v in res[2:2 + n]], [item(v) for v in res[2 + n:]]

    def revert_reason(self, sender: str, to: str, data: str, block: str) -> str | None:
        """Why a mined transaction failed: the same call replayed at its block. The contract's error name, or
        None when the node gives none (the replay passes on the block's end state, or the node cannot run it)."""
        try:
            self.call("eth_call", [{"from": sender, "to": to, "data": data}, block])
        except RpcError as e:
            return e.revert
        return None

    def wait_receipt(self, tx_hash: str) -> dict:
        deadline = time.monotonic() + RECEIPT_TIMEOUT_S
        while time.monotonic() < deadline:
            r = self.call("eth_getTransactionReceipt", [tx_hash])
            if r:
                return r
            time.sleep(RECEIPT_POLL_S)
        raise RpcError("timed out waiting for the transaction to be mined")
