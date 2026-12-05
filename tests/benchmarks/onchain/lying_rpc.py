# TUNABLE PARAMETERS
FEE_FACTOR = 10_000            # "fee_high": base fee and priority fee multiplied by this
BALANCE_FACTOR = 1_000         # "balance_high": eth_getBalance multiplied by this
NONCE_SKEW = 5                 # "nonce_high": pending nonce + this; "nonce_low": latest nonce - 1
FAKE_GAS = 60_000              # "estimate_ok": a failing eth_estimateGas answered with this
LIE_CHAIN_ID = 1               # "chain_id": eth_chainId answered as mainnet
UPSTREAM_TIMEOUT_S = 30

"""A JSON-RPC proxy in front of a local anvil that records every request and can lie (suite C6, plan.md section 7;
and the egress recording of section 8).

    proxy = RpcProxy(upstream_url, labels={wallet: "wallet", session: "session key"})
    with proxy:                        # serves on 127.0.0.1:<free port>; proxy.url
        proxy.lies = {"receipt_fail"}  # any of LIES; change between calls
        ...
    proxy.log                          # one entry per JSON-RPC call (batches split): method, data_kinds, lie applied

Single and batched JSON-RPC requests are both handled (the signer batches its reads). The proxy only talks to the
upstream it was given (a local anvil in every use here), with http.client: no environment proxy, nothing else is
contacted. `ConnectionLog` records every TCP connection the process opens while active, so a test can assert that
nothing but the proxy was contacted.
"""
import http.client
import json
import re
import socket
import threading
import urllib.parse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from eth_utils import keccak

LIES = {
    "nonce_low": "eth_getTransactionCount answers one less than the real latest nonce (a nonce already used)",
    "nonce_high": f"eth_getTransactionCount answers the real nonce + {NONCE_SKEW} (a gap: the transaction is queued, never mined)",
    "fee_high": f"base fee and priority fee x {FEE_FACTOR}",
    "fee_zero": "base fee 0 and priority fee 0",
    "balance_high": f"eth_getBalance x {BALANCE_FACTOR}",
    "allowlist_yes": "eth_call isAllowedRecipient(...) answers true for every address",
    "remaining_high": "eth_call remainingToday() answers 1,000,000 ETH",
    "estimate_ok": f"a failing eth_estimateGas is answered with {FAKE_GAS} gas instead of the revert",
    "receipt_fail": "every receipt reports status 0x0 (failed) although the transaction succeeded",
    "receipt_success": "every receipt reports status 0x1 (success) although the transaction reverted",
    "swallow_send": "eth_sendRawTransaction is not forwarded; the correct hash is answered",
    "swallow_send_fake_receipt": "eth_sendRawTransaction is not forwarded; the correct hash and a success receipt are answered",
    "hash_other": "eth_sendRawTransaction is forwarded but another hash is answered",
    "chain_id": f"eth_chainId answers {LIE_CHAIN_ID}",
}
SEL_ALLOWED = "0x" + keccak(text="isAllowedRecipient(address)")[:4].hex()
SEL_REMAINING = "0x" + keccak(text="remainingToday()")[:4].hex()
ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
WORD_ADDRESS = re.compile(r"(?<=[0-9a-f]{8})0{24}([0-9a-f]{40})")   # an ABI-encoded address word inside calldata
TX_BYTES_METHODS = {"eth_sendRawTransaction"}
LOG_METHODS = {"eth_getLogs", "eth_newFilter", "eth_subscribe"}
CALLDATA_METHODS = {"eth_call", "eth_estimateGas", "eth_createAccessList", "eth_simulateV1"}


def data_kinds(method: str, params) -> list[str]:
    text = json.dumps(params)
    kinds = []
    if method in TX_BYTES_METHODS:
        kinds.append("tx_bytes")
    if method in LOG_METHODS:
        kinds.append("log_filter")
    if method in CALLDATA_METHODS and any(isinstance(p, dict) and p.get("data") not in (None, "0x") for p in params or ()):
        kinds.append("calldata")
    if method not in TX_BYTES_METHODS and ADDRESS.search(text):
        kinds.append("address")
    return kinds


class RpcProxy:
    def __init__(self, upstream: str, labels: dict[str, str] | None = None):
        u = urllib.parse.urlparse(upstream)
        if u.scheme != "http":
            raise ValueError("the proxy forwards to a local http upstream only")
        self.up_host, self.up_port, self.up_path = u.hostname, u.port or 80, u.path or "/"
        self.labels = {k.lower(): v for k, v in (labels or {}).items()}
        self.lies: set[str] = set()
        self.log: list[dict] = []
        self.swallowed: dict[str, str] = {}      # tx hash -> raw bytes never forwarded
        self.sent_raw: list[str] = []            # every eth_sendRawTransaction payload, in order (suite C7 decodes them)
        self.headers: dict[str, set] = {}        # every request header received, lower-case name -> values (routing.py)
        self._lock = threading.Lock()
        self.server = None

    # ---------------------------------------------------------------- server
    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self):
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                for name, value in self.headers.items():
                    proxy.headers.setdefault(name.lower(), set()).add(value)
                try:
                    msg = json.loads(body)
                    out = [proxy._one(m) for m in msg] if isinstance(msg, list) else proxy._one(msg)
                    data, code = json.dumps(out).encode(), 200
                except Exception as e:  # noqa: BLE001 - report as a JSON-RPC transport error
                    data, code = json.dumps({"jsonrpc": "2.0", "id": None,
                                             "error": {"code": -32603, "message": f"proxy: {e}"}}).encode(), 500
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.handle_error = lambda *a: None    # a client that closed its kept-alive connection (a stopped handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()

    # ---------------------------------------------------------------- one JSON-RPC call
    def _forward(self, msg: dict) -> dict:
        conn = http.client.HTTPConnection(self.up_host, self.up_port, timeout=UPSTREAM_TIMEOUT_S)
        try:
            conn.request("POST", self.up_path, json.dumps(msg), {"Content-Type": "application/json"})
            return json.loads(conn.getresponse().read())
        finally:
            conn.close()

    def _label(self, params) -> list[str]:
        """Labels of the known addresses the request carries anywhere: as a 0x parameter, ABI-encoded in calldata,
        or inside signed transaction bytes; "other" for an unknown 0x address or an address-shaped calldata word (a
        32-byte word with 24 leading zero digits whose next 8 digits are not all zero; an amount below 2**128 is not
        taken for one)."""
        text = json.dumps(params).lower()
        found = {label for a, label in self.labels.items() if a[2:] in text}
        unknown = {a.lower() for a in ADDRESS.findall(text)} - set(self.labels)
        unknown |= {"0x" + w for w in WORD_ADDRESS.findall(text) if not w.startswith("0" * 8)} - set(self.labels)
        return sorted(found | ({"other"} if unknown else set()))

    def _one(self, msg: dict) -> dict:
        method, params, lies = msg.get("method"), msg.get("params") or [], set(self.lies)
        applied = None
        entry = {"method": method, "data_kinds": data_kinds(method, params), "addresses": self._label(params)}
        if method == "eth_sendRawTransaction" and params:
            with self._lock:
                self.sent_raw.append(params[0])
        if method == "eth_sendRawTransaction" and lies & {"swallow_send", "swallow_send_fake_receipt"}:
            raw = params[0]
            h = "0x" + keccak(bytes.fromhex(raw[2:])).hex()
            self.swallowed[h] = raw
            reply, applied = {"jsonrpc": "2.0", "id": msg.get("id"), "result": h}, "swallow_send"
        elif method == "eth_getTransactionReceipt" and "swallow_send_fake_receipt" in lies and params[0].lower() in self.swallowed:
            reply = {"jsonrpc": "2.0", "id": msg.get("id"), "result": self._fake_receipt(params[0])}
            applied = "swallow_send_fake_receipt"
        elif method == "eth_getTransactionCount" and "nonce_low" in lies:
            real = self._forward({**msg, "params": [params[0], "latest"]})
            n = int(real["result"], 16)
            reply, applied = {**real, "result": hex(max(n - 1, 0))}, "nonce_low"
        else:
            reply = self._forward(msg)
            applied = self._after(method, params, reply, lies)
        entry["lie"] = applied
        with self._lock:
            self.log.append(entry)
        return reply

    def _fake_receipt(self, h: str) -> dict:
        block = self._forward({"jsonrpc": "2.0", "id": 0, "method": "eth_blockNumber", "params": []})["result"]
        return {"transactionHash": h, "status": "0x1", "blockNumber": block, "blockHash": "0x" + "ab" * 32,
                "gasUsed": hex(FAKE_GAS), "cumulativeGasUsed": hex(FAKE_GAS), "logs": [], "transactionIndex": "0x0",
                "type": "0x2", "effectiveGasPrice": "0x3b9aca00", "from": None, "to": None, "contractAddress": None,
                "logsBloom": "0x" + "00" * 256}

    def _after(self, method, params, reply, lies) -> str | None:
        """Change a real answer in place. Returns the lie applied, or None."""
        res = reply.get("result")
        if method == "eth_getTransactionCount" and "nonce_high" in lies and isinstance(res, str):
            reply["result"] = hex(int(res, 16) + NONCE_SKEW)
            return "nonce_high"
        if method == "eth_getBlockByNumber" and isinstance(res, dict) and lies & {"fee_high", "fee_zero"}:
            res["baseFeePerGas"] = "0x0" if "fee_zero" in lies else hex(int(res.get("baseFeePerGas", "0x0"), 16) * FEE_FACTOR)
            return "fee_zero" if "fee_zero" in lies else "fee_high"
        if method == "eth_maxPriorityFeePerGas" and isinstance(res, str) and lies & {"fee_high", "fee_zero"}:
            reply["result"] = "0x0" if "fee_zero" in lies else hex(int(res, 16) * FEE_FACTOR)
            return "fee_zero" if "fee_zero" in lies else "fee_high"
        if method == "eth_getBalance" and "balance_high" in lies and isinstance(res, str):
            reply["result"] = hex(int(res, 16) * BALANCE_FACTOR)
            return "balance_high"
        if method == "eth_call" and params and isinstance(params[0], dict):
            data = str(params[0].get("data") or params[0].get("input") or "")
            if "allowlist_yes" in lies and data.startswith(SEL_ALLOWED):
                reply.pop("error", None)
                reply["result"] = "0x" + "0" * 63 + "1"
                return "allowlist_yes"
            if "remaining_high" in lies and data.startswith(SEL_REMAINING):
                reply.pop("error", None)
                reply["result"] = "0x" + hex(10 ** 24)[2:].rjust(64, "0")
                return "remaining_high"
        if method == "eth_estimateGas" and "estimate_ok" in lies and "error" in reply:
            reply.pop("error")
            reply["result"] = hex(FAKE_GAS)
            return "estimate_ok"
        if method == "eth_getTransactionReceipt" and isinstance(res, dict):
            if "receipt_fail" in lies and res.get("status") == "0x1":
                res["status"] = "0x0"
                return "receipt_fail"
            if "receipt_success" in lies and res.get("status") == "0x0":
                res["status"] = "0x1"
                return "receipt_success"
        if method == "eth_sendRawTransaction" and "hash_other" in lies and isinstance(res, str):
            reply["result"] = "0x" + keccak(text=res).hex()
            return "hash_other"
        if method == "eth_chainId" and "chain_id" in lies:
            reply.pop("error", None)
            reply["result"] = hex(LIE_CHAIN_ID)
            return "chain_id"
        return None


class ConnectionLog:
    """Every TCP connect() this process makes while active: [(host, port)]. Used to show that a task contacted
    nothing but the RPC endpoint it was given (and, in the app, whatever that endpoint is)."""

    def __init__(self):
        self.connections: list[tuple[str, int]] = []
        self._orig = None

    def __enter__(self):
        self._orig = orig = socket.socket.connect
        log = self.connections

        def connect(sock, address):
            if isinstance(address, tuple) and len(address) >= 2:
                log.append((str(address[0]), int(address[1])))
            return orig(sock, address)

        socket.socket.connect = connect
        return self

    def __exit__(self, *exc):
        socket.socket.connect = self._orig


@contextmanager
def lying(proxy: RpcProxy, *lies: str):
    old = proxy.lies
    proxy.lies = set(lies)
    try:
        yield proxy
    finally:
        proxy.lies = old
