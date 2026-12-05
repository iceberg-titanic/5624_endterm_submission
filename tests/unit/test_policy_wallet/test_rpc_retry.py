"""A connection that never opens carried nothing, so the RPC client retries it; a timeout after the request went
out is never retried (for eth_sendRawTransaction it may have been broadcast)."""

# TUNABLE PARAMETERS
READ_TIMEOUT_S = 0.5          # how long the silent test server keeps the client waiting

import socket
import threading

import pytest

from policy_wallet import rpc as rpc_mod
from policy_wallet.rpc import Rpc, RpcError


def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def no_wait(monkeypatch):
    monkeypatch.setattr(rpc_mod, "CONNECT_RETRY_WAITS_S", (0, 0))
    opened = []
    real = rpc_mod._connect
    monkeypatch.setattr(rpc_mod, "_connect", lambda *a, **k: opened.append(1) or real(*a, **k))
    return opened


def test_unopened_connection_is_retried_then_reported_as_not_sent(no_wait):
    with pytest.raises(RpcError) as e:
        Rpc(f"http://127.0.0.1:{_closed_port()}").call("eth_blockNumber", [])
    assert len(no_wait) == 3                                   # first try + 2 retries
    assert e.value.unreached and not e.value.transport and "3 tries" in str(e.value)


def test_retry_succeeds_after_a_failed_connection(monkeypatch, no_wait):
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Ok(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            body = b'{"jsonrpc":"2.0","id":1,"result":"0x7"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Ok)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    real = rpc_mod._connect
    fails = [OSError("blip")]

    def flaky(*a, **k):
        if fails:
            raise fails.pop()
        return real(*a, **k)

    monkeypatch.setattr(rpc_mod, "_connect", flaky)
    try:
        assert Rpc(f"http://127.0.0.1:{server.server_port}").call("eth_blockNumber", []) == "0x7"
    finally:
        server.shutdown()


def test_timeout_after_the_request_went_out_is_not_retried(monkeypatch, no_wait):
    monkeypatch.setattr(rpc_mod, "RPC_TIMEOUT_S", READ_TIMEOUT_S)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    held = []
    threading.Thread(target=lambda: held.append(listener.accept()), daemon=True).start()   # accept, never answer
    try:
        with pytest.raises(RpcError) as e:
            Rpc(f"http://127.0.0.1:{listener.getsockname()[1]}").call("eth_sendRawTransaction", ["0x00"])
    finally:
        listener.close()
    assert len(no_wait) == 1
    assert e.value.transport and not e.value.unreached          # maybe broadcast: the signer reports "unknown"


# ---------------------------------------------------------------- kept-alive connection

def _server(close_after_reply: bool):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Ok(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            body = b'{"jsonrpc":"2.0","id":1,"result":"0x7"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            if close_after_reply:     # closes without saying so: the client believes the connection is still good
                self.close_connection = True

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Ok)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_one_connection_serves_every_call(no_wait):
    server = _server(close_after_reply=False)
    try:
        rpc = Rpc(f"http://127.0.0.1:{server.server_port}")
        assert [rpc.call("eth_blockNumber", []) for _ in range(4)] == ["0x7"] * 4
        assert len(no_wait) == 1
        rpc.close()
    finally:
        server.shutdown()


def test_a_connection_the_server_closed_is_replaced_once_and_the_call_still_succeeds(no_wait):
    server = _server(close_after_reply=True)
    try:
        rpc = Rpc(f"http://127.0.0.1:{server.server_port}")
        assert [rpc.call("eth_blockNumber", []) for _ in range(3)] == ["0x7"] * 3
        assert len(no_wait) == 3                                # a new connection each time; no call failed
        rpc.close()
    finally:
        server.shutdown()


def test_loopback_rpc_never_goes_through_a_system_proxy(monkeypatch):
    """The local RPC Handler is on this computer: a proxy would be handed every wallet request."""
    import urllib.request
    from policy_wallet import rpc

    monkeypatch.setattr(urllib.request, "getproxies", lambda: {"http": "http://proxy.example:3128", "https": "http://proxy.example:3128"})
    assert rpc.Rpc("http://127.0.0.1:8000/rpc")._keepalive() is True
    assert rpc.Rpc("http://localhost:8000/rpc")._keepalive() is True
    assert rpc.Rpc("http://[::1]:8000/rpc")._keepalive() is True
    assert rpc.Rpc("http://provider.example/rpc")._keepalive() is False      # a remote host still follows the proxy
    assert rpc.is_loopback("127.0.0.1") and not rpc.is_loopback("192.168.1.5") and not rpc.is_loopback(None)
