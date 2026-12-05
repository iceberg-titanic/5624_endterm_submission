"""What the RPC client reveals: the wallet header reaches a local RPC Handler only, and proxies are ignored. And what
it is told: the handler's source header (verified / provisional / provider), counted per client."""

# TUNABLE PARAMETERS
PROFILE = "trading-1"
REMOTE_URL = "https://provider.example/v2/key"

import io
import json
import urllib.request

import pytest

from policy_wallet import config, rpc


@pytest.fixture
def sent(monkeypatch, tmp_path):
    """The requests the client would send, with PROFILE active."""
    (tmp_path / config.PROFILES_DIR / PROFILE).mkdir(parents=True)
    (tmp_path / config.ACTIVE_FILE).write_text(json.dumps({"id": PROFILE}), encoding="utf-8")
    monkeypatch.setenv("ICEBERG_SESSION_ROOT", str(tmp_path))
    requests = _Sent()
    requests.source = None   # the X-Iceberg-Source value the fake loopback server replies with

    def open_(request, timeout=None):
        requests.append(request)
        return io.BytesIO(b'{"jsonrpc":"2.0","id":1,"result":"0x1"}')

    monkeypatch.setattr(rpc._OPENER, "open", open_)

    class _Conn:   # the kept-alive path every loopback URL takes (a local RPC Handler)
        def __init__(self, *a, **k): pass
        def request(self, method, target, body, headers):
            requests.append(urllib.request.Request("http://x" + target, data=body, headers=headers))
        def getresponse(self):
            return type("R", (), {"will_close": False, "status": 200, "reason": "OK",
                                  "getheader": lambda s, name, default=None:
                                      requests.source if name.lower() == rpc.SOURCE_HEADER.lower() else default,
                                  "read": lambda s: b'{"jsonrpc":"2.0","id":1,"result":"0x1"}'})()
        def close(self): pass

    monkeypatch.setattr(rpc, "_HTTPConnection", _Conn)
    monkeypatch.setattr(rpc, "_HTTPSConnection", _Conn)
    return requests


class _Sent(list):
    source = None


def header(request):
    return request.get_header(rpc.WALLET_HEADER.capitalize())   # how urllib stores header names


@pytest.mark.parametrize("url", ["http://127.0.0.1:8000/rpc", "http://localhost:8000", "http://[::1]:8000"])
def test_a_local_handler_is_told_the_active_wallet(sent, url):
    rpc.Rpc(url).call("eth_chainId", [])
    assert header(sent[0]) == PROFILE


def test_a_named_wallet_overrides_the_active_one(sent):
    rpc.Rpc("http://127.0.0.1:8000/rpc", wallet="savings-2").call("eth_chainId", [])
    assert header(sent[0]) == "savings-2"
    rpc.Rpc(REMOTE_URL, wallet="savings-2").call("eth_chainId", [])
    assert header(sent[1]) is None


def test_a_remote_rpc_is_never_told_the_wallet(sent):
    rpc.Rpc(REMOTE_URL).call("eth_chainId", [])
    assert header(sent[0]) is None


def test_without_a_profile_no_header_is_sent(sent, tmp_path):
    (tmp_path / config.ACTIVE_FILE).unlink()
    rpc.Rpc("http://127.0.0.1:8000/rpc").call("eth_chainId", [])
    assert header(sent[0]) is None


def test_environment_proxies_are_ignored(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.example:3128")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), rpc._HTTPHandler, rpc._HTTPSHandler)
    for built in (opener, rpc._OPENER):
        assert not [h for h in built.handlers if isinstance(h, urllib.request.ProxyHandler) and h.proxies]


def test_the_handlers_answer_sources_are_counted_per_client(sent):
    r = rpc.Rpc("http://127.0.0.1:8000/rpc")
    sent.source = "verified,provider,  provisional,provider,unknown"
    r.call("eth_chainId", [])
    sent.source = None
    r.call("eth_chainId", [])
    assert r.sources == {"verified": 1, "provider": 2, "provisional": 1}
    assert not rpc.Rpc("http://127.0.0.1:8000/rpc").sources


def test_a_remote_rpcs_source_header_is_not_believed(sent):
    sent.source = "verified"
    r = rpc.Rpc(REMOTE_URL)
    r.call("eth_chainId", [])
    assert len(sent) == 1 and not r.sources


# ---------------------------------------------------------------- record_requests: the list a payment shows

ADDR = "0x" + "ab" * 20


def test_each_batch_item_is_recorded_with_the_handlers_label_in_order(sent):
    r = rpc.Rpc("http://127.0.0.1:8000/rpc")
    sent.source = "verified,provider"
    with rpc.record_requests([]) as got:
        r._post([{"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": [ADDR, "latest"]},
                 {"jsonrpc": "2.0", "id": 2, "method": "eth_getTransactionCount", "params": [ADDR, "latest"]}])
        r.call("crawler_walletStatus", [])                  # the handler's own status: sent nowhere, not listed
    assert got == [{"method": "eth_getBalance", "about": ADDR, "source": "verified", "fn": None},
                   {"method": "eth_getTransactionCount", "about": ADDR, "source": "provider", "fn": None}]
    r.call("eth_getBalance", [ADDR, "latest"])               # outside the block: not recorded
    assert len(got) == 2


def test_a_remote_rpc_gets_every_request_and_the_function_is_named(sent):
    from policy_wallet import abi
    name = next(iter(abi.FUNCTIONS))
    data = "0x" + abi.selector(abi.FUNCTIONS[name][0]).hex() + "00" * 32
    with rpc.record_requests([]) as got:
        rpc.Rpc(REMOTE_URL).call("eth_call", [{"to": ADDR, "data": data}, "latest"])
    assert got == [{"method": "eth_call", "about": f"{name}() on {ADDR}", "source": "remote", "fn": name}]
    assert data not in repr(got)                              # call data is never kept


def test_the_record_is_capped(sent, monkeypatch):
    monkeypatch.setattr(rpc, "RECORD_MAX_ITEMS", 3)
    r = rpc.Rpc(REMOTE_URL)
    with rpc.record_requests([]) as got:
        for _ in range(5):
            r.call("eth_blockNumber", [])
    assert len(got) == 3
