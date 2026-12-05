from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading

import pytest

from access_layer.chain.rpc import RPC, RPCDisagreement, RPCError, from_env

BLOCK, OTHER = "0x" + "11" * 32, "0x" + "22" * 32
CALLS = [{"to": "0x" + "33" * 20, "data": "0xabcd"}, {"to": "0x" + "44" * 20, "data": "0xef"}]
OVERRIDES = {CALLS[0]["to"]: {"balance": "0x1"}}
RESULTS = [{"status": "0x1", "gasUsed": "0x23", "returnData": "0x", "logs": []},
           {"status": "0x1", "gasUsed": "0x24", "returnData": "0x42", "logs": []}]


@contextmanager
def node(*, chain="0x1", block=BLOCK, reorganize=False, redirect=None):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method, params = request["method"], request["params"]
            seen.append((method, params))
            if method == "crawler_simulationParent":
                body = json.dumps({"jsonrpc": "2.0", "id": request["id"],
                                   "error": {"code": -32601, "message": "Method not found"}}).encode()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)
                return
            if method == "eth_chainId":
                result = chain
            elif method == "eth_getBlockByNumber":
                changed = reorganize and any(item[0] == "eth_simulateV1" for item in seen)
                result = {"hash": OTHER if changed else block}
            elif redirect:
                self.send_response(307)
                self.send_header("Location", redirect)
                self.end_headers()
                return
            else:
                result = [{"calls": RESULTS}]
            body = json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, args=(0.02,))
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", seen
        finally:
            server.shutdown()
            worker.join()


def test_local_bundle_stays_on_loopback_and_keeps_call_shape(monkeypatch):
    with node() as (reader, reads), node() as (simulation, calls):
        monkeypatch.setenv("ACCESS_LAYER_SIMULATION_RPC", simulation)
        monkeypatch.delenv("ACCESS_LAYER_RPC_QUORUM", raising=False)
        assert from_env(reader).at(100).simulate(CALLS, OVERRIDES) == RESULTS
        assert reads == [("eth_chainId", []), ("eth_getBlockByNumber", ["0x64", False])]
        assert calls == [
            ("eth_chainId", []), ("crawler_simulationParent", ["0x64"]),
            ("eth_getBlockByNumber", ["0x64", False]),
            ("eth_simulateV1", [{"blockStateCalls": [{"calls": CALLS, "stateOverrides": OVERRIDES}],
                                 "traceTransfers": True, "validation": False}, "0x64"]),
            ("crawler_simulationParent", ["0x64"]), ("eth_getBlockByNumber", ["0x64", False]),
        ]


@pytest.mark.parametrize("options", [{"chain": "0xaa36a7"}, {"block": OTHER}])
def test_wrong_chain_or_block_refuses_before_sending_bundle(options):
    with node() as (reader, reads), node(**options) as (simulation, seen):
        with pytest.raises(RPCDisagreement):
            RPC(reader, simulation_url=simulation).at(100).simulate(CALLS)
        assert not any(method == "eth_simulateV1" for method, _ in reads + seen)


def test_local_reorg_discards_result_and_remote_redirect_is_not_followed():
    with node() as (reader, reads), node(reorganize=True) as (simulation, _):
        with pytest.raises(RPCDisagreement, match="parent block changed"):
            RPC(reader, simulation_url=simulation).at(100).simulate(CALLS)

    with node() as (reader, reads), node() as (target, trap), node(redirect=target) as (simulation, _):
        with pytest.raises(RPCError, match="eth_simulateV1"):
            RPC(reader, simulation_url=simulation).at(100).simulate(CALLS)
        assert trap == []
        assert not any(method == "eth_simulateV1" for method, _ in reads)


def test_configuration_off_keeps_existing_simulation_and_remote_url_is_rejected():
    with node() as (existing, seen):
        assert RPC(existing).at(100).simulate(CALLS) == RESULTS
        assert [method for method, _ in seen] == ["eth_simulateV1"]
    with pytest.raises(RPCError, match="numeric loopback"):
        RPC(simulation_url="https://example.invalid/rpc")
