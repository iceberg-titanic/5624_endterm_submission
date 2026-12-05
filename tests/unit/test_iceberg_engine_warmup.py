"""warmup: a wallet login watches the wallet and its session key in the local RPC Handler and runs the same neutral
reads of every registry contract for any wallet. Fake handler on loopback; the real one is never reached."""

# TUNABLE PARAMETERS
CHAIN = 11155111

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from iceberg_engine import warmup
from policy_wallet import abi, assets, config

WALLET, SESSION = "0x" + "aa" * 20, "0x" + "5e" * 20
WETH = assets.Token("WETH", "0x" + "e0" * 20, 18)
USDC = assets.Token("USDC", "0x" + "c0" * 20, 6)
DAI = assets.Token("DAI", "0x" + "d0" * 20, 18)
LEND = assets.Lending(pool="0x" + "a1" * 20, oracle="0x" + "a2" * 20, weth=assets.Token("WETH", "0x" + "a3" * 20, 18),
                      borrow={"USDC": assets.Token("USDC", "0x" + "a4" * 20, 6)}, faucet=None)
REG = assets.Registry(CHAIN, {"WETH": WETH, "USDC": USDC, "DAI": DAI}, router="0x" + "f1" * 20,
                      quoter="0x" + "f2" * 20, fee=3000, lending=LEND)


@contextmanager
def handler():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            wallet = self.headers.get("X-Iceberg-Wallet")
            items = body if isinstance(body, list) else [body]
            seen.extend((x["method"], x["params"], wallet) for x in items)
            out = [{"jsonrpc": "2.0", "id": x["id"],
                    "result": hex(CHAIN) if x["method"] == "eth_chainId" else ("0x" + "00" * 32)} for x in items]
            data = json.dumps(out if isinstance(body, list) else out[0]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, args=(0.02,))
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/rpc", seen
        finally:
            server.shutdown()
            worker.join()


def _targets(reads):
    return {(call[0]["to"], call[0]["data"][:10]) for _, call in reads}


def test_every_registry_contract_is_read_and_no_read_names_a_wallet():
    reads = warmup.public_reads(REG)
    sel = {n: abi.encode_call(n, *a)[:10] for n, a in [("totalSupply", ()), ("getReserveData", (WETH.address,)),
                                                        ("getAssetPrice", (WETH.address,))]}
    quote = abi.encode_call("quoteExactInputSingle", (WETH.address, USDC.address, 1, 3000, 0))[:10]
    assert _targets(reads) == {(t.address, sel["totalSupply"]) for t in (WETH, USDC, DAI)} | \
        {(REG.quoter, quote)} | \
        {(LEND.pool, sel["getReserveData"]), (LEND.oracle, sel["getAssetPrice"])}
    assert len([1 for _, c in reads if c[0]["to"] == REG.quoter]) == 2        # WETH->USDC and WETH->DAI
    assert len([1 for _, c in reads if c[0]["to"] == LEND.pool]) == 2         # the WETH and USDC reserves
    text = json.dumps(reads).lower()
    assert WALLET[2:] not in text and SESSION[2:] not in text
    assert all("from" not in c[0] for _, c in reads)


def test_the_same_reads_for_any_wallet():
    assert warmup.public_reads(REG) == warmup.public_reads(REG)


def test_run_watches_the_wallet_and_session_key_as_that_wallet(monkeypatch):
    monkeypatch.setitem(assets._CACHE, CHAIN, REG)
    with handler() as (url, seen):
        out = warmup.run(url, "w1", WALLET, SESSION)
    watches = [(p, w) for m, p, w in seen if m == "crawler_watchAddress"]
    assert watches == [([WALLET], "w1"), ([SESSION], "w1")]
    assert out == {"watched": 2, "reads": len(warmup.public_reads(REG))}
    assert [m for m, _, _ in seen if m == "eth_call"] and not [m for m, _, _ in seen if m.startswith("eth_send")]


def test_only_the_local_handler_is_warmed_and_only_once(monkeypatch):
    started = []
    monkeypatch.delenv("ICEBERG_NO_HANDLER_WARMUP")
    monkeypatch.setattr(warmup.threading, "Thread",
                        lambda target, args, **k: type("T", (), {"start": lambda self: started.append(args)})())
    monkeypatch.setattr(warmup, "_DONE", set())
    monkeypatch.setattr(config, "rpc_url", lambda: "https://provider.example/v2/key")
    assert not warmup.start("w1", WALLET, SESSION)
    monkeypatch.setattr(config, "rpc_url", lambda: config.LOCAL_RPC_HANDLER_URL)
    assert warmup.start("w1", WALLET, SESSION) and not warmup.start("w1", WALLET, SESSION)
    assert len(started) == 1


def test_tests_never_warm_the_running_handler(monkeypatch):
    monkeypatch.setattr(config, "rpc_url", lambda: config.LOCAL_RPC_HANDLER_URL)
    monkeypatch.setattr(warmup, "_DONE", set())
    assert not warmup.start("w1", WALLET, SESSION)
