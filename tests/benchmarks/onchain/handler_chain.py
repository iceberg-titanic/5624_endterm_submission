# TUNABLE PARAMETERS
BINARY_ENV = "ICEBERG_TEST_CRAWLER"   # path of a built RPC Handler; else rpc-handler/target/{release,debug}
READY_WAIT_S = 40                     # both handlers answering and peered
RELAY_WAIT_S = 15                     # the signed transaction seen at the second handler
HANDLER_TIMEOUT_S = 20                # one request to the handler (it may wait for its provider)
WALLET_NAME = "d3-wallet"             # sent as X-Iceberg-Wallet to the handler; must never reach the provider

"""Two RPC Handlers on a private chain in front of a provider, for the whole-pipeline runs (depth D3 with the handler
in the path) and the routing table (routing.py).

    app / signer --> handler A --(state_rpc_url)--> provider (the recording RpcProxy --> anvil)
                         |
                         +--(devp2p, 127.0.0.1)--> handler B        signed transactions go here, never to the provider

    with HandlerPair(provider_url, chain_id, tmp_dir) as pair:
        rpc = pair.rpc(miner_url)     # an Rpc on handler A; after a send it waits for handler B to see the
                                      # transaction, then hands the same bytes to `miner_url` (anvil, not the proxy)
        pair.relayed                  # [{"hash", "seen_by_peer": bool}] per transaction sent

The chain here has no beacon light client and no SNAP peers, so handler A serves no local state: every read it can
only answer from state goes to the provider. This is the handler's worst case (the "local state is not serving" row of
docs/rpc-handler.md), and the one that can be measured without a network. What a synced handler answers locally is
measured by `routing.py --live`.

Nothing leaves the machine: both handlers listen on 127.0.0.1, have no bootnode but each other, no beacon API, no proof
endpoints, no peer list URL and Tor off. anvil is the miner: a handler does not mine.
"""
import contextvars
import json
import os
import subprocess
import time
from pathlib import Path

from chain import ROOT, free_port

GENESIS = ROOT / "source" / "rpc-handler" / "examples" / "genesis.dev.json"


def binary() -> Path | None:
    """The handler executable to test, or None."""
    names = ("eth-p2p-crawler.exe", "eth-p2p-crawler")
    given = os.environ.get(BINARY_ENV)
    paths = [Path(given)] if given else [ROOT / "source" / "rpc-handler" / "target" / kind / n
                                         for kind in ("release", "debug") for n in names]
    return next((p.resolve() for p in paths if p.is_file()), None)


def _wait(check, seconds: float, what: str):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if (value := check()):
                return value
        except Exception:  # noqa: BLE001 - not up yet
            pass
        time.sleep(0.2)
    raise RuntimeError(f"{what} (waited {seconds} s)")


class HandlerPair:
    def __init__(self, provider_url: str, chain_id: int, directory: Path, exe: Path | None = None):
        self.provider_url, self.chain_id, self.dir = provider_url, chain_id, Path(directory)
        self.exe = exe or binary()
        if self.exe is None:
            raise RuntimeError(f"no RPC Handler binary: build rpc-handler/ or set {BINARY_ENV}")
        self.procs: list = []
        self.logs: list = []
        self.urls: list[str] = []
        self.relayed: list[dict] = []

    @property
    def url(self) -> str:
        return self.urls[0]

    def __enter__(self):
        from eth_account import Account
        from eth_keys import keys
        from policy_wallet.rpc import Rpc
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            genesis = json.loads(GENESIS.read_text(encoding="utf-8"))
            genesis["config"]["chainId"] = self.chain_id
            (self.dir / "genesis.json").write_text(json.dumps(genesis), encoding="utf-8")
            identity = keys.PrivateKey(bytes(Account.create().key))
            seed_port = free_port()
            peer = f"enode://{identity.public_key.to_bytes().hex()}@127.0.0.1:{seed_port}"
            for index in range(2):          # 0 = the peer (B), 1 = the handler under test (A) dialling it
                d = self.dir / f"handler-{'ba'[index]}"
                d.mkdir()
                port = free_port()
                options = {
                    "chain": "custom", "chain_spec_path": str(self.dir / "genesis.json"), "bootnodes": [peer],
                    "rpc_listen_addr": f"127.0.0.1:{port}",
                    "p2p_listen_addr": f"127.0.0.1:{free_port() if index else seed_port}",
                    "discv4_listen_addr": f"127.0.0.1:{free_port()}",
                    "max_peers_inbound": 1 - index, "max_peers_outbound": index,
                    "state_rpc_url": self.provider_url,
                }
                if not index:
                    (d / "key").write_text(identity.to_bytes().hex())
                    options["node_key_file"] = "key"
                (d / "config.toml").write_text("".join(f"{k} = {json.dumps(v)}\n" for k, v in options.items()))
                log = (d / "process.log").open("w")
                self.logs.append(log)
                self.procs.append(subprocess.Popen([str(self.exe), "--config-path", "config.toml"], cwd=d, stdout=log,
                                                   stderr=subprocess.STDOUT))
                self.urls.insert(0, f"http://127.0.0.1:{port}/rpc")
            for u in self.urls:
                probe = Rpc(u, timeout=3, retry=False)
                _wait(lambda: probe.chain_id() == self.chain_id, READY_WAIT_S, f"the handler at {u} did not start")
            peer_rpc = Rpc(self.urls[1], timeout=3, retry=False)
            _wait(lambda: peer_rpc.call("net_peerCount", []) == "0x1", READY_WAIT_S, "the two handlers did not peer")
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, *exc):
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            try:
                p.wait(timeout=8)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        for log in self.logs:
            log.close()
        self.procs, self.logs = [], []

    def rpc(self, miner_url: str):
        """An Rpc on handler A as the app builds it (wallet header included). See the module docstring."""
        from policy_wallet.rpc import Rpc
        pair = self
        peer = Rpc(self.urls[1], timeout=3, retry=False)
        miner = Rpc(miner_url, timeout=10, retry=False)

        class ViaHandler(Rpc):
            def send_raw(self, raw_hex):
                tx_hash = super().send_raw(raw_hex)
                try:
                    seen = bool(_wait(lambda: any(r["hash"] == tx_hash for r in peer.call("crawler_relayTransactions", [])),
                                      RELAY_WAIT_S, "not relayed"))
                except RuntimeError:
                    seen = False
                pair.relayed.append({"hash": tx_hash, "seen_by_peer": seen})
                contextvars.Context().run(miner.send_raw, raw_hex)   # the fixture's miner: the same bytes, straight
                return tx_hash                                       # to anvil, outside any request record

        return ViaHandler(self.url, timeout=HANDLER_TIMEOUT_S, wallet=WALLET_NAME)
