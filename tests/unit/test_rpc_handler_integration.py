# TUNABLE PARAMETERS
RECEIPT_WAIT_S = 2   # the signer's receipt wait after broadcasting (the app waits 24 s); this fixture mines only later
"""Opt-in PolicyWallet signing, relay and receipt test on a disposable chain."""
import json
import os
from pathlib import Path
import subprocess
import time

import pytest

pytest.importorskip("eth_account")

from policy_wallet.rpc import Rpc, RpcError
from tests.unit.test_policy_wallet.test_session_signer import ANVIL, Owner, PASSWORD, _free_port, approve


def wait_for(check, timeout=35):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            value = check()
            if value:
                return value
        except (OSError, RpcError):
            pass
        time.sleep(0.2)
    raise AssertionError("Isolated integration service did not become ready")


class RelayRpc(Rpc):
    def send_raw(self, raw_hex):
        self.signed = raw_hex
        return super().send_raw(raw_hex)


def test_policy_wallet_payment_through_crawler(tmp_path, monkeypatch, request):
    binary = os.environ.get("ICEBERG_TEST_CRAWLER")
    if not binary or not Path(ANVIL).is_file():
        pytest.skip("Build RPC Handler and set ICEBERG_TEST_CRAWLER to its executable, with Anvil installed")
    binary = Path(binary).resolve()
    assert binary.is_file()
    from eth_account import Account
    from eth_keys import keys
    from eth_utils import keccak, to_checksum_address
    from policy_wallet import config, keystore
    from policy_wallet.signer import SessionSigner

    repo = (Path(__file__).resolve().parents[2] / "source")
    monkeypatch.setenv("ICEBERG_SESSION_HOME", str(tmp_path / "signer"))
    monkeypatch.setattr(keystore, "SCRYPT_N", 2**10)
    from policy_wallet import signer as signer_mod
    # Nothing mines until the relay is checked below, so the approval's receipt wait can only end in "pending".
    monkeypatch.setattr(signer_mod, "RECEIPT_WAIT_S", RECEIPT_WAIT_S)

    def start(args, directory):
        log = (directory / "process.log").open("w")
        process = subprocess.Popen(args, cwd=directory, stdout=log, stderr=subprocess.STDOUT)

        def stop():
            process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            finally:
                log.close()

        request.addfinalizer(stop)

    port = _free_port()
    start([ANVIL, "--host", "127.0.0.1", "--port", str(port), "--chain-id", "31337"], tmp_path)
    upstream = Rpc(f"http://127.0.0.1:{port}", timeout=3, retry=False)
    assert wait_for(upstream.chain_id) == 31337

    owner = Owner(upstream)
    session, recipient = Account.create(), Account.create().address
    config.Paths.keystore.parent.mkdir(parents=True)
    keystore.write_new(config.Paths.keystore, keystore.encrypt_key(bytes(session.key), PASSWORD, session.address))
    config.Paths.policy.write_text(json.dumps({"chainId": 31337, "maxEthPerTx": "2",
                                              "dailyLimitEth": "5", "privateRecipients": {}}))
    artifact = json.loads((repo / "contracts/artifacts/PolicyWallet.json").read_text())
    bytecode = tmp_path / "artifact.json"
    bytecode.write_text(json.dumps({"bytecode": {"object": artifact["bytecode"]}}))
    zero = "0x" + "00" * 20
    from iceberg_engine.admin import SETUP_TYPES
    wallet = to_checksum_address(owner.deploy(bytecode, (SETUP_TYPES, [owner.acct.address, zero, 0, 0, 0, [], 0, zero, 0,
                                                                       [], (zero, zero, [], zero, zero, 0)])))
    owner.call(wallet, "setRecipient", recipient, True)
    owner.call(wallet, "setSession", session.address, int(time.time()) + 3600, 2 * 10**18, 3 * 10**18)
    owner.send(wallet, value=4 * 10**18)
    owner.send(session.address, value=10**18)
    config.Paths.wallet.write_text(json.dumps({"address": wallet, "chainId": 31337}))

    genesis = json.loads((repo / "rpc-handler/examples/genesis.dev.json").read_text())
    genesis["config"]["chainId"] = 31337
    genesis_path = tmp_path / "genesis.json"
    genesis_path.write_text(json.dumps(genesis))
    identity = keys.PrivateKey(bytes(Account.create().key))
    seed_port = _free_port()
    peer = f"enode://{identity.public_key.to_bytes().hex()}@127.0.0.1:{seed_port}"
    endpoints = []
    for index in range(2):
        directory = tmp_path / f"peer-{index}"
        directory.mkdir()
        rpc_port = _free_port()
        options = {
            "chain": "custom", "chain_spec_path": str(genesis_path), "bootnodes": [peer],
            "rpc_listen_addr": f"127.0.0.1:{rpc_port}",
            "p2p_listen_addr": f"127.0.0.1:{_free_port() if index else seed_port}",
            "discv4_listen_addr": f"127.0.0.1:{_free_port()}",
            "max_peers_inbound": 1 - index, "max_peers_outbound": index,
            "state_rpc_url": upstream.url,
        }
        if not index:
            (directory / "key").write_text(identity.to_bytes().hex())
            options["node_key_file"] = "key"
        profile = directory / "config.toml"
        profile.write_text("".join(f"{name} = {json.dumps(value)}\n" for name, value in options.items()))
        start([str(binary), "--config-path", str(profile)], directory)
        endpoint = RelayRpc(f"http://127.0.0.1:{rpc_port}/rpc", timeout=6, retry=False)
        assert wait_for(endpoint.chain_id) == 31337
        endpoints.append(endpoint)

    send, receive = endpoints
    wait_for(lambda: receive.call("net_peerCount", []) == "0x1")
    signer = SessionSigner(send)
    amount = 10**16
    before = upstream.balance(recipient)
    prepared = signer.prepare_send(recipient, amount)
    assert upstream.nonce(session.address) == 0
    result = approve(signer, prepared)
    assert result.status == "pending", result
    observed = wait_for(lambda: next((row for row in receive.call("crawler_relayTransactions", [])
                                      if row["hash"] == result.tx_hash), None))
    assert observed["sender"].lower() == session.address.lower()
    assert send.nonce(session.address) == 1
    assert upstream.nonce(session.address) == 0

    # Anvil is the fixture mining node. Import the same bytes after verifying peer delivery.
    assert upstream.send_raw(send.signed) == result.tx_hash
    receipt = send.wait_receipt(result.tx_hash)
    assert receipt["status"] == "0x1"
    assert upstream.balance(recipient) == before + amount
    event = "0x" + keccak(text="Executed(address,address,uint256,bool)").hex()
    assert any(log["address"].lower() == wallet.lower() and log["topics"][0] == event for log in receipt["logs"])
    record = wait_for(lambda: next((row for row in send.call("crawler_externalTransactions", [0, 50])["transactions"]
                                    if row["hash"] == result.tx_hash and row["status"] == "confirmed"), None))
    assert record["attempts"] == 1
    assert approve(signer, prepared).tx_hash == result.tx_hash
