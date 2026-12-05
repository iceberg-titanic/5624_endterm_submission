"""End to end on a local chain (anvil): one-transaction setup from the Admin panel, then a payment.

    admin.create -> admin.chain.begin "deploy" (with the setup) -> the MetaMask page's own JS builds the deploy
    data (run in node) -> the owner signs it (anvil key #0 stands in for MetaMask) -> page reports ->
    admin.chain.wait records the wallet -> on-chain state checked -> admin.chain.details -> pw.login ->
    a payment prepared by the real signer, approved with pw.approve -> ETH arrives on-chain.

Only the LLM planner is replaced (a one-node graph that asks the real signer to prepare the payment).
Needs: anvil (PATH or ~/.foundry/bin), `forge build` in contracts/, node. Nothing leaves 127.0.0.1.
"""

# TUNABLE PARAMETERS
PASSWORD = "correct horse battery"
OWNER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"  # anvil #0 (public test key)
BOB = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"     # anvil #2: in the address book, ticked in the setup
CAROL = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"   # anvil #3: in the address book, unticked
SETUP = {"per_tx": "0.5", "daily": "1", "days": 7, "fund": "2", "gas": "0.1"}

import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path
from urllib.parse import urlsplit

import pytest

ROOT = (Path(__file__).resolve().parents[3] / "source")
ARTIFACT = ROOT / "contracts" / "out" / "PolicyWallet.sol" / "PolicyWallet.json"
ANVIL = shutil.which("anvil") or str(Path.home() / ".foundry" / "bin" / ("anvil.exe" if os.name == "nt" else "anvil"))
NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(not Path(ANVIL).exists() or not ARTIFACT.exists() or NODE is None,
                                reason="needs anvil, `forge build` in contracts/ and node")
ETH = 10 ** 18


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def chain():
    port = _free_port()
    proc = subprocess.Popen([ANVIL, "--port", str(port), "--silent"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    from policy_wallet.rpc import Rpc
    rpc = Rpc(f"http://127.0.0.1:{port}")
    for _ in range(100):
        try:
            rpc.chain_id()
            break
        except Exception:   # noqa: BLE001 - still starting
            time.sleep(0.1)
    yield rpc
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture()
def app(chain, monkeypatch, tmp_path):
    import iceberg_engine
    from agent import wallet_stub
    from core import parse_address
    from iceberg_engine import admin, payments
    from iceberg_engine.owner_bridge import BRIDGE
    from policy_wallet import keystore
    monkeypatch.setenv("ICEBERG_SESSION_ROOT", str(tmp_path))
    monkeypatch.delenv("ICEBERG_SESSION_HOME", raising=False)
    monkeypatch.setenv("POLICY_WALLET_RPC_URL", chain.url)
    monkeypatch.setattr(keystore, "SCRYPT_N", 2 ** 10)                 # fast KDF in tests
    monkeypatch.setattr(admin.webbrowser, "open", lambda *a, **k: True)
    book = {"bob": parse_address(BOB), "carol": parse_address(CAROL)}
    monkeypatch.setattr(wallet_stub, "load_address_book", lambda *a: dict(book))
    monkeypatch.setattr(payments, "_P", payments._State())
    from iceberg_engine import auth
    monkeypatch.setattr(auth._A, "admin", None)
    monkeypatch.setattr(auth._A, "account", None)   # an account left logged in by an earlier test would refuse this admin
    admin._forget_chain_reads()
    _admin_login(iceberg_engine)
    yield iceberg_engine, chain
    for a in BRIDGE.open_actions():
        BRIDGE.cancel(a.token)


def call(engine, op, **params):
    out = json.loads(engine.dispatch(json.dumps({"id": 1, "op": op, "params": params}), lambda _: None))
    assert out["kind"] == "result", out
    return out["result"]


def _admin_login(engine) -> None:
    """The admin login page, signed with the owner key as MetaMask would (personal_sign). With no wallet and no
    registered admin yet, the first signer becomes the admin."""
    from eth_account import Account
    from eth_account.messages import encode_defunct
    from iceberg_engine.owner_bridge import BRIDGE
    out = call(engine, "auth.admin.begin")
    u = urlsplit(out["url"])
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    c.request("GET", u.path)
    message = json.loads(re.search(r"const A = (\{.*?\});\n", c.getresponse().read().decode()).group(1))["message"]
    acct = Account.from_key(OWNER_KEY)
    signature = "0x" + bytes(acct.sign_message(encode_defunct(text=message)).signature).hex()
    assert _report(out["url"], BRIDGE.origin, {"state": "signed", "signature": signature, "account": acct.address}) == 200
    done = call(engine, "auth.admin.wait", token=out["token"], seen=-1)
    assert done["logged_in"] and done["auth"]["role"] == "admin" and done["auth"]["admin"] == acct.address, done


def _view(rpc, wallet, sig, *args):
    from eth_abi import decode
    from policy_wallet import abi
    name = sig.split("(")[0]
    raw = rpc.call("eth_call", [{"to": wallet, "data": abi.encode_call(name, *args)}, "latest"])
    return raw


def _page_data(page: str, account: str) -> tuple[dict, str]:
    """Run the page's own constants and its deploy-data expression in node: what MetaMask would be sent."""
    a = re.search(r"const A = (\{.*?\});\n", page).group(1)
    pad = re.search(r"const pad = .*?;\n", page).group(0)
    expr = re.search(r"data: (A\.deploy \?.*?), value:", page).group(1)
    js = f"const A = {a};\n{pad}const account = {json.dumps(account)};\nprocess.stdout.write({expr});\n"
    # stdin, not `node -e`: the embedded bytecode is longer than the Windows command-line limit (32,767 chars)
    out = subprocess.run([NODE, "-"], input=js, capture_output=True, text=True, timeout=30, check=True).stdout
    return json.loads(a), out


def _report(url: str, origin: str, body: dict) -> int:
    u = urlsplit(url)
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    c.request("POST", u.path + "/report", json.dumps(body), {"Content-Type": "application/json", "Origin": origin})
    return c.getresponse().status


def _owner_send(rpc, data: str, value: int) -> dict:
    """The owner's transaction (MetaMask on Sepolia): a contract creation with the page's data and value."""
    from eth_account import Account
    acct = Account.from_key(OWNER_KEY)
    tx = {"type": 2, "chainId": 31337, "nonce": rpc.nonce(acct.address), "value": value, "gas": 6_000_000,
          "maxFeePerGas": 10 ** 10, "maxPriorityFeePerGas": 10 ** 9, "data": data}
    h = rpc.send_raw("0x" + bytes(acct.sign_transaction(tx).raw_transaction).hex())
    return rpc.wait_receipt(h)


def _deploy_with_setup(engine, rpc, pid: str) -> str:
    from eth_account import Account
    from iceberg_engine.owner_bridge import BRIDGE
    owner = Account.from_key(OWNER_KEY).address
    out = call(engine, "admin.chain.begin", id=pid, action="deploy", args={**SETUP, "recipients": [BOB]})
    u = urlsplit(out["url"])
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    c.request("GET", u.path)
    page = c.getresponse().read().decode()
    a, data = _page_data(page, owner)
    assert a["deploy"] and a["to"] is None and int(a["value"], 16) == int(2.1 * ETH)
    receipt = _owner_send(rpc, data, int(a["value"], 16))
    assert receipt["status"] == "0x1", receipt
    assert _report(out["url"], BRIDGE.origin, {"state": "sent", "hash": receipt["transactionHash"], "account": owner}) == 200
    seen = BRIDGE.get(out["token"]).version
    assert _report(out["url"], BRIDGE.origin, {"state": "confirmed", "hash": receipt["transactionHash"],
                                               "contract": receipt["contractAddress"]}) == 200
    done = call(engine, "admin.chain.wait", token=out["token"], seen=seen)
    assert done["state"] == "confirmed" and done["record_error"] is None, done
    assert done["recorded"]["wallet"].lower() == receipt["contractAddress"].lower()
    return done["recorded"]["wallet"]


def _pay(engine, to: str, wei: int, name: str):
    """A run as far as the approval step: the real signer prepares the payment (the planner is not run)."""
    from types import SimpleNamespace
    from langgraph.graph import END, START, StateGraph
    from agent.graph import State, _STATE_MODULES
    from iceberg_engine import payments
    from policy_wallet.flow import attach_policy_wallet
    from security import RawSegment
    from core import Source
    from tests.unit.test_policy_wallet.test_agent_side import FakeLedger
    signer = payments._signer()
    # Cedar is not under test here: the signer's final re-check (authorize_send) sees an allow-all rulebook.
    allow = lambda to, wei, chain_id=None, **_: (SimpleNamespace(allowed=True), "")
    connector = SimpleNamespace(security_module=SimpleNamespace(ledger=FakeLedger(), check_send=allow,
                                                                engine=SimpleNamespace(chain_id=31337)))
    g = StateGraph(State)
    g.add_node("sanitize", lambda s: {"stopped_at": "sanitize"})
    g.add_node("interpret", lambda s: {"prepared": signer.prepare_send(to, wei, name), "stopped_at": "interpret"})
    g.add_node("respond", lambda s: {"stopped_at": "respond"})
    g.add_edge(START, "sanitize")
    g.add_edge("sanitize", "interpret")
    g.add_edge("respond", END)
    graph = g.compile(checkpointer=attach_policy_wallet(g, connector, signer, _STATE_MODULES))
    config = {"configurable": {"thread_id": "e2e"}}
    state = graph.invoke({"raw_input": [RawSegment(Source.USER, f"send to {name}")]}, config)
    return payments.hold(graph, config, state["__interrupt__"][0].value, "20261126T000000-e2e000")


def test_setup_in_one_transaction_then_pay(app):
    from eth_abi import decode
    from eth_account import Account
    engine, rpc = app
    p = call(engine, "admin.create", label="E2E", password=PASSWORD, chain_id=31337)["profile"]
    session = p["session_address"]
    wallet = _deploy_with_setup(engine, rpc, p["id"])

    # The constructor did all five former steps.
    owner = decode(["address"], bytes.fromhex(_view(rpc, wallet, "owner()")[2:]))[0]
    assert owner.lower() == Account.from_key(OWNER_KEY).address.lower()
    key, expiry, per, day = decode(["address", "uint64", "uint128", "uint128"], bytes.fromhex(_view(rpc, wallet, "session()")[2:]))
    assert key.lower() == session.lower() and (per, day) == (ETH // 2, ETH)
    assert abs(expiry - (time.time() + 7 * 86400)) < 120
    allowed = lambda a: decode(["bool"], bytes.fromhex(_view(rpc, wallet, "isAllowedRecipient(address)", a)[2:]))[0]  # noqa: E731
    assert allowed(BOB) and not allowed(CAROL)
    assert rpc.balance(wallet) == 2 * ETH and rpc.balance(session) == ETH // 10

    # The signer on this computer got the same limits; Admin and the details panel agree with the chain.
    st = call(engine, "admin.status", id=p["id"])
    assert (st["policy"]["per_tx"], st["policy"]["daily"]) == ("0.5", "1")
    details = call(engine, "admin.chain.details", id=p["id"])
    assert details["allowlist"]["complete"] is True, details["allowlist"]
    assert [(e["address"].lower(), e["name"]) for e in details["allowlist"]["entries"]] == [(BOB.lower(), "bob")]

    # Log in on the Wallet tab, then pay bob through the approval card.
    status = call(engine, "pw.login", name="E2E", password=PASSWORD)
    assert status["use"] and status["ready"], status
    before = rpc.balance(BOB)
    flow = _pay(engine, BOB, ETH // 10, "bob")
    out = call(engine, "pw.approve", flow=flow["id"], digest=flow["preview"]["digest"],
               acknowledged=flow["preview"]["required_acks"], password=PASSWORD)
    result = out["flow"]["result"]
    assert result["status"] == "sent", result
    assert rpc.wait_receipt(result["tx_hash"])["status"] == "0x1"
    assert rpc.balance(BOB) - before == ETH // 10 and rpc.balance(wallet) == 2 * ETH - ETH // 10


def test_setup_limits_hold_after_deploy(app):
    from policy_wallet.signer import PolicyWalletRefused
    from iceberg_engine import payments
    engine, rpc = app
    p = call(engine, "admin.create", label="E2E", password=PASSWORD, chain_id=31337)["profile"]
    _deploy_with_setup(engine, rpc, p["id"])
    call(engine, "pw.login", name="E2E", password=PASSWORD)
    signer = payments._signer()
    with pytest.raises(PolicyWalletRefused, match="not on this wallet's allow-list"):
        signer.prepare_send(CAROL, ETH // 100, "carol")          # in the book, unticked in the setup
    with pytest.raises(PolicyWalletRefused):
        signer.prepare_send(BOB, ETH, "bob")                     # above the 0.5 ETH per-payment limit
