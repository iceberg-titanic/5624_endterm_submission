"""PolicyWallet session signer (in-process, two phases: prepare -> approve_and_send) against a real local chain
(anvil) and the compiled contracts.

Needs: anvil on PATH or in ~/.foundry/bin, `forge build` run in contracts/, Node + `npm --prefix wallet ci`
(private notes). Skips otherwise. Uses a temporary signer home, so real keys are never touched.
"""

# TUNABLE PARAMETERS
PASSWORD = "test-password-123"
OWNER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"  # anvil #0 (public test key)
BOB = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"     # anvil #2
CAROL = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"   # anvil #3: allowlisted on-chain, not in the address book
DAVE = "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65"    # anvil #4: NOT allowlisted on-chain
NOTE_WEI = 10 ** 16                                    # 0.01 ETH private notes

import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest
from eth_account import Account

ROOT = (Path(__file__).resolve().parents[3] / "source")
OUT = ROOT / "contracts" / "out"
ANVIL = shutil.which("anvil") or str(Path.home() / ".foundry" / "bin" / ("anvil.exe" if os.name == "nt" else "anvil"))

pytestmark = pytest.mark.skipif(
    not Path(ANVIL).exists() or not (OUT / "PolicyWallet.sol" / "PolicyWallet.json").exists()
    or shutil.which("node") is None or not (ROOT / "wallet" / "node_modules" / "poseidon-lite").exists(),
    reason="needs anvil, `forge build` in contracts/, node and `npm --prefix wallet ci`",
)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def chain():
    port = _free_port()
    proc = subprocess.Popen([ANVIL, "--port", str(port), "--silent"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    from policy_wallet.rpc import Rpc
    rpc = Rpc(f"http://127.0.0.1:{port}")
    for _ in range(100):
        try:
            rpc.chain_id()
            break
        except Exception:
            time.sleep(0.1)
    yield rpc
    proc.terminate()
    proc.wait(timeout=10)


class Owner:
    """The wallet OWNER on anvil (on Sepolia this is MetaMask)."""

    def __init__(self, rpc, key=OWNER_KEY):
        self.rpc, self.acct = rpc, Account.from_key(key)

    def send(self, to, data="0x", value=0, gas=5_000_000):
        tx = {"type": 2, "chainId": 31337, "nonce": self.rpc.nonce(self.acct.address), "to": to, "value": value,
              "gas": gas, "maxFeePerGas": 10 ** 10, "maxPriorityFeePerGas": 10 ** 9, "data": data}
        if to is None:
            del tx["to"]
        h = self.rpc.send_raw("0x" + bytes(self.acct.sign_transaction(tx).raw_transaction).hex())
        r = self.rpc.wait_receipt(h)
        assert r["status"] == "0x1", f"owner tx failed: {r}"
        return r

    def deploy(self, artifact: Path, ctor: tuple[list, list] | None = None) -> str:
        from eth_abi import encode
        bytecode = json.loads(artifact.read_text())["bytecode"]["object"]
        args = encode(ctor[0], ctor[1]).hex() if ctor else ""
        return self.send(None, bytecode + args)["contractAddress"]

    def call(self, wallet, name, *args):
        from policy_wallet import abi
        return self.send(wallet, abi.encode_call(name, *args))


def bare_ctor(owner: str, venue: tuple | None = None) -> tuple[list, list]:
    """PolicyWallet constructor arguments for a wallet with nothing set up (tests set it up afterwards). `venue`:
    (router, weth, pairs, lendingPool, lendingWeth, minHealthFactor), default all off."""
    from iceberg_engine.admin import SETUP_TYPES
    z = "0x" + "0" * 40
    return SETUP_TYPES, [owner, z, 0, 0, 0, [], 0, z, 0, [], venue or (z, z, [], z, z, 0)]


@pytest.fixture()
def setup(chain, tmp_path, monkeypatch):
    """Fresh home + session key + PolicyWallet (+ mock vault) for every test."""
    monkeypatch.setenv("ICEBERG_SESSION_HOME", str(tmp_path))
    from eth_utils import to_checksum_address
    from policy_wallet.keystore import encrypt_key, write_new
    from policy_wallet.config import Paths

    session = Account.create()
    write_new(Paths.keystore, encrypt_key(bytes(session.key), PASSWORD, session.address))
    Paths.policy.write_text(json.dumps({"chainId": 31337, "maxEthPerTx": "2", "dailyLimitEth": "5",
                                        "recipients": {"bob": BOB},   # legacy key: ignored
                                        "privateRecipients": {}}))
    owner = Owner(chain)
    wallet = to_checksum_address(owner.deploy(OUT / "PolicyWallet.sol" / "PolicyWallet.json",
                                              bare_ctor(owner.acct.address)))   # bare; set up below
    owner.call(wallet, "setRecipient", BOB, True)
    owner.call(wallet, "setRecipient", CAROL, True)
    expiry = int(time.time()) + 86400
    owner.call(wallet, "setSession", session.address, expiry, 2 * 10 ** 18, 3 * 10 ** 18)
    owner.send(wallet, value=10 * 10 ** 18)
    owner.send(session.address, value=10 ** 18)   # gas for the session key
    Paths.wallet.write_text(json.dumps({"address": wallet, "chainId": 31337}))
    return {"rpc": chain, "owner": owner, "wallet": wallet, "session": session, "home": tmp_path}


def make_signer(rpc):
    from policy_wallet.signer import SessionSigner
    return SessionSigner(rpc)


def approve(signer, prepared, password=PASSWORD):
    from approval.models import digest
    return signer.approve_and_send(prepared.payload["pendingId"], digest(prepared), password)


# ---------------------------------------------------------------- keystore

def test_keystore_roundtrip_wrong_password_and_relabel(tmp_path):
    from policy_wallet.keystore import Keystore, KeystoreError, decrypt_key, encrypt_key
    acct = Account.create()
    data = encrypt_key(bytes(acct.key), PASSWORD, acct.address)
    assert PASSWORD not in json.dumps(data) and bytes(acct.key).hex() not in json.dumps(data)
    assert decrypt_key(Keystore(acct.address, data), PASSWORD) == bytes(acct.key)
    with pytest.raises(KeystoreError):
        decrypt_key(Keystore(acct.address, data), "wrong-password")
    relabelled = {**data, "address": Account.create().address}       # AAD binds the file to its address
    with pytest.raises(KeystoreError):
        decrypt_key(Keystore(relabelled["address"], relabelled), PASSWORD)


# ---------------------------------------------------------------- normal payments

def test_prepare_signs_nothing_then_password_sends(setup):
    rpc = setup["rpc"]
    signer = make_signer(rpc)
    before, nonce = rpc.balance(BOB), rpc.nonce(setup["session"].address)
    prepared = signer.prepare_send(BOB, 5 * 10 ** 17, "bob")
    assert rpc.nonce(setup["session"].address) == nonce          # preparing sends nothing
    assert prepared.payload["call"] == {"function": "execute", "to": BOB, "valueWei": str(5 * 10 ** 17),
                                        "recipientName": "bob"}
    assert any("Send 0.5 ETH to bob" in line for line in prepared.summary)
    res = approve(signer, prepared)
    assert res.status == "sent", res
    rpc.wait_receipt(res.tx_hash)
    assert rpc.balance(BOB) - before == 5 * 10 ** 17
    assert signer.outcome(prepared.payload["pendingId"])["status"] == "sent"
    assert approve(signer, prepared).tx_hash == res.tx_hash          # a second approval cannot send it twice
    assert signer.spent_today() == 5 * 10 ** 17


def test_one_payment_uses_six_http_requests(setup, monkeypatch):
    """Public RPCs rate-limit per HTTP request: status 1, prepare 2 (checks, tx inputs), approve 3 (paused, send,
    receipt: one read when the block is already there, else one every RECEIPT_WAIT_POLL_S up to RECEIPT_WAIT_S)."""
    rpc = setup["rpc"]
    signer = make_signer(rpc)
    posts = []
    real_post = type(rpc)._post
    monkeypatch.setattr(type(rpc), "_post", lambda self, msg: posts.append(msg) or real_post(self, msg))
    signer.status()
    assert len(posts) == 1
    prepared = signer.prepare_send(BOB, 10 ** 15)
    assert len(posts) == 3
    assert approve(signer, prepared).status == "sent"
    assert len(posts) == 6 and posts[5]["method"] == "eth_getTransactionReceipt"
    assert [m["method"] for m in posts[2]] == ["eth_estimateGas", "eth_getBlockByNumber",
                                               "eth_maxPriorityFeePerGas", "eth_getTransactionCount"]


def test_empty_password_declines_and_nothing_moves(setup):
    rpc = setup["rpc"]
    signer = make_signer(rpc)
    before = rpc.balance(BOB)
    prepared = signer.prepare_send(BOB, 1000)
    assert approve(signer, prepared, "").status == "declined"
    assert approve(signer, prepared).status == "declined"           # finished: the right password no longer helps
    assert rpc.balance(BOB) == before


def test_wrong_password_retry_then_cancel_after_three(setup):
    signer = make_signer(setup["rpc"])
    prepared = signer.prepare_send(BOB, 1000)
    res = approve(signer, prepared, "wrong")
    assert res.status == "bad_password" and "2 attempt(s) left" in res.reason
    assert approve(signer, prepared).status == "sent"               # retry with the right one works
    p2 = signer.prepare_send(BOB, 1000)
    assert [approve(signer, p2, w).status for w in ("a", "b", "c")] == ["bad_password", "bad_password", "declined"]
    assert approve(signer, p2).status == "declined"


def test_lockout_after_many_wrong_passwords(setup):
    from policy_wallet import signer as signer_mod
    signer = make_signer(setup["rpc"])
    fails = 0
    while fails < signer_mod.LOCKOUT_AFTER_FAILS:
        p = signer.prepare_send(BOB, 1000)
        for _ in range(min(signer_mod.PASSWORD_ATTEMPTS, signer_mod.LOCKOUT_AFTER_FAILS - fails)):
            approve(signer, p, "wrong")
            fails += 1
        signer.cancel(p.payload["pendingId"])
    p = signer.prepare_send(BOB, 1000)
    assert approve(signer, p).status == "locked"                    # even the right password, for a while
    assert signer.status()["locked"] is True


def test_digest_must_match_what_was_shown(setup):
    from dataclasses import replace
    from approval.models import digest
    signer = make_signer(setup["rpc"])
    prepared = signer.prepare_send(BOB, 1000)
    tampered = replace(prepared, payload={**prepared.payload, "call": {**prepared.payload["call"], "to": CAROL}})
    res = signer.approve_and_send(prepared.payload["pendingId"], digest(tampered), PASSWORD)
    assert res.status == "rejected" and "not the payment you were shown" in res.reason
    assert signer.approve_and_send("pw-unknown", digest(prepared), PASSWORD).status == "rejected"


def test_expired_and_flooded_pending(setup, monkeypatch):
    from policy_wallet import signer as signer_mod
    from policy_wallet.signer import PolicyWalletRefused
    signer = make_signer(setup["rpc"])
    held = [signer.prepare_send(BOB, 1000) for _ in range(signer_mod.MAX_PENDING)]
    with pytest.raises(PolicyWalletRefused, match="waiting for your approval"):
        signer.prepare_send(BOB, 1000)
    real = time.time
    monkeypatch.setattr(signer_mod.time, "time", lambda: real() + signer_mod.PENDING_TTL_S + 1)
    res = approve(signer, held[0])
    assert res.status == "rejected" and "approval window closed" in res.reason
    signer.prepare_send(BOB, 1000)                                   # expired ones no longer count


def test_signer_policy_and_onchain_rules_reject(setup):
    from policy_wallet.signer import PolicyWalletRefused
    rpc = setup["rpc"]
    signer = make_signer(rpc)
    nonce = rpc.nonce(setup["session"].address)
    with pytest.raises(PolicyWalletRefused, match="not on this wallet's allow-list"):
        signer.prepare_send(DAVE, 1000)
    with pytest.raises(PolicyWalletRefused, match="per-payment limit"):
        signer.prepare_send(BOB, 3 * 10 ** 18)
    for to, value in ((BOB, True), (BOB, 0), (BOB, -1), ("bob", 1), (BOB, "1")):
        with pytest.raises(PolicyWalletRefused):
            signer.prepare_send(to, value)
    assert rpc.nonce(setup["session"].address) == nonce and signer._pending == {}


def test_onchain_allowlist_alone_decides_and_name_is_display_only(setup):
    """No signer recipient list: an on-chain allowlisted address is payable without a name; a bad name is dropped."""
    signer = make_signer(setup["rpc"])
    p = signer.prepare_send(CAROL, 1000)
    assert p.payload["call"]["recipientName"] is None
    assert any(f"to {CAROL}" in line and "(" not in line.split("to ", 1)[1] for line in p.summary)
    q = signer.prepare_send(CAROL, 1000, "carol‮")              # not printable: not shown
    assert q.payload["call"]["recipientName"] is None
    assert "recipients" not in signer.status()


def test_onchain_daily_limit_is_checked_before_approval(setup):
    from policy_wallet.config import Paths
    from policy_wallet.signer import PolicyWalletRefused
    raw = json.loads(Paths.policy.read_text())
    Paths.policy.write_text(json.dumps({**raw, "dailyLimitEth": "100"}))   # signer looser than the chain (3 ETH/day)
    signer = make_signer(setup["rpc"])
    assert approve(signer, signer.prepare_send(BOB, 2 * 10 ** 18)).status == "sent"
    with pytest.raises(PolicyWalletRefused, match="on-chain daily limit"):
        signer.prepare_send(BOB, 15 * 10 ** 17)


def test_signer_daily_limit_rechecked_at_approval(setup):
    """Two payments prepared side by side cannot together pass the signer's daily limit."""
    from policy_wallet.config import Paths
    raw = json.loads(Paths.policy.read_text())
    Paths.policy.write_text(json.dumps({**raw, "dailyLimitEth": "1"}))
    signer = make_signer(setup["rpc"])
    a, b = signer.prepare_send(BOB, 6 * 10 ** 17), signer.prepare_send(BOB, 6 * 10 ** 17)
    assert approve(signer, a).status == "sent"
    res = approve(signer, b)
    assert res.status == "rejected" and "daily" in res.reason


def test_stolen_session_key_is_capped_onchain(setup):
    """The key itself, used directly against the contract, cannot pay a non-allowlisted address."""
    from policy_wallet import abi
    from policy_wallet.rpc import RpcError
    rpc, session = setup["rpc"], setup["session"]
    attacker = Account.create().address
    with pytest.raises(RpcError) as e:
        rpc.estimate_gas(session.address, setup["wallet"], abi.encode_call("execute", attacker, 10 ** 18))
    assert e.value.revert == "RecipientNotAllowed"


# ---------------------------------------------------------------- freeze

def test_freeze_offchain_blocks_then_onchain_pause(setup):
    from policy_wallet import abi
    from policy_wallet.rpc import RpcError
    from policy_wallet.signer import PolicyWalletRefused
    rpc = setup["rpc"]
    signer = make_signer(rpc)
    signer.freeze_offchain("test")
    with pytest.raises(PolicyWalletRefused, match="wallet is frozen"):
        signer.prepare_send(BOB, 1000)
    res = approve(signer, signer.prepare_pause())
    assert res.status == "sent", res
    rpc.wait_receipt(res.tx_hash)
    assert signer.read("paused")[0] is True and signer.prepare_pause() is None
    with pytest.raises(RpcError) as e:      # even the raw session key cannot spend now
        rpc.estimate_gas(setup["session"].address, setup["wallet"], abi.encode_call("execute", BOB, 1000))
    assert e.value.revert == "WalletPaused"
    with pytest.raises(RpcError):           # and cannot unfreeze
        rpc.estimate_gas(setup["session"].address, setup["wallet"], abi.encode_call("unpause"))


def test_freeze_while_waiting_for_approval_refuses_to_sign(setup):
    rpc = setup["rpc"]
    signer = make_signer(rpc)
    before = rpc.balance(BOB)
    prepared = signer.prepare_send(BOB, 1000)
    signer.freeze_offchain("test")          # the user (or agent) freezes while the approval is on screen
    res = approve(signer, prepared)
    assert res.status == "rejected" and "frozen" in res.reason and "Nothing was sent" in res.reason
    assert rpc.balance(BOB) == before


# ---------------------------------------------------------------- private payments

@pytest.fixture()
def private_setup(setup):
    from policy_wallet.config import Paths
    from policy_wallet.note import test_keys
    owner = setup["owner"]
    vault = owner.deploy(OUT / "PolicyWallet.t.sol" / "MockVault.json", (["uint256"], [NOTE_WEI]))
    owner.call(setup["wallet"], "setPrivateVault", vault, 3 * NOTE_WEI)    # 3 notes per day
    bob_keys = test_keys()
    raw = json.loads(Paths.policy.read_text())
    Paths.policy.write_text(json.dumps({**raw, "privateRecipients": {"bob": bob_keys["pv1"]}}))
    return {**setup, "vault": vault, "bob_keys": bob_keys}


def test_private_payment_lands_in_vault_and_only_bob_can_read_it(private_setup):
    from policy_wallet import abi
    from policy_wallet.note import test_keys, try_decrypt
    rpc = private_setup["rpc"]
    signer = make_signer(rpc)
    bob_before = rpc.balance(BOB)
    prepared = signer.prepare_private("Bob")
    assert any("NOT public: that it is for bob" in line for line in prepared.summary)
    res = approve(signer, prepared)
    assert res.status == "sent", res
    rpc.wait_receipt(res.tx_hash)
    assert rpc.balance(private_setup["vault"]) == NOTE_WEI
    assert rpc.balance(BOB) == bob_before                    # bob's public address receives nothing
    tx = rpc.call("eth_getTransactionByHash", [res.tx_hash])
    pv1 = private_setup["bob_keys"]["pv1"]
    assert pv1[3:67] not in tx["input"] and pv1[67:] not in tx["input"]   # neither half of the pv1 is on-chain
    _, (commitment, ciphertext) = abi.decode_call(tx["input"])
    note = try_decrypt(private_setup["bob_keys"]["encPriv"], ciphertext)
    assert note is not None and int(note["amount"]) == NOTE_WEI
    assert try_decrypt(test_keys()["encPriv"], ciphertext) is None   # someone else cannot read it


def test_private_send_rules(private_setup):
    from policy_wallet.signer import PolicyWalletRefused
    signer = make_signer(private_setup["rpc"])
    with pytest.raises(PolicyWalletRefused, match="not one of your private contacts"):
        signer.prepare_private("carol")
    for _ in range(3):
        assert approve(signer, signer.prepare_private("bob")).status == "sent"
    with pytest.raises(PolicyWalletRefused, match="private daily limit"):    # 4th note
        signer.prepare_private("bob")


def test_private_batch_one_approval_sends_every_note(private_setup):
    """3 notes: one card, one password, three depositToVault transactions on consecutive nonces, each its own note."""
    from policy_wallet import abi
    from policy_wallet.note import try_decrypt
    rpc = private_setup["rpc"]
    signer = make_signer(rpc)
    prepared = signer.prepare_private("bob", 3)
    assert any("3 notes" in line for line in prepared.summary)
    assert len(prepared.payload["batch"]) == 2 and prepared.payload["call"]["notes"] == 3
    res = approve(signer, prepared)
    assert res.status == "sent", res
    hashes = res.extra["tx_hashes"]
    assert len(hashes) == 3 and hashes[0] == res.tx_hash
    commitments = set()
    for h in hashes:
        assert rpc.wait_receipt(h)["status"] == "0x1"
        _, (commitment, ciphertext) = abi.decode_call(rpc.call("eth_getTransactionByHash", [h])["input"])
        assert int(try_decrypt(private_setup["bob_keys"]["encPriv"], ciphertext)["amount"]) == NOTE_WEI
        commitments.add(commitment)
    assert len(commitments) == 3                               # three different notes, not one sent three times
    assert rpc.balance(private_setup["vault"]) == 3 * NOTE_WEI
    out = signer.outcome(prepared.payload["pendingId"])
    assert out["valueWei"] == str(3 * NOTE_WEI) and out["tx_hashes"] == hashes


def test_private_batch_limits(private_setup):
    from policy_wallet.config import MAX_PRIVATE_NOTES
    from policy_wallet.signer import PolicyWalletRefused
    signer = make_signer(private_setup["rpc"])
    with pytest.raises(PolicyWalletRefused, match="private daily limit"):    # 4 notes, 3 allowed today
        signer.prepare_private("bob", 4)
    for bad in (0, MAX_PRIVATE_NOTES + 1, True, 2.0):
        with pytest.raises(PolicyWalletRefused, match="notes"):
            signer.prepare_private("bob", bad)


def test_private_batch_that_stops_part_way_reports_what_went_out(private_setup, monkeypatch):
    """The 2nd note's broadcast never reaches the RPC: the 1st stays sent ("partial", valueWei = one note), the
    3rd is never sent, and the next payment reuses the free nonces."""
    from policy_wallet.rpc import RpcError
    rpc = private_setup["rpc"]
    signer = make_signer(rpc)
    prepared = signer.prepare_private("bob", 3)
    real, calls = rpc.send_raw, []

    def flaky(raw):
        calls.append(raw)
        if len(calls) == 2:
            raise RpcError("connection refused", unreached=True)
        return real(raw)
    monkeypatch.setattr(rpc, "send_raw", flaky)
    res = approve(signer, prepared)
    assert res.status == "partial" and res.extra["notes_sent"] == 1 and len(calls) == 2, res
    assert rpc.wait_receipt(res.tx_hash)["status"] == "0x1"
    out = signer.outcome(prepared.payload["pendingId"])
    assert out["status"] == "partial" and out["valueWei"] == str(NOTE_WEI)
    monkeypatch.setattr(rpc, "send_raw", real)
    again = approve(signer, signer.prepare_private("bob", 2))
    assert again.status == "sent", again
    assert rpc.balance(private_setup["vault"]) == 3 * NOTE_WEI


# ---------------------------------------------------------------- secrets

def test_no_secret_in_audit_results_or_signer_state(setup):
    from policy_wallet.config import Paths
    signer = make_signer(setup["rpc"])
    p = signer.prepare_send(BOB, 1000)
    approve(signer, p, "wrong-password-xyz")
    res = approve(signer, p)
    text = (Paths.audit.read_text() + json.dumps(res.to_json()) + json.dumps(signer.status())
            + json.dumps(p.payload) + repr(vars(signer)))
    for secret in (PASSWORD, "wrong-password-xyz", bytes(setup["session"].key).hex()):
        assert secret not in text and secret not in text.lower()


def test_missing_setup_is_a_clear_error(chain, tmp_path, monkeypatch):
    from policy_wallet.signer import SessionSigner, SignerError
    monkeypatch.setenv("ICEBERG_SESSION_HOME", str(tmp_path))
    with pytest.raises(SignerError, match="Create a new wallet in Admin"):
        SessionSigner(chain)


# ---------------------------------------------------------------- end to end: account -> graph pause -> sign

def test_account_prepares_graph_pauses_and_password_signs(setup):
    from langgraph.graph import END, START, StateGraph
    from langgraph.types import Command
    from types import SimpleNamespace
    from agent.graph import State, _STATE_MODULES
    from core import Wei, parse_address
    from policy_wallet.agent import PolicyWalletAccount
    from policy_wallet.flow import attach_policy_wallet
    from security import RawSegment, Source
    rpc = setup["rpc"]
    signer = make_signer(rpc)
    base = PolicyWalletAccount.connect(signer)
    base.contacts = {"bob": parse_address(BOB)}   # the address book names the recipient on the approval card

    def interpret(state):
        account = base.fresh()
        return {"prepared": account.send_transaction(parse_address(BOB), Wei(10 ** 15)), "wallet": account}

    ledger = []
    connector = SimpleNamespace(security_module=SimpleNamespace(
        ledger=SimpleNamespace(record=lambda ts, amount: ledger.append(amount)),
        # sign-time Cedar re-check (S67-V02): an empty rulebook allows the send
        engine=SimpleNamespace(chain_id=31337),
        check_send=lambda to, amount, chain_id=None: (SimpleNamespace(allowed=True), "")))
    g = StateGraph(State)
    g.add_node("sanitize", lambda s: {})
    g.add_node("interpret", interpret)
    g.add_node("respond", lambda s: {})
    g.add_edge(START, "sanitize")
    g.add_edge("sanitize", "interpret")
    g.add_edge("respond", END)
    app = g.compile(checkpointer=attach_policy_wallet(g, connector, signer, _STATE_MODULES))
    config = {"configurable": {"thread_id": "e2e"}}
    before = rpc.balance(BOB)
    state = app.invoke({"raw_input": [RawSegment(Source.USER, "send 0.001 eth to bob")]}, config)
    preview = state["__interrupt__"][0].value
    assert any("Send 0.001 ETH to bob" in line for line in preview["summary"])
    state = app.invoke(Command(resume={"decision": "approve", "digest": preview["digest"], "acknowledged": []}), config)
    sign = state["__interrupt__"][0].value
    assert signer.approve_and_send(sign["pendingId"], sign["digest"], PASSWORD).status == "sent"
    state = app.invoke(Command(resume="done"), config)
    assert state["pw_result"]["status"] == "sent" and ledger == [Wei(10 ** 15)]
    rpc.wait_receipt(state["pw_result"]["tx_hash"])
    assert rpc.balance(BOB) - before == 10 ** 15
    assert isinstance(state["wallet"], PolicyWalletAccount)       # checkpointed without the signer attached
    for snapshot in app.get_state_history(config):
        assert PASSWORD not in repr(snapshot.values)


# ---------------------------------------------------------------- RPC down at approval

def _unreached():
    from policy_wallet.rpc import RpcError
    return RpcError("RPC 127.0.0.1 unreachable: timed out (3 tries)", unreached=True)


def test_rpc_down_before_signing_keeps_the_payment_open(setup, monkeypatch):
    rpc = setup["rpc"]
    signer = make_signer(rpc)
    prepared = signer.prepare_send(BOB, 10 ** 15)
    nonce = rpc.nonce(setup["session"].address)
    real_post, down = type(rpc)._post, [1]

    def post(self, msg):
        if down:
            down.pop()
            raise _unreached()
        return real_post(self, msg)

    monkeypatch.setattr(type(rpc), "_post", post)
    res = approve(signer, prepared)
    assert res.status == "retry" and "nothing was signed" in res.reason, res
    assert signer.outcome(prepared.payload["pendingId"]) is None          # still waiting, not cancelled
    assert rpc.nonce(setup["session"].address) == nonce
    assert approve(signer, prepared).status == "sent"           # the same card, approved again


def test_rpc_down_at_broadcast_keeps_the_payment_open_and_resends_the_same_bytes(setup, monkeypatch):
    rpc = setup["rpc"]
    signer = make_signer(rpc)
    prepared = signer.prepare_send(BOB, 10 ** 15)
    real_send, sent = type(rpc).send_raw, []

    def send_raw(self, raw):
        sent.append(raw)
        if len(sent) == 1:
            raise _unreached()
        return real_send(self, raw)

    monkeypatch.setattr(type(rpc), "send_raw", send_raw)
    res = approve(signer, prepared)
    assert res.status == "retry" and "nothing was sent" in res.reason, res
    second = approve(signer, prepared)
    assert second.status == "sent" and sent[0] == sent[1]
    assert signer.spent_today() == 10 ** 15                     # counted once, for the real broadcast
