"""Admin panel ops (src/iceberg_engine/admin.py), wallet profiles (policy_wallet/profiles.py) and the MetaMask
bridge (owner_bridge.py). No chain: the RPC is a fake node answering the PolicyWallet views; no browser opens."""
import http.client
import json
import time
from urllib.parse import urlsplit

import pytest

from agent.wallet_stub import load_address_book as _REAL_LOAD_BOOK

pytest.importorskip("eth_account")
pytest.importorskip("Crypto")

from eth_abi import encode  # noqa: E402

import iceberg_engine  # noqa: E402
from iceberg_engine import admin  # noqa: E402
from iceberg_engine.owner_bridge import BRIDGE  # noqa: E402
from policy_wallet import abi, config, keystore, rpc  # noqa: E402

PASSWORD = "correct horse battery"
OWNER = "0x" + "11" * 20
WALLET = "0x" + "22" * 20
ALICE = "0x" + "33" * 20
CONTRACT = "0x" + "44" * 20
HASH = "0x" + "ab" * 32
SETUP = {"per_tx": "0.01", "daily": "0.05", "days": 30, "recipients": [], "fund": "0", "gas": "0"}


class FakeNode:
    """Answers what admin.py asks: chain id, balances, PolicyWallet views, and one deploy receipt."""

    def __init__(self):
        self.chain = 31337
        self.crawler = {"fallback_provider": "provider.example", "serving_local": True,
                        "served_head": {"number": 1000, "verified": True, "timestamp": 1_800_000_000},
                        "lag_blocks": 0, "stable_peers": 1, "peers": 2}
        self.code = {WALLET.lower(), CONTRACT.lower()}
        self.session_key = "0x" + "00" * 20
        self.session_terms = (2_000_000_000, 5 * 10 ** 16, 10 ** 17)   # session(): expiry, per payment, per day
        self.receipt = {"status": "0x1", "contractAddress": CONTRACT}
        self.allowed = {ALICE.lower()}
        self.head = 1_000
        self.logs = []                 # eth_getLogs answers (filtered by block range and topic0 here)
        self.max_log_range = None      # like hosted RPCs: refuse wider eth_getLogs ranges
        self.calls = []                # (method, params) of every request, to check what leaves the computer
        self.mandates = []
        self.token_limits = {}         # token address (lower) -> (perTx, daily)
        self.router = "0x" + "00" * 20
        self.fees = {}                 # frozenset of two lower-case addresses -> fee
        self.multicall = True          # False: a contract deployed before multicall (the empty batch reverts)
        self.lending_pool = "0x" + "00" * 20
        self.min_hf = 0

    def answer(self, method, params):
        self.calls.append((method, params))
        if method == "eth_blockNumber":
            return hex(self.head)
        if method == "eth_getBlockByNumber":
            return {"number": params[0], "timestamp": hex(1_800_000_000)}
        if method == "eth_getCode":
            return "0x6080" if params[0].lower() in self.code else "0x"
        if method == "eth_getLogs":
            f = params[0]
            lo, hi = int(f["fromBlock"], 16), int(f["toBlock"], 16)
            if self.max_log_range and hi - lo + 1 > self.max_log_range:
                raise rpc.RpcError("query exceeds max block range")
            want = f["topics"][0] if isinstance(f["topics"][0], list) else [f["topics"][0]]
            return [x for x in self.logs if lo <= int(x["blockNumber"], 16) <= hi and x["topics"][0] in want]
        if method == "crawler_walletStatus":
            if self.crawler is None:
                raise rpc.RpcError("Method not found")
            return {"chain_id": self.chain, **self.crawler}
        if method == "eth_chainId":
            return hex(self.chain)
        if method == "eth_getBalance":
            return hex(10 ** 17)
        if method == "eth_getTransactionReceipt":
            return self.receipt
        if method == "eth_call":
            to, data = params[0]["to"].lower(), params[0]["data"]
            if to not in self.code:
                return "0x"
            name = next(n for n, (sig, _) in abi.FUNCTIONS.items() if abi.selector(sig).hex() == data[2:10])
            if name == "multicall":
                if isinstance(self.multicall, Exception):
                    raise self.multicall
                if not self.multicall:
                    raise rpc.RpcError("execution reverted")
                return "0x"
            word = lambda i: "0x" + data[10 + 64 * i + 24:10 + 64 * (i + 1)]   # noqa: E731 - i-th address argument
            values = {
                "owner": [OWNER], "session": [self.session_key, *self.session_terms],
                "remainingToday": [10 ** 17], "paused": [False], "guardian": ["0x" + "00" * 20],
                "privateVault": ["0x" + "00" * 20], "vaultDailyLimit": [0],
                "isAllowedRecipient": ["0x" + data[-40:] in self.allowed],
                "vaultRemainingToday": [0], "spendDay": [1_800_000_000 // 86400], "spentToday": [2 * 10 ** 16],
                "vaultSpendDay": [0], "vaultSpentToday": [0], "mandateCount": [len(self.mandates)],
                "activeMandates": [sum(1 for m in self.mandates if not m[6])],
                "mandates": lambda: list(self.mandates[int(data[10:], 16)]),
                "tokenLimits": lambda: [*self.token_limits.get(word(0).lower(), (0, 0)), 0, 0],
                "swapRouter": [self.router],
                "swapFee": lambda: [self.fees.get(frozenset((word(0).lower(), word(1).lower())), 0)],
                "lendingPool": [self.lending_pool], "minHealthFactor": [self.min_hf],
            }[name]
            values = values() if callable(values) else values
            return "0x" + encode(abi.RETURNS[name], values).hex()
        raise AssertionError(method)

    def post(self, _rpc, message):
        def one(m):
            try:
                return {"jsonrpc": "2.0", "id": m["id"], "result": self.answer(m["method"], m["params"])}
            except rpc.RpcError as e:
                if e.transport:              # no JSON-RPC reply at all
                    raise
                err = {"code": -32000, "message": str(e)}
                if e.data:                   # revert data, as a node returns it
                    err["data"] = e.data
                return {"jsonrpc": "2.0", "id": m["id"], "error": err}
        return [one(m) for m in message] if isinstance(message, list) else one(message)


@pytest.fixture
def node(monkeypatch, tmp_path):
    monkeypatch.setenv("ICEBERG_SESSION_ROOT", str(tmp_path))
    monkeypatch.delenv("ICEBERG_SESSION_HOME", raising=False)
    monkeypatch.setenv("POLICY_WALLET_RPC_URL", "http://127.0.0.1:1/key-in-path")
    monkeypatch.setattr(keystore, "SCRYPT_N", 2 ** 10)          # fast KDF in tests
    monkeypatch.setattr(admin.webbrowser, "open", lambda *a, **k: True)
    book = {}                                  # the address book admin.status lists as recipients
    from agent import wallet_stub
    from core import parse_address
    monkeypatch.setattr(wallet_stub, "load_address_book", lambda *a: {n: parse_address(a) for n, a in book.items()})
    fake = FakeNode()
    fake.book = book
    monkeypatch.setattr(rpc.Rpc, "_post", lambda self, m: fake.post(self, m))
    admin._forget_chain_reads()
    from iceberg_engine import auth
    monkeypatch.setattr(auth._A, "admin", ADMIN)   # admin ops need an admin login (auth.check)
    yield fake
    for a in BRIDGE.open_actions():
        BRIDGE.cancel(a.token)


ids = iter(range(1, 10 ** 6))
ADMIN = OWNER                  # logged in as the on-chain owner of the fake wallets (admin.py: each account sees its own)


def as_admin():
    """What a successful MetaMask admin login does (auth.op_admin_wait): the session is logged out."""
    from iceberg_engine import auth, payments
    payments._logout("logged in as admin")
    auth._A.admin = ADMIN


def call(op, **params):
    out = json.loads(iceberg_engine.dispatch(json.dumps({"id": next(ids), "op": op, "params": params}), lambda _: None))
    return out["result"] if out["kind"] == "result" else {"error": out["error"]}


def new_wallet(label="Ops", chain_id=31337):
    return call("admin.create", label=label, password=PASSWORD, chain_id=chain_id)["profile"]


# ---------------------------------------------------------------- RPC isolation

def test_reading_a_wallet_is_sent_as_that_wallet_not_the_active_one(node, monkeypatch):
    from policy_wallet import config

    active, other = new_wallet("Active")["id"], new_wallet("Other")["id"]
    call("admin.activate", id=active)
    assert config.active_profile() == active
    named = []
    monkeypatch.setattr(rpc.Rpc, "_post", lambda self, m: named.append(self.wallet) or node.post(self, m))
    call("admin.status", id=other)
    call("admin.chain.details", id=other)
    assert named and set(named) == {other}


# ---------------------------------------------------------------- profiles

def test_create_activate_archive(node, tmp_path):
    assert call("admin.create", label="x", password="short", chain_id=31337)["error"]["code"] == "refused"
    assert call("admin.create", label="x", password=PASSWORD, chain_id=1)["error"]["code"] == "refused"
    a, b = new_wallet("Team A"), new_wallet("Team A")
    assert (a["id"], b["id"]) == ("team-a", "team-a-2")
    assert a["session_address"] != b["session_address"]
    ks = json.loads((tmp_path / "profiles" / "team-a" / "session_keystore.json").read_text())
    assert "ciphertext" in json.dumps(ks) and PASSWORD not in json.dumps(ks)

    listing = call("admin.list")
    assert [p["id"] for p in listing["profiles"]] == ["team-a", "team-a-2"]
    assert listing["active"] is None and listing["rpc_host"] == "127.0.0.1"   # never the path (API keys)

    call("admin.activate", id="team-a-2")
    assert config.active_profile() == "team-a-2"
    assert config.home() == tmp_path / "profiles" / "team-a-2"                # the signer follows the active wallet
    assert call("admin.archive", id="team-a-2")["error"]["code"] == "refused"   # active one stays
    call("admin.archive", id="team-a")
    assert [p["id"] for p in call("admin.list")["profiles"]] == ["team-a-2"]
    assert any(p.name.startswith("team-a-") for p in (tmp_path / "profiles" / ".archived").iterdir())
    assert call("admin.activate", id="../etc")["error"]["code"] == "refused"


def test_adopt_legacy(node, tmp_path):
    (tmp_path / "session_keystore.json").write_text(json.dumps({"address": ALICE}))
    (tmp_path / "wallet.json").write_text(json.dumps({"address": WALLET}))
    assert call("admin.list")["legacy"]["wallet"] == WALLET
    p = call("admin.adopt", label="Old")["profile"]
    assert p["active"] and p["wallet"] == WALLET and not (tmp_path / "wallet.json").exists()
    assert call("admin.list")["legacy"] is None


def test_policy_edits(node):
    pid = new_wallet()["id"]
    assert "unknown op" in call("admin.limits", id=pid, per_tx="0.01", daily="0.05")["error"]["message"]   # on-chain only
    assert "error" in call("admin.recipient.add", id=pid, name="alice", address=ALICE)   # the signer list is gone
    node.book["alice"] = ALICE
    call("admin.private.add", id=pid, name="carol", pv1="pv1" + "ab" * 64)
    assert call("admin.private.add", id=pid, name="dan", pv1="pv1zz")["error"]["code"] == "refused"
    st = call("admin.status", id=pid)
    assert [r["name"] for r in st["recipients"]] == ["alice"]
    assert [c["name"] for c in st["private_contacts"]] == ["carol"]
    node.book.clear()
    call("admin.private.remove", id=pid, name="carol")
    st = call("admin.status", id=pid)
    assert st["recipients"] == [] and st["private_contacts"] == []


def test_legacy_signer_recipients_are_ignored_and_dropped(node):
    pid = new_wallet()["id"]
    from policy_wallet import profiles
    policy = profiles.paths_in(profiles.folder(pid)).policy
    raw = json.loads(policy.read_text(encoding="utf-8"))
    policy.write_text(json.dumps({**raw, "recipients": {"bob": ALICE}}), encoding="utf-8")
    assert call("admin.status", id=pid)["recipients"] == []               # not shown: the book is empty
    from policy_wallet import profiles as pr
    pr.set_limits(pid, "0.01", "0.05")                                     # any save rewrites the file without it
    assert "recipients" not in json.loads(policy.read_text(encoding="utf-8"))


def test_freeze_switch(node):
    pid = new_wallet()["id"]
    call("admin.freeze", id=pid)
    assert call("admin.status", id=pid)["profile"]["frozen_offchain"]
    call("admin.unfreeze", id=pid)
    assert not call("admin.status", id=pid)["profile"]["frozen_offchain"]


# ---------------------------------------------------------------- on-chain reads

def test_wallet_use_and_status(node):
    p = new_wallet()
    pid = p["id"]
    assert call("admin.wallet.use", id=pid, address="0x" + "99" * 20)["error"]["code"] == "rpc"   # no code there
    assert call("admin.wallet.use", id=pid, address=p["session_address"])["error"]["code"] in ("refused", "rpc")
    node.chain = 11155111
    assert call("admin.wallet.use", id=pid, address=WALLET)["error"]["code"] == "refused"        # wrong chain
    node.chain = 31337
    assert call("admin.wallet.use", id=pid, address=WALLET.lower())["owner"] == OWNER
    node.book.update(alice=ALICE, bob="0x" + "55" * 20)
    node.session_key = p["session_address"]
    st = call("admin.status", id=pid)
    assert st["rpc_error"] is None, st["rpc_error"]
    c = st["chain"]
    assert c["session_is_ours"] and not c["session_expired"] and c["per_tx_eth"] == "0.05"
    assert c["balance_eth"] == "0.1" and c["vault"] is None and not c["chain_mismatch"]
    # Option C: the address book is listed without on-chain flags, so no contact address is sent to the RPC.
    assert st["recipients"] == [{"name": "alice", "address": ALICE}, {"name": "bob", "address": "0x" + "55" * 20}]
    sent = json.dumps(node.calls).lower()
    assert "33" * 20 not in sent and "55" * 20 not in sent


def test_status_reads_slow_changing_state_once(node, monkeypatch):
    """Public RPCs count every batch item toward their rate limit: a repeat open reads only what moves."""
    p = new_wallet()
    pid = p["id"]
    call("admin.wallet.use", id=pid, address=WALLET)
    node.book["alice"] = ALICE
    sizes = []
    post = node.post
    monkeypatch.setattr(rpc.Rpc, "_post", lambda self, m: sizes.append(len(m) if isinstance(m, list) else 1) or post(self, m))
    first = call("admin.status", id=pid)
    second = call("admin.status", id=pid)
    assert sizes == [10, 5], sizes          # chain id, 2 balances, session, remaining, paused, 4 static
    assert first["chain"] == second["chain"]
    admin._forget_chain_reads()             # an owner action's final state clears the cache (op_chain_wait)
    call("admin.status", id=pid)
    assert sizes[-1] == 10


def test_status_survives_rpc_down(node, monkeypatch):
    pid = new_wallet()["id"]

    def down(self, m):
        raise rpc.RpcError("RPC 127.0.0.1 unreachable")

    monkeypatch.setattr(rpc.Rpc, "_post", down)
    st = call("admin.status", id=pid)
    assert st["chain"] is None and "unreachable" in st["rpc_error"] and st["policy"]["per_tx"]


# ---------------------------------------------------------------- on-chain details

def _log(name, block, index, *topics, data="0x"):
    return {"address": WALLET, "blockNumber": hex(block), "logIndex": hex(index), "data": data, "removed": False,
            "topics": [abi.event_topic(name), *("0x" + t[2:].lower().rjust(64, "0") for t in topics)]}


def _set(addr, block, index, allowed):
    return _log("RecipientSet", block, index, addr, data="0x" + ("1" if allowed else "0").rjust(64, "0"))


def _wallet_with_history(node):
    from iceberg_engine import chain_details
    chain_details.forget()
    p = new_wallet()
    call("admin.wallet.use", id=p["id"], address=WALLET)
    bob, carol = "0x" + "55" * 20, "0x" + "66" * 20
    node.logs = [_log("OwnershipTransferred", 100, 0, "0x" + "00" * 20, OWNER),
                 _set(ALICE, 120, 0, True), _set(bob, 130, 0, True), _set(bob, 140, 1, False),
                 _set(carol, 990, 0, True)]          # carol: newer than CONFIRMATIONS, not cached
    node.allowed = {ALICE.lower(), carol.lower()}
    node.book.update(alice=ALICE)
    node.session_key = p["session_address"]
    return p, bob, carol


def test_chain_details_is_one_exact_snapshot(node):
    from iceberg_engine import chain_details
    p, bob, carol = _wallet_with_history(node)
    node.mandates = [(ALICE, 10 ** 16, 86400, 3, 1, 1_800_000_100, False)]
    node.calls.clear()
    d = call("admin.chain.details", id=p["id"])
    assert "error" not in d, d
    snap = node.head - chain_details.SNAPSHOT_LAG_BLOCKS
    assert d["block"] == snap and d["chain_id"] == 31337 and d["owner"] == OWNER and d["owner_expected"] == OWNER
    # every state read is pinned to the snapshot block, never "latest"
    reads = [prm for m, prm in node.calls if m in ("eth_call", "eth_getBalance", "eth_getCode")]
    assert len(reads) > 15 and all(prm[-1] == hex(snap) for prm in reads)
    s = d["session"]
    assert s["is_ours"] and not s["expired"] and s["per_tx_eth"] == "0.05" and s["spent_today_eth"] == "0.02"
    assert d["code"]["size"] == 2 and d["code"]["hash"].startswith("0x") and d["balance_eth"] == "0.1"
    m = d["mandates"]
    assert m["count"] == 1 and m["active"] == 1 and m["items"][0]["to"] == ALICE and m["items"][0]["paid"] == 1
    a = d["allowlist"]
    assert a["complete"] and a["error"] is None and a["from_block"] == 100
    assert a["entries"] == [{"address": ALICE, "name": "alice"}, {"address": "0x" + "66" * 20, "name": None}]
    # nothing from the address book went out except addresses that are already public on-chain (allowlisted)
    assert "77" * 20 not in json.dumps(node.calls)


def test_chain_details_reads_at_the_block_the_local_rpc_handler_serves(node):
    from iceberg_engine import chain_details
    from policy_wallet import config
    chain_details.forget()
    node.chain = config.SEPOLIA_CHAIN_ID
    p = new_wallet(chain_id=config.SEPOLIA_CHAIN_ID)
    call("admin.wallet.use", id=p["id"], address=WALLET)
    node.logs = [_log("OwnershipTransferred", 100, 0, "0x" + "00" * 20, OWNER), _set(ALICE, 120, 0, True)]
    assert "error" not in call("admin.rpc.set", preset="rpc-handler")
    node.head = 1_003                    # the handler's provider is ahead of the block the handler serves (1000)
    node.calls.clear()
    d = call("admin.chain.details", id=p["id"])
    assert "error" not in d, d
    assert d["block"] == 1_000 and d["block_time"] == "2027-01-15 08:00 UTC"
    # every state read names the served block, so the handler answers it from local state ...
    reads = [prm for m, prm in node.calls if m in ("eth_call", "eth_getBalance", "eth_getCode")]
    assert len(reads) > 15 and all(prm[-1] == hex(1_000) for prm in reads)
    # ... and no block is asked for, which the handler would have to fetch from its provider
    assert not any(m in ("eth_blockNumber", "eth_getBlockByNumber") for m, _ in node.calls)
    assert d["allowlist"]["entries"] == [{"address": ALICE, "name": None}]

    node.crawler["serving_local"] = False    # still syncing: the usual lagged snapshot, which the handler forwards
    chain_details.forget()
    d = call("admin.chain.details", id=p["id"])
    assert "error" not in d, d
    assert d["block"] == node.head - chain_details.SNAPSHOT_LAG_BLOCKS
    call("admin.rpc.reset")


def test_chain_details_finds_deploy_block_then_reuses_it(node, tmp_path):
    from iceberg_engine import chain_details
    from policy_wallet import profiles
    p, bob, carol = _wallet_with_history(node)
    node.book.update(dave="0x" + "77" * 20)       # a contact that is never sent anywhere
    node.max_log_range = 300                     # the provider caps ranges: chunks shrink to fit
    d = call("admin.chain.details", id=p["id"])
    assert d["allowlist"]["complete"], d["allowlist"]
    assert profiles.deploy_block(p["id"], WALLET, 31337) == 100
    assert "77" * 20 not in json.dumps(node.calls)
    # second open: cached up to head - CONFIRMATIONS, only the recent blocks are read again
    node.calls.clear()
    node.logs.append(_set(bob, 995, 0, True))
    node.allowed.add(bob.lower())
    d2 = call("admin.chain.details", id=p["id"])
    assert {e["address"].lower() for e in d2["allowlist"]["entries"]} == {ALICE, carol, bob}
    ranges = [(int(prm[0]["fromBlock"], 16), int(prm[0]["toBlock"], 16)) for m, prm in node.calls if m == "eth_getLogs"]
    assert ranges and min(lo for lo, _ in ranges) > 100, ranges
    # a fresh process (cache gone) starts from the remembered deploy block, not a backward search
    chain_details.forget()
    node.calls.clear()
    call("admin.chain.details", id=p["id"])
    ranges = [(int(prm[0]["fromBlock"], 16), int(prm[0]["toBlock"], 16)) for m, prm in node.calls if m == "eth_getLogs"]
    assert min(lo for lo, _ in ranges) == 100


def test_chain_details_reports_an_incomplete_allowlist(node):
    p, *_ = _wallet_with_history(node)
    node.max_log_range = 10                      # below MIN_LOG_CHUNK_BLOCKS: the RPC refuses every query
    d = call("admin.chain.details", id=p["id"])
    assert "error" not in d, d
    a = d["allowlist"]
    assert not a["complete"] and "refused" in a["error"] and a["entries"] == []
    assert d["owner"] == OWNER                   # the rest of the snapshot is still shown


def test_chain_details_refusals(node):
    from iceberg_engine import chain_details
    chain_details.forget()
    p = new_wallet()
    assert call("admin.chain.details", id=p["id"])["error"]["code"] == "refused"        # no contract yet
    call("admin.wallet.use", id=p["id"], address=WALLET)
    node.chain = 11155111
    assert "chain" in call("admin.chain.details", id=p["id"])["error"]["message"]
    node.chain = 31337
    node.code.discard(WALLET.lower())
    assert call("admin.chain.details", id=p["id"])["error"]["code"] == "refused"        # code gone
    assert call("admin.chain.details", id="nope")["error"]["code"] == "refused"


def test_deploy_records_the_deploy_block(node, monkeypatch):
    from policy_wallet import profiles
    node.receipt = {"status": "0x1", "contractAddress": CONTRACT, "blockNumber": hex(777)}
    pid = new_wallet()["id"]
    admin._deployed(pid, HASH, CONTRACT, OWNER)
    assert profiles.deploy_block(pid, CONTRACT, 31337) == 777
    assert profiles.deploy_block(pid, WALLET, 31337) is None and profiles.deploy_block(pid, CONTRACT, 1) is None


def test_deploy_waits_for_the_state_to_show_the_new_contract(node, monkeypatch):
    """The RPC Handler serves receipts at the verified head and state up to 2 blocks behind: right after the receipt,
    owner() at 'latest' saw no code and the deploy failed with "no PolicyWallet contract" (2026-12-04)."""
    node.code.discard(CONTRACT.lower())
    answer, seen = node.answer, []

    def lagging(method, params):
        if method == "eth_getCode" and params[0].lower() == CONTRACT.lower():
            seen.append(1)
            if len(seen) == 3:                       # the served state reaches the deploy block
                node.code.add(CONTRACT.lower())
        return answer(method, params)

    monkeypatch.setattr(node, "answer", lagging)
    monkeypatch.setattr(admin, "DEPLOY_STATE_POLL_S", 0)
    pid = new_wallet()["id"]
    assert admin._deployed(pid, HASH, CONTRACT, OWNER)["wallet"].lower() == CONTRACT.lower()
    assert len(seen) == 3


def test_deploy_wait_is_bounded(node, monkeypatch):
    node.code.discard(CONTRACT.lower())
    monkeypatch.setattr(admin, "DEPLOY_STATE_POLL_S", 0)
    monkeypatch.setattr(admin, "DEPLOY_STATE_WAIT_S", 0)
    pid = new_wallet()["id"]
    with pytest.raises(iceberg_engine.EngineError, match="no PolicyWallet contract"):
        admin._deployed(pid, HASH, CONTRACT, OWNER)


# ---------------------------------------------------------------- owner actions

def test_owner_action_needs_wallet_and_valid_args(node):
    p = new_wallet()
    pid = p["id"]
    assert call("admin.chain.begin", id=pid, action="pause")["error"]["code"] == "refused"
    call("admin.wallet.use", id=pid, address=WALLET)
    bad = [("set_session", {"per_tx": "0.2", "daily": "0.1", "days": 30}),
           ("set_session", {"per_tx": "0.1", "daily": "0.1", "days": 0}),
           ("set_session", {"per_tx": "x", "daily": "0.1", "days": 3}),
           ("allow", {"address": "0x" + "00" * 20}),
           ("fund", {"amount": "500"}),
           ("selfdestruct", {})]
    for action, args in bad:
        assert "error" in call("admin.chain.begin", id=pid, action=action, args=args), action

    out = call("admin.chain.begin", id=pid, action="set_session", args={"per_tx": "0.01", "daily": "0.05", "days": 7})
    a = BRIDGE.get(out["token"])
    name, (key, expiry, per, day) = abi.decode_call(a.tx["data"])
    assert name == "setSession" and key.lower() == p["session_address"].lower()
    assert (per, day) == (10 ** 16, 5 * 10 ** 16) and abs(expiry - (time.time() + 7 * 86400)) < 60
    assert a.tx["to"] == WALLET and a.tx["owner"] == OWNER and a.tx["chainId"] == 31337
    assert "meta" not in a.public() and "tx" not in a.public()

    gas = call("admin.chain.begin", id=pid, action="gas", args={"amount": "0.01"})
    g = BRIDGE.get(gas["token"])
    assert g.tx["to"] == p["session_address"] and int(g.tx["value"], 16) == 10 ** 16 and g.tx["owner"] is None


def test_deploy_without_bytecode_is_refused(node, monkeypatch):
    pid = new_wallet()["id"]
    monkeypatch.setattr(admin, "BYTECODE_SOURCES", ("contracts/out/no-such-build.json",))   # no artifact, no forge build
    assert call("admin.list")["can_deploy"] is False
    assert "forge build" in call("admin.chain.begin", id=pid, action="deploy", args=SETUP)["error"]["message"]


def test_deploy_sets_everything_up_in_one_transaction(node, monkeypatch):
    """Constructor arguments after the owner word: session key, expiry, limits, recipients, gas; value = fund + gas."""
    from eth_abi import decode
    p = new_wallet()
    node.book["alice"] = ALICE
    monkeypatch.setattr(admin, "_bytecode", lambda: "0x" + "60" * 80)
    args = {**SETUP, "recipients": [ALICE, ALICE.upper().replace("0X", "0x"), WALLET], "fund": "0.2", "gas": "0.01"}
    out = call("admin.chain.begin", id=p["id"], action="deploy", args=args)
    a = BRIDGE.get(out["token"])
    assert a.tx["deploy"] and a.tx["to"] is None and a.tx["owner"] == ADMIN and a.tx["data"] == "0x" + "60" * 80
    assert "signer_limits" not in a.tx                                  # engine-side only, never on the page
    assert int(a.tx["value"], 16) == 21 * 10 ** 16
    owner_word = "00" * 12 + OWNER[2:]                                    # what the page writes in front
    owner_, key, expiry, per, day, recips, gas, guardian, guardian_gas, toks, swaps = decode(admin.SETUP_TYPES, bytes.fromhex(owner_word + a.tx["tail"][2:]))
    assert owner_.lower() == OWNER and key.lower() == p["session_address"].lower()
    assert (per, day, gas) == (10 ** 16, 5 * 10 ** 16, 10 ** 16)
    z = "0x" + "0" * 40
    assert swaps == (z, z, (), z, z, 0)                                  # swaps off, no pairs, lending off
    assert toks == () and (int(guardian, 16), guardian_gas) == (0, 0)                    # not a phone wallet: no guardian at setup
    assert abs(expiry - (time.time() + 30 * 86400)) < 60
    assert [r.lower() for r in recips] == [ALICE, WALLET]                # deduplicated, in order
    assert any("alice" in line for line in a.lines)


def test_deploy_setup_is_validated(node, monkeypatch):
    p = new_wallet()
    monkeypatch.setattr(admin, "_bytecode", lambda: "0x" + "60" * 80)
    bad = [
        {**SETUP, "per_tx": "1", "daily": "0.5"},
        {**SETUP, "days": 0},
        {**SETUP, "recipients": ["0x12"]},
        {**SETUP, "recipients": [p["session_address"]]},
        {**SETUP, "fund": "100"},
        {**SETUP, "recipients": ["0x" + f"{i:040x}" for i in range(1, admin.MAX_SETUP_RECIPIENTS + 2)]},
        {k: v for k, v in SETUP.items() if k != "per_tx"},
    ]
    for args in bad:
        assert "error" in call("admin.chain.begin", id=p["id"], action="deploy", args=args), args
    assert not BRIDGE.open_actions()


def test_older_one_argument_build_is_not_used(node, monkeypatch, tmp_path):
    old = tmp_path / "PolicyWallet.json"
    old.write_text(json.dumps({"bytecode": {"object": "0x" + "60" * 80},
                               "abi": [{"type": "constructor", "inputs": [{"type": "address"}]}]}))
    new = tmp_path / "export.json"
    new.write_text(json.dumps({"bytecode": "0x" + "61" * 80, "constructor": admin.SETUP_ARGS}))
    monkeypatch.setattr(admin, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(admin, "BYTECODE_SOURCES", ("PolicyWallet.json",))
    code, why = admin._artifact()
    assert code is None and "older PolicyWallet build" in why
    assert "older PolicyWallet build" in call("admin.list")["deploy_problem"]
    monkeypatch.setattr(admin, "BYTECODE_SOURCES", ("PolicyWallet.json", "export.json"))
    assert admin._artifact() == ("0x" + "61" * 80, "")


def test_recorded_setup_deploy_sets_the_signer_limits(node, monkeypatch):
    pid = new_wallet()["id"]
    monkeypatch.setattr(admin, "_bytecode", lambda: "0x" + "60" * 80)
    out = call("admin.chain.begin", id=pid, action="deploy", args={**SETUP, "per_tx": "0.02", "daily": "0.07"})
    origin = BRIDGE.origin
    _post(out["url"], {"state": "sent", "hash": HASH, "account": OWNER}, origin)
    seen = BRIDGE.get(out["token"]).version
    node.session_key = call("admin.status", id=pid)["profile"]["session_address"]
    node.session_terms = (2_000_000_000, 2 * 10 ** 16, 7 * 10 ** 16)
    _post(out["url"], {"state": "confirmed", "hash": HASH, "contract": CONTRACT}, origin)
    done = call("admin.chain.wait", token=out["token"], seen=seen)
    assert done["recorded"] and done["record_error"] is None, done
    pol = call("admin.status", id=pid)["policy"]
    assert (pol["per_tx"], pol["daily"]) == ("0.02", "0.07")


def _post(url, body, origin):
    u = urlsplit(url)
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    data = json.dumps(body)
    headers = {"Content-Type": "application/json"}
    if origin:
        headers["Origin"] = origin
    c.request("POST", u.path + "/report", data, headers)
    r = c.getresponse()
    return r.status


def test_bridge_page_and_deploy_flow(node, monkeypatch):
    pid = new_wallet()["id"]
    monkeypatch.setattr(admin, "_bytecode", lambda: "0x" + "60" * 80)
    out = call("admin.chain.begin", id=pid, action="deploy", args=SETUP)
    url, token = out["url"], out["token"]
    assert urlsplit(url).hostname == "127.0.0.1" and out["state"] == "waiting"

    u = urlsplit(url)
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    c.request("GET", u.path)
    r = c.getresponse()
    page = r.read().decode()
    assert r.status == 200 and "script-src 'nonce-" in r.getheader("Content-Security-Policy")
    assert "<script src" not in page and "https://" not in page
    assert BRIDGE.get(token).state == "opened"

    origin = BRIDGE.origin
    assert _post(url, {"state": "sent", "hash": HASH}, None) == 403                      # no Origin
    assert _post(url, {"state": "sent", "hash": HASH}, "http://evil.example") == 403
    assert _post(url, {"state": "confirmed", "contract": CONTRACT}, origin) == 409       # must be sent first
    assert _post(url, {"state": "sent", "hash": "0x12"}, origin) == 400
    assert _post(url, {"state": "sent", "hash": HASH, "account": OWNER}, origin) == 200

    seen = BRIDGE.get(token).version
    assert _post(url, {"state": "confirmed", "hash": HASH, "contract": CONTRACT}, origin) == 200
    done = call("admin.chain.wait", token=token, seen=seen)
    assert done["state"] == "confirmed" and done["record_error"] is None, done
    assert done["recorded"]["wallet"].lower() == CONTRACT.lower()
    assert call("admin.status", id=pid)["profile"]["wallet"].lower() == CONTRACT.lower()


def test_deploy_reported_contract_must_match_receipt(node, monkeypatch):
    pid = new_wallet()["id"]
    monkeypatch.setattr(admin, "_bytecode", lambda: "0x" + "60" * 80)
    out = call("admin.chain.begin", id=pid, action="deploy", args=SETUP)
    origin = BRIDGE.origin
    _post(out["url"], {"state": "sent", "hash": HASH, "account": OWNER}, origin)
    _post(out["url"], {"state": "confirmed", "contract": WALLET}, origin)        # page lies about the address
    done = call("admin.chain.wait", token=out["token"], seen=0)
    assert done["recorded"] is None and "does not match" in done["record_error"]
    assert call("admin.status", id=pid)["profile"]["wallet"] is None


def test_page_can_retry_after_an_error_and_cancel(node):
    p = new_wallet()
    call("admin.wallet.use", id=p["id"], address=WALLET)
    out = call("admin.chain.begin", id=p["id"], action="pause")
    origin = BRIDGE.origin
    assert _post(out["url"], {"state": "opened", "error": "Wrong account\x07"}, origin) == 200
    w = call("admin.chain.wait", token=out["token"], seen=0)
    assert w["state"] == "opened" and w["error"] == "Wrong account"
    call("admin.chain.cancel", token=out["token"])
    assert call("admin.chain.wait", token=out["token"], seen=w["version"])["state"] == "canceled"
    assert _post(out["url"], {"state": "sent", "hash": HASH}, origin) == 409
    assert call("admin.chain.open", token=out["token"])["error"]["code"] == "refused"


def test_closing_the_page_frees_the_owner_buttons(node):
    """The page's pagehide report ends an unsent action at once; its link then serves no page that could send."""
    p = new_wallet()
    call("admin.wallet.use", id=p["id"], address=WALLET)
    out = call("admin.chain.begin", id=p["id"], action="fund", args={"amount": "0.1"})
    u = urlsplit(out["url"])
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    c.request("GET", u.path)
    assert c.getresponse().status == 200
    seen = BRIDGE.get(out["token"]).version
    assert _post(out["url"], {"state": "rejected", "error": "The MetaMask page was closed. Nothing was sent."}, BRIDGE.origin) == 200
    done = call("admin.chain.wait", token=out["token"], seen=seen)
    assert done["state"] == "rejected" and "closed" in done["error"]
    assert not BRIDGE.open_actions()
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    c.request("GET", u.path)
    assert c.getresponse().status == 410


def test_engine_settles_a_sent_tx_when_the_page_is_gone(node, monkeypatch):
    pid = new_wallet()["id"]
    monkeypatch.setattr(admin, "_bytecode", lambda: "0x" + "60" * 80)
    monkeypatch.setattr(admin, "RECEIPT_CHECK_S", 0.05)
    out = call("admin.chain.begin", id=pid, action="deploy", args=SETUP)
    _post(out["url"], {"state": "sent", "hash": HASH, "account": OWNER}, BRIDGE.origin)   # then the tab closes
    v = BRIDGE.get(out["token"]).version
    done = call("admin.chain.wait", token=out["token"], seen=v)
    assert done["state"] == "confirmed" and done["recorded"]["wallet"].lower() == CONTRACT.lower(), done


# ---------------------------------------------------------------- RPC choice

def test_rpc_choice_is_tested_saved_and_never_shown_in_full(node, tmp_path, monkeypatch):
    from policy_wallet import config
    assert call("admin.list")["rpc"]["source"] == "env"
    keyed = "https://sepolia.example.org/v3/SECRET-KEY"
    out = call("admin.rpc.set", url=keyed)
    assert "error" not in out and out["rpc"] == {**out["rpc"], "host": "sepolia.example.org", "source": "saved"}
    assert "SECRET" not in json.dumps(call("admin.list")) and config.rpc_url() == keyed   # saved beats the env var
    assert call("admin.rpc.set", url="http://sepolia.example.org/key")["error"]["code"] == "refused"  # clear-text key
    node.chain = 1
    assert call("admin.rpc.set", url="https://mainnet.example.org")["error"]["code"] == "refused"     # wrong chain
    assert config.rpc_url() == keyed                                                              # unchanged
    node.chain = 31337
    assert call("admin.rpc.set", preset="anvil")["rpc"]["preset"] == "anvil"
    assert call("admin.rpc.set", preset="nope")["error"]["code"] == "bad_request"
    assert call("admin.rpc.reset")["rpc"]["source"] == "env" and not (tmp_path / config.RPC_FILE).exists()


def test_local_rpc_handler_preset_reports_the_crawler(node, monkeypatch):
    from policy_wallet import config

    initial = config.rpc_url()
    presets = call("admin.list")["rpc"]["presets"]
    assert any(preset["id"] == "rpc-handler" for preset in presets)
    assert config.rpc_url() == initial
    assert not any(method == "crawler_walletStatus" for method, _ in node.calls)
    assert call("admin.rpc.set", preset="rpc-handler")["error"]["code"] == "refused"

    node.chain = config.SEPOLIA_CHAIN_ID
    out = call("admin.rpc.set", preset="rpc-handler")
    assert out["rpc"]["preset"] == "rpc-handler"
    assert out["chain_id"] == config.SEPOLIA_CHAIN_ID
    assert config.rpc_url() == "http://127.0.0.1:8000/rpc"
    assert out["rpc"]["crawler"] == {
        "reachable": True, "serving_local": True, "verified": True, "block": 1000, "block_time": 1_800_000_000,
        "lag_blocks": 0, "stable_peers": 1, "peers": 2, "fallback_provider": "provider.example", "egress": None, "broadcast": None,
        "proof_endpoints": None,
    }
    node.crawler["proof_endpoints"] = ["proof.example", "https://x.example/v2/key", 7]   # hosts only, nothing else
    assert call("admin.list")["rpc"]["crawler"]["proof_endpoints"] == ["proof.example"]
    node.crawler["egress"] = {"mode": "direct", "direct_provider_requests": 3, "reason": "not shown"}
    assert call("admin.list")["rpc"]["crawler"]["egress"] == {"mode": "direct", "direct_provider_requests": 3}
    node.crawler["broadcast"] = {"enabled": True, "ready": 2, "direct_broadcasts": 1, "bodies_pulled": 9}
    assert call("admin.list")["rpc"]["crawler"]["broadcast"] == {"ready": 2, "direct_broadcasts": 1}
    node.crawler["broadcast"] = {"enabled": False}
    assert call("admin.list")["rpc"]["crawler"]["broadcast"] is None
    node.crawler["egress"] = {"mode": "<script>", "direct_provider_requests": 3}
    assert call("admin.list")["rpc"]["crawler"]["egress"] is None
    node.crawler["fallback_provider"] = "https://user:key@provider.example/v2/secret"   # never shown in full
    assert call("admin.list")["rpc"]["crawler"]["fallback_provider"] is None
    node.crawler = None
    assert call("admin.list")["rpc"]["crawler"] == {"reachable": False, "note": None}
    monkeypatch.setenv("ICEBERG_RPC_HANDLER_NOTE", "RPC Handler is not built:\n run cargo build")
    assert call("admin.list")["rpc"]["crawler"]["note"] == "RPC Handler is not built: run cargo build"

    call("admin.rpc.reset")
    assert config.rpc_url() == initial


def test_every_chain_call_defaults_to_the_local_rpc_handler(node, monkeypatch):
    from iceberg_engine import admin
    from policy_wallet import config

    monkeypatch.delenv("POLICY_WALLET_RPC_URL", raising=False)
    assert config.DEFAULT_RPC_URL == config.LOCAL_RPC_HANDLER_URL == admin.CRAWLER_RPC_URL
    assert config.rpc_url() == admin.CRAWLER_RPC_URL and config.rpc_source() == "default"
    ids = [preset["id"] for preset in call("admin.list")["rpc"]["presets"]]
    assert ids == ["rpc-handler", "publicnode-sepolia", "anvil"]   # the previous direct-provider setup stays one click away
    view = call("admin.list")["rpc"]
    assert view["external"] is False and view["preset"] == "rpc-handler"
    monkeypatch.setenv("POLICY_WALLET_RPC_URL", "https://provider.example/v2/secret")
    assert call("admin.list")["rpc"]["external"] is True   # the panel warns: a remote operator sees every request
    monkeypatch.delenv("POLICY_WALLET_RPC_URL")
    node.chain = config.SEPOLIA_CHAIN_ID
    out = call("admin.rpc.set", preset="publicnode-sepolia")
    assert out["rpc"]["preset"] == "publicnode-sepolia" and out["rpc"]["external"] is True
    assert "crawler" not in out["rpc"]                    # no handler status for a direct provider
    back = call("admin.rpc.set", preset="rpc-handler")    # and back to the handler in one click
    assert back["rpc"]["preset"] == "rpc-handler" and back["rpc"]["external"] is False
    call("admin.rpc.reset")


# ---------------------------------------------------------------- login (Wallet tab)

@pytest.fixture
def logged_out():
    from iceberg_engine import payments
    payments._P.use, payments._P.login, payments._P.flow = False, None, None
    payments._P.login_fails.clear()
    payments._P.signer, payments._P.signer_key = None, None
    yield payments
    payments._P.use, payments._P.login, payments._P.flow = False, None, None
    payments._P.signer, payments._P.signer_key = None, None


def test_login_by_name_checks_the_password_and_activates(node, logged_out):
    a = new_wallet("Team Pay")
    b = new_wallet("Savings")
    call("admin.wallet.use", id=a["id"], address=WALLET)
    node.session_key = a["session_address"]
    st = call("pw.status")
    assert st["use"] is False and st["login"] is None and st["wallet"] is None   # nothing read while logged out
    assert {w["label"] for w in st["wallets"]} == {"Team Pay", "Savings"}
    assert call("pw.login", name="nobody", password=PASSWORD)["error"]["code"] == "refused"
    assert "no contract" in call("pw.login", name="savings", password=PASSWORD)["error"]["message"]
    assert call("pw.login", name="team pay", password="wrong password!")["error"]["code"] == "bad_password"
    assert config.active_profile() != a["id"] or call("pw.status")["use"] is False
    out = call("pw.login", name="  TEAM PAY ", password=PASSWORD)
    assert out["use"] is True and out["login"]["id"] == a["id"] and config.active_profile() == a["id"]
    assert out["ready"] is True and out["wallet"]["wallet"].lower() == WALLET
    assert logged_out._P.login_fails == {}
    out = call("pw.logout")
    assert out["use"] is False and out["login"] is None


def test_login_locks_after_wrong_passwords(node, logged_out, monkeypatch):
    monkeypatch.setattr(logged_out, "LOGIN_FAILS_BEFORE_LOCK", 2)
    a = new_wallet("Ops")
    call("admin.wallet.use", id=a["id"], address=WALLET)
    node.session_key = a["session_address"]
    assert "1 attempt" in call("pw.login", name="ops", password="bad one")["error"]["message"]
    assert "locked" in call("pw.login", name="ops", password="bad two")["error"]["message"]
    assert call("pw.login", name="ops", password=PASSWORD)["error"]["code"] == "locked"   # even the right one


def test_admin_switching_wallet_logs_out(node, logged_out):
    a, b = new_wallet("One"), new_wallet("Two")
    for w in (a, b):
        call("admin.wallet.use", id=w["id"], address=WALLET)
    node.session_key = a["session_address"]
    assert call("pw.login", name="one", password=PASSWORD)["use"] is True
    assert call("admin.activate", id=b["id"])["error"]["code"] == "forbidden"   # a session cannot use Admin
    as_admin()
    assert call("pw.status")["use"] is False          # an admin login ends the session
    call("admin.activate", id=b["id"])
    assert call("pw.status")["use"] is False


def test_same_name_needs_the_id(node, logged_out):
    a, b = new_wallet("Twin"), new_wallet("Twin")
    for w in (a, b):
        call("admin.wallet.use", id=w["id"], address=WALLET)
    node.session_key = b["session_address"]
    err = call("pw.login", name="twin", password=PASSWORD)["error"]
    assert err["code"] == "refused" and a["id"] in err["message"] and b["id"] in err["message"]
    assert b["id"] != "twin" and call("pw.login", name=b["id"], password=PASSWORD)["login"]["id"] == b["id"]


def test_admin_edits_a_sessions_own_address_book(node, monkeypatch):
    """admin.session_book.*: the admin adds/removes contacts in a session wallet's own book (its contacts.json),
    which is what that session's agent and Cedar check names and extracted recipients against."""
    from agent import wallet_stub
    from policy_wallet import profiles
    monkeypatch.setattr(wallet_stub, "load_address_book", _REAL_LOAD_BOOK)   # the real file, not the fixture's dict
    pid = new_wallet()["id"]
    # "vendor": a name the starting book does not have (a name already in the book is refused, not repointed)
    book = call("admin.session_book.add", id=pid, name="vendor", address=ALICE)["session_book"]
    assert book["own"] and "vendor" in [c["name"] for c in book["contacts"]]
    assert (profiles.folder(pid) / wallet_stub.WALLET_BOOK_FILE).exists()
    assert "vendor" in [c["name"] for c in call("admin.status", id=pid)["session_book"]["contacts"]]
    again = call("admin.session_book.add", id=pid, name="vendor", address="0x" + "44" * 20)["error"]
    assert again["code"] == "refused" and "already in the book" in again["message"]
    assert call("admin.session_book.add", id=pid, name="bad", address="0x12")["error"]["code"] == "refused"
    book = call("admin.session_book.remove", id=pid, name="vendor")["session_book"]
    assert "vendor" not in [c["name"] for c in book["contacts"]]
    as_account(OTHER)
    assert call("admin.session_book.add", id=pid, name="x", address=ALICE)["error"]["message"] == "No such wallet."
    as_account(ADMIN)


# ---------------------------------------------------------------- each admin account sees its own wallets

OTHER = "0x" + "77" * 20


def as_account(account):
    from iceberg_engine import auth
    auth._A.admin = account


def test_another_admin_account_sees_and_touches_none_of_the_first_ones_wallets(node, monkeypatch):
    """acc1 creates a wallet (its deploy fails, e.g. no gas), logs out; acc2 logs in: nothing of acc1's shows."""
    monkeypatch.setattr(admin, "_bytecode", lambda: "0x" + "60" * 80)
    mine = new_wallet("Mine")
    assert mine["admin"].lower() == ADMIN.lower()
    act = call("admin.chain.begin", id=mine["id"], action="deploy", args=SETUP)
    assert [a["token"] for a in call("admin.list")["actions"]] == [act["token"]]
    call("admin.activate", id=mine["id"])

    as_account(OTHER)
    listed = call("admin.list")
    assert listed["profiles"] == [] and listed["active"] is None and listed["actions"] == []
    for op, extra in (("admin.status", {}), ("admin.activate", {}), ("admin.archive", {}), ("admin.freeze", {}),
                      ("admin.unfreeze", {}),
                      ("admin.private.add", {"name": "x", "pv1": "pv1x"}), ("admin.private.remove", {"name": "x"}),
                      ("admin.wallet.use", {"address": WALLET}), ("admin.chain.details", {}),
                      ("admin.chain.begin", {"action": "deploy", "args": SETUP})):
        assert call(op, id=mine["id"], **extra)["error"]["message"] == "No such wallet.", op
    assert call("admin.chain.wait", token=act["token"], seen=-1)["error"]["code"] == "no_action"
    call("admin.chain.cancel", token=act["token"])
    assert BRIDGE.get(act["token"]).state not in ("canceled",)          # acc2 cannot cancel acc1's action
    assert "error" in call("admin.chain.open", token=act["token"])

    theirs = new_wallet("Theirs")
    assert [w["id"] for w in call("admin.list")["profiles"]] == [theirs["id"]]
    as_account(ADMIN)
    assert [w["id"] for w in call("admin.list")["profiles"]] == [mine["id"]]
    assert call("admin.list")["active"] == mine["id"]


def test_a_deployed_wallet_belongs_to_its_on_chain_owner(node):
    from policy_wallet import profiles
    p = new_wallet()
    as_account(OTHER)
    assert call("admin.wallet.use", id=p["id"], address=WALLET)["error"]["message"] == "No such wallet."
    as_account(ADMIN)                                   # the fake contract's owner() is OWNER, which is ADMIN
    assert call("admin.wallet.use", id=p["id"], address=WALLET)["owner"].lower() == OWNER.lower()
    # OTHER's own wallet cannot record a contract owned by someone else: it would then belong to that owner
    as_account(OTHER)
    q = new_wallet("Second")
    out = call("admin.wallet.use", id=q["id"], address=WALLET)
    assert out["error"]["message"].startswith(f"That PolicyWallet's owner is {OWNER}")
    assert profiles.describe(q["id"])["wallet"] is None


def test_a_wallet_from_before_accounts_were_separated_is_shown_to_nobody(node):
    from policy_wallet import profiles
    old = profiles.create("Old", PASSWORD, 31337)                     # no admin recorded, not deployed
    assert old["admin"] is None
    for account in (ADMIN, OTHER):
        as_account(account)
        assert call("admin.list")["profiles"] == []
        assert call("admin.status", id=old["id"])["error"]["message"] == "No such wallet."


def test_each_admin_account_has_its_own_address_book(node, tmp_path):
    from iceberg_engine import auth
    as_account(ADMIN)
    a = auth.admin_folder()
    as_account(OTHER)
    b = auth.admin_folder()
    assert a != b and a.parent == b.parent and a.name == ADMIN.lower() and b.name == OTHER.lower()


def test_set_session_duration_and_onchain_sync_to_signer(node):
    from policy_wallet import config, profiles
    from policy_wallet.signer_policy import SignerPolicy
    pid = new_wallet()["id"]
    call("admin.wallet.use", id=pid, address=WALLET)

    # 1. Configurable session duration in hours + auto-sync to signer_policy.json
    out = call("admin.chain.begin", id=pid, action="set_session", args={"per_tx": "0.03", "daily": "0.09", "duration": 8, "unit": "hours"})
    origin = BRIDGE.origin
    _post(out["url"], {"state": "sent", "hash": HASH, "account": OWNER}, origin)
    seen = BRIDGE.get(out["token"]).version
    node.session_key = call("admin.status", id=pid)["profile"]["session_address"]
    node.session_terms = (int(time.time()) + 8 * 3600, 3 * 10 ** 16, 9 * 10 ** 16)
    _post(out["url"], {"state": "confirmed", "hash": HASH}, origin)
    done = call("admin.chain.wait", token=out["token"], seen=seen)
    assert done["record_error"] is None, done

    pol = call("admin.status", id=pid)["policy"]
    assert (pol["per_tx"], pol["daily"]) == ("0.03", "0.09")
    assert abs(pol["session_expires"] - (time.time() + 8 * 3600)) < 60

    loaded = SignerPolicy.load(config.paths_in(profiles.folder(pid)).policy)
    assert loaded.check_send(10 ** 16, 31337, 0, now=pol["session_expires"] - 1)[0] is True
    assert loaded.check_send(10 ** 16, 31337, 0, now=pol["session_expires"])[0] is False

    # 2. On-chain pause & unpause auto-sync the local PAUSED switch
    p_out = call("admin.chain.begin", id=pid, action="pause")
    _post(p_out["url"], {"state": "sent", "hash": HASH, "account": OWNER}, origin)
    seen = BRIDGE.get(p_out["token"]).version
    _post(p_out["url"], {"state": "confirmed", "hash": HASH}, origin)
    call("admin.chain.wait", token=p_out["token"], seen=seen)
    assert call("admin.status", id=pid)["profile"]["frozen_offchain"] is True

    u_out = call("admin.chain.begin", id=pid, action="unpause")
    _post(u_out["url"], {"state": "sent", "hash": HASH, "account": OWNER}, origin)
    seen = BRIDGE.get(u_out["token"]).version
    _post(u_out["url"], {"state": "confirmed", "hash": HASH}, origin)
    call("admin.chain.wait", token=u_out["token"], seen=seen)
    assert call("admin.status", id=pid)["profile"]["frozen_offchain"] is False

    # 3. Revoking session on-chain expires local signer policy immediately
    r_out = call("admin.chain.begin", id=pid, action="revoke_session")
    _post(r_out["url"], {"state": "sent", "hash": HASH, "account": OWNER}, origin)
    seen = BRIDGE.get(r_out["token"]).version
    node.session_key = "0x" + "00" * 20                  # what revokeSession leaves on-chain
    _post(r_out["url"], {"state": "confirmed", "hash": HASH}, origin)
    call("admin.chain.wait", token=r_out["token"], seen=seen)
    revoked = SignerPolicy.load(config.paths_in(profiles.folder(pid)).policy)
    assert revoked.session_expires_at == 0
    assert revoked.check_send(10 ** 16, 31337, 0)[0] is False


def test_delete_wallet_removes_profile_even_when_active(node):
    from policy_wallet import profiles
    p = new_wallet("DeleteMe")
    pid = p["id"]
    call("admin.activate", id=pid)
    assert call("admin.list")["active"] == pid

    out = call("admin.delete", id=pid)
    assert out == {"ok": True}
    assert call("admin.list")["profiles"] == []
    assert call("admin.list")["active"] is None
    assert not (profiles.profiles_dir() / pid).exists()


def test_delete_wallet_clears_all_session_runs_and_state(node, tmp_path, monkeypatch):
    from agent import runlog
    from iceberg_engine import payments
    from policy_wallet import phone_unlock
    monkeypatch.setattr(runlog, "RUNS_DIR", tmp_path / "runs")
    runlog.RUNS_DIR.mkdir()

    p = new_wallet("WithRuns")
    pid = p["id"]
    call("admin.wallet.use", id=pid, address=WALLET)

    # Create two run files tied to this wallet's session (one by session.id, one by policy_wallet.wallet)
    # and one unrelated run file that must be preserved.
    r1 = runlog.RUNS_DIR / "20261127T120000-aaaaaa.json"
    r2 = runlog.RUNS_DIR / "20261127T120100-bbbbbb.json"
    r3 = runlog.RUNS_DIR / "20261127T120200-cccccc.json"
    r1.write_text(json.dumps({"run_id": "20261127T120000-aaaaaa", "session": {"id": pid}}))
    r2.write_text(json.dumps({"run_id": "20261127T120100-bbbbbb", "policy_wallet": {"wallet": WALLET}}))
    r3.write_text(json.dumps({"run_id": "20261127T120200-cccccc", "session": {"id": "other-wallet"}}))

    payments._P.login_fails[pid] = (3, 9999999999.0)
    phone_unlock.put(p["session_address"], b"\x11" * 32)

    call("admin.delete", id=pid)

    assert not r1.exists()
    assert not r2.exists()
    assert r3.exists()
    assert pid not in payments._P.login_fails
    assert phone_unlock.secret_for(p["session_address"]) is None


def test_session_login_requires_valid_onchain_session(node, logged_out):
    from policy_wallet import profiles
    a = new_wallet("ValidCheck")
    call("admin.wallet.use", id=a["id"], address=WALLET)

    # Not active session key on-chain (node.session_key is 0x00..00)
    err = call("pw.login", name="ValidCheck", password=PASSWORD)["error"]
    assert err["code"] == "refused" and "not active on-chain" in err["message"]

    # Expired locally
    node.session_key = a["session_address"]
    profiles.set_session_expiry(a["id"], 100)
    err = call("pw.login", name="ValidCheck", password=PASSWORD)["error"]
    assert err["code"] == "refused" and "expired" in err["message"]


def test_deploy_confirmed_without_metamask_contract_still_records_from_rpc(node, monkeypatch):
    pid = new_wallet()["id"]
    monkeypatch.setattr(admin, "_bytecode", lambda: "0x" + "60" * 80)
    out = call("admin.chain.begin", id=pid, action="deploy", args=SETUP)
    origin = BRIDGE.origin
    _post(out["url"], {"state": "sent", "hash": HASH, "account": OWNER}, origin)
    seen = BRIDGE.get(out["token"]).version
    # MetaMask mobile may omit `contract` in the confirmed report; engine must read it from its own RPC receipt.
    _post(out["url"], {"state": "confirmed", "hash": HASH}, origin)
    done = call("admin.chain.wait", token=out["token"], seen=seen)
    assert done["recorded"] and done["record_error"] is None, done
    assert done["recorded"]["wallet"].lower() == CONTRACT.lower()
    assert call("admin.status", id=pid)["profile"]["wallet"].lower() == CONTRACT.lower()


def test_any_confirmed_owner_action_copies_the_chain_session_into_the_signer(node):
    """The signer follows the contract, not the form: an allow-recipient transaction confirmed after the limits
    were changed elsewhere (another PC, a block explorer) brings the new limits in; a foreign key -> expired."""
    pid = new_wallet()["id"]
    call("admin.wallet.use", id=pid, address=WALLET)
    me = call("admin.status", id=pid)["profile"]["session_address"]

    def confirm(action, args):
        out = call("admin.chain.begin", id=pid, action=action, args=args)
        _post(out["url"], {"state": "sent", "hash": HASH, "account": OWNER}, BRIDGE.origin)
        seen = BRIDGE.get(out["token"]).version
        _post(out["url"], {"state": "confirmed", "hash": HASH}, BRIDGE.origin)
        return call("admin.chain.wait", token=out["token"], seen=seen)

    node.session_key, node.session_terms = me, (2_000_000_000, 10 ** 16, 4 * 10 ** 16)
    done = confirm("allow", {"address": ALICE})
    assert done["record_error"] is None and done["signer"]["session"] == "active", done
    pol = call("admin.status", id=pid)["policy"]
    assert (pol["per_tx"], pol["daily"], pol["session_expires"]) == ("0.01", "0.04", 2_000_000_000)
    node.session_key = "0x" + "77" * 20                    # someone set another key on-chain
    assert confirm("allow", {"address": ALICE})["signer"] == {"session": "inactive"}
    assert call("admin.status", id=pid)["policy"]["session_expires"] == 0


def test_setup_token_limits_are_validated_and_listed(node, monkeypatch):
    """Todo 13: token limits typed in the setup form. The constructor cannot take them, so the deploy only checks
    and lists them; the UI then sets each with its own token_limits transaction (same code path as Tokens & swaps)."""
    from policy_wallet import assets
    from iceberg_engine import EngineError
    usdc = assets.for_chain(11155111).token("USDC")
    rows = [{"symbol": "USDC", "per_tx": "10", "daily": "50"}, {"symbol": "WETH", "per_tx": "", "daily": ""}]
    (tok, per, day), = admin._setup_tokens(11155111, rows)               # an empty row leaves that token off
    assert tok.symbol == "USDC" and (per, day) == (10 * 10 ** usdc.decimals, 50 * 10 ** usdc.decimals)
    assert admin._setup_tokens(11155111, None) == [] and admin._setup_tokens(11155111, []) == []
    assert admin._setup_tokens(11155111, [{"symbol": "USDC", "per_tx": "0", "daily": "0"}]) == []   # 0 and 0: off
    (_, z1, z2), = admin._setup_tokens(11155111, [{"symbol": "USDC", "per_tx": "0", "daily": "0"}], keep_off=True)
    assert (z1, z2) == (0, 0)                                            # apply: listed, to turn it off
    for bad in ([{"symbol": "USDC", "per_tx": "60", "daily": "50"}],     # per payment above daily
                [{"symbol": "USDC", "per_tx": "5", "daily": ""}],        # only one of the two
                [{"symbol": "NOPE", "per_tx": "1", "daily": "2"}],
                [{"symbol": "USDC", "per_tx": "1", "daily": "2"}] * 2,   # twice
                "USDC"):
        with pytest.raises(EngineError):
            admin._setup_tokens(11155111, bad)
    # a chain without a token list cannot take token limits (anvil: 31337)
    p = new_wallet()
    monkeypatch.setattr(admin, "_bytecode", lambda: "0x" + "60" * 80)
    args = {**SETUP, "tokens": [{"symbol": "USDC", "per_tx": "1", "daily": "2"}]}
    assert "token list" in call("admin.chain.begin", id=p["id"], action="deploy", args=args)["error"]["message"]
    # with a list (Sepolia's), the limits are encoded into the deploy's own constructor arguments
    from eth_abi import decode
    monkeypatch.setattr(admin, "_registry", lambda chain: assets.for_chain(11155111))
    out = call("admin.chain.begin", id=p["id"], action="deploy", args=args)
    a = BRIDGE.get(out["token"])
    *_, toks, _ = decode(admin.SETUP_TYPES, bytes.fromhex("00" * 12 + OWNER[2:] + a.tx["tail"][2:]))
    assert [(t.lower(), x, y) for t, x, y in toks] == [(usdc.address.lower(), 10 ** usdc.decimals, 2 * 10 ** usdc.decimals)]
    assert any("USDC" in line for line in a.lines)


def test_deploy_can_turn_swaps_on_and_allow_pairs(node, monkeypatch):
    """Todo 18: swaps go into the deploy transaction too (constructor `swaps`)."""
    from eth_abi import decode
    from policy_wallet import assets
    reg = assets.for_chain(11155111)
    monkeypatch.setattr(admin, "_registry", lambda chain: reg)
    monkeypatch.setattr(admin, "_bytecode", lambda: "0x" + "60" * 80)
    p = new_wallet()
    args = {**SETUP, "swaps": {"on": True, "pairs": [["USDC", "ETH"]]}}
    a = BRIDGE.get(call("admin.chain.begin", id=p["id"], action="deploy", args=args)["token"])
    *_, (router, weth, pairs, *_lending) = decode(admin.SETUP_TYPES, bytes.fromhex("00" * 12 + OWNER[2:] + a.tx["tail"][2:]))
    assert router.lower() == reg.router.lower() and weth.lower() == reg.weth.address.lower()
    assert [{x.lower(), y.lower()} for x, y, _ in pairs] == [{reg.token("USDC").address.lower(), reg.weth.address.lower()}]
    assert all(fee == reg.fee for *_, fee in pairs) and any("Swaps on" in line for line in a.lines)
    bad = {**SETUP, "swaps": {"on": True, "pairs": [["USDC", "NOPE"]]}}
    assert call("admin.chain.begin", id=p["id"], action="deploy", args=bad)["error"]["code"] == "refused"


def test_apply_sends_every_change_in_one_multicall(node, monkeypatch):
    """One button: ETH session, every token's limits and the swap settings, in ONE owner transaction. Only what
    differs from the contract is sent; with more than one change they go through multicall."""
    from eth_abi import decode
    from policy_wallet import assets
    reg = assets.for_chain(11155111)
    monkeypatch.setattr(admin, "_registry", lambda chain: reg)
    p = new_wallet()
    call("admin.wallet.use", id=p["id"], address=WALLET)
    usdc = reg.token("USDC")
    node.token_limits[usdc.address.lower()] = (10 ** 6, 5 * 10 ** 6)              # USDC already 1 / 5
    tokens = [{"symbol": t.symbol, "per_tx": "1" if t.symbol == "USDC" else "0",
               "daily": "5" if t.symbol == "USDC" else "0"} for t in reg.tokens.values()]
    base = {"per_tx": "0.01", "daily": "0.05", "duration": 7, "unit": "days", "tokens": tokens}

    # nothing but the session differs: a plain setSession, no multicall
    a = BRIDGE.get(call("admin.chain.begin", id=p["id"], action="apply", args=base)["token"])
    assert abi.decode_call(a.tx["data"])[0] == "setSession" and a.tx["to"] == WALLET and a.tx["owner"] == OWNER

    # raise USDC and turn swaps on with one pair: four calls in one transaction
    args = {**base, "tokens": [{**t, "per_tx": "2", "daily": "9"} if t["symbol"] == "USDC" else t for t in tokens],
            "swaps": {"on": True, "pairs": [["USDC", "ETH"]]}}
    a = BRIDGE.get(call("admin.chain.begin", id=p["id"], action="apply", args=args)["token"])
    assert a.tx["data"][:10] == "0x" + abi.selector("multicall(bytes[])").hex()
    (calls,) = decode(["bytes[]"], bytes.fromhex(a.tx["data"][10:]))
    names = [abi.decode_call("0x" + c.hex()) for c in calls]
    assert [n for n, _ in names] == ["setSession", "setTokenLimits", "setSwapRouter", "setSwapPair"]
    assert names[1][1] == (usdc.address, 2 * 10 ** 6, 9 * 10 ** 6)
    assert names[2][1] == (reg.router, reg.weth.address) and names[3][1][2] == reg.fee
    assert any("one transaction" in line for line in a.lines)

    # every field must be a number: a token left empty is refused (the UI asks for 0 to keep it off)
    half = {**args, "tokens": [{**t, "per_tx": "1", "daily": ""} if t["symbol"] == "USDC" else t for t in tokens]}
    assert call("admin.chain.begin", id=p["id"], action="apply", args=half)["error"]["code"] == "refused"

    # a contract without multicall cannot take a batch
    node.multicall = False
    out = call("admin.chain.begin", id=p["id"], action="apply", args=args)
    assert "cannot apply several changes" in out["error"]["message"]

    # only a reasonless revert means "no multicall": an unreachable network or a contract error says what it is
    node.multicall = rpc.RpcError("timed out", transport=True)
    out = call("admin.chain.begin", id=p["id"], action="apply", args=args)
    assert out["error"]["code"] == "rpc" and "reach the network" in out["error"]["message"]
    node.multicall = rpc.RpcError("execution reverted", data="0x" + abi.selector("NotOwner()").hex())
    out = call("admin.chain.begin", id=p["id"], action="apply", args=args)
    assert "not its owner" in out["error"]["message"]


POOL = "0x" + "55" * 20
POOL_WETH = "0x" + "66" * 20
AAVE_USDC = "0x" + "77" * 20
FAUCET = "0x" + "88" * 20


def _lending_registry():
    """Sepolia's token list plus a lending section (made up addresses), whatever wallet/assets.sepolia.json holds."""
    import dataclasses
    from eth_utils import to_checksum_address as cs
    from policy_wallet import assets
    lend = assets.Lending(cs(POOL), cs("0x" + "99" * 20), assets.Token("WETH", cs(POOL_WETH), 18),
                          {"USDC": assets.Token("USDC", cs(AAVE_USDC), 6)}, cs(FAUCET))
    return dataclasses.replace(assets.for_chain(11155111), lending=lend)


def test_deploy_can_turn_lending_on_with_floor_and_borrow_limits(node, monkeypatch):
    from eth_abi import decode
    reg = _lending_registry()
    monkeypatch.setattr(admin, "_registry", lambda chain: reg)
    monkeypatch.setattr(admin, "_bytecode", lambda: "0x" + "60" * 80)
    p = new_wallet()
    args = {**SETUP, "lending": {"on": True, "tokens": [{"symbol": "USDC", "per_tx": "20", "daily": "50"}]}}
    a = BRIDGE.get(call("admin.chain.begin", id=p["id"], action="deploy", args=args)["token"])
    *_, toks, (_, _, _, pool, weth, floor) = decode(admin.SETUP_TYPES, bytes.fromhex("00" * 12 + OWNER[2:] + a.tx["tail"][2:]))
    assert (pool.lower(), weth.lower(), floor) == (POOL, POOL_WETH, 15 * 10 ** 17)     # default floor 1.5
    assert [(t.lower(), x, y) for t, x, y in toks] == [(AAVE_USDC, 20 * 10 ** 6, 50 * 10 ** 6)]   # the AAVE token
    assert any("Lending on" in line for line in a.lines) and any("(Aave test)" in line for line in a.lines)
    for bad in ("0.99", "11", "abc", "1.23456"):
        out = call("admin.chain.begin", id=p["id"], action="deploy",
                   args={**SETUP, "lending": {"on": True, "min_health_factor": bad}})
        assert out["error"]["code"] == "refused", bad
    # off: no pool, the floor word is ignored by the contract
    a = BRIDGE.get(call("admin.chain.begin", id=p["id"], action="deploy", args=SETUP)["token"])
    *_, (_, _, _, pool, _, _) = decode(admin.SETUP_TYPES, bytes.fromhex("00" * 12 + OWNER[2:] + a.tx["tail"][2:]))
    assert int(pool, 16) == 0


def test_apply_sets_the_floor_before_the_pool_and_leaves_lending_alone_without_a_section(node, monkeypatch):
    from eth_abi import decode
    reg = _lending_registry()
    monkeypatch.setattr(admin, "_registry", lambda chain: reg)
    p = new_wallet()
    call("admin.wallet.use", id=p["id"], address=WALLET)
    tokens = [{"symbol": t.symbol, "per_tx": "0", "daily": "0"} for t in reg.tokens.values()]
    base = {"per_tx": "0.01", "daily": "0.05", "duration": 7, "unit": "days", "tokens": tokens}
    node.lending_pool = POOL                              # lending on now: a form without the section keeps it
    a = BRIDGE.get(call("admin.chain.begin", id=p["id"], action="apply", args=base)["token"])
    assert abi.decode_call(a.tx["data"])[0] == "setSession"
    node.lending_pool = "0x" + "00" * 20
    args = {**base, "lending": {"on": True, "min_health_factor": "2",
                                "tokens": [{"symbol": "USDC", "per_tx": "10", "daily": "30"}]}}
    a = BRIDGE.get(call("admin.chain.begin", id=p["id"], action="apply", args=args)["token"])
    (calls,) = decode(["bytes[]"], bytes.fromhex(a.tx["data"][10:]))
    names = [abi.decode_call("0x" + c.hex()) for c in calls]
    assert [n for n, _ in names] == ["setSession", "setMinHealthFactor", "setLendingPool", "setTokenLimits"]
    assert names[1][1] == (2 * 10 ** 18,) and [x.lower() for x in names[2][1]] == [POOL, POOL_WETH]
    assert names[3][1][0].lower() == AAVE_USDC
    node.lending_pool, node.min_hf = POOL, 2 * 10 ** 18   # off again: only the pool goes to zero
    a = BRIDGE.get(call("admin.chain.begin", id=p["id"], action="apply", args={**base, "lending": {"on": False}})["token"])
    (calls,) = decode(["bytes[]"], bytes.fromhex(a.tx["data"][10:]))
    assert [abi.decode_call("0x" + c.hex()) for c in calls][1] == ("setLendingPool", ("0x" + "00" * 20,) * 2)


def test_lending_owner_actions_take_addresses_from_the_registry(node, monkeypatch):
    reg = _lending_registry()
    monkeypatch.setattr(admin, "_registry", lambda chain: reg)
    p = new_wallet()
    call("admin.wallet.use", id=p["id"], address=WALLET)

    def begin(action, **args):
        out = call("admin.chain.begin", id=p["id"], action=action, args=args)
        if "token" not in out:
            return out
        a = BRIDGE.get(out["token"])
        BRIDGE.cancel(a.token)                           # at most MAX_OPEN_ACTIONS open at once
        return a

    a = begin("lending_on")
    assert abi.decode_call(a.tx["data"]) == ("setLendingPool", (reg.lending.pool, reg.lending.weth.address))
    assert abi.decode_call(begin("lending_off").tx["data"])[0] == "setLendingPool"
    assert abi.decode_call(begin("lending_floor", min_health_factor="1.25").tx["data"]) == \
        ("setMinHealthFactor", (125 * 10 ** 16,))
    assert begin("lending_floor", min_health_factor="0.5")["error"]["code"] == "refused"
    name, (tok, per, day) = abi.decode_call(begin("lending_limits", symbol="USDC", per_tx="5", daily="10").tx["data"])
    assert (name, tok.lower(), per, day) == ("setTokenLimits", AAVE_USDC, 5 * 10 ** 6, 10 * 10 ** 6)
    a = begin("faucet_mint", symbol="USDC", amount="25")
    assert a.tx["to"] == reg.lending.faucet and a.tx["owner"] is None
    name, (tok, to, amount) = abi.decode_call(a.tx["data"])
    assert (name, tok.lower(), to.lower(), amount) == ("faucetMint", AAVE_USDC, WALLET, 25 * 10 ** 6)
    assert begin("faucet_mint", symbol="USDC", amount="5000")["error"]["code"] == "refused"
    assert begin("faucet_mint", symbol="DAI", amount="1")["error"]["code"] == "refused"


def test_status_shows_lending_settings(node, monkeypatch):
    reg = _lending_registry()
    monkeypatch.setattr(admin, "_registry", lambda chain: reg)
    p = new_wallet()
    call("admin.wallet.use", id=p["id"], address=WALLET)
    node.lending_pool, node.min_hf = POOL, 15 * 10 ** 17
    node.token_limits[AAVE_USDC] = (10 ** 6, 5 * 10 ** 6)
    admin._forget_chain_reads()
    lend = call("admin.status", id=p["id"])["chain"]["lending"]
    assert lend["lending_support"] and lend["enabled"] and lend["min_health_factor"] == "1.5"
    assert lend["tokens"][0]["label"] == "USDC (Aave test)" and lend["tokens"][0]["per_tx"] == "1"
    assert lend["position"] is None                       # the fake node has no pool contract


def test_default_rpc_address_is_the_one_the_bundled_profile_listens_on():
    import re
    from pathlib import Path
    from policy_wallet import config
    profile = ((Path(__file__).resolve().parents[2] / "source") / "rpc-handler" / "config.iceberg.sepolia.toml").read_text(encoding="utf-8")
    listen = re.search(r'^rpc_listen_addr\s*=\s*"([^"]+)"', profile, re.M).group(1)
    assert config.LOCAL_RPC_HANDLER_URL == f"http://{listen}/rpc"
