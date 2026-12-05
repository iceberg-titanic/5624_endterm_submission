"""Login roles in the native engine (iceberg_engine.auth): nobody / admin (MetaMask signature) / session (wallet
password). Which ops each role may call, the admin login check, History per session, and per-session off-chain
rules that start as a copy of the admin's defaults. No chain: the login page is driven over HTTP like the e2e test."""

# TUNABLE PARAMETERS
PASSWORD = "correct horse battery"
OWNER_KEY = "0x" + "11" * 32
STRANGER_KEY = "0x" + "22" * 32
WALLET = "0x" + "c1" * 20

import http.client
import json
import re
from urllib.parse import urlsplit

import pytest


@pytest.fixture
def eng(monkeypatch, tmp_path):
    import iceberg_engine
    from agent import runlog
    from iceberg_engine import admin, auth, payments
    from policy_wallet import keystore
    from signing import store
    from signing import ledger
    root = tmp_path / "signer"
    monkeypatch.setenv("ICEBERG_SESSION_ROOT", str(root))
    monkeypatch.delenv("ICEBERG_SESSION_HOME", raising=False)
    monkeypatch.setattr(keystore, "SCRYPT_N", 2 ** 10)
    monkeypatch.setattr(admin.webbrowser, "open", lambda *a, **k: True)
    monkeypatch.setattr(store, "RULES_PATH", tmp_path / "rules.json")          # the admin's default rules
    monkeypatch.setattr(ledger, "LEDGER_PATH", tmp_path / "sent_log.json")
    runs = tmp_path / "runs"
    runs.mkdir()
    monkeypatch.setattr(runlog, "RUNS_DIR", runs)
    monkeypatch.setattr(runlog, "list_runs", lambda runs_dir=None, limit=50: sorted(runs.glob("*.json"), reverse=True)[:limit])
    monkeypatch.setattr(payments, "_P", payments._State())
    monkeypatch.setattr(auth._A, "admin", None)
    monkeypatch.setattr(auth._A, "account", None)
    monkeypatch.setattr(iceberg_engine._S, "security_module", None)
    monkeypatch.setattr(iceberg_engine._S, "security_key", None)
    yield iceberg_engine
    from iceberg_engine.owner_bridge import BRIDGE
    for a in BRIDGE.open_actions():
        BRIDGE.cancel(a.token)


ids = iter(range(1, 10 ** 6))


def call(engine, op, **params):
    out = json.loads(engine.dispatch(json.dumps({"id": next(ids), "op": op, "params": params}), lambda _: None))
    return out["result"] if out["kind"] == "result" else {"error": out["error"]}


def _sign_in(engine, key: str, account: str | None = None) -> dict:
    """Drive the login page as MetaMask would: read its message, personal_sign it, report, wait."""
    from eth_account import Account
    from eth_account.messages import encode_defunct
    from iceberg_engine.owner_bridge import BRIDGE
    out = call(engine, "auth.admin.begin")
    u = urlsplit(out["url"])
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    c.request("GET", u.path)
    message = json.loads(re.search(r"const A = (\{.*?\});\n", c.getresponse().read().decode()).group(1))["message"]
    acct = Account.from_key(key)
    sig = "0x" + bytes(acct.sign_message(encode_defunct(text=message)).signature).hex()
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    body = {"state": "signed", "signature": sig, "account": account or acct.address}
    c.request("POST", u.path + "/report", json.dumps(body), {"Content-Type": "application/json", "Origin": BRIDGE.origin})
    assert c.getresponse().status == 200
    return call(engine, "auth.admin.wait", token=out["token"], seen=-1)


def _address(key):
    from eth_account import Account
    return Account.from_key(key).address


def _wallet(engine, label, owner_key=OWNER_KEY):
    """A wallet with a contract recorded (as after a deploy), owned by `owner_key`'s account."""
    from policy_wallet import profiles
    p = profiles.create(label, PASSWORD, 31337)
    folder = profiles.folder(p["id"])
    (folder / "wallet.json").write_text(json.dumps({"address": WALLET, "chainId": 31337, "owner": _address(owner_key)}), encoding="utf-8")
    return p["id"]


def _session(engine, monkeypatch, pid):
    """Logged in to `pid` without an RPC: what pw.login leaves behind (password checked, wallet active)."""
    from iceberg_engine import auth, payments
    from policy_wallet import profiles
    profiles.set_active(pid)
    payments._P.use, payments._P.login = True, pid
    auth.on_session_login()


# ---- which role may call what ----

def test_logged_out_reaches_only_the_login_ops(eng):
    for op in ("run", "history.list", "rules.list", "admin.list", "pw.approve", "pw.book.add", "conv.start"):
        assert call(eng, op)["error"]["code"] == "login_required", op
    assert call(eng, "auth.status")["role"] is None
    assert "wallets" in call(eng, "pw.status")


def test_admin_cannot_run_or_approve_and_a_session_cannot_use_admin(eng, monkeypatch):
    pid = _wallet(eng, "Ops")
    assert _sign_in(eng, OWNER_KEY)["logged_in"]
    for op in ("run", "pw.approve", "pw.book.add", "conv.start", "gmail.connect", "pw.chain.details"):
        assert call(eng, op)["error"]["code"] == "forbidden", op
    assert "profiles" in call(eng, "admin.list")
    _session(eng, monkeypatch, pid)
    assert call(eng, "auth.status")["role"] == "session"
    for op in ("admin.list", "admin.create", "admin.book.add", "admin.chain.begin"):
        assert call(eng, op)["error"]["code"] == "forbidden", op
    for op in ("conv.end", "rules.list", "history.list"):            # reached (may still fail on its own terms)
        assert call(eng, op).get("error", {}).get("code") not in ("forbidden", "login_required"), op


def test_a_run_needs_a_session(eng):
    with pytest.raises(eng.EngineError, match="Log in to a session"):
        eng.execute([], lambda e: None)


# ---- admin login ----

def test_any_account_logs_in_as_itself(eng):
    """No account is registered or remembered: whoever signs logs in, and status names that account."""
    out = _sign_in(eng, OWNER_KEY)
    assert out["logged_in"] and out["auth"]["admin"] == _address(OWNER_KEY)
    call(eng, "auth.logout")
    assert call(eng, "auth.status")["role"] is None
    out = _sign_in(eng, STRANGER_KEY)
    assert out["logged_in"] and out["auth"]["admin"] == _address(STRANGER_KEY)


def test_login_pages_name_no_account(eng, phone):
    _wallet(eng, "Ops")                                # a wallet with an owner does not limit who logs in
    assert "admin_accounts" not in call(eng, "auth.status")
    out = call(eng, "auth.admin.begin")
    u = urlsplit(out["url"])
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    c.request("GET", u.path)
    page = c.getresponse().read().decode()
    assert json.loads(re.search(r"const A = (\{.*?\});\n", page).group(1))["accounts"] == [] and "Sign with" not in page
    call(eng, "auth.admin.cancel", token=out["token"])
    out = call(eng, "auth.admin.begin", via="phone")
    w = _phone_ask(out["phone_url"], {"op": "info"})[1]
    assert _phone_ask(out["phone_url"], {"op": "action", "action": w["actions"][0]["token"]})[1]["tx"]["accounts"] == []
    call(eng, "auth.admin.cancel", token=out["token"])


def test_signature_must_match_the_reported_account_and_is_used_once(eng):
    out = _sign_in(eng, OWNER_KEY, account=_address(STRANGER_KEY))
    assert "not from the connected account" in out["error"]["message"]
    assert call(eng, "auth.status")["role"] is None


def test_admin_login_ends_a_session_and_a_session_login_ends_the_admin(eng, monkeypatch):
    pid = _wallet(eng, "Ops")
    _session(eng, monkeypatch, pid)
    assert _sign_in(eng, OWNER_KEY)["logged_in"]
    assert call(eng, "pw.status")["use"] is False
    _session(eng, monkeypatch, pid)
    assert call(eng, "auth.status")["role"] == "session"


# ---- History per session ----

def _record(engine, run_id, session=None, paid_from=None):
    from agent import runlog
    rec = {"run_id": run_id, "input": [{"source": "user", "content": run_id}]}
    if session:
        rec["session"] = {"id": session, "wallet": None}
    if paid_from:
        rec["policy_wallet"] = {"wallet": paid_from, "result": {"status": "sent"}}
    (runlog.RUNS_DIR / f"{run_id}.json").write_text(json.dumps(rec), encoding="utf-8")


def test_history_is_the_admin_accounts_own_wallets_and_own_runs_for_a_session(eng, monkeypatch):
    a, b = _wallet(eng, "A"), _wallet(eng, "B")
    _record(eng, "20261126T000001-aaaaaa", session=a)
    _record(eng, "20261126T000002-bbbbbb", session=b)
    _record(eng, "20261126T000003-cccccc")                                   # demo-wallet run, no session
    _record(eng, "20261126T000004-dddddd", paid_from=WALLET.upper().replace("0X", "0x"))   # older payment record
    _sign_in(eng, OWNER_KEY)
    # the runs of OWNER's wallets; a run tied to no wallet is shown to no admin account
    assert {r["run_id"] for r in call(eng, "history.list")["runs"]} == {
        "20261126T000001-aaaaaa", "20261126T000002-bbbbbb", "20261126T000004-dddddd"}
    call(eng, "auth.logout")
    _sign_in(eng, STRANGER_KEY)                                               # owns none of them
    assert call(eng, "history.list")["runs"] == []
    assert call(eng, "history.get", run_id="20261126T000001-aaaaaa")["error"]["code"] == "forbidden"
    _session(eng, monkeypatch, a)
    # A's own run and the untagged payment from its contract (both test wallets share WALLET here).
    assert {r["run_id"] for r in call(eng, "history.list")["runs"]} == {"20261126T000001-aaaaaa", "20261126T000004-dddddd"}
    assert call(eng, "history.get", run_id="20261126T000002-bbbbbb")["error"]["code"] == "forbidden"
    assert call(eng, "history.get", run_id="20261126T000001-aaaaaa")["record"]["run_id"] == "20261126T000001-aaaaaa"


# ---- off-chain rules: admin defaults, copied to a session at its first login ----

def test_session_rules_start_as_the_admins_and_are_its_own_after(eng, monkeypatch):
    from signing import store
    pid = _wallet(eng, "Ops")
    _sign_in(eng, OWNER_KEY)
    assert call(eng, "rules.list")["scope"] == "default"
    sm_admin = eng._require_security_module()
    _session(eng, monkeypatch, pid)
    sm_session = eng._require_security_module()
    assert sm_session is not sm_admin and call(eng, "rules.list")["scope"] == "session"
    from policy_wallet import profiles
    own = profiles.folder(pid) / eng.SESSION_RULES_FILE
    assert own.read_bytes() == store.RULES_PATH.read_bytes()                # a copy of the defaults ...
    own.write_text(own.read_text(encoding="utf-8"), encoding="utf-8")
    store.RULES_PATH.unlink()                                               # ... that no longer depends on them
    assert eng._require_security_module() is sm_session


# ---- the admin's address book ----

def test_admin_book_is_its_own(eng, monkeypatch):
    from agent import wallet_stub
    pid = _wallet(eng, "Ops")
    _sign_in(eng, OWNER_KEY)
    out = call(eng, "admin.book.add", name="zed", address="0x" + "ab" * 20)
    assert out["book"]["own"] and any(c["name"] == "zed" for c in out["book"]["contacts"])
    from policy_wallet import profiles
    assert "zed" not in wallet_stub.load_address_book(wallet_stub.book_path(profiles.folder(pid)))
    assert any(r["name"] == "zed" for r in call(eng, "admin.status", id=pid)["recipients"])
    assert not any(c["name"] == "zed" for c in call(eng, "admin.book.remove", name="zed")["book"]["contacts"])


# ---- admin login from the phone (MetaMask on the phone; phone_bridge admin ticket) ----

@pytest.fixture
def phone(eng, monkeypatch):
    from iceberg_engine import auth, phone_bridge
    monkeypatch.setenv("ICEBERG_PHONE_HOST", "127.0.0.1")
    monkeypatch.setenv("ICEBERG_PHONE_PORT", "0")
    b = phone_bridge.PhoneBridge()
    monkeypatch.setattr(phone_bridge, "BRIDGE", b)
    monkeypatch.setattr(auth._A, "phone_kid", None)
    yield b
    if b._server is not None:
        b._server.shutdown()
        b._server.server_close()


def _phone_ask(url: str, obj: dict) -> tuple[int, dict | None]:
    """One request as the phone page sends it: encrypted with the key from the QR link, to /api/<kid>."""
    import hashlib
    import secrets
    from Crypto.Cipher import ChaCha20_Poly1305
    u = urlsplit(url)
    token = bytes.fromhex(u.fragment)
    kid, key = hashlib.sha256(token).digest()[:8].hex(), hashlib.sha256(b"iceberg-phone-v1" + token).digest()
    nonce = secrets.token_bytes(24)
    c = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    c.update((kid + "q").encode())
    ct, tag = c.encrypt_and_digest(json.dumps(obj).encode())
    h = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    h.request("POST", f"/api/{kid}", (nonce + ct + tag).hex(), {"Content-Type": "text/plain", "Origin": f"http://{u.netloc}"})
    r = h.getresponse()
    text = r.read().decode()
    if r.status != 200:
        return r.status, None
    raw = bytes.fromhex(text)
    c = ChaCha20_Poly1305.new(key=key, nonce=raw[:24])
    c.update((kid + "r").encode())
    return 200, json.loads(c.decrypt_and_verify(raw[24:-16], raw[-16:]))


def _phone_sign_in(engine, key: str) -> tuple[dict, dict]:
    """(auth.admin.begin reply, auth.admin.wait reply) for a login signed on the phone with `key`."""
    from eth_account import Account
    from eth_account.messages import encode_defunct
    out = call(engine, "auth.admin.begin", via="phone")
    code, w = _phone_ask(out["phone_url"], {"op": "info"})
    assert code == 200 and w["purpose"] == "admin" and w["admin"] is None and len(w["actions"]) == 1, w
    action = _phone_ask(out["phone_url"], {"op": "action", "action": w["actions"][0]["token"]})[1]
    acct = Account.from_key(key)
    sig = "0x" + bytes(acct.sign_message(encode_defunct(text=action["tx"]["message"])).signature).hex()
    body = {"state": "signed", "signature": sig, "account": acct.address}
    assert _phone_ask(out["phone_url"], {"op": "report", "action": action["token"], "body": body})[1] == {"code": 200, "text": "ok"}
    return out, call(engine, "auth.admin.wait", token=out["token"], seen=-1)


def _loopback(token: str, method: str = "GET", body: str | None = None) -> int:
    from iceberg_engine.owner_bridge import BRIDGE
    u = urlsplit(BRIDGE.url(token))
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    c.request(method, u.path + ("/report" if method == "POST" else ""), body,
              {"Content-Type": "application/json", "Origin": BRIDGE.origin} if body else {})
    return c.getresponse().status


def test_admin_logs_in_from_the_phone_and_owner_actions_go_there(eng, phone):
    pid = _wallet(eng, "Ops")
    owner = _address(OWNER_KEY)
    out = call(eng, "auth.admin.begin", via="phone")
    assert out["via"] == "phone" and "url" not in out and "#" in out["phone_url"]
    # a phone login has no page on this computer, and this computer's page cannot report it
    assert _loopback(out["token"]) == 404
    assert _loopback(out["token"], "POST", json.dumps({"state": "rejected"})) == 403
    call(eng, "auth.admin.cancel", token=out["token"])
    assert _phone_ask(out["phone_url"], {"op": "poll"})[0] == 410            # the ticket ends with its login attempt

    out, done = _phone_sign_in(eng, OWNER_KEY)
    assert done["logged_in"] and done["auth"]["admin"] == owner and done["auth"]["admin_via"] == "phone"
    assert _phone_ask(out["phone_url"], {"op": "poll"})[1]["actions"] == []    # the ticket outlives the login: nothing waits

    act = call(eng, "admin.chain.begin", id=pid, action="pause", args={})
    assert act["via"] == "phone" and "url" not in act and _loopback(act["token"]) == 404
    w = _phone_ask(out["phone_url"], {"op": "poll"})[1]
    assert w["admin"] == owner and [a["token"] for a in w["actions"]] == [act["token"]]
    full = _phone_ask(out["phone_url"], {"op": "action", "action": act["token"]})[1]
    assert full["tx"]["to"] == WALLET and full["tx"]["owner"] == owner and full["title"] == "Freeze wallet on-chain"
    assert call(eng, "admin.chain.wait", token=act["token"], seen=act["version"])["state"] == "opened"   # the PC sees the phone has it
    body = {"state": "rejected", "error": "Rejected on the phone."}
    assert _phone_ask(out["phone_url"], {"op": "report", "action": act["token"], "body": body})[1]["code"] == 200
    assert call(eng, "admin.chain.wait", token=act["token"], seen=-1)["state"] == "rejected"

    call(eng, "auth.logout")
    assert _phone_ask(out["phone_url"], {"op": "poll"})[0] == 410            # logged out: the phone page is cut off


def test_logout_cancels_owner_actions_not_yet_sent(eng, phone):
    pid = _wallet(eng, "Ops")
    _phone_sign_in(eng, OWNER_KEY)
    act = call(eng, "admin.chain.begin", id=pid, action="pause", args={})
    call(eng, "auth.logout")
    assert call(eng, "auth.status")["role"] is None
    from iceberg_engine.owner_bridge import BRIDGE
    assert BRIDGE.get(act["token"]).state == "canceled"                      # nothing of that login can still be signed


def test_phone_login_takes_any_account_and_logout_ends_its_ticket(eng, phone):
    assert _sign_in(eng, OWNER_KEY)["logged_in"]
    call(eng, "auth.logout")
    out, done = _phone_sign_in(eng, STRANGER_KEY)
    assert done["logged_in"] and done["auth"]["admin"] == _address(STRANGER_KEY)
    call(eng, "auth.logout")
    assert _phone_ask(out["phone_url"], {"op": "poll"})[0] == 410


def test_a_phone_owner_action_can_move_to_this_computer(eng, phone):
    pid = _wallet(eng, "Ops")
    out, done = _phone_sign_in(eng, OWNER_KEY)
    assert done["logged_in"]
    act = call(eng, "admin.chain.begin", id=pid, action="pause", args={})
    assert act["via"] == "phone"
    assert call(eng, "admin.chain.open", token=act["token"])["opened"]
    assert call(eng, "admin.chain.wait", token=act["token"], seen=act["version"])["via"] == "browser"
    assert _phone_ask(out["phone_url"], {"op": "poll"})[1]["actions"] == []
    body = {"state": "rejected", "error": "x"}
    assert _phone_ask(out["phone_url"], {"op": "report", "action": act["token"], "body": body})[1]["code"] == 404
    assert _loopback(act["token"]) == 200


def test_a_browser_login_sends_owner_actions_to_this_computer(eng, phone):
    pid = _wallet(eng, "Ops")
    out = _sign_in(eng, OWNER_KEY)
    assert out["logged_in"] and out["auth"]["admin_via"] == "browser"
    act = call(eng, "admin.chain.begin", id=pid, action="pause", args={})
    assert act["via"] == "browser" and act["url"].startswith("http://127.0.0.1:")


def test_browser_admin_can_attach_and_detach_phone_channel(eng, phone):
    pid = _wallet(eng, "Ops")
    out = _sign_in(eng, OWNER_KEY)
    assert out["logged_in"] and out["auth"]["admin_via"] == "browser"

    attached = call(eng, "auth.admin.phone.begin")
    assert attached["auth"]["admin_via"] == "phone" and "phone_url" in attached
    code, w = _phone_ask(attached["phone_url"], {"op": "poll"})
    assert code == 200 and w["admin"].lower() == out["auth"]["admin"].lower()

    act = call(eng, "admin.chain.begin", id=pid, action="pause", args={})
    assert act["via"] == "phone"
    code, w = _phone_ask(attached["phone_url"], {"op": "poll"})
    assert code == 200 and [a["token"] for a in w["actions"]] == [act["token"]]

    detached = call(eng, "auth.admin.phone.end")
    assert detached["auth"]["admin_via"] == "browser"
    assert _phone_ask(attached["phone_url"], {"op": "poll"})[0] == 410


def test_account_create_via_phone_and_isolation(eng, phone):
    from eth_account import Account
    from eth_account.messages import encode_defunct
    from iceberg_engine import accounts

    pid_a = _wallet(eng, "AliceWallet", OWNER_KEY)
    pid_b = _wallet(eng, "BobWallet", "0x" + "22" * 32)

    # 1. Create account A via phone MetaMask + hashed password
    begin = call(eng, "auth.account.create.begin")
    code, info = _phone_ask(begin["phone_url"], {"op": "info"})
    assert code == 200 and info["purpose"] == "account_create"

    acct_a = Account.from_key(OWNER_KEY)
    sig = acct_a.sign_message(encode_defunct(text=info["message"])).signature.hex()
    code, res = _phone_ask(begin["phone_url"], {
        "op": "create", "account": acct_a.address, "signature": "0x" + sig.lstrip("0x"),
        "password": "alice-secret-pw", "label": "Alice",
    })
    assert code == 200 and res["ok"] and res["address"] == acct_a.address

    done = call(eng, "auth.account.create.wait", token=begin["token"], seen=-1)
    assert done["created"] and done["address"] == acct_a.address
    assert call(eng, "auth.status")["account"] is None                       # the phone's request does not log this PC in
    assert call(eng, "auth.account.login", address=acct_a.address, password="alice-secret-pw")["auth"]["account"]["address"] == acct_a.address

    # Password is hashed on disk, never plaintext
    raw_file = accounts._path().read_text(encoding="utf-8")
    assert "alice-secret-pw" not in raw_file

    # Account A sees only A's wallets
    assert [w["id"] for w in call(eng, "pw.status")["wallets"]] == [pid_a]

    # Logging out of account clears the account completely
    out = call(eng, "auth.account.logout")
    assert out["account"] is None and out["role"] is None

    # Wrong password is refused; right password logs in
    assert call(eng, "auth.account.login", address=acct_a.address, password="wrong-pw")["error"]["code"] == "bad_password"
    ok = call(eng, "auth.account.login", address=acct_a.address, password="alice-secret-pw")
    assert ok["auth"]["account"]["address"] == acct_a.address
    # A cannot log into B's wallet
    assert call(eng, "pw.login", name=pid_b, password=PASSWORD)["error"]["message"] == "No such wallet."


def test_phone_login_qr_follows_lan_address(eng, phone, monkeypatch):
    from urllib.error import URLError
    from urllib.parse import urlsplit
    from urllib.request import build_opener, ProxyHandler

    opener = build_opener(ProxyHandler({}))
    begin = call(eng, "auth.admin.begin", via="phone")
    old_link = urlsplit(begin["phone_url"])
    assert old_link.hostname == "127.0.0.1"
    with opener.open(begin["phone_origin"] + "/p", timeout=2) as response:
        assert response.status == 200

    monkeypatch.setenv("ICEBERG_PHONE_HOST", "127.0.0.2")
    refreshed = call(eng, "auth.admin.wait", token=begin["token"], seen=-1)
    new_link = urlsplit(refreshed["phone_url"])
    assert new_link.hostname == "127.0.0.2"
    assert new_link.fragment == old_link.fragment
    assert refreshed["token"] == begin["token"]
    with pytest.raises(URLError):
        opener.open(begin["phone_origin"] + "/p", timeout=2)
    with opener.open(refreshed["phone_origin"] + "/p", timeout=2) as response:
        assert response.status == 200
    assert _phone_ask(refreshed["phone_url"], {"op": "info"})[0] == 200


def test_phone_login_hides_unreachable_qr_until_network_returns(eng, phone, monkeypatch):
    from iceberg_engine import phone_bridge

    begin = call(eng, "auth.admin.begin", via="phone")
    monkeypatch.setattr(phone_bridge, "lan_address", lambda: None)
    offline = call(eng, "auth.admin.wait", token=begin["token"], seen=-1)
    assert offline["phone_url"] is None and offline["phone_origin"] is None
    assert "reconnects" in offline["phone_network_error"]
    assert phone._server is None

    monkeypatch.setattr(phone_bridge, "lan_address", lambda: "127.0.0.1")
    online = call(eng, "auth.admin.wait", token=begin["token"], seen=-1)
    assert online["phone_url"].startswith("http://127.0.0.1:")
    assert online["token"] == begin["token"]
    assert "phone_network_error" not in online


def test_closed_phone_page_is_reported_and_owner_actions_are_refused(eng, phone, monkeypatch):
    """Todo 12: the phone page was closed after login. Nothing would pick an action up, so refuse it up front."""
    from iceberg_engine import phone_bridge
    pid = _wallet(eng, "Ops")
    out, done = _phone_sign_in(eng, OWNER_KEY)
    assert done["auth"]["phone_online"] is True
    monkeypatch.setattr(phone_bridge, "PAGE_STALE_S", -1)                    # no request counts as recent any more
    assert call(eng, "auth.status")["phone_online"] is False
    assert call(eng, "admin.chain.begin", id=pid, action="pause", args={})["error"]["code"] == "phone_offline"
    monkeypatch.setattr(phone_bridge, "PAGE_STALE_S", 30)
    assert _phone_ask(out["phone_url"], {"op": "poll"})[0] == 200            # the page is back: it works again
    assert call(eng, "admin.chain.begin", id=pid, action="pause", args={})["via"] == "phone"


def test_closing_the_phone_page_logs_the_admin_out_and_drops_unsent_work(eng, phone, monkeypatch):
    """Todo 19: the phone holding the owner key closed its page: the admin login ends, owner actions not yet sent are
    canceled, an unaccepted rule change is dropped, and the reason is reported once."""
    from iceberg_engine import auth
    from iceberg_engine.owner_bridge import BRIDGE
    pid = _wallet(eng, "Ops")
    out, done = _phone_sign_in(eng, OWNER_KEY)
    act = call(eng, "admin.chain.begin", id=pid, action="pause", args={})
    call(eng, "rules.list")                                                  # builds this admin's security module
    import iceberg_engine
    assert iceberg_engine._S.security_module is not None
    assert call(eng, "auth.status")["role"] == "admin"                       # page asked recently: still logged in
    monkeypatch.setattr(auth, "PHONE_GONE_LOGOUT_S", -1)                     # the page has gone quiet
    st = call(eng, "auth.status")
    assert st["role"] is None and st["ended"] == "phone"
    assert call(eng, "auth.status")["ended"] is None                         # said once
    assert BRIDGE.get(act["token"]).state == "canceled"
    assert iceberg_engine._S.security_module is None
    assert _phone_ask(out["phone_url"], {"op": "poll"})[0] == 410            # the page is cut off too
    assert call(eng, "admin.list")["error"]["code"] == "login_required"


def test_an_unscanned_phone_qr_does_not_log_the_admin_out(eng, phone, monkeypatch):
    from iceberg_engine import auth
    _sign_in(eng, OWNER_KEY)
    call(eng, "auth.admin.phone.begin")
    monkeypatch.setattr(auth, "PHONE_GONE_LOGOUT_S", -1)
    assert call(eng, "auth.status")["role"] == "admin"


def test_a_new_phone_qr_replaces_a_closed_page(eng, phone, monkeypatch):
    from iceberg_engine import phone_bridge
    pid = _wallet(eng, "Ops")
    _phone_sign_in(eng, OWNER_KEY)
    monkeypatch.setattr(phone_bridge, "PAGE_STALE_S", -1)
    fresh = call(eng, "auth.admin.phone.begin")
    assert fresh["auth"]["phone_online"] is False                           # new QR, not scanned yet
    monkeypatch.setattr(phone_bridge, "PAGE_STALE_S", 30)
    assert _phone_ask(fresh["phone_url"], {"op": "poll"})[0] == 200
    assert call(eng, "admin.chain.begin", id=pid, action="pause", args={})["via"] == "phone"


def test_account_names_are_unique_on_this_computer(eng):
    """Todo 10: a second account with the same name (any case) is refused, whichever way it is created."""
    from iceberg_engine import accounts
    from iceberg_engine import EngineError
    accounts.create(_address(OWNER_KEY), "alice-secret-pw", "Alice")
    with pytest.raises(EngineError, match="already exists"):
        accounts.create(_address(STRANGER_KEY), "bob-secret-pw", " alice ")
    assert len(accounts.list_public()) == 1
    accounts.create(_address(STRANGER_KEY), "bob-secret-pw", "Bob")
    assert len(accounts.list_public()) == 2


def test_lock_challenge_survives_wrong_answers_and_extra_requests(monkeypatch):
    """Todo 14: someone who knows only a wallet's public id must not be able to cancel the real phone's
    "log out on PC" challenge (by asking for more challenges or by answering wrong), and cannot answer one."""
    import hashlib
    import hmac
    from iceberg_engine import phone_bridge
    secret_check = "ab" * 32
    locked = []
    monkeypatch.setattr(phone_bridge, "LOCK_HOOKS", (lambda eid: secret_check if eid == "e1" else None, locked.append))
    b = phone_bridge.PhoneBridge()
    code, nonce = b.lock("e1", "new")
    assert code == 200
    key = hashlib.sha256(b"iceberg-phone-lock" + bytes.fromhex(secret_check)).digest()
    answer = hmac.new(key, bytes.fromhex(nonce), hashlib.sha256).hexdigest()
    for _ in range(3):
        assert b.lock("e1", "00" * 32)[0] == 403                 # wrong answers burn nothing
        assert b.lock("e1", "new")[0] == 200                     # extra challenges do not replace the real one
    assert b.lock("e1", answer) == (200, "locked") and locked == ["e1"]
    assert b.lock("e1", answer)[0] == 403                        # one answer per challenge
    assert b.lock("nope", "new")[0] == 404


def test_idle_connection_to_the_phone_server_is_dropped(phone, monkeypatch):
    import socket
    import time
    from iceberg_engine import phone_bridge
    monkeypatch.setattr(phone_bridge._Handler, "timeout", 0.5)
    phone.origin                                                      # starts the listener
    host, port = phone._server.server_address[:2]
    s = socket.create_connection((host, port))
    s.sendall(b"POST /api/0123456789abcdef HTTP/1.1\r\nContent-Length: 100\r\n")   # headers never finished
    s.settimeout(5)
    t0 = time.monotonic()
    assert s.recv(100) == b"" and time.monotonic() - t0 < 4        # the server closed it
    s.close()


def test_unknown_wallet_ids_do_not_cost_a_disk_read_each(monkeypatch):
    """Todo 14: /lock/<id> needs no ticket, so a flood of ids must not re-read the wallet list every time."""
    from iceberg_engine import phone
    from policy_wallet import profiles
    reads = []
    monkeypatch.setattr(profiles, "list_profiles", lambda: reads.append(1) or [{"phone": {"eid": "e1", "check": "ab" * 32}}])
    monkeypatch.setitem(phone._LOOKUP, "at", 0.0)
    assert phone._check_for("e1") == "ab" * 32
    for i in range(50):
        assert phone._check_for(f"{i:016x}") is None
    assert len(reads) == 1


def test_rpc_choice_is_per_account(eng, monkeypatch):
    """Isolation: an admin's RPC (and its API key) applies to that account only."""
    from policy_wallet import config, rpc
    monkeypatch.setattr(rpc.Rpc, "chain_id", lambda self: 31337)
    default = config.rpc_url()
    assert _sign_in(eng, OWNER_KEY)["logged_in"]
    out = call(eng, "admin.rpc.set", url="https://rpc.example/key-a")
    assert out["rpc"]["host"] == "rpc.example" and config.rpc_url() == "https://rpc.example/key-a"
    call(eng, "auth.logout")
    assert _sign_in(eng, STRANGER_KEY)["logged_in"]
    assert config.rpc_url() == default                                   # B does not inherit A's choice (or its key)
    call(eng, "admin.rpc.set", url="https://rpc.example/key-b")
    call(eng, "admin.rpc.reset")                                         # B resetting touches only B's file
    call(eng, "auth.logout")
    assert _sign_in(eng, OWNER_KEY)["logged_in"] and config.rpc_url() == "https://rpc.example/key-a"


def test_default_rules_are_per_admin_account_and_sessions_inherit_their_owners(eng):
    """Isolation: each admin account has its own default rules and ledger; a new session starts from its owner's."""
    from iceberg_engine import auth, payments
    from policy_wallet import profiles
    pid = _wallet(eng, "Ops", OWNER_KEY)
    assert _sign_in(eng, OWNER_KEY)["logged_in"]
    key_a, rules_a, ledger_a, _, template = eng._security_scope()
    call(eng, "auth.logout")
    r = _sign_in(eng, STRANGER_KEY)
    assert r.get("logged_in"), r
    key_b, rules_b, ledger_b, _, _ = eng._security_scope()
    assert rules_a != rules_b and ledger_a != ledger_b and key_a != key_b
    assert rules_a.parent.name == _address(OWNER_KEY).lower() and rules_b.parent.name == _address(STRANGER_KEY).lower()
    # A's rules diverge from the template; A's wallet session starts from A's rules, not the template or B's
    rules_a.parent.mkdir(parents=True, exist_ok=True)
    rules_a.write_text("A-RULES", encoding="utf-8")
    call(eng, "auth.logout")
    payments._P.use, payments._P.login = True, pid
    _, _, _, _, tpl = eng._security_scope()
    assert tpl == rules_a and tpl.read_text(encoding="utf-8") == "A-RULES"


def test_session_can_call_every_approval_card_op():
    """The approval card's buttons are all session ops (pw.nft_preview was once missing: "view image" was refused)."""
    from iceberg_engine import auth
    for op in ("pw.approve", "pw.decline", "pw.dismiss", "pw.retry", "pw.nft_preview"):
        assert op in auth.SESSION, op


def _own_account(password="old-password-1"):
    from eth_account import Account
    from iceberg_engine import accounts
    return accounts.create(Account.from_key(OWNER_KEY).address, password, "Owner")


def test_phone_admin_changes_own_account_password(eng, phone, monkeypatch):
    import at_rest
    from iceberg_engine import accounts, auth
    monkeypatch.setattr(auth._A, "login_kid", None)
    me = _own_account()
    assert call(eng, "auth.account.login", address=me["address"], password="old-password-1")["auth"]["account"]
    sealed = at_rest.seal("wallet data")             # a file written while logged in
    _, done = _phone_sign_in(eng, OWNER_KEY)
    assert done["auth"]["can_change_password"] is True
    assert call(eng, "admin.account.password", password="short")["error"]["code"] == "refused"
    out = call(eng, "admin.account.password", password="new-password-2")
    assert out["changed"]["address"] == me["address"]
    assert "new-password-2" not in accounts._path().read_text(encoding="utf-8")
    with pytest.raises(Exception):
        accounts.verify_login(me["address"], "old-password-1")
    info = accounts.verify_login(me["address"], "new-password-2")
    assert info["address"] == me["address"]
    at_rest.lock()
    at_rest.unlock(me["address"], info["data_key"])   # the same data key, now wrapped with the new password
    assert at_rest.unseal(sealed) == "wallet data"


def test_phone_admin_without_the_account_logged_in_cannot_change_it(eng, phone, monkeypatch):
    from iceberg_engine import auth
    monkeypatch.setattr(auth._A, "login_kid", None)
    _own_account()
    _, done = _phone_sign_in(eng, OWNER_KEY)
    assert done["auth"]["can_change_password"] is False
    assert call(eng, "admin.account.password", password="new-password-2")["error"]["code"] == "forbidden"


def test_password_change_refused_without_a_phone_signed_login(eng, phone, monkeypatch):
    from iceberg_engine import auth
    monkeypatch.setattr(auth._A, "login_kid", None)
    _own_account()
    assert call(eng, "admin.account.password", password="new-password-2")["error"]["code"] == "login_required"
    out = _sign_in(eng, OWNER_KEY)                                   # browser MetaMask
    assert out["auth"]["can_change_password"] is False
    assert call(eng, "admin.account.password", password="new-password-2")["error"]["code"] == "forbidden"
    call(eng, "auth.admin.phone.begin")                              # a phone attached later: its address is unchecked
    assert call(eng, "admin.account.password", password="new-password-2")["error"]["code"] == "forbidden"


def test_password_change_refused_once_the_phone_page_is_closed(eng, phone, monkeypatch):
    from iceberg_engine import auth, phone_bridge
    monkeypatch.setattr(auth._A, "login_kid", None)
    _own_account()
    _phone_sign_in(eng, OWNER_KEY)
    monkeypatch.setattr(phone_bridge, "PAGE_STALE_S", -1)
    assert call(eng, "admin.account.password", password="new-password-2")["error"]["code"] == "forbidden"
