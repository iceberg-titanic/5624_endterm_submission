"""Phone wallets: the phone-bound keystore, the pairing bridge, and the whole path on a local chain.

The end-to-end test runs the phone page's OWN JavaScript (wallet/phone/app.js) in node against the real bridge:
    admin.phone.begin -> phone pairs (creates its secret and guardian key) -> admin.create with the pairing ->
    one-transaction deploy with the phone's guardian and its gas -> pw.login refused until the phone unlocks ->
    pw.phone.begin / phone unlocks / pw.phone.wait -> pw.login -> a payment signed on the PC with the password ->
    the phone freezes the wallet itself (signed in node, sent straight to anvil) -> logout drops the unlock.

Needs: anvil, `forge build` in contracts/, node and wallet/node_modules (as test_setup_e2e). Nothing leaves 127.0.0.1.
"""

# TUNABLE PARAMETERS
PASSWORD = "correct horse battery"
SETUP = {"per_tx": "0.5", "daily": "1", "days": 7, "fund": "2", "gas": "0.1", "guardian_gas": "0.05"}

import hashlib
import json
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from tests.unit.test_policy_wallet import test_setup_e2e as e2e
from tests.unit.test_policy_wallet.test_setup_e2e import app, chain  # noqa: F401 - fixtures

ROOT = (Path(__file__).resolve().parents[3] / "source")
WALLET_JS = ROOT / "wallet"
PAGE = ROOT / "src" / "iceberg_engine" / "phone_page.html"
ETH = 10 ** 18

needs_chain = pytest.mark.skipif(
    not Path(e2e.ANVIL).exists() or not e2e.ARTIFACT.exists() or e2e.NODE is None or not (WALLET_JS / "node_modules").is_dir(),
    reason="needs anvil, `forge build` in contracts/, node and wallet/node_modules")


# ---------------------------------------------------------------- keystore

def test_phone_bound_keystore_needs_password_and_secret(monkeypatch):
    from policy_wallet import keystore
    monkeypatch.setattr(keystore, "SCRYPT_N", 2 ** 10)
    key, secret, addr = bytes(range(32)), bytes(range(32, 64)), "0x" + "ab" * 20
    ks = keystore.Keystore(addr, keystore.encrypt_key(key, PASSWORD, addr, secret))
    assert ks.needs_phone
    assert keystore.decrypt_key(ks, PASSWORD, secret) == key
    for password, s in ((PASSWORD, None), (PASSWORD, bytes(32)), ("wrong password!", secret)):
        with pytest.raises(keystore.KeystoreError):
            keystore.decrypt_key(ks, password, s)
    # A plain keystore is unchanged: no marker, and a phone secret passed by mistake is ignored.
    plain = keystore.Keystore(addr, keystore.encrypt_key(key, PASSWORD, addr))
    assert not plain.needs_phone and "unlock" not in plain.raw
    assert keystore.decrypt_key(plain, PASSWORD) == keystore.decrypt_key(plain, PASSWORD, secret) == key
    # The marker cannot be stripped to skip the phone: the AES key differs, so the tag check fails.
    stripped = keystore.Keystore(addr, {k: v for k, v in ks.raw.items() if k != "unlock"})
    with pytest.raises(keystore.KeystoreError):
        keystore.decrypt_key(stripped, PASSWORD)


def test_phone_unlock_expires_and_forgets(monkeypatch):
    from policy_wallet import phone_unlock
    phone_unlock.forget()
    now = [1000.0]
    monkeypatch.setattr(phone_unlock.time, "monotonic", lambda: now[0])
    assert phone_unlock.put("0xAbC", bytes(32), hours=1) == 3600
    assert phone_unlock.secret_for("0xabc") == bytes(32) and phone_unlock.seconds_left("0xABC") == 3600
    now[0] += 3600
    assert phone_unlock.secret_for("0xabc") is None and phone_unlock.seconds_left("0xabc") == 0
    phone_unlock.put("0xabc", bytes(32))
    phone_unlock.forget("0xABC")
    assert phone_unlock.secret_for("0xabc") is None


# ---------------------------------------------------------------- the built page

def test_phone_page_is_built_from_the_current_sources():
    lf = lambda p: p.read_bytes().replace(b"\r\n", b"\n")   # noqa: E731
    want = hashlib.sha256(lf(WALLET_JS / "phone" / "app.js") + lf(WALLET_JS / "phone" / "index.html")).hexdigest()
    got = re.match(r"<!-- built by wallet/scripts/build-phone.mjs; source-sha256: ([0-9a-f]{64}) -->", PAGE.read_text(encoding="utf-8"))
    assert got and got[1] == want, "wallet/phone changed: rebuild with `node scripts/build-phone.mjs` in wallet/"


# The page's own storage code (wallet/phone/app.js) run in node: what reaches localStorage and the backup.
_STORE_JS = r"""
import * as P from "./phone/app.js";
const out = {};
const kdf = { ...P.newKdf(), logN: 10 };                         // cheap scrypt for the test
const secret = "ab".repeat(32), guardianKey = "0x" + "cd".repeat(32);
const store = { kdf, rpc: {}, wallets: { "00112233aabbccdd": { label: "W", chainId: 31337, guardian: "0x" + "11".repeat(20), wallet: null, secret, guardianKey } } };
try { P.sealedStore(store, null); out.noKey = "written"; } catch (e) { out.noKey = e.message; }
const key = await P.openStore(store, "correct horse");
const text = JSON.stringify(P.sealedStore(store, key));
out.clearInText = text.includes(secret) || text.includes(guardianKey.slice(2));
const back = JSON.parse(text);
out.stored = Object.keys(back.wallets["00112233aabbccdd"]).sort();
try { await P.openStore(back, "wrong horse!"); out.wrong = "opened"; } catch (e) { out.wrong = e.message; }
out.untouched = back.wallets["00112233aabbccdd"].secret === undefined;
const moved = { kdf, wallets: { "ffffffffffffffff": back.wallets["00112233aabbccdd"] } };
try { P.openWith(moved, key); out.moved = "opened"; } catch (e) { out.moved = e.message; }
await P.openStore(back, "correct horse");
const w = back.wallets["00112233aabbccdd"];
out.reopened = w.secret === secret && w.guardianKey === guardianKey;
console.log(JSON.stringify(out));
"""


@pytest.mark.skipif(e2e.NODE is None or not (WALLET_JS / "node_modules").is_dir(), reason="needs node and wallet/node_modules")
def test_phone_storage_seals_the_secret_and_guardian_key():
    r = subprocess.run([e2e.NODE, "--input-type=module", "-e", _STORE_JS], cwd=WALLET_JS, capture_output=True, text=True,
                       encoding="utf-8", timeout=60)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out == {"noKey": "enter this phone's passphrase first", "clearInText": False,
                   "stored": ["chainId", "guardian", "label", "sealed", "wallet"], "wrong": "wrong passphrase",
                   "untouched": True, "moved": "wrong passphrase", "reopened": True}


# ---------------------------------------------------------------- the bridge alone

@pytest.fixture()
def bridge(monkeypatch):
    from iceberg_engine import phone_bridge
    monkeypatch.setenv("ICEBERG_PHONE_HOST", "127.0.0.1")
    monkeypatch.setenv("ICEBERG_PHONE_PORT", "0")
    b = phone_bridge.PhoneBridge()
    yield b
    if b._server is not None:
        b._server.shutdown()
        b._server.server_close()


def _post(origin: str, path: str, body: str, send_origin: str | None = "same") -> tuple[int, str]:
    import http.client
    u = urlsplit(origin)
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    headers = {"Content-Type": "text/plain"}
    if send_origin:
        headers["Origin"] = origin if send_origin == "same" else send_origin
    c.request("POST", path, body, headers)
    r = c.getresponse()
    return r.status, r.read().decode()


def _as_phone(t, obj: dict) -> str:
    """Encrypt a request the way the phone does (direction "q"); Ticket.seal is the PC's direction."""
    import secrets
    from Crypto.Cipher import ChaCha20_Poly1305
    nonce = secrets.token_bytes(24)
    c = ChaCha20_Poly1305.new(key=t._key, nonce=nonce)
    c.update((t.kid + "q").encode())
    ct, tag = c.encrypt_and_digest(json.dumps(obj).encode())
    return (nonce + ct + tag).hex()


def test_bridge_refuses_what_is_not_from_the_ticket(bridge):
    from iceberg_engine import phone_bridge
    secret = bytes(range(32))
    t = bridge.begin("unlock", {"label": "W", "eid": "00" * 8, "chainId": 31337, "wallet": None, "hours": 8},
                     phone_bridge.check_of(secret))
    origin, path = bridge.origin, f"/api/{t.kid}"
    assert bridge.url(t).endswith("#" + t.token.hex()) and t.token.hex() not in path
    good = _as_phone(t, {"op": "unlock", "secret": secret.hex()})
    assert _post(origin, path, good, send_origin=None)[0] == 403                    # no Origin
    assert _post(origin, path, good, send_origin="http://evil.example")[0] == 403   # another site's page
    assert _post(origin, "/api/" + "0" * 16, good)[0] == 404                        # unknown ticket
    assert _post(origin, path, t.seal({"op": "unlock", "secret": secret.hex()}))[0] == 403   # the PC's own direction replayed
    assert _post(origin, path, "00" * 80)[0] == 403                                 # not encrypted with the ticket's key
    assert t.state == "waiting" and bridge.take(t.kid) is None
    # a wrong phone: refused inside the encrypted reply, the ticket stays open
    code, reply = _post(origin, path, _as_phone(t, {"op": "unlock", "secret": "11" * 32}))
    assert code == 200 and t.state != "done" and bridge.take(t.kid) is None
    # the right one, once
    assert _post(origin, path, good)[0] == 200 and t.state == "done"
    assert bridge.take(t.kid) == (secret, None) and bridge.take(t.kid) is None
    assert _post(origin, path, good)[0] == 410                                      # finished: no second use


def test_bridge_page_has_a_strict_csp(bridge):
    import http.client
    bridge.begin("enroll", {"label": "W", "eid": "00" * 8, "chainId": 31337, "wallet": None})
    u = urlsplit(bridge.origin)
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    c.request("GET", "/p")
    r = c.getresponse()
    body = r.read().decode()
    csp = r.getheader("Content-Security-Policy")
    nonce = re.search(r"script-src 'nonce-([^']+)'", csp)[1]
    assert r.status == 200 and "default-src 'none'" in csp and f'nonce="{nonce}"' in body and "__NONCE__" not in body
    c.request("GET", "/p/../phone_bridge.py")
    assert c.getresponse().status == 404


# ---------------------------------------------------------------- end to end

def _phone(*args) -> dict:
    out = subprocess.run([e2e.NODE, "scripts/phone-client.mjs", *map(str, args)], cwd=WALLET_JS, capture_output=True, encoding="utf-8",
                         text=True, timeout=120)
    assert out.stdout.strip(), out.stderr
    return json.loads(out.stdout.strip().splitlines()[-1])


def _error(engine, op, **params) -> dict:
    out = json.loads(engine.dispatch(json.dumps({"id": 1, "op": op, "params": params}), lambda _: None))
    assert out["kind"] == "error", out
    return out["error"]


def _deploy(engine, rpc, pid: str) -> str:
    import http.client
    from eth_account import Account
    from iceberg_engine.owner_bridge import BRIDGE
    owner = Account.from_key(e2e.OWNER_KEY).address
    out = e2e.call(engine, "admin.chain.begin", id=pid, action="deploy", args={**SETUP, "recipients": [e2e.BOB]})
    u = urlsplit(out["url"])
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    c.request("GET", u.path)
    page = c.getresponse().read().decode()
    assert "Guardian" in page and "paired phone" in page          # the owner sees what the guardian is before signing
    a, data = e2e._page_data(page, owner)
    assert int(a["value"], 16) == int(2.15 * ETH)
    receipt = e2e._owner_send(rpc, data, int(a["value"], 16))
    assert receipt["status"] == "0x1", receipt
    assert e2e._report(out["url"], BRIDGE.origin, {"state": "sent", "hash": receipt["transactionHash"], "account": owner}) == 200
    seen = BRIDGE.get(out["token"]).version
    assert e2e._report(out["url"], BRIDGE.origin, {"state": "confirmed", "hash": receipt["transactionHash"],
                                                   "contract": receipt["contractAddress"]}) == 200
    done = e2e.call(engine, "admin.chain.wait", token=out["token"], seen=seen)
    assert done["state"] == "confirmed" and done["record_error"] is None, done
    return done["recorded"]["wallet"]


@needs_chain
def test_phone_wallet_end_to_end(app, monkeypatch, tmp_path):  # noqa: F811
    from eth_abi import decode
    from iceberg_engine import phone as engine_phone, phone_bridge
    from policy_wallet import phone_unlock
    engine, rpc = app
    monkeypatch.setenv("ICEBERG_PHONE_HOST", "127.0.0.1")
    monkeypatch.setenv("ICEBERG_PHONE_PORT", "0")
    bridge = phone_bridge.PhoneBridge()
    monkeypatch.setattr(phone_bridge, "BRIDGE", bridge)
    monkeypatch.setattr(engine_phone, "BRIDGE", bridge)
    phone_unlock.forget()
    store, other_phone = tmp_path / "phone.json", tmp_path / "other_phone.json"
    try:
        # ---- pair the phone, then create the wallet with that pairing
        t = e2e.call(engine, "admin.phone.begin", label="Phone", chain_id=31337)
        assert _error(engine, "admin.create", label="Phone", password=PASSWORD, chain_id=31337, phone_token=t["token"])["code"] == "refused"
        paired = _phone("ticket", t["url"], store)
        assert paired["ok"], paired
        done = e2e.call(engine, "admin.phone.wait", token=t["token"], seen=-1)
        assert done["state"] == "done" and done["guardian"].lower() == paired["guardian"].lower()
        p = e2e.call(engine, "admin.create", label="Phone", password=PASSWORD, chain_id=31337, phone_token=t["token"])["profile"]
        assert p["phone"]["guardian"].lower() == paired["guardian"].lower()
        assert _error(engine, "admin.create", label="Again", password=PASSWORD, chain_id=31337, phone_token=t["token"])["code"] == "refused"
        folder = Path(tmp_path) / "profiles" / p["id"]
        secret = json.loads(store.read_text())["wallets"][paired["eid"]]["secret"]
        for f in folder.iterdir():                                # the secret is on the phone only
            assert secret not in f.read_text(encoding="utf-8", errors="replace"), f

        # ---- one transaction: deploy, session, recipients, guardian and gas for both keys
        wallet = _deploy(engine, rpc, p["id"])
        guardian = decode(["address"], bytes.fromhex(e2e._view(rpc, wallet, "guardian()")[2:]))[0]
        assert guardian.lower() == paired["guardian"].lower()
        assert rpc.balance(paired["guardian"]) == ETH // 20 and rpc.balance(wallet) == 2 * ETH

        # ---- login needs the phone first; a phone that was never paired cannot unlock
        assert _error(engine, "pw.login", name="Phone", password=PASSWORD)["code"] == "phone_required"
        u = e2e.call(engine, "pw.phone.begin", name="Phone")
        stranger = _phone("ticket", u["url"], other_phone)
        assert not stranger["ok"] and "not paired" in stranger["error"]
        unlocked = _phone("ticket", u["url"], store)
        assert unlocked["ok"], unlocked
        w = e2e.call(engine, "pw.phone.wait", token=u["token"], seen=-1)
        assert w["state"] == "done" and w["unlocked"] and w["seconds"] > 7 * 3600
        assert _error(engine, "pw.login", name="Phone", password="wrong password!!")["code"] == "bad_password"
        status = e2e.call(engine, "pw.login", name="Phone", password=PASSWORD)
        assert status["use"] and status["ready"], status
        assert next(x for x in status["wallets"] if x["id"] == p["id"])["phone_seconds"] > 0

        # ---- a payment: signed on the PC with the password, while the phone's secret is held
        before = rpc.balance(e2e.BOB)
        flow = e2e._pay(engine, e2e.BOB, ETH // 10, "bob")
        out = e2e.call(engine, "pw.approve", flow=flow["id"], digest=flow["preview"]["digest"],
                       acknowledged=flow["preview"]["required_acks"], password=PASSWORD)
        assert out["flow"]["result"]["status"] == "sent", out
        assert rpc.wait_receipt(out["flow"]["result"]["tx_hash"])["status"] == "0x1"
        assert rpc.balance(e2e.BOB) - before == ETH // 10

        # ---- the unlock ends: the next payment cannot be signed even with the right password
        flow = e2e._pay(engine, e2e.BOB, ETH // 10, "bob")
        phone_unlock.forget()
        out = e2e.call(engine, "pw.approve", flow=flow["id"], digest=flow["preview"]["digest"],
                       acknowledged=flow["preview"]["required_acks"], password=PASSWORD)
        assert "phone" in json.dumps(out).lower() and rpc.balance(e2e.BOB) - before == ETH // 10, out

        # ---- the phone freezes the wallet itself: signed in node, sent to the chain, not through the engine
        frozen = _phone("freeze", paired["eid"], rpc.url, store)
        assert frozen["ok"], frozen
        assert decode(["bool"], bytes.fromhex(e2e._view(rpc, wallet, "paused()")[2:]))[0] is True

        # ---- "Log out on PC" from the phone: unlock again, then the phone ends the session by itself
        u = e2e.call(engine, "pw.phone.begin", name="Phone")
        assert _phone("ticket", u["url"], store)["ok"]
        assert e2e.call(engine, "pw.phone.wait", token=u["token"], seen=-1)["unlocked"]
        assert e2e.call(engine, "pw.status")["use"] and phone_unlock.seconds_left(p["session_address"]) > 0
        eid = paired["eid"]
        assert _post(bridge.origin, f"/lock/{eid}", "00" * 32)[0] == 409                       # no challenge asked
        assert _post(bridge.origin, f"/lock/{eid}", "new")[0] == 200
        assert _post(bridge.origin, f"/lock/{eid}", "00" * 32)[0] == 403                       # wrong answer
        assert _post(bridge.origin, f"/lock/{'0' * 16}", "new")[0] == 404                      # not a wallet here
        fake = tmp_path / "fake_phone.json"                                                    # same eid, another secret
        fake.write_text(json.dumps({"wallets": {eid: {"secret": "22" * 32}}, "rpc": {}}))
        assert _phone("lock", eid, bridge.origin, fake) == {"ok": False, "error": "the PC refused (403)"}
        assert e2e.call(engine, "pw.status")["use"] and phone_unlock.seconds_left(p["session_address"]) > 0
        assert _phone("lock", eid, bridge.origin, store) == {"ok": True, "locked": True}
        assert not e2e.call(engine, "pw.status")["use"] and phone_unlock.seconds_left(p["session_address"]) == 0
        assert _error(engine, "pw.login", name="Phone", password=PASSWORD)["code"] == "phone_required"

        e2e.call(engine, "pw.logout")
        assert phone_unlock.seconds_left(p["session_address"]) == 0
    finally:
        if bridge._server is not None:
            bridge._server.shutdown()
            bridge._server.server_close()


@needs_chain
def test_admin_by_phone_end_to_end(app, monkeypatch):  # noqa: F811
    """The admin logs in and deploys with the owner key on the PHONE only: the page's own JS (node) signs the login
    message and sends the deploy to anvil, as MetaMask's browser would; the engine verifies both."""
    from eth_abi import decode
    from eth_account import Account
    from iceberg_engine import auth, phone as engine_phone, phone_bridge
    engine, rpc = app
    monkeypatch.setenv("ICEBERG_PHONE_HOST", "127.0.0.1")
    monkeypatch.setenv("ICEBERG_PHONE_PORT", "0")
    bridge = phone_bridge.PhoneBridge()
    monkeypatch.setattr(phone_bridge, "BRIDGE", bridge)
    monkeypatch.setattr(engine_phone, "BRIDGE", bridge)
    monkeypatch.setattr(auth._A, "phone_kid", None)
    owner = Account.from_key(e2e.OWNER_KEY).address
    try:
        out = e2e.call(engine, "auth.admin.begin", via="phone")
        signed = _phone("admin-login", out["phone_url"], e2e.OWNER_KEY)
        assert signed == {"ok": True, "account": owner}, signed
        done = e2e.call(engine, "auth.admin.wait", token=out["token"], seen=-1)
        assert done["logged_in"] and done["auth"]["admin"] == owner and done["auth"]["admin_via"] == "phone", done

        p = e2e.call(engine, "admin.create", label="ByPhone", password=PASSWORD, chain_id=31337)["profile"]
        act = e2e.call(engine, "admin.chain.begin", id=p["id"], action="deploy", args={**e2e.SETUP, "recipients": [e2e.BOB]})
        assert act["via"] == "phone" and "url" not in act
        sent = _phone("admin-tx", out["phone_url"], e2e.OWNER_KEY, rpc.url)
        assert sent["ok"] and sent["confirmed"] and sent["title"] == "Deploy and set up PolicyWallet", sent
        done = e2e.call(engine, "admin.chain.wait", token=act["token"], seen=-1)
        assert done["state"] == "confirmed" and done["record_error"] is None and done["hash"] == sent["hash"], done
        wallet = done["recorded"]["wallet"]
        assert decode(["address"], bytes.fromhex(e2e._view(rpc, wallet, "owner()")[2:]))[0].lower() == owner.lower()
        assert rpc.balance(wallet) == 2 * ETH
    finally:
        if bridge._server is not None:
            bridge._server.shutdown()
            bridge._server.server_close()
