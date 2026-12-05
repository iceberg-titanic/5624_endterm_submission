# TUNABLE PARAMETERS
ADMIN_DIR = "admin"                # under root(): the admin's own files (address book)
LOGIN_WAIT_SLICE_S = 25            # auth.admin.wait blocks at most this long per call (the UI calls again)
MAX_TOKEN_CHARS = 64
ADMIN_IDLE_TIMEOUT_S = 15 * 60     # an admin login with no admin op for this long is logged out (audit C-V04)
PHONE_GONE_LOGOUT_S = 45           # an admin logged in by phone is logged out once that phone page is silent this long

"""Who is using the app: nobody (login page), the ADMIN, or one SESSION (a PolicyWallet's session key).

    admin    logs in by signing a one-time message in MetaMask (personal_sign), which runs in one of two places
             (auth.admin.begin {via}):
               "phone"    MetaMask's browser on the admin's phone. The UI shows a QR code; the phone page talks to
                          the engine through phone_bridge's encrypted ticket. After the login the same page stays
                          open and receives every owner transaction (admin.chain.begin), so the owner key never
                          has to exist on this computer. The ticket ends with the login.
               "browser"  the MetaMask extension on this computer (owner_bridge's loopback page).
             Any account
             with a valid signature logs in, and the top bar shows that account. No account is remembered between
             logins. Each account sees only its own wallets (admin.py, profiles.belongs_to), its own address book
             (admin_folder), its own default off-chain rules and ledger (admin/<address>/; signer_data/rules.json is only the
             template a new account starts from), its own RPC choice (policy_wallet/config.py rpc_scope) and the runs of
             its own wallets (iceberg_engine._record_filter). The admin cannot run
             requests or approve payments.
    session  logs in with a wallet's name and its session-key password (payments.op_login). It runs requests,
             approves its payments, edits its own off-chain rules and address book, and sees its own runs only.

An admin logged in by phone stays logged in only while that phone's page keeps asking (PHONE_GONE_LOGOUT_S): a
closed page ends the login like a logout, and owner transactions not yet sent and unaccepted rule changes are dropped.

The role is checked here for every op (ROLE_OPS), so a UI bug cannot reach an op of the other role. Logging in as
one logs the other out. Nothing here leaves the machine: the signature is checked locally (no RPC).
"""

import secrets
import threading
import time
from datetime import datetime, timezone

from . import EngineError, _str

PUBLIC = frozenset({
    "status", "models.start", "auth.status", "auth.admin.begin", "auth.admin.wait", "auth.admin.open",
    "auth.admin.cancel", "auth.logout", "auth.account.list", "auth.account.create.begin",
    "auth.account.create.wait", "auth.account.create.cancel", "auth.account.login", "auth.account.logout",
    "pw.status", "pw.overview", "pw.login", "pw.logout",
    "pw.phone.begin", "pw.phone.wait", "pw.phone.cancel",   # unlock a phone wallet (before login, or to renew it)
    # Verified RPC demo (vrpc.py, a separate section like the cloud key page): status, its own handler, no-key checks
    "vrpc.status", "vrpc.start", "vrpc.stop", "vrpc.read", "vrpc.review",
})
SESSION = frozenset({
    "run", "run.stop", "samples", "history.list", "history.get",
    "rules.list", "rules.preview", "rules.propose", "rules.confirm", "rules.reject",
    "pw.approve", "pw.retry", "pw.decline", "pw.dismiss", "pw.freeze", "pw.nft_preview", "pw.book.add", "pw.book.remove", "pw.chain.details",
    "pw.payments.chain", "pw.private.status", "pw.private.receive", "pw.cloud.wallets",
    "pw.cloud.status", "pw.cloud.keys", "pw.gas_account.unlock", "pw.gas_account.lock",
    "gmail.status", "gmail.mock", "gmail.connect", "gmail.disconnect", "gmail.import_credentials",
    *(_VRPC_LOGGED_IN := (   # Verified RPC demo: its anchor, renewal task and own demo key (not a wallet)
        "vrpc.anchor.endpoints", "vrpc.anchor.authorize", "vrpc.renewal.status", "vrpc.renewal.install",
        "vrpc.renewal.remove", "vrpc.key.status", "vrpc.key.create", "vrpc.send.review", "vrpc.send.approve",
        "vrpc.send.status")),
})
ADMIN = frozenset({
    "history.list", "history.get", "rules.list", "rules.preview", "rules.propose", "rules.confirm", "rules.reject",
    "admin.book.add", "admin.book.remove", "auth.admin.phone.begin", "auth.admin.phone.end",
    *_VRPC_LOGGED_IN,
})   # plus every "admin.*" op


class _State:
    def __init__(self):
        self.lock = threading.RLock()
        self.account: str | None = None    # checksummed address of the logged-in local PC account (memory-only)
        self.admin: str | None = None      # checksummed address of the logged-in admin
        self.phone_kid: str | None = None  # the admin logged in from a phone: that ticket's id (phone_bridge)
        self.login_kid: str | None = None  # the phone ticket the login signature itself came from (None: browser)
        self.admin_seen = 0.0              # time.monotonic() of the admin's last op (idle timeout)
        self.ended: str | None = None      # why the last admin login ended on its own ("idle", "phone"); shown once


_A = _State()


def _payments():
    from . import payments
    return payments


def role() -> str | None:
    if _payments()._P.use:
        return "session"
    if _A.admin and not _A.admin_seen:   # set without a login (tests, restored state): start the clock now
        _A.admin_seen = time.monotonic()
    if _A.admin and time.monotonic() - _A.admin_seen > ADMIN_IDLE_TIMEOUT_S:
        _end_admin()   # idle: the next op finds nobody logged in, and anything this login left open is canceled
        _A.ended = "idle"
    elif _A.admin and _phone_gone():
        _end_admin()   # the phone that holds the owner key closed its page: same as logging out there
        _A.ended = "phone"
    return "admin" if _A.admin else None


def _phone_gone() -> bool:
    """The admin's owner transactions go to a phone, and that phone's page has stopped asking (closed, or its ticket
    ended). A phone QR made after login (auth.admin.phone.begin) that was never scanned does not count yet.
    Reads the ticket directly: PHONE.get() runs _expire(), whose hook calls role() again."""
    kid = _A.phone_kid
    if not kid:
        return False
    from .phone_bridge import BRIDGE as PHONE, FINAL as DONE
    with PHONE._cond:
        t = PHONE._tickets.get(kid)
        if t is None:
            return True
        if t.seen is None:
            return False
        return t.state in DONE or time.monotonic() - t.seen > PHONE_GONE_LOGOUT_S


def session_id() -> str | None:
    return _payments()._P.login if _payments()._P.use else None


def check(op: str) -> None:
    """Refuse an op the current role may not call. Ops not listed anywhere are refused for everyone."""
    if op in PUBLIC or (op.startswith("conv.") and role() == "session"):
        return
    r = role()
    allowed = (SESSION if r == "session" else ADMIN if r == "admin" else frozenset())
    if op in allowed or (r == "admin" and op.startswith("admin.")):
        if r == "admin":
            _A.admin_seen = time.monotonic()
        return
    if r is None:
        raise EngineError("login_required", "Log in first: as the admin, or to a session.")
    raise EngineError("forbidden", f"Not available when logged in as {'a session' if r == 'session' else 'the admin'}.")


def _end_admin() -> None:
    """Forget the admin login and everything it left open: the phone ticket ends now (the phone page sees it gone
    and disconnects MetaMask), and owner transactions not yet sent are canceled, so nothing started by this login
    can still be signed after it. A transaction already sent keeps its receipt watch."""
    from .owner_bridge import BRIDGE
    from .phone_bridge import BRIDGE as PHONE
    with _A.lock:
        kid, was, _A.admin, _A.phone_kid, _A.admin_seen = _A.phone_kid, _A.admin, None, None, 0.0
        _A.login_kid = None
    if kid:
        PHONE.cancel(kid)
    for a in BRIDGE.open_actions():
        if a.state != "sent":
            BRIDGE.cancel(a.token)
    if was:
        # A rule change proposed but not accepted lives only in the cached security module: drop it, so the next
        # login of this account does not find it waiting.
        from . import _S
        with _S.sm_lock:
            _S.security_module, _S.security_key = None, None


def on_session_login() -> None:
    """payments.op_login: a session login ends an admin login."""
    _end_admin()


# ---------------------------------------------------------------- the admin's own files

def admin_folder():
    """The logged-in admin account's own files (address book): admin/<account, lower case>/. Each account has its
    own; a book written before accounts were separated (directly in admin/) is no longer shown to any of them.
    With nobody logged in: admin/ itself (no admin op is reachable then; the default security scope reads it)."""
    from policy_wallet import config
    base = config.root() / ADMIN_DIR
    who = _A.admin if role() == "admin" else None
    return base / who.lower() if who else base


# ---------------------------------------------------------------- admin login (MetaMask signature)

def _message(nonce: str) -> str:
    return ("Iceberg admin login\n"
            "Signing proves you hold this account. It sends no transaction and costs nothing.\n"
            f"Nonce: {nonce}\n"
            f"Issued: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} UTC")


def op_admin_begin(params: dict, event) -> dict:
    from .admin import _open
    from .owner_bridge import BRIDGE
    via = params.get("via", "browser")
    if via not in ("browser", "phone"):
        raise EngineError("bad_request", 'via must be "browser" or "phone"')
    for old in BRIDGE.open_logins():   # one login at a time: an older page or QR code can no longer log anyone in
        BRIDGE.cancel(old.token)
    msg = _message(secrets.token_hex(16))
    allowed_accounts = [_A.account] if _A.account else []
    try:
        a = BRIDGE.register("Log in as admin", [], {"message": msg, "accounts": allowed_accounts},
                            {"action": "login", "message": msg, "via": via})
    except ValueError as e:
        raise EngineError("refused", str(e)) from None
    if via == "phone":
        from .phone_bridge import BRIDGE as PHONE
        try:
            t = PHONE.begin("admin", {}, link=a.token)
            # `phone_url` carries the ticket's key: the UI draws it as a QR code and never logs it.
            return {**a.public(), **PHONE.qr(t), "opened": True}
        except (ValueError, OSError) as e:
            BRIDGE.cancel(a.token)
            raise EngineError("refused", str(e)) from None
    url = BRIDGE.url(a.token)
    return {**a.public(), "url": url, "opened": _open(url)}


def op_admin_open(params: dict, event) -> dict:
    from .admin import _open
    from .owner_bridge import BRIDGE, FINAL
    a = BRIDGE.get(_str(params, "token", max_len=MAX_TOKEN_CHARS))
    if a is None or a.state in FINAL or a.meta.get("action") != "login":
        raise EngineError("refused", "That login attempt is finished. Start it again.")
    if a.meta.get("via") == "phone":
        raise EngineError("refused", "This login waits for the phone: scan the QR code.")
    return {"opened": _open(BRIDGE.url(a.token))}


def op_admin_cancel(params: dict, event) -> dict:
    from .owner_bridge import BRIDGE
    a = BRIDGE.get(_str(params, "token", max_len=MAX_TOKEN_CHARS))
    if a is not None and a.meta.get("action") == "login":
        BRIDGE.cancel(a.token)
    return {"ok": True}


def op_admin_phone_begin(params: dict, event) -> dict:
    """Attach a phone MetaMask channel to an already logged-in admin session."""
    if role() != "admin" or not _A.admin:
        raise EngineError("login_required", "Log in as the admin first.")
    from .phone_bridge import BRIDGE as PHONE
    with _A.lock:
        old = _A.phone_kid
        _A.phone_kid = None
    if old:
        PHONE.cancel(old)
    try:
        t = PHONE.begin("admin", {})
    except (ValueError, OSError) as e:
        raise EngineError("refused", str(e)) from None
    with _A.lock:
        _A.phone_kid = t.kid
    return {"phone_url": PHONE.url(t), "token": t.kid, "auth": status()}


def op_admin_phone_end(params: dict, event) -> dict:
    """Detach the phone MetaMask channel from the current admin session (back to browser)."""
    if role() != "admin" or not _A.admin:
        raise EngineError("login_required", "Log in as the admin first.")
    from .phone_bridge import BRIDGE as PHONE
    with _A.lock:
        kid, _A.phone_kid = _A.phone_kid, None
    if kid:
        PHONE.cancel(kid)
    return {"auth": status()}


def verify(message: str, signature: str) -> str:
    """The checksummed address that signed `message` (EIP-191 personal_sign). Local: no RPC."""
    from eth_account import Account
    from eth_account.messages import encode_defunct
    try:
        return Account.recover_message(encode_defunct(text=message), signature=signature)
    except Exception:   # noqa: BLE001 - malformed signature
        raise EngineError("refused", "The signature could not be read.") from None


def op_admin_wait(params: dict, event) -> dict:
    """Blocks until the login page reports. On a valid signature: logged in as admin, as the account that signed."""
    from .owner_bridge import BRIDGE
    token = _str(params, "token", max_len=MAX_TOKEN_CHARS)
    seen = params.get("seen", -1)
    if not isinstance(seen, int) or isinstance(seen, bool):
        raise EngineError("bad_request", "seen must be an integer")
    a = BRIDGE.get(token)
    if a is None or a.meta.get("action") != "login":
        raise EngineError("no_action", "That login attempt is gone. Start it again.")
    by_phone = a.meta.get("via") == "phone"
    from .phone_bridge import NETWORK_POLL_S, BRIDGE as PHONE
    a = BRIDGE.wait(token, seen, NETWORK_POLL_S if by_phone else LOGIN_WAIT_SLICE_S)
    if a is None:
        raise EngineError("no_action", "That login attempt is gone. Start it again.")
    out = {**a.public(), "logged_in": False}
    if a.state != "signed" or a.meta.get("used"):
        if by_phone and a.state in ("waiting", "opened"):
            t = PHONE.get(_phone_ticket_of(token))
            if t is not None:
                out.update(PHONE.qr(t))
        return out
    a.meta["used"] = True                    # one signature, one login
    try:
        who = verify(a.meta["message"], a.signature)
        if a.account and a.account.lower() != who.lower():
            raise EngineError("refused", "The signature is not from the connected account.")
        if _A.account and _A.account.lower() != who.lower():
            raise EngineError("refused", f"Sign with your account's MetaMask address ({_A.account}).")
        with _A.lock:
            _payments()._logout("logged in as admin")
            _A.admin, _A.admin_seen = who, time.monotonic()
            _A.phone_kid = _phone_ticket_of(a.token) if a.meta.get("via") == "phone" else None
            _A.login_kid = _A.phone_kid
    finally:
        a.meta["settled"] = True             # from here the phone ticket lives only if it is _A.phone_kid
    return {**out, "logged_in": True, "auth": status()}


# ---------------------------------------------------------------- the admin's phone (phone_bridge admin ticket)

def _phone_ticket_of(login_token: str) -> str | None:
    from .phone_bridge import BRIDGE as PHONE
    with PHONE._cond:
        return next((t.kid for t in PHONE._tickets.values() if t.purpose == "admin" and t.link == login_token), None)


def phone_channel() -> bool:
    """True while the admin is logged in from a phone whose ticket is still open: owner transactions go there."""
    kid = _A.phone_kid
    if not kid or role() != "admin":
        return False
    from .phone_bridge import BRIDGE as PHONE, FINAL as DONE
    t = PHONE.get(kid)
    return t is not None and t.state not in DONE


def phone_online() -> bool | None:
    """None: owner transactions do not go to a phone. Otherwise whether that phone's page is still open (it asks the
    PC every 2 s; a closed page leaves the ticket alive but silent, and a transaction sent to it would wait forever)."""
    if not phone_channel():
        return None
    from .phone_bridge import BRIDGE as PHONE
    t = PHONE.get(_A.phone_kid)
    return t is not None and t.alive()


def _is_admin_phone(t) -> bool:
    return _A.phone_kid == t.kid and role() == "admin"


def _phone_alive(t) -> bool:
    """The ticket lives while its login attempt is open, then for as long as that login lasts."""
    if _A.phone_kid == t.kid:
        return role() == "admin"
    from .owner_bridge import BRIDGE, FINAL
    a = BRIDGE.get(t.link)
    return a is not None and (a.state not in FINAL or (a.state == "signed" and not a.meta.get("settled")))


def _phone_actions(t) -> list:
    from .owner_bridge import BRIDGE, FINAL
    login = BRIDGE.get(t.link)
    out = [login] if login is not None and login.state not in FINAL else []
    if _is_admin_phone(t):
        out += [a for a in BRIDGE.open_actions() if a.meta.get("via") == "phone"]
    return out


def _phone_waiting(t) -> dict:
    """What the phone page lists: the login to sign, then the owner transactions waiting. No transaction data
    here (a deploy is large and this is asked every few seconds); the page fetches each one once (_phone_action)."""
    from .owner_bridge import BRIDGE, RECEIPT_POLL_MS
    for a in _phone_actions(t):
        if a.state == "waiting":
            BRIDGE.report(a.token, {"state": "opened"})   # the UI on the PC shows that the phone has it
    return {"admin": _A.admin if _is_admin_phone(t) else None, "poll": RECEIPT_POLL_MS,
            "actions": [{"token": a.token, "state": a.state, "hash": a.hash} for a in _phone_actions(t)]}


def _phone_action(t, token) -> dict:
    a = next((a for a in _phone_actions(t) if a.token == token), None)
    if a is None:
        return {"error": "That request is finished or was canceled on the PC."}
    return {"token": a.token, "title": a.title, "lines": a.lines, "tx": a.tx, "state": a.state, "hash": a.hash}


def _phone_report(t, token, body: dict) -> tuple[int, str]:
    from .owner_bridge import BRIDGE
    if not any(a.token == token for a in _phone_actions(t)):
        return 404, "unknown action"
    return BRIDGE.report(token, body)


def _create_account_message(nonce: str) -> str:
    return ("Iceberg create account\n"
            "Signing proves you hold this MetaMask account. It sends no transaction and costs nothing.\n"
            f"Nonce: {nonce}\n"
            f"Issued: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} UTC")


def _handle_account_create(t, req: dict) -> dict:
    from . import accounts
    sig = req.get("signature")
    account = req.get("account")
    password = req.get("password")
    label = req.get("label", "")
    if not isinstance(sig, str) or not isinstance(account, str):
        return {"error": "Signature and account address are required."}
    try:
        who = verify(t.info["message"], sig)
    except EngineError as e:
        return {"error": str(e)}
    if who.lower() != account.lower():
        return {"error": "The signature does not match the connected MetaMask account."}
    try:
        return accounts.create(who, password, label if isinstance(label, str) else "")
    except EngineError as e:
        return {"error": str(e)}


def op_account_list(params: dict, event) -> dict:
    from . import accounts
    return {"accounts": accounts.list_public()}


def op_account_create_begin(params: dict, event) -> dict:
    from .phone_bridge import BRIDGE as PHONE
    msg = _create_account_message(secrets.token_hex(16))
    try:
        t = PHONE.begin("account_create", {"message": msg})
        return {**t.public(), "phone_url": PHONE.url(t)}
    except (ValueError, OSError) as e:
        raise EngineError("refused", str(e)) from None


def op_account_create_wait(params: dict, event) -> dict:
    from .phone_bridge import BRIDGE as PHONE
    token = _str(params, "token", max_len=MAX_TOKEN_CHARS)
    seen = params.get("seen", -1)
    if not isinstance(seen, int) or isinstance(seen, bool):
        raise EngineError("bad_request", "seen must be an integer")
    t = PHONE.get(token)
    if t is None or t.purpose != "account_create":
        raise EngineError("no_action", "That account setup is gone. Start it again.")
    from .phone_bridge import NETWORK_POLL_S
    t = PHONE.wait(token, seen, NETWORK_POLL_S)
    if t is None:
        raise EngineError("no_action", "That account setup is gone. Start it again.")
    out = {**t.public(), **PHONE.qr(t), "created": False}
    if t.state == "done" and t.account:
        # NOT logged in here: whoever scans the QR code (it is on this screen, so others may see it) could otherwise
        # finish it on their own phone and get a signed-in PC without touching it. The owner logs in at the keyboard
        # with the password that was set on the phone.
        out["created"], out["address"] = True, t.account
    return out


def op_account_create_cancel(params: dict, event) -> dict:
    from .phone_bridge import BRIDGE as PHONE
    PHONE.cancel(_str(params, "token", max_len=MAX_TOKEN_CHARS))
    return {"ok": True}


def op_account_login(params: dict, event) -> dict:
    from . import accounts
    address = _str(params, "address", max_len=80)
    password = params.get("password")
    if not isinstance(password, str):
        raise EngineError("bad_request", "password must be a string")
    info = accounts.verify_login(address, password)
    password = None
    _end_admin()
    _payments()._logout("switched account")
    import at_rest
    with _A.lock:
        _A.account = info["address"]
        at_rest.unlock(info["address"], info.pop("data_key"))
    _payments()._invalidate()
    return {"auth": status()}


def password_change_allowed() -> bool:
    """The admin signed the login in MetaMask on the phone, that same phone page is still open, and this PC is
    logged in to the account of that address (its data key is in memory and is wrapped again with the new password).
    A phone attached after a browser login (auth.admin.phone.begin) does not count: its MetaMask address is never
    checked, while the login signature proves the phone holds the admin's key."""
    import at_rest
    from . import accounts
    kid = _A.login_kid
    return bool(_A.admin and kid and _A.phone_kid == kid and phone_online() and accounts.exists(_A.admin)
                and at_rest.unlocked_for(_A.admin))


def op_account_password(params: dict, event) -> dict:
    """admin.account.password {password}: set a new password for the PC account of the admin's own address. No old
    password: the phone login already proved the key that owns the account."""
    from . import accounts
    password = params.get("password")
    if not isinstance(password, str):
        raise EngineError("bad_request", "password must be a string")
    if role() != "admin" or not password_change_allowed():
        raise EngineError("forbidden", "Changing the account password needs an admin login signed in MetaMask on "
                                       "your phone, with that phone page still open.")
    out = accounts.change_password(_A.admin, password)
    password = None
    return {"changed": out, "auth": status()}


def op_account_logout(params: dict, event) -> dict:
    _end_admin()
    _payments()._logout("logged out of account")
    import at_rest
    with _A.lock:
        _A.account = None
        at_rest.lock()
    _payments()._invalidate()
    return status()


def _hook_rpc_scope() -> None:
    """Whose RPC choice applies: the logged-in account, else the admin who signed (policy_wallet/config.py)."""
    try:
        from policy_wallet import config
    except ModuleNotFoundError:
        return
    config.rpc_scope = lambda: _A.account or _A.admin


_hook_rpc_scope()


def owner_folder(pid: str) -> "Path | None":
    """admin/<address>/ of the account that owns wallet `pid` (its on-chain owner, else its creating admin), or None."""
    from policy_wallet import config, profiles
    try:
        info = profiles.describe(pid)
    except Exception:   # noqa: BLE001 - wallet folder gone
        return None
    who = info.get("owner") or info.get("admin")
    return config.root() / ADMIN_DIR / who.lower() if isinstance(who, str) else None


def _hook_phone() -> None:
    from . import phone_bridge
    phone_bridge.ADMIN_HOOKS = (_phone_alive, _phone_waiting, _phone_action, _phone_report)
    phone_bridge.ACCOUNT_HOOK = _handle_account_create


_hook_phone()


def op_logout(params: dict, event) -> dict:
    _end_admin()
    _payments()._logout("logged out")
    return status()


def status() -> dict:
    from . import accounts
    r = role()
    acct = accounts.get(_A.account) if _A.account else None
    out = {"account": acct or ({"address": _A.account, "label": _A.account} if _A.account else None),
           "accounts": accounts.list_public(),
           "role": r, "admin": _A.admin if r == "admin" else None, "session": None,
           # "phone": owner transactions go to the admin's phone; "browser": to MetaMask on this computer
           "admin_via": ("phone" if phone_channel() else "browser") if r == "admin" else None,
           "phone_online": phone_online() if r == "admin" else None,
           "can_change_password": r == "admin" and password_change_allowed(),
           "ended": None}
    if r is None and _A.ended:      # why the admin login ended on its own ("phone", "idle"): reported once
        out["ended"], _A.ended = _A.ended, None
    if r == "session":
        pid = session_id()
        label = next((w["label"] for w in _payments()._wallets() if w["id"] == pid), pid)
        out["session"] = {"id": pid, "label": label}
    return out


def op_status(params: dict, event) -> dict:
    return status()


# ---------------------------------------------------------------- the admin's address book

def _book_out() -> dict:
    from agent import wallet_stub
    path = wallet_stub.book_path(admin_folder())
    out = {"contacts": [], "own": path != wallet_stub.ADDRESS_BOOK_PATH, "max": wallet_stub.MAX_CONTACTS,
           "error": None, "editable": True}
    try:
        from .payments import _checksum
        book = wallet_stub.load_address_book(path)
        out["contacts"] = [{"name": n, "address": _checksum(a)} for n, a in sorted(book.items(), key=lambda x: x[0].lower())]
    except Exception as e:   # noqa: BLE001 - shown in the panel
        out["error"] = f"address book unreadable: {type(e).__name__}: {e}"
    return out


def admin_book() -> dict:
    """The admin's address book (names for the allowlist chips and the Admin recipients list)."""
    from agent import wallet_stub
    return wallet_stub.load_address_book(wallet_stub.book_path(admin_folder()))


def _edit(fn) -> dict:
    from agent import wallet_stub
    with _A.lock:
        try:
            admin_folder().mkdir(parents=True, exist_ok=True)
            fn(wallet_stub, admin_folder())
        except (ValueError, OSError) as e:
            raise EngineError("refused", str(e)) from None
    return {"book": _book_out()}


def op_book(params: dict, event) -> dict:
    return {"book": _book_out()}


def op_book_add(params: dict, event) -> dict:
    name = _str(params, "name", max_len=100)
    address = _str(params, "address", max_len=100)
    return _edit(lambda ws, folder: ws.add_contact(folder, name, address))


def op_book_remove(params: dict, event) -> dict:
    name = _str(params, "name", max_len=100)
    return _edit(lambda ws, folder: ws.remove_contact(folder, name))


OPS = {
    "auth.status": op_status,
    "auth.admin.begin": op_admin_begin,
    "auth.admin.wait": op_admin_wait,
    "auth.admin.open": op_admin_open,
    "auth.admin.cancel": op_admin_cancel,
    "auth.admin.phone.begin": op_admin_phone_begin,
    "auth.admin.phone.end": op_admin_phone_end,
    "auth.account.list": op_account_list,
    "auth.account.create.begin": op_account_create_begin,
    "auth.account.create.wait": op_account_create_wait,
    "auth.account.create.cancel": op_account_create_cancel,
    "auth.account.login": op_account_login,
    "auth.account.logout": op_account_logout,
    "auth.logout": op_logout,
    "admin.book": op_book,
    "admin.account.password": op_account_password,
    "admin.book.add": op_book_add,
    "admin.book.remove": op_book_remove,
}
