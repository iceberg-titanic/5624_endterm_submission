# TUNABLE PARAMETERS
MAX_TOKEN_CHARS = 16
LOCK_LOOKUP_TTL_S = 5             # the "log out on PC" endpoint reads the wallet list from disk at most this often

"""Phone wallets: pairing a phone when a wallet is created (Admin) and unlocking a wallet from it at login.

    admin.phone.begin  {label, chain_id}  enroll ticket: {token, url}. The UI shows `url` as a QR code. The phone
                                          creates its secret and guardian key and answers through phone_bridge.
    admin.phone.wait   {token, seen}      blocks until the ticket changes. state "done": pass `token` to
                                          admin.create as `phone_token` (admin.py takes the answer there).
    pw.phone.begin     {name}             unlock ticket for a phone wallet (before or during a session login)
    pw.phone.wait      {token, seen}      state "done": the phone's secret is now held in memory
                                          (policy_wallet/phone_unlock.py); pw.login and payments can decrypt.
    *.phone.cancel     {token}

The phone can also end a session by itself ("Log out on PC" on its page, phone_bridge.lock): _lock() below drops
the wallet's unlock and, if that wallet is logged in, logs it out. The UI shows it at its next request.

Nothing here sees a password. The phone's secret passes through take_enrolment() / op_unlock_wait() only: it is
never returned to the UI, logged or written to disk.
"""

import secrets
import threading
import time

from . import EngineError, _str
from . import phone_bridge
from .phone_bridge import BRIDGE, check_of


def _ticket_out(t, **extra) -> dict:
    return {**t.public(), **extra}


def _seen(params: dict) -> int:
    seen = params.get("seen", -1)
    if not isinstance(seen, int) or isinstance(seen, bool):
        raise EngineError("bad_request", "seen must be an integer")
    return seen


def _begin(purpose: str, info: dict, check: str | None = None) -> dict:
    try:
        t = BRIDGE.begin(purpose, info, check)
        qr = BRIDGE.qr(t, "url")
        return _ticket_out(t, **qr, origin=qr.get("phone_origin"))
    except (ValueError, OSError) as e:
        raise EngineError("refused", str(e)) from None


def _wait(params: dict, purpose: str):
    t = BRIDGE.get(_str(params, "token", max_len=MAX_TOKEN_CHARS))
    if t is None or t.purpose != purpose:
        raise EngineError("no_action", "That pairing is gone. Start it again.")
    t = BRIDGE.wait(t.kid, _seen(params), phone_bridge.NETWORK_POLL_S)
    if t is None:
        raise EngineError("no_action", "That pairing is gone. Start it again.")
    return t


def op_cancel(params: dict, event) -> dict:
    BRIDGE.cancel(_str(params, "token", max_len=MAX_TOKEN_CHARS))
    return {"ok": True}


# ---------------------------------------------------------------- enrol (Admin: creating a phone wallet)

def op_enroll_begin(params: dict, event) -> dict:
    from policy_wallet import config
    chain = params.get("chain_id")
    if not isinstance(chain, int) or isinstance(chain, bool) or chain not in config.ALLOWED_CHAIN_IDS:
        raise EngineError("bad_request", "chain_id must be a supported network")
    label = _str(params, "label", max_len=80).strip()
    return _begin("enroll", {"label": label, "eid": secrets.token_hex(8), "chainId": chain, "wallet": None})


def op_enroll_wait(params: dict, event) -> dict:
    t = _wait(params, "enroll")
    return _ticket_out(t, **BRIDGE.qr(t, "url"))


def take_enrolment(token: object) -> dict:
    """admin.create: the finished enrolment as profiles.create's `phone` argument. Usable once."""
    t = BRIDGE.get(token) if isinstance(token, str) else None
    got = BRIDGE.take(t.kid) if t is not None and t.purpose == "enroll" else None
    if got is None or not got[1]:
        raise EngineError("refused", "The phone is not paired yet (or that pairing was already used). Pair it again.")
    from eth_utils import to_checksum_address
    return {"eid": t.info["eid"], "secret": got[0], "guardian": to_checksum_address(got[1]), "check": check_of(got[0])}


# ---------------------------------------------------------------- unlock (login to a phone wallet)

def _phone_wallet(name: str) -> dict:
    from policy_wallet import profiles
    from . import payments
    w = payments._find_wallet(name)
    info = profiles.describe(w["id"])
    if not info.get("phone"):
        raise EngineError("refused", f"{info['label']} is not a phone wallet: log in with its password.")
    return info


def op_unlock_begin(params: dict, event) -> dict:
    from policy_wallet import phone_unlock
    info = _phone_wallet(_str(params, "name", max_len=60))
    check = info["phone"].get("check")
    if not isinstance(check, str):
        raise EngineError("refused", "This wallet's phone record is damaged (no verifier).")
    out = _begin("unlock", {"label": info["label"], "eid": info["phone"]["eid"], "chainId": info.get("chain_id"),
                            "wallet": info.get("wallet"), "hours": phone_unlock.PHONE_SESSION_HOURS}, check)
    return {**out, "id": info["id"]}


def op_unlock_wait(params: dict, event) -> dict:
    from policy_wallet import phone_unlock, profiles
    t = _wait(params, "unlock")
    out = _ticket_out(t, **BRIDGE.qr(t, "url"), unlocked=False, seconds=0)
    if t.state != "done":
        return out
    got = BRIDGE.take(t.kid)
    wallet = next((w for w in profiles.list_profiles() if (w.get("phone") or {}).get("eid") == t.info["eid"]), None)
    if wallet is None:
        raise EngineError("refused", "That wallet is gone.")
    if got is not None:                       # first wait after "done": keep the secret (already checked against `check`)
        phone_unlock.put(wallet["session_address"], got[0])
    left = phone_unlock.seconds_left(wallet["session_address"])
    return {**out, "unlocked": left > 0, "seconds": left}


def unlocked_seconds(info: dict) -> int | None:
    """Seconds the phone unlock still lasts for a wallet (profiles.describe), or None for a wallet without a phone."""
    if not info.get("phone"):
        return None
    from policy_wallet import phone_unlock
    return phone_unlock.seconds_left(info["session_address"]) if info.get("session_address") else 0


def _by_eid(eid: str) -> dict | None:
    from policy_wallet import profiles
    try:
        return next((w for w in profiles.list_profiles() if (w.get("phone") or {}).get("eid") == eid), None)
    except Exception:   # noqa: BLE001 - unreadable profiles: nothing to lock
        return None


_LOOKUP = {"at": 0.0, "checks": {}}
_LOOKUP_LOCK = threading.Lock()


def _check_for(eid: str) -> str | None:
    """The verifier of a phone wallet by its public id. /lock/<id> needs no ticket, so anyone on the network can send
    any id: one read of the wallet list serves every request for LOCK_LOOKUP_TTL_S instead of one disk read each."""
    from policy_wallet import profiles
    now = time.monotonic()
    with _LOOKUP_LOCK:
        if now - _LOOKUP["at"] > LOCK_LOOKUP_TTL_S:
            try:
                _LOOKUP["checks"] = {(w.get("phone") or {}).get("eid"): w["phone"].get("check")
                                     for w in profiles.list_profiles() if isinstance(w.get("phone"), dict)}
            except Exception:   # noqa: BLE001 - unreadable profiles: nothing to lock
                _LOOKUP["checks"] = {}
            _LOOKUP["at"] = now
        return _LOOKUP["checks"].get(eid)


def _lock(eid: str) -> None:
    """The paired phone asked (and proved itself): forget the unlock, end the session if it is this wallet's."""
    from policy_wallet import phone_unlock
    from . import payments
    w = _by_eid(eid)
    if w is None:
        return
    with payments._P.lock:
        if payments._P.login == w["id"]:
            payments._logout("logged out from the phone")
    phone_unlock.forget(w.get("session_address") or "")


phone_bridge.LOCK_HOOKS = (_check_for, _lock)

OPS = {
    "admin.phone.begin": op_enroll_begin,
    "admin.phone.wait": op_enroll_wait,
    "admin.phone.cancel": op_cancel,
    "pw.phone.begin": op_unlock_begin,
    "pw.phone.wait": op_unlock_wait,
    "pw.phone.cancel": op_cancel,
}
