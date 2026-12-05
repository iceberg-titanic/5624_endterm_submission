# TUNABLE PARAMETERS
ACCOUNTS_FILE = "accounts.json"
MIN_ACCOUNT_PASSWORD_LEN = 8
MAX_ACCOUNT_PASSWORD_LEN = 1024
MAX_ACCOUNT_LABEL_LEN = 40
SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SALT_BYTES = 32
LOGIN_FAILS_BEFORE_LOCK = 5
LOGIN_LOCK_S = 15 * 60

"""Local PC user accounts, each bound to a MetaMask address and protected by a salted scrypt password hash.

Passwords are never stored in plaintext. Each account also holds its data key wrapped with the password
(at_rest.py): logging in unwraps it, and the account's files are encrypted with it. Accounts are stored in `signer_data/policy_wallet/accounts.json`
(under `policy_wallet.config.root()`). Logging into an account keeps only the address in memory for the
current app run; closing the app clears it so the next user must log in to their own account.
"""

import hashlib
import hmac
import json
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from eth_utils import is_address, to_checksum_address

import at_rest

from . import EngineError

_LOCK = threading.RLock()
_FAILS: dict[str, tuple[int, float]] = {}   # lowercase address -> (wrong attempts, locked until)


def _path() -> Path:
    from policy_wallet import config
    return config.root() / ACCOUNTS_FILE


def _load() -> dict:
    p = _path()
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(data: dict) -> None:
    p = _path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    tmp.replace(p)


def _hash_password(password: str, salt: bytes, n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P, dklen: int = SCRYPT_DKLEN) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=dklen)


def list_public() -> list[dict]:
    with _LOCK:
        data = _load()
    out = [{"address": v["address"], "label": v.get("label") or v["address"]}
           for v in data.values() if isinstance(v, dict) and isinstance(v.get("address"), str)]
    return sorted(out, key=lambda x: x["label"].lower())


def exists(address: str) -> bool:
    if not isinstance(address, str) or not is_address(address):
        return False
    with _LOCK:
        return address.lower() in _load()


def get(address: str) -> dict | None:
    if not isinstance(address, str) or not is_address(address):
        return None
    with _LOCK:
        entry = _load().get(address.lower())
    if not isinstance(entry, dict):
        return None
    return {"address": entry["address"], "label": entry.get("label") or entry["address"]}


def create(address: str, password: str, label: str = "") -> dict:
    if not isinstance(address, str) or not is_address(address):
        raise EngineError("bad_request", "Invalid MetaMask address.")
    if not isinstance(password, str) or len(password) < MIN_ACCOUNT_PASSWORD_LEN:
        raise EngineError("refused", f"Account password must be at least {MIN_ACCOUNT_PASSWORD_LEN} characters.")
    if len(password) > MAX_ACCOUNT_PASSWORD_LEN:
        raise EngineError("bad_request", "Password is too long.")
    if not isinstance(label, str):
        label = ""
    label = label.strip()
    if len(label) > MAX_ACCOUNT_LABEL_LEN or any(not c.isprintable() for c in label):
        raise EngineError("refused", f"Account name must be at most {MAX_ACCOUNT_LABEL_LEN} printable characters.")

    addr = to_checksum_address(address)
    if not label:
        label = f"{addr[:6]}…{addr[-4:]}"
    key = addr.lower()
    salt = secrets.token_bytes(SALT_BYTES)
    digest = _hash_password(password, salt)
    _, wrapped = at_rest.new_wrapped_key(addr, password)

    with _LOCK:
        data = _load()
        if key in data:
            raise EngineError("refused", "An account for this MetaMask address already exists. Log in instead.")
        # Names are what the login list shows, so two accounts with one name could not be told apart.
        taken = {v.get("label", "").casefold() for v in data.values() if isinstance(v, dict)}
        if label.casefold() in taken:
            raise EngineError("refused", f"An account named “{label}” already exists on this computer. Choose another name.")
        data[key] = {
            "address": addr,
            "label": label,
            "kdf": "scrypt",
            "kdfparams": {"N": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P, "dkLen": SCRYPT_DKLEN, "salt": salt.hex()},
            "hash": digest.hex(),
            "data_key": wrapped,
            "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        _save(data)
    return {"address": addr, "label": label}


def verify_login(address: str, password: str) -> dict:
    if not isinstance(address, str) or not is_address(address.strip()):
        raise EngineError("bad_request", "Choose or enter a valid MetaMask address.")
    if not isinstance(password, str) or not password:
        raise EngineError("bad_request", "Type your account password.")
    if len(password) > MAX_ACCOUNT_PASSWORD_LEN:
        raise EngineError("bad_request", "Password is too long.")

    key = address.strip().lower()
    now = time.time()
    with _LOCK:
        fails, until = _FAILS.get(key, (0, 0.0))
        if until > now:
            raise EngineError("locked", f"Too many wrong passwords. Try again in {int(until - now) // 60 + 1} min.")
        entry = _load().get(key)
        if not isinstance(entry, dict):
            raise EngineError("refused", "No account exists for that MetaMask address. Create an account first.")
        try:
            kp = entry["kdfparams"]
            got = _hash_password(password, bytes.fromhex(kp["salt"]), int(kp["N"]), int(kp["r"]), int(kp["p"]), int(kp["dkLen"]))
            ok = hmac.compare_digest(got, bytes.fromhex(entry["hash"]))
        except (KeyError, ValueError, TypeError):
            ok = False
        if not ok:
            fails += 1
            locked = now + LOGIN_LOCK_S if fails >= LOGIN_FAILS_BEFORE_LOCK else 0.0
            _FAILS[key] = (0 if locked else fails, locked)
            tail = (f" Account login is locked for {LOGIN_LOCK_S // 60} min." if locked
                    else f" {LOGIN_FAILS_BEFORE_LOCK - fails} attempt(s) left before lockout.")
            raise EngineError("bad_password", "Wrong account password." + tail)
        _FAILS.pop(key, None)
        try:
            data_key = at_rest.unwrap_key(entry["address"], password, entry["data_key"])
        except (KeyError, ValueError):
            # An account made before files were encrypted (or a damaged key record): a new data key, wrapped now.
            # Files sealed with a lost key stay unreadable; plain ones are sealed on their next write.
            data_key, entry["data_key"] = at_rest.new_wrapped_key(entry["address"], password)
            data = _load()
            data[key] = entry
            _save(data)
        return {"address": entry["address"], "label": entry.get("label") or entry["address"], "data_key": data_key}

def change_password(address: str, password: str) -> dict:
    """New salted hash for an existing account; the old one is gone. Clears any login lockout of that account.
    The account's data key (in memory: the account is logged in) is wrapped again with the new password, so every
    encrypted file stays readable. The caller decides who may do this (auth.password_change_allowed)."""
    if not isinstance(address, str) or not is_address(address):
        raise EngineError("bad_request", "Invalid MetaMask address.")
    if not isinstance(password, str) or len(password) < MIN_ACCOUNT_PASSWORD_LEN:
        raise EngineError("refused", f"Account password must be at least {MIN_ACCOUNT_PASSWORD_LEN} characters.")
    if len(password) > MAX_ACCOUNT_PASSWORD_LEN:
        raise EngineError("bad_request", "Password is too long.")
    key = address.lower()
    data_key = at_rest.current_key()
    if not at_rest.unlocked_for(address) or data_key is None:
        raise EngineError("refused", "Log in to this account on this PC first: its files are encrypted with a key "
                                     "only that login opens.")
    salt = secrets.token_bytes(SALT_BYTES)
    digest = _hash_password(password, salt)
    wrapped = at_rest.wrap_key(to_checksum_address(address), password, data_key)
    with _LOCK:
        data = _load()
        entry = data.get(key)
        if not isinstance(entry, dict):
            raise EngineError("refused", "No account exists for that MetaMask address.")
        entry["kdf"] = "scrypt"
        entry["kdfparams"] = {"N": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P, "dkLen": SCRYPT_DKLEN, "salt": salt.hex()}
        entry["hash"] = digest.hex()
        entry["data_key"] = wrapped
        entry["password_changed"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        _save(data)
        _FAILS.pop(key, None)
    return {"address": entry["address"], "label": entry.get("label") or entry["address"]}
