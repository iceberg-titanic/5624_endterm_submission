# TUNABLE PARAMETERS
MAGIC = "ICEBERG-SEALED-1 "     # first characters of a sealed file (or of each sealed line of a .jsonl log)
DATA_KEY_BYTES = 32
NONCE_BYTES = 24                # XChaCha20-Poly1305
KDF_SALT_BYTES = 32
KDF_N = 16384                   # scrypt cost for the key that wraps an account's data key
KDF_R = 8
KDF_P = 1
ACCOUNT_TAG_BYTES = 8           # short hash of the account address in each envelope (which key, not who)
PLAIN_NAMES = frozenset({"accounts.json", "active.json", "rpc.json"})   # under the data root, read before any login

"""Files on this PC encrypted with the logged-in PC account's key (account wallets, address books, rules, RPC
settings with API keys, run records, audit logs).

    password --scrypt--> wrapping key --XChaCha20-Poly1305--> data key (random, one per account, in accounts.json)
    data key --XChaCha20-Poly1305--> each file / each log line

The data key exists in memory only while that account is logged in (unlock / lock). A password change re-wraps the
data key; nothing else is rewritten. Writes are sealed while an account is unlocked; with no account logged in (an
admin by MetaMask only, the CLI, tests) they stay plain. Reads accept both, so plain files written before this are
read as before and sealed on their next write. A sealed file of an account that is not logged in reads as absent
(Locked): its wallets, books and runs are simply not shown.

Not covered: the files every account needs before logging in (accounts.json with addresses and labels, the active
wallet id, the shared default RPC), key stores (already scrypt-encrypted by their own password), and files
written by other programs (Tor, the RPC crawler, unlinkable_api). Local only: nothing leaves the machine.
"""

import base64
import hashlib
import json
import secrets
import threading
from pathlib import Path

from Crypto.Cipher import ChaCha20_Poly1305

_LOCK = threading.RLock()
_KEY: bytes | None = None
_TAG: str | None = None


class Locked(OSError):
    """A sealed file whose account is not logged in on this PC (read it as absent)."""


def _tag(address: str) -> str:
    return hashlib.sha256(b"iceberg-account|" + address.lower().encode()).hexdigest()[:2 * ACCOUNT_TAG_BYTES]


def _aead(key: bytes, nonce: bytes, aad: bytes):
    c = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    c.update(aad)
    return c


# ---------------------------------------------------------------- the account's data key

def new_wrapped_key(address: str, password: str) -> tuple[bytes, dict]:
    """A fresh data key for `address` and its wrapped form for accounts.json."""
    key = secrets.token_bytes(DATA_KEY_BYTES)
    return key, wrap_key(address, password, key)


def wrap_key(address: str, password: str, key: bytes) -> dict:
    salt, nonce = secrets.token_bytes(KDF_SALT_BYTES), secrets.token_bytes(NONCE_BYTES)
    kek = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=KDF_N, r=KDF_R, p=KDF_P, dklen=32)
    ct, mac = _aead(kek, nonce, b"iceberg-data-key|" + address.lower().encode()).encrypt_and_digest(key)
    return {"kdf": "scrypt", "N": KDF_N, "r": KDF_R, "p": KDF_P, "salt": salt.hex(), "nonce": nonce.hex(),
            "ct": (ct + mac).hex()}


def unwrap_key(address: str, password: str, wrapped: dict) -> bytes:
    """ValueError when the password or the record is wrong."""
    try:
        kek = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(wrapped["salt"]), n=int(wrapped["N"]),
                             r=int(wrapped["r"]), p=int(wrapped["p"]), dklen=32)
        raw = bytes.fromhex(wrapped["ct"])
        return _aead(kek, bytes.fromhex(wrapped["nonce"]), b"iceberg-data-key|" + address.lower().encode()) \
            .decrypt_and_verify(raw[:-16], raw[-16:])
    except (KeyError, TypeError, ValueError) as e:
        raise ValueError("data key could not be unwrapped") from e


def unlock(address: str, key: bytes) -> None:
    global _KEY, _TAG
    with _LOCK:
        _KEY, _TAG = bytes(key), _tag(address)


def lock() -> None:
    global _KEY, _TAG
    with _LOCK:
        _KEY, _TAG = None, None


def unlocked_for(address: str | None) -> bool:
    return bool(address) and _KEY is not None and _TAG == _tag(address)


def current_key() -> bytes | None:
    return _KEY


# ---------------------------------------------------------------- sealing text

def seal(text: str) -> str:
    """`text` sealed with the logged-in account's key; unchanged when no account is logged in."""
    with _LOCK:
        key, tag = _KEY, _TAG
    if key is None:
        return text
    nonce = secrets.token_bytes(NONCE_BYTES)
    ct, mac = _aead(key, nonce, (MAGIC + tag).encode()).encrypt_and_digest(text.encode("utf-8"))
    body = json.dumps({"a": tag, "n": nonce.hex(), "c": base64.b64encode(ct + mac).decode()}, separators=(",", ":"))
    return MAGIC + body


def is_sealed(text: str) -> bool:
    return text.startswith(MAGIC)


def unseal(text: str) -> str:
    """Plain text back as is; a sealed one opened, or Locked when its account is not logged in (or it was altered)."""
    if not is_sealed(text):
        return text
    with _LOCK:
        key, tag = _KEY, _TAG
    try:
        env = json.loads(text[len(MAGIC):])
        if key is None or env["a"] != tag:
            raise Locked("sealed by an account that is not logged in")
        raw = base64.b64decode(env["c"])
        return _aead(key, bytes.fromhex(env["n"]), (MAGIC + tag).encode()).decrypt_and_verify(raw[:-16], raw[-16:]) \
            .decode("utf-8")
    except Locked:
        raise
    except (KeyError, TypeError, ValueError) as e:
        raise Locked("sealed file could not be opened") from e


def unseal_with(text: str, address: str, key: bytes) -> str:
    """Like unseal, with another account's data key (the cloud key page's gas account, unlocked for that page only:
    nothing global changes). Locked when the text is sealed for any other account."""
    if not is_sealed(text):
        return text
    tag = _tag(address)
    try:
        env = json.loads(text[len(MAGIC):])
        if env["a"] != tag:
            raise Locked("sealed by another account")
        raw = base64.b64decode(env["c"])
        return _aead(key, bytes.fromhex(env["n"]), (MAGIC + tag).encode()).decrypt_and_verify(raw[:-16], raw[-16:]) \
            .decode("utf-8")
    except Locked:
        raise
    except (KeyError, TypeError, ValueError) as e:
        raise Locked("sealed file could not be opened") from e


# ---------------------------------------------------------------- files

def read_text(path) -> str:
    """Path.read_text, opened if sealed. FileNotFoundError / Locked (an OSError) as from a missing file."""
    return unseal(Path(path).read_text(encoding="utf-8"))


def lines(text: str) -> list[str]:
    """The lines of a .jsonl log, sealed lines opened and lines of a locked account left out."""
    out = []
    for line in text.splitlines():
        try:
            out.append(unseal(line))
        except Locked:
            continue
    return out


def seal_line(line: str) -> str:
    """One log line (no trailing newline) as it is appended."""
    return seal(line)


def _sealed_roots() -> list[Path]:
    from agent import runlog
    from policy_wallet import config
    return [Path(config.root()), Path(runlog.RUNS_DIR)]


def sealed_path(path) -> bool:
    """Whether a file at `path` holds account data: under the PolicyWallet data root (wallets, admin books and
    rules, per-account RPC files) or the run records, and not one of the files read before login (PLAIN_NAMES).
    The shared default rules and ledger next to the data root stay plain: every account starts from them."""
    p = Path(path).resolve()
    if p.name in PLAIN_NAMES:
        return False
    for r in _sealed_roots():
        try:
            p.relative_to(r.resolve())
            return True
        except ValueError:
            continue
    return False


def seal_for(path, text: str) -> str:
    return seal(text) if sealed_path(path) else text
