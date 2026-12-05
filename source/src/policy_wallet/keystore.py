"""Encrypted session key, same file format as the pv branch's signer/keystore.ts.

    AES key   = scrypt(password, salt)            (salt: 32 random bytes, stored)
    file      = AES-256-GCM(AES key, iv).encrypt(session private key)   (iv: 12 random bytes, stored)
    AAD       = the session address (lowercase), so the file cannot be relabelled for another address

Neither the password nor a hash of it is stored. A wrong password fails the GCM tag check.

Phone-bound keystore ("unlock": "phone"): the AES key also needs a 32-byte secret that only the phone stores:

    AES key   = HMAC-SHA256(key = phone secret, msg = scrypt(password, salt))

The file and the password together are then not enough to decrypt. The phone hands the secret over at login and
this process keeps it in memory for a limited time (phone_unlock.py). A wrong secret fails the same tag check.
The signer decrypts on EVERY approval and drops the key straight after signing.
Python cannot reliably wipe memory (str/bytes are immutable); dropping references is best-effort.
"""

# TUNABLE PARAMETERS
SALT_BYTES = 32
IV_BYTES = 12
PHONE_SECRET_BYTES = 32            # the phone's share of a phone-bound keystore
# (scrypt cost parameters live in config.py: SCRYPT_N, SCRYPT_R, SCRYPT_P, SCRYPT_MAXMEM)

import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from Crypto.Cipher import AES

from .config import SCRYPT_MAXMEM, SCRYPT_N, SCRYPT_P, SCRYPT_R


class KeystoreError(Exception):
    pass


@dataclass(frozen=True)
class Keystore:
    address: str        # checksummed session address (public)
    raw: dict           # the file contents (public: encrypted)

    @classmethod
    def load(cls, path: Path) -> "Keystore":
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise KeystoreError(f"cannot read keystore {path}: {type(e).__name__}") from None
        need = {"version", "address", "kdf", "kdfparams", "cipher", "iv", "tag", "ciphertext"}
        if not isinstance(raw, dict) or not need <= raw.keys() or raw["version"] != 1 \
                or raw["kdf"] != "scrypt" or raw["cipher"] != "aes-256-gcm":
            raise KeystoreError("unsupported or damaged keystore file")
        if raw.get("unlock") not in (None, "phone"):
            raise KeystoreError("unsupported or damaged keystore file")
        return cls(address=raw["address"], raw=raw)

    @property
    def needs_phone(self) -> bool:
        return self.raw.get("unlock") == "phone"


def _derive(password: str, salt: bytes, n: int, r: int, p: int, dklen: int, phone_secret: bytes | None = None) -> bytes:
    key = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=dklen, maxmem=SCRYPT_MAXMEM)
    if phone_secret is None:
        return key
    if len(phone_secret) != PHONE_SECRET_BYTES or dklen != 32:
        raise KeystoreError("bad phone secret")
    return hmac.new(phone_secret, key, hashlib.sha256).digest()


def encrypt_key(private_key: bytes, password: str, address: str, phone_secret: bytes | None = None) -> dict:
    """`phone_secret` given: a phone-bound keystore (see the module text)."""
    if len(private_key) != 32:
        raise KeystoreError("a private key is 32 bytes")
    salt, iv = secrets.token_bytes(SALT_BYTES), secrets.token_bytes(IV_BYTES)
    key = _derive(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P, 32, phone_secret)
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    cipher.update(address.lower().encode())
    ct, tag = cipher.encrypt_and_digest(private_key)
    return {
        "version": 1, "address": address, "kdf": "scrypt",
        "kdfparams": {"N": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P, "dkLen": 32, "salt": salt.hex()},
        "cipher": "aes-256-gcm", "iv": iv.hex(), "tag": tag.hex(), "ciphertext": ct.hex(),
        **({"unlock": "phone"} if phone_secret is not None else {}),
    }


def decrypt_key(ks: Keystore, password: str, phone_secret: bytes | None = None) -> bytes:
    """Returns the 32-byte private key, or raises KeystoreError (wrong password, wrong or missing phone secret,
    or tampered file). The phone secret is used only for a phone-bound keystore."""
    f = ks.raw
    if ks.needs_phone and phone_secret is None:
        raise KeystoreError("this wallet must be unlocked from its phone first")
    try:
        p = f["kdfparams"]
        key = _derive(password, bytes.fromhex(p["salt"]), int(p["N"]), int(p["r"]), int(p["p"]), int(p["dkLen"]),
                      phone_secret if ks.needs_phone else None)
        cipher = AES.new(key, AES.MODE_GCM, nonce=bytes.fromhex(f["iv"]))
        cipher.update(f["address"].lower().encode())
        return cipher.decrypt_and_verify(bytes.fromhex(f["ciphertext"]), bytes.fromhex(f["tag"]))
    except (ValueError, KeyError, TypeError, KeystoreError):
        raise KeystoreError("wrong password or damaged keystore") from None


def write_new(path: Path, data: dict) -> None:
    """Create the keystore; never overwrite an existing one (that would lose the funded session key)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
