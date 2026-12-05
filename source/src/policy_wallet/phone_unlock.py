"""The phone's share of a phone-bound keystore, held in memory for a limited time.

A phone wallet's keystore needs two things to decrypt: the password (typed on this computer for every payment)
and a 32-byte secret that only the phone stores (keystore.py). At login the phone sends the secret over the phone
bridge; it is kept HERE, in this process's memory only, until it expires, the user logs out or the app exits.
It is never written to disk, logged or returned by any function except secret_for().

What this protects: a copied keystore file, a stolen or switched-off computer, and a guessed password are not
enough to sign. What it does not: code running on this computer while a secret is held can read it.
"""

# TUNABLE PARAMETERS
PHONE_SESSION_HOURS = 8            # how long one phone unlock lasts
MAX_UNLOCKED = 8                   # wallets unlocked at once (oldest dropped)

import threading
import time

_LOCK = threading.Lock()
_SECRETS: dict[str, tuple[bytes, float]] = {}   # session address (lowercase) -> (secret, monotonic expiry)


def put(session_address: str, secret: bytes, hours: float = PHONE_SESSION_HOURS) -> float:
    """Keep `secret` for the wallet whose session key is `session_address`. Returns the seconds it will last."""
    if not isinstance(secret, bytes) or len(secret) != 32:
        raise ValueError("a phone secret is 32 bytes")
    seconds = hours * 3600
    with _LOCK:
        _SECRETS[session_address.lower()] = (secret, time.monotonic() + seconds)
        while len(_SECRETS) > MAX_UNLOCKED:
            del _SECRETS[min(_SECRETS, key=lambda k: _SECRETS[k][1])]
    return seconds


def secret_for(session_address: str) -> bytes | None:
    with _LOCK:
        entry = _SECRETS.get(session_address.lower())
        if entry is None:
            return None
        if time.monotonic() >= entry[1]:
            del _SECRETS[session_address.lower()]
            return None
        return entry[0]


def seconds_left(session_address: str) -> int:
    """0 when the wallet is not unlocked."""
    with _LOCK:
        entry = _SECRETS.get(session_address.lower())
        return max(0, int(entry[1] - time.monotonic())) if entry else 0


def forget(session_address: str | None = None) -> None:
    """Drop one wallet's secret (logout), or all of them."""
    with _LOCK:
        if session_address is None:
            _SECRETS.clear()
        else:
            _SECRETS.pop(session_address.lower(), None)
