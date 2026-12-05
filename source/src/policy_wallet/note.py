"""Builds a private-vault note by running wallet/scripts/private-note.mjs (Node).

Why Node: the note must be byte-for-byte what the private-vault project's scan/withdraw tools expect
(Poseidon + x25519 + XChaCha20-Poly1305). The pv branch's JS code is reused unchanged instead of re-implemented.
The helper receives only PUBLIC data (the recipient's pv1 address and the amount) and holds no key.
"""

# TUNABLE PARAMETERS
NODE_TIMEOUT_S = 30
CIPHERTEXT_HEX_LEN = 2 + 136 * 2     # "0x" + 136 bytes
BN254_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617

import json
import re
import subprocess

import app_paths

from .config import REPO_ROOT
from .signer_policy import is_vault_address

SCRIPT = REPO_ROOT / "wallet" / "scripts" / "private-note.mjs"


class NoteError(Exception):
    pass


def _run(*args: str) -> object:
    node = app_paths.node_bin()
    if node is None:
        raise NoteError("Node.js is required to build private notes (install Node 22+, then npm --prefix wallet ci)")
    try:
        out = subprocess.run([node, str(SCRIPT), *args], cwd=SCRIPT.parent.parent, capture_output=True,
                             text=True, timeout=NODE_TIMEOUT_S, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise NoteError(f"note builder failed: {type(e).__name__}") from None
    if out.returncode != 0:
        raise NoteError(f"note builder failed: {out.stderr.strip()[:200]}")
    return json.loads(out.stdout)


def build_note(pv1: str, amount_wei: int) -> tuple[int, bytes]:
    """(commitment, ciphertext) for one note of `amount_wei` to the owner of `pv1`."""
    if not is_vault_address(pv1):
        raise NoteError("not a pv1 vault address")
    res = _run("build", pv1, str(int(amount_wei)))
    if not isinstance(res, dict) or not isinstance(res.get("commitment"), str) or not isinstance(res.get("ciphertext"), str):
        raise NoteError("note builder returned malformed output")
    if not res["commitment"].isdigit() or not re.fullmatch(r"0x[0-9a-f]{272}", res["ciphertext"]):
        raise NoteError("note builder returned malformed output")
    commitment = int(res["commitment"])
    if not 0 < commitment < BN254_FIELD:
        raise NoteError("commitment out of field")
    return commitment, bytes.fromhex(res["ciphertext"][2:])


def test_keys() -> dict:
    """Recipient keys + pv1 address. TESTS ONLY."""
    return _run("test-keys")


def try_decrypt(enc_priv_hex: str, ciphertext: bytes) -> dict | None:
    """Recipient-side decrypt, to prove compatibility. TESTS ONLY."""
    return _run("decrypt", enc_priv_hex, "0x" + ciphertext.hex())
