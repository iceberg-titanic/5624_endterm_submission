"""Receiver side of the private vault: the wallet's private address, finding its notes, withdrawing them.

The private keys are DERIVED from the wallet's session key (HMAC), so there is no extra file or password; they
exist only while the session key is decrypted for one request. Only the public `pv1` address is cached on disk.
The vaults are the shared ones recorded in wallet/vault/deployment.json: the current one (where new wallets point)
and earlier ones, still scanned so notes sent to them can be received. All use the private-vault project's hasher,
verifier and proving key; a vault's note size is only a constructor argument. The app never deploys a vault: the
file is edited by whoever deployed one (docs/TRUSTED_SETUP.md). The heavy work (decrypt, Merkle tree,
zero-knowledge proof) runs in wallet/scripts/private-receive.mjs on this computer; it makes no network call.
"""

# TUNABLE PARAMETERS
VAULT_FILE = "wallet/vault/deployment.json"      # hasher, verifier, the current vault (address, note size, first
                                                 # block) and "previous" vaults (still scanned when receiving)
VAULT_CHAIN_ID = 11155111                        # the chain that deployment is on (Sepolia)
LOG_CHUNK_BLOCKS = 10_000                        # eth_getLogs range per request: the RPC Handler serves at most
                                                 # 10,000 blocks locally (bal.rs LOG_RANGE_BLOCKS); more left to the provider
HISTORY_RETRIES = 2                              # a range the RPC has no history for yet: asked again this often
HISTORY_RETRY_WAIT_S = 6                         # ... after this wait (a new RPC Handler fills its archive meanwhile)
MAX_NOTES_PER_RECEIVE = 3                        # notes withdrawn per click (each needs a proof and a transaction)
NODE_TIMEOUT_S = 240                             # proofs take seconds each; this is the hard stop
MAX_GAS_WITHDRAW = 600_000                       # PrivateVault.withdraw (Groth16 check ~250k + payout); more is refused
PV1_FILE = "pv1.txt"                             # in the wallet's folder: the public address, cached

import hashlib
import hmac
import json

import app_paths
import at_rest
import re
import subprocess
import time

from eth_abi import decode
from eth_utils import keccak, to_checksum_address

from .config import REPO_ROOT

SCRIPT = REPO_ROOT / "wallet" / "scripts" / "private-receive.mjs"
DEPOSIT_TOPIC = "0x" + keccak(text="Deposit(uint256,uint32,bytes)").hex()
WITHDRAWAL_TOPIC = "0x" + keccak(text="Withdrawal(uint256,address)").hex()
_PV1 = re.compile(r"pv1[0-9a-f]{128}")


class ReceiveError(Exception):
    pass


# The RPC has no logs for that range yet: its provider pruned them ("pruned history unavailable") and the local RPC
# Handler's own archive does not reach back that far yet (a new install walks it down from peers in the background).
_NO_HISTORY = ("pruned history", "history archive", "history_max_blocks", "being extended in the background")


def _no_history(error: Exception) -> bool:
    text = str(error).lower()
    return any(k in text for k in _NO_HISTORY)


def _logs(rpc, query: dict) -> list:
    for attempt in range(HISTORY_RETRIES + 1):
        try:
            return rpc.call("eth_getLogs", [query])
        except Exception as e:
            if not _no_history(e):
                raise
            if attempt == HISTORY_RETRIES:
                raise ReceiveError(
                    f"The RPC has no history for blocks from {int(query['fromBlock'], 16)} yet, where the private vault's "
                    "notes are. A new RPC Handler fetches that history from peers in the background: try again in a few "
                    "minutes, or use an RPC provider that keeps full history in Admin → Network.") from e
            time.sleep(HISTORY_RETRY_WAIT_S)


def _vault(entry: dict) -> dict:
    # checksummed: eth_account refuses to sign a transaction whose `to` is a lowercase address
    return {"address": to_checksum_address(entry["vault"]), "denomination": int(entry["denomination"]),
            "from_block": int(entry["fromBlock"])}


def _registry(chain_id: int) -> dict | None:
    if chain_id != VAULT_CHAIN_ID:
        return None
    try:
        raw = json.loads((REPO_ROOT / VAULT_FILE).read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else None
    except (OSError, ValueError):
        return None


def vault_info(chain_id: int) -> dict | None:
    """{address, denomination (wei), from_block} of the current shared vault on this chain, or None."""
    raw = _registry(chain_id)
    try:
        return None if raw is None else _vault(raw)
    except (ValueError, KeyError, TypeError):
        return None


def known_vaults(chain_id: int) -> list[dict]:
    """The current shared vault first, then the earlier ones (each once). A malformed earlier entry is skipped."""
    raw = _registry(chain_id)
    if raw is None:
        return []
    out = []
    for entry in [raw, *(raw.get("previous") or [])]:
        try:
            v = _vault(entry)
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
        if all(v["address"] != o["address"] for o in out):
            out.append(v)
    return out


def shared_parts(chain_id: int) -> dict | None:
    """{hasher, verifier}: the private-vault project's contracts every shared vault on this chain uses, or None."""
    raw = _registry(chain_id)
    try:
        return None if raw is None else {"hasher": to_checksum_address(raw["hasher"]),
                                         "verifier": to_checksum_address(raw["verifier"])}
    except (ValueError, KeyError, TypeError):
        return None


def derive(session_key: bytes) -> tuple[int, str]:
    """(sk, enc): the spend secret (31 bytes, below the field) and the 32-byte reading key, from the session key."""
    sk = int.from_bytes(hmac.new(session_key, b"iceberg-private-vault-sk-v1", hashlib.sha256).digest()[:31], "big")
    enc = hmac.new(session_key, b"iceberg-private-vault-enc-v1", hashlib.sha256).hexdigest()
    return sk, enc


def _node(payload: dict) -> dict:
    node = app_paths.node_bin()
    if node is None:
        raise ReceiveError("Node.js is required to receive private payments (install Node 22+, then npm --prefix wallet ci)")
    try:
        out = subprocess.run([node, str(SCRIPT)], cwd=SCRIPT.parent.parent, input=json.dumps(payload), capture_output=True,
                             text=True, timeout=NODE_TIMEOUT_S, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise ReceiveError(f"the receiver tool failed: {type(e).__name__}") from None
    if out.returncode != 0:
        raise ReceiveError(f"the receiver tool failed: {out.stderr.strip()[-200:]}")
    try:
        return json.loads(out.stdout)
    except ValueError:
        raise ReceiveError("the receiver tool returned malformed output") from None


def pv1_of(session_key: bytes) -> str:
    sk, enc = derive(session_key)
    res = _node({"sk": str(sk), "enc": enc, "deposits": [], "spent": [], "prove": False})
    pv1 = res.get("pv1")
    if not isinstance(pv1, str) or not _PV1.fullmatch(pv1):
        raise ReceiveError("the receiver tool returned a malformed address")
    return pv1


def cached_pv1(folder) -> str | None:
    try:
        v = at_rest.read_text(folder / PV1_FILE).strip()
    except OSError:
        return None
    return v if _PV1.fullmatch(v) else None


def cache_pv1(folder, pv1: str) -> None:
    try:
        (folder / PV1_FILE).write_text(at_rest.seal_for(folder / PV1_FILE, pv1) + "\n", encoding="utf-8")
    except OSError:
        pass   # only a convenience: shown again after the next password


def fetch_events(rpc, vault: dict) -> tuple[list[dict], list[str]]:
    """Every Deposit and Withdrawal of the vault, in ranges the RPC accepts. Everyone downloads the same data, so
    this does not show which notes are ours. Returns (deposits, spent nullifiers as decimal strings)."""
    latest = int(rpc.call("eth_blockNumber", []), 16)
    deposits, spent = [], []
    start = vault["from_block"]
    while start <= latest:
        end = min(start + LOG_CHUNK_BLOCKS - 1, latest)
        # The last range ends at "latest", not at the number read above: eth_blockNumber and eth_getLogs can be
        # answered by different backends (the RPC Handler's peers vs its fallback provider), and a provider a block
        # or two behind refuses a toBlock past its own head ("block range extends beyond current head block").
        to = "latest" if end == latest else hex(end)
        logs = _logs(rpc, {"address": vault["address"], "fromBlock": hex(start), "toBlock": to,
                           "topics": [[DEPOSIT_TOPIC, WITHDRAWAL_TOPIC]]})
        for log in logs:
            topic = log["topics"][0].lower()
            if topic == DEPOSIT_TOPIC:
                index, ct = decode(["uint32", "bytes"], bytes.fromhex(log["data"][2:]))
                deposits.append({"commitment": str(int(log["topics"][1], 16)), "leafIndex": index, "ciphertext": "0x" + ct.hex()})
            elif topic == WITHDRAWAL_TOPIC:
                spent.append(str(int(log["topics"][1], 16)))
        start = end + 1
    return deposits, spent


def find(session_key: bytes, deposits: list[dict], spent: list[str], recipient: str | None = None, prove: bool = False,
         limit: int = MAX_NOTES_PER_RECEIVE) -> dict:
    sk, enc = derive(session_key)
    return _node({"sk": str(sk), "enc": enc, "deposits": deposits, "spent": spent, "prove": prove,
                  "recipient": recipient, "max": limit})
