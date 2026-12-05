# TUNABLE PARAMETERS
FILES = {"payments": "payments_cache.json", "allowlist": "allowlist_cache.json"}   # per wallet folder
FORMAT = 1                      # bumped when the cached shape changes; an older file is ignored

"""The chain-history caches of payments_chain and chain_details, kept on disk between runs (sealed).

Both modules keep, per wallet, only what is at least CONFIRMATIONS blocks deep (a reorg can no longer remove it): the
events found so far and the last block scanned. Without this file every app start scans the chain again from the
deploy block, and sends the provider the wallet address with every block range once more. With it, only the blocks
since the last check are asked for.

Privacy: the file is written only SEALED with the logged-in account's data key (at_rest). With no account logged in
(CLI, tests) nothing is written, so no plain copy of the history ever reaches the disk. It holds the same kind of data
as the account's other sealed files (audit.jsonl: recipients, amounts, transaction hashes). The RPC URL is not stored
(it may carry an API key). A file that cannot be opened (another account's, altered, wrong wallet or chain) reads as
missing. Local only: nothing leaves the machine.
"""

import json
from pathlib import Path

import at_rest


def _path(pid: str, kind: str) -> Path:
    from policy_wallet import profiles
    return profiles.folder(pid) / FILES[kind]


def load(pid: str, kind: str, wallet: str, chain_id: int) -> dict | None:
    """The cached data for this wallet and chain, or None."""
    try:
        path = _path(pid, kind)
    except Exception:   # no such wallet
        return None
    try:
        raw = json.loads(at_rest.read_text(path))
    except (OSError, ValueError):   # missing, Locked (an OSError), corrupt
        return None
    if not isinstance(raw, dict) or raw.get("format") != FORMAT or raw.get("chainId") != chain_id             or str(raw.get("address", "")).lower() != wallet.lower() or not isinstance(raw.get("data"), dict):
        return None
    return raw["data"]


def save(pid: str, kind: str, wallet: str, chain_id: int, data: dict) -> bool:
    """Writes the cache sealed; False (nothing written) when it could not be sealed."""
    try:
        path = _path(pid, kind)
    except Exception:   # no such wallet
        return False
    if at_rest.current_key() is None or not at_rest.sealed_path(path):
        return False
    body = at_rest.seal(json.dumps({"format": FORMAT, "address": wallet.lower(), "chainId": chain_id, "data": data},
                                   separators=(",", ":")))
    if not at_rest.is_sealed(body):   # the account logged out in between
        return False
    try:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(body, encoding="utf-8")
        tmp.replace(path)
    except OSError:
        return False   # only an optimisation
    return True
