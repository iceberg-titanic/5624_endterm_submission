# TUNABLE PARAMETERS
MAX_PROFILES = 20                  # wallets per admin account (archived ones do not count)
MAX_LABEL_LEN = 40
ARCHIVE_DIR = ".archived"          # under root()/profiles; an archived wallet is moved here, never deleted
PHONE_FILE = "phone.json"          # a phone wallet's public phone facts: enrolment id, guardian address, verifier

"""Several PolicyWallets side by side, one of them active (used by the admin panel, src/iceberg_engine/admin.py).

    signer_data/policy_wallet/                root()
        active.json                           {"id": "<profile>"}: the wallet the agent signs with
        profiles/<id>/                        one wallet, same files as the single-wallet layout:
            profile.json                      {"label", "created", "admin"}: "admin" is the admin account that
                                              created it (belongs_to)
            session_keystore.json             its OWN session key (encrypted with its own password)
            signer_policy.json, wallet.json, audit.jsonl, spend.json, PAUSED
            nft_collection.json               the IcebergNFT collection this wallet's session key mints into

`config.home()` resolves to the active profile, so the signer and the app follow it without
changes. With no active.json the single-wallet files directly in root() are used, as before profiles existed
(`adopt_legacy` moves them into a profile).

Signer-side module: imports only this package. Nothing here signs or holds a decrypted key after `create`.
"""

import json


import at_rest
import os
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

from eth_account import Account
from eth_utils import to_checksum_address

from .config import (
    ACTIVE_FILE, ALLOWED_CHAIN_IDS, MIN_PASSWORD_LEN, PROFILE_ID, PROFILES_DIR, active_profile, paths_in, root,
)
from .keystore import encrypt_key, write_new
from .signer_policy import DEFAULT_POLICY, LEGACY_KEYS, PolicyFileError, SignerPolicy, eth_to_wei, is_vault_address

_LEGACY_FILES = ("session_keystore.json", "signer_policy.json", "wallet.json", "audit.jsonl", "spend.json", "PAUSED")
_NAME = re.compile(r"[a-z][a-z0-9 _-]{0,39}")


class ProfileError(ValueError):
    """Expected refusal, shown to the user as is."""


def profiles_dir() -> Path:
    return root() / PROFILES_DIR


def folder(pid: str) -> Path:
    if not isinstance(pid, str) or not PROFILE_ID.fullmatch(pid) or not (profiles_dir() / pid).is_dir():
        raise ProfileError("No such wallet.")
    return profiles_dir() / pid


def _read_json(path: Path) -> dict:
    try:
        v = json.loads(at_rest.read_text(path))   # Locked (another PC account's wallet) reads as missing
        return v if isinstance(v, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_json(path: Path, data: dict) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(at_rest.seal_for(path, json.dumps(data, indent=2)), encoding="utf-8")
    tmp.replace(path)


def describe(pid: str) -> dict:
    """Public facts from the files only (no RPC)."""
    d = folder(pid)
    p = paths_in(d)
    meta, wallet, ks, policy = _read_json(d / "profile.json"), _read_json(p.wallet), _read_json(p.keystore), _read_json(p.policy)
    phone = _read_json(d / PHONE_FILE)
    return {
        "id": pid, "label": meta.get("label") or pid, "created": meta.get("created"), "admin": meta.get("admin"),
        "session_address": ks.get("address"), "wallet": wallet.get("address"), "owner": wallet.get("owner"),
        "chain_id": policy.get("chainId"), "frozen_offchain": p.paused.exists(), "active": active_profile() == pid,
        "nft_collection": _read_json(p.nft).get("address"),
        "nft_minter": _read_json(p.nft).get("minter"),
        "nft_max_per_day": _read_json(p.nft).get("maxMintsPerDay"),
        # Phone wallet: the keystore also needs the phone's secret. Public facts only (no secret is stored here).
        "phone": ({"eid": phone.get("eid"), "guardian": phone.get("guardian"), "check": phone.get("check")}
                  if ks.get("unlock") == "phone" else None),
    }


def list_profiles() -> list[dict]:
    if not profiles_dir().is_dir():
        return []
    ids = sorted(e.name for e in profiles_dir().iterdir() if e.is_dir() and PROFILE_ID.fullmatch(e.name))
    return [describe(i) for i in ids if not _locked(profiles_dir() / i)]


def _locked(d: Path) -> bool:
    """A wallet encrypted for a PC account that is not logged in: not listed at all."""
    try:
        at_rest.read_text(d / "profile.json")
    except at_rest.Locked:
        return True
    except OSError:
        pass
    return False


def belongs_to(info: dict, account: str | None) -> bool:
    """Whether the wallet `info` (describe()) belongs to the admin `account`: its recorded on-chain owner once it is
    deployed, before that the admin account that created it. The owner decides, because only the owner's key can
    change the contract. A wallet with neither (created before wallets recorded their admin) belongs to nobody."""
    who = info.get("owner") or info.get("admin")
    return isinstance(account, str) and isinstance(who, str) and who.lower() == account.lower()


def _meta(label: str, admin: str | None) -> dict:
    out = {"label": label, "created": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    if admin is not None:
        out["admin"] = to_checksum_address(admin)
    return out


def legacy() -> dict | None:
    """The single-wallet files directly in root(), if any (set up with the old command-line tool, before profiles existed)."""
    p = paths_in(root())
    if not p.keystore.exists():
        return None
    return {"session_address": _read_json(p.keystore).get("address"), "wallet": _read_json(p.wallet).get("address"),
            "folder": str(root())}


def _new_id(label: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")[:24] or "wallet"
    if not base[0].isalnum():
        base = "w" + base
    pid, n = base, 2
    while (profiles_dir() / pid).exists():
        pid, n = f"{base}-{n}", n + 1
    return pid


def _label(label: object) -> str:
    if not isinstance(label, str) or not label.strip() or len(label.strip()) > MAX_LABEL_LEN:
        raise ProfileError(f"Give the wallet a name of 1 to {MAX_LABEL_LEN} characters.")
    if any(not c.isprintable() for c in label):
        raise ProfileError("The name has hidden characters.")
    return label.strip()


def create(label: str, password: str, chain_id: int, phone: dict | None = None, admin: str | None = None) -> dict:
    """New profile with its own session key, encrypted with `password`. The key is generated here, encrypted
    and the references dropped before returning; only the public address leaves this function.

    `phone` = {"eid", "secret" (32 bytes), "guardian" (address)} from a phone enrolment makes it a phone wallet:
    the keystore also needs the phone's secret (keystore.py), and the phone's guardian address is recorded so the
    setup transaction can make it the wallet's guardian. The secret is not written anywhere here.
    `admin`: the admin account creating it; the wallet then belongs to that account until it is deployed."""
    label = _label(label)
    if phone is not None and not (isinstance(phone.get("secret"), bytes) and isinstance(phone.get("eid"), str)
                                  and isinstance(phone.get("guardian"), str)):
        raise ProfileError("The phone enrolment is incomplete. Pair the phone again.")
    if chain_id not in ALLOWED_CHAIN_IDS:
        raise ProfileError(f"Network must be one of {sorted(ALLOWED_CHAIN_IDS)}.")
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LEN:
        raise ProfileError(f"The password needs at least {MIN_PASSWORD_LEN} characters.")
    if len([w for w in list_profiles() if admin is None or belongs_to(w, admin)]) >= MAX_PROFILES:
        raise ProfileError(f"At most {MAX_PROFILES} wallets. Archive one first.")
    pid = _new_id(label)
    d = profiles_dir() / pid
    d.mkdir(parents=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    acct = Account.create()
    data = encrypt_key(bytes(acct.key), password, acct.address, phone["secret"] if phone else None)
    acct = None
    write_new(paths_in(d).keystore, data)
    if phone:
        _write_json(d / PHONE_FILE, {"eid": phone["eid"], "guardian": phone["guardian"], "check": phone.get("check")})
    _write_json(paths_in(d).policy, {**DEFAULT_POLICY, "chainId": chain_id})
    _write_json(d / "profile.json", _meta(label, admin))
    return describe(pid)


def set_active(pid: str) -> None:
    folder(pid)
    root().mkdir(parents=True, exist_ok=True)
    _write_json(root() / ACTIVE_FILE, {"id": pid})


def archive(pid: str) -> None:
    """Move a wallet out of the list. Its keystore is kept (it may still hold gas or be a live session key)."""
    d = folder(pid)
    if active_profile() == pid:
        raise ProfileError("This is the active wallet. Make another one active first.")
    dest = profiles_dir() / ARCHIVE_DIR
    dest.mkdir(exist_ok=True)
    d.replace(dest / f"{pid}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}")


def delete(pid: str) -> None:
    """Permanently delete a wallet profile folder from disk. Clears active.json if it was active."""
    d = folder(pid)
    if active_profile() == pid:
        (root() / ACTIVE_FILE).unlink(missing_ok=True)
    shutil.rmtree(d)


def adopt_legacy(label: str, admin: str | None = None) -> dict:
    """Move the single-wallet files from root() into a new profile, owned by `admin`, and make it active."""
    label = _label(label)
    if legacy() is None:
        raise ProfileError("There is no single-wallet setup to import.")
    pid = _new_id(label)
    d = profiles_dir() / pid
    d.mkdir(parents=True)
    for name in _LEGACY_FILES:
        if (root() / name).exists():
            (root() / name).replace(d / name)
    _write_json(d / "profile.json", _meta(label, admin))
    set_active(pid)
    return describe(pid)


# ---- the signer's own policy (signer_policy.json) of one profile ----

def policy_raw(pid: str) -> dict:
    p = paths_in(folder(pid)).policy
    raw = _read_json(p)
    out = {**DEFAULT_POLICY, **raw} if raw else dict(DEFAULT_POLICY)
    for k in LEGACY_KEYS:   # the removed signer recipient list: dropped from the file at the next save
        out.pop(k, None)
    return out


def _save_policy(pid: str, raw: dict) -> None:
    """Validate first, then replace: a refused edit leaves the old file untouched."""
    path = paths_in(folder(pid)).policy
    tmp = path.with_suffix(".check.json")
    tmp.write_text(at_rest.seal_for(path, json.dumps(raw, indent=2)), encoding="utf-8")
    try:
        SignerPolicy.load(tmp)
    except PolicyFileError as e:
        tmp.unlink(missing_ok=True)
        raise ProfileError(str(e)) from None
    tmp.replace(path)


def set_limits(pid: str, per_tx: str, daily: str, *, expires_at: int | None = None, update_expiry: bool = False) -> None:
    try:
        per, day = eth_to_wei(per_tx), eth_to_wei(daily)
    except PolicyFileError as e:
        raise ProfileError(str(e)) from None
    if per <= 0 or day <= 0:
        raise ProfileError("Limits must be greater than zero.")
    if per > day:
        raise ProfileError("The per-payment limit cannot be above the daily limit.")
    raw = policy_raw(pid)
    raw["maxEthPerTx"], raw["dailyLimitEth"] = per_tx, daily
    if update_expiry:
        if expires_at is None:
            raw.pop("sessionExpiresAt", None)
        else:
            raw["sessionExpiresAt"] = expires_at
    _save_policy(pid, raw)


def set_session_expiry(pid: str, expires_at: int | None) -> None:
    raw = policy_raw(pid)
    if expires_at is None:
        raw.pop("sessionExpiresAt", None)
    else:
        raw["sessionExpiresAt"] = expires_at
    _save_policy(pid, raw)


def _contact_name(name: object) -> str:
    if not isinstance(name, str) or not _NAME.fullmatch(name.strip().lower()):
        raise ProfileError("A name starts with a letter and has at most 40 letters, digits, spaces, _ or -.")
    return name.strip().lower()


def add_private_contact(pid: str, name: str, pv1: str) -> None:
    name = _contact_name(name)
    pv1 = pv1.strip() if isinstance(pv1, str) else ""
    if not is_vault_address(pv1):
        raise ProfileError("A private address is pv1 followed by 128 lowercase hex characters.")
    raw = policy_raw(pid)
    raw["privateRecipients"] = {**(raw.get("privateRecipients") or {}), name: pv1}
    _save_policy(pid, raw)


def remove_private_contact(pid: str, name: str) -> None:
    raw = policy_raw(pid)
    private = dict(raw.get("privateRecipients") or {})
    if private.pop(str(name).lower(), None) is None:
        raise ProfileError("No such private contact.")
    raw["privateRecipients"] = private
    _save_policy(pid, raw)


# ---- wallet.json and the off-chain freeze switch ----

def record_wallet(pid: str, address: str, owner: str, chain_id: int) -> None:
    """Called after the engine has read `owner()` from the contract through the RPC (admin.py)."""
    d = folder(pid)
    ks = _read_json(paths_in(d).keystore).get("address")
    wallet = to_checksum_address(address)
    if ks and to_checksum_address(ks) == wallet:
        raise ProfileError("That is this wallet's session key, not the PolicyWallet contract.")
    if policy_raw(pid).get("chainId") != chain_id:
        raise ProfileError(f"The RPC is on chain {chain_id}, but this wallet is set up for chain {policy_raw(pid).get('chainId')}.")
    _write_json(paths_in(d).wallet, {"address": wallet, "chainId": chain_id, "owner": to_checksum_address(owner)})


# The block a wallet's contract was created in, so the admin panel's on-chain details can read its events from there.
# Its own file, NOT wallet.json: the payments module rebuilds the signer (cancelling an open approval) when
# wallet.json changes. Bound to the address and chain it was found for; anything else reads as unknown.
DEPLOY_BLOCK_FILE = "deploy_block.json"


def deploy_block(pid: str, address: str, chain_id: int) -> int | None:
    raw = _read_json(folder(pid) / DEPLOY_BLOCK_FILE)
    b = raw.get("block")
    same = str(raw.get("address", "")).lower() == str(address).lower() and raw.get("chainId") == chain_id
    return b if same and isinstance(b, int) and not isinstance(b, bool) and b >= 0 else None


def remember_deploy_block(pid: str, address: str, chain_id: int, block: int) -> None:
    _write_json(folder(pid) / DEPLOY_BLOCK_FILE, {"address": to_checksum_address(address), "chainId": chain_id, "block": block})


def record_nft_collection(pid: str, address: str, owner: str, minter: str, chain_id: int,
                          max_mints_per_day: int | None = None) -> None:
    """Called after the engine has read owner() and minter() from the deployed IcebergNFT through the RPC (admin.py).
    The minter must be this wallet's session key: the signer refuses to mint into any other collection."""
    d = folder(pid)
    ks = _read_json(paths_in(d).keystore).get("address")
    if not ks or to_checksum_address(ks) != to_checksum_address(minter):
        raise ProfileError("That collection's minter is not this wallet's session key.")
    if policy_raw(pid).get("chainId") != chain_id:
        raise ProfileError(f"The RPC is on chain {chain_id}, but this wallet is set up for chain {policy_raw(pid).get('chainId')}.")
    _write_json(paths_in(d).nft, {"address": to_checksum_address(address), "chainId": chain_id,
                                  "owner": to_checksum_address(owner), "minter": to_checksum_address(minter),
                                  "maxMintsPerDay": max_mints_per_day})


def freeze(pid: str, by: str = "admin panel") -> None:
    p = paths_in(folder(pid)).paused
    if not p.exists():
        p.write_text(json.dumps({"at": datetime.now(timezone.utc).isoformat(), "by": by}), encoding="utf-8")


def unfreeze_local(pid: str) -> None:
    paths_in(folder(pid)).paused.unlink(missing_ok=True)
