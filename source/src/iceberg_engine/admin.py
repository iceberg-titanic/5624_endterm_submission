# TUNABLE PARAMETERS
MAX_SESSION_DAYS = 365            # longest session the admin panel sets on-chain (same as the owner page)
MAX_FUND_ETH = "5"                # largest single top-up the panel builds (guards against a mistyped amount)
NFT_MAX_CAP = 1000                # highest daily NFT mint cap the panel sets (uint32 on-chain)
MAX_SETUP_RECIPIENTS = 50         # recipients allowlisted by the one-transaction setup (each costs ~25k gas)
DEFAULT_MIN_HEALTH_FACTOR = "1.5" # lending: the health factor a session-key borrow or withdraw must leave (on-chain floor)
MAX_MIN_HEALTH_FACTOR = "10"      # highest floor the panel sets (a typo like 150 would block every borrow)
MAX_FAUCET_MINT = "1000"          # largest testnet faucet mint the panel builds, in the token's units
WAIT_SLICE_S = 60                 # admin.chain.wait returns at least this often so the UI can show progress
RECEIPT_CHECK_S = 10              # while a transaction is sent, the engine checks its receipt this often itself
DEPLOY_STATE_WAIT_S = 40          # after a deploy's receipt, wait up to this long for the RPC's state to hold the new code:
                                  # the RPC Handler serves receipts at the verified head but state up to 2 blocks behind it
DEPLOY_STATE_POLL_S = 2           # ... checking eth_getCode this often
MAX_RPC_URL_CHARS = 500           # longer is refused (API-key URLs are well under this)
CRAWLER_RPC_URL = "http://127.0.0.1:8000/rpc"   # same address as policy_wallet.config.LOCAL_RPC_HANDLER_URL (a test checks)
CRAWLER_STATUS_TIMEOUT_S = 2.0
HANDLER_NOTE_ENV = "ICEBERG_RPC_HANDLER_NOTE"   # set by the app: why the RPC Handler it starts is not running
MAX_HANDLER_NOTE_CHARS = 300
MAX_PROOF_ENDPOINTS = 10          # proof endpoint hosts taken from the handler's status (the profile lists 3)
CRAWLER_EGRESS_MODES = ("off", "starting", "tor", "direct", "blocked")  # how the RPC Handler sends outside requests
RPC_PRESETS = (                   # (id, label, url) offered in the panel; any other http(s) URL can be typed (and is flagged)
    ("rpc-handler", "Local RPC Handler (Sepolia)", CRAWLER_RPC_URL),
    ("publicnode-sepolia", "Previous setup · public provider", "https://ethereum-sepolia-rpc.publicnode.com"),   # direct, no handler
    ("anvil", "Local anvil (127.0.0.1:8545)", "http://127.0.0.1:8545"),
)
BYTECODE_SOURCES = (              # PolicyWallet creation bytecode: the shipped artifact first, then a local forge build
    "contracts/artifacts/PolicyWallet.json",   # committed; built by contracts/build_artifact.py (pinned solc)
    "contracts/out/PolicyWallet.sol/PolicyWallet.json",
    "wallet/owner/policy-wallet.bytecode.json",
)
NFT_BYTECODE_SOURCES = (          # IcebergNFT creation bytecode (contracts/src/IcebergNFT.sol)
    "contracts/artifacts/IcebergNFT.json",     # committed; built by contracts/build_artifact.py (pinned solc)
    "contracts/out/IcebergNFT.sol/IcebergNFT.json",
)
VAULT_CODE_SOURCES = (            # PrivateVault creation bytecode, used only to CHECK a vault (never deployed here)
    "contracts/artifacts/PrivateVault.json",   # committed; built by contracts/build_artifact.py (pinned solc)
)

"""Admin panel ops: several PolicyWallets, one active (policy_wallet/profiles.py), their signer policy, and the
OWNER's on-chain actions, which MetaMask signs through owner_bridge.py.

    admin.list                     wallets from disk, the active one, RPC host, whether deploy is possible
    admin.status {id}              that wallet's signer policy and its on-chain state (through the RPC)
    admin.create {label, password, chain_id}       new wallet with its own encrypted session key
                 + phone_token (phone.py)          a phone wallet: the keystore also needs the paired phone's secret,
                                                   and the phone's guardian address goes into the setup transaction
    admin.activate / archive {id}, admin.adopt {label}
    admin.private.add|remove
    admin.freeze / unfreeze {id}   the off-chain PAUSED switch (the signer refuses to sign while it exists)
    admin.wallet.use {id, address} record an already deployed PolicyWallet after reading its owner on-chain
    admin.chain.begin {id, action, args}   build one owner transaction and open it in the browser for MetaMask;
                                   when the admin logged in from a phone (auth.py), it goes to that phone's page
                                   instead (reply "via": "phone"), and admin.chain.open moves it back to this PC
                                   action "deploy" sets the whole wallet up in that one transaction:
                                   args {per_tx, daily, days, recipients: [0x...], fund, gas}
    admin.chain.wait {token, seen}         block until the page reports progress; after a deploy, verify and record
    admin.chain.open / cancel {token}
    admin.chain.details {id}       exact on-chain state at one block, with the allowlist from its events (read only)

Each admin account sees and acts on its own wallets only (profiles.belongs_to: the recorded on-chain owner, or
before the deploy the admin account that created it), and only its own owner actions. Every op below that takes a
wallet id or an action token checks this (_mine, _my_action); another account's wallet answers "No such wallet."
Only the owner account (in MetaMask) can change on-chain limits, recipients, the vault, the guardian or unfreeze.
The engine never holds that key; it only builds the transaction and checks the result through its own RPC.
The session-key password reaches this module only in admin.create, where it encrypts the new key.
"""

import json

import app_paths
import at_rest
import os
import re
import threading
import time
import webbrowser
from pathlib import Path

from . import EngineError
from .owner_bridge import BRIDGE, FINAL

REPO_ROOT = app_paths.app_root()   # shipped contract builds; read-only
CHAINS = {11155111: "Sepolia", 31337: "Local Anvil"}
ZERO = "0x" + "0" * 40
# PolicyWallet's constructor: owner, session key, expiry, per-tx limit, daily limit, recipients, gas for the key,
# guardian, gas for the guardian, the tokens (token, per-tx, daily) the session key may use, then the venues
# (swap router, WETH, [(tokenA, tokenB, fee)], lending pool, the pool's WETH, health-factor floor).
# The owner is the first word: the MetaMask page writes the connected account there.
SETUP_ARGS = ["address", "address", "uint64", "uint128", "uint128", "address[]", "uint256", "address", "uint256", "tuple[]", "tuple"]   # as an ABI lists them
SETUP_TYPES = SETUP_ARGS[:-2] + ["(address,uint128,uint128)[]",
                                 "(address,address,(address,address,uint24)[],address,address,uint96)"]   # as eth_abi encodes them
VENUE_FIELDS = 6                  # VenueInit's fields: an artifact built before lending has 3 (checked in _artifact)


def _pw():
    """The policy_wallet package needs eth-account & co. Say so plainly when they are missing."""
    try:
        from policy_wallet import abi, config, profiles, rpc, signer_policy
    except ModuleNotFoundError as e:
        raise EngineError("missing_packages", f"PolicyWallet support needs `{e.name}`. Install the pinned packages: "
                          "pip install -r requirements.txt") from None
    return abi, config, profiles, rpc, signer_policy


def _call(fn, *args):
    _, _, profiles, rpc, signer_policy = _pw()
    try:
        return fn(*args)
    except (profiles.ProfileError, signer_policy.PolicyFileError) as e:
        raise EngineError("refused", str(e)) from None
    except rpc.RpcError as e:
        raise EngineError("rpc", f"RPC: {e}") from None


def _str(params, key, limit=200) -> str:
    v = params.get(key, "")
    if not isinstance(v, str) or len(v) > limit:
        raise EngineError("bad_request", f"{key} must be a string of at most {limit} characters")
    return v.strip()


def _id(params) -> str:
    return _str(params, "id", 40)


def _admin() -> str:
    """The logged-in admin account (checksummed). auth.check lets admin.* ops through only for the admin."""
    from . import auth
    if auth.role() != "admin" or not auth._A.admin:
        raise EngineError("login_required", "Log in as the admin first.")
    return auth._A.admin


def _mine(pid: str) -> dict:
    """describe() of a wallet of the logged-in admin. Another account's wallet answers exactly like a missing one,
    so its existence is not revealed."""
    _, _, profiles, _, _ = _pw()
    info = _call(profiles.describe, pid)
    if not profiles.belongs_to(info, _admin()):
        raise EngineError("refused", "No such wallet.")
    return info


def _my_action(token: str):
    """An owner action started by the logged-in admin, or None (gone, a login, or another account's)."""
    a = BRIDGE.get(token)
    if a is None or a.meta.get("action") == "login" or str(a.meta.get("admin") or "").lower() != _admin().lower():
        return None
    return a


def _rpc(pid: str):
    """The configured RPC, for requests about wallet `pid` (not necessarily the active one)."""
    _, config, _, rpc, _ = _pw()
    try:
        return rpc.Rpc(config.rpc_url(), wallet=pid)
    except ValueError as e:
        raise EngineError("rpc", str(e)) from None


def _rpc_host() -> str:
    _, config, _, _, _ = _pw()
    from urllib.parse import urlsplit
    return urlsplit(config.rpc_url()).hostname or "?"   # never the path or query: they often carry an API key


_HOST = re.compile(r"[A-Za-z0-9.:\[\]-]{1,253}")   # a host name or IP, as the crawler reports its provider


def _crawler_status(url):
    _, config, _, rpc, _ = _pw()
    probe = rpc.Rpc(url, timeout=CRAWLER_STATUS_TIMEOUT_S, retry=False)
    try:
        status = probe.call("crawler_walletStatus", [])
    except (rpc.RpcError, ValueError):
        return {"reachable": False, "note": _handler_note()}
    finally:
        probe.close()   # a kept-alive socket per refresh would pile up
    if not isinstance(status, dict) or status.get("chain_id") != config.SEPOLIA_CHAIN_ID:
        return {"reachable": False, "note": _handler_note()}

    def count(value):
        return value if type(value) is int and value >= 0 else None

    head = status.get("served_head")
    provider = status.get("fallback_provider")
    egress = status.get("egress")
    known = isinstance(egress, dict) and egress.get("mode") in CRAWLER_EGRESS_MODES
    broadcast = status.get("broadcast")
    broadcasting = isinstance(broadcast, dict) and broadcast.get("enabled") is True
    proof = status.get("proof_endpoints")
    return {
        "reachable": True,
        "serving_local": status.get("serving_local") is True,
        "verified": isinstance(head, dict) and head.get("verified") is True,
        "block": count(head.get("number")) if isinstance(head, dict) else None,
        "block_time": count(head.get("timestamp")) if isinstance(head, dict) else None,
        "lag_blocks": count(status.get("lag_blocks")),
        "stable_peers": count(status.get("stable_peers")),
        "peers": count(status.get("peers")),
        # the host that answers what the local state cannot; shown so the user knows who can see those requests
        "fallback_provider": provider if isinstance(provider, str) and _HOST.fullmatch(provider) else None,
        # the hosts a first read of an account can reach when peers do not serve it (eth_getProof, over the same
        # route as the provider); their answers are proof-checked, so the handler labels them "verified".
        # None from a handler that does not report them (older than 2026-12-04)
        "proof_endpoints": [h for h in proof if isinstance(h, str) and _HOST.fullmatch(h)][:MAX_PROOF_ENDPOINTS]
                           if isinstance(proof, list) else None,
        # whether those requests use Tor or show this computer's IP; None from a handler without Tor support
        "egress": {"mode": egress["mode"],
                   "direct_provider_requests": count(egress.get("direct_provider_requests"))} if known else None,
        # payments sent to peers through Tor sessions; None when the handler sends them itself
        "broadcast": {"ready": count(broadcast.get("ready")),
                      "direct_broadcasts": count(broadcast.get("direct_broadcasts"))} if broadcasting else None,
    }


def _handler_note() -> str | None:
    """Why the app could not start the RPC Handler (its own words, set when the app launched this engine)."""
    note = " ".join(os.environ.get(HANDLER_NOTE_ENV, "").split())[:MAX_HANDLER_NOTE_CHARS]
    return note or None


def _served_block() -> tuple[int, int] | None:
    """(number, unix time) of the block the local RPC Handler answers from, or None when another RPC is in use
    or it is not serving yet. Reads pinned to this block are answered on this computer."""
    _, config, _, _, _ = _pw()
    url = config.rpc_url()
    if url != CRAWLER_RPC_URL:
        return None
    status = _crawler_status(url)
    if status.get("serving_local") and status.get("block") is not None and status.get("block_time") is not None:
        return status["block"], status["block_time"]
    return None


def _rpc_view() -> dict:
    """The RPC in use, without its path or query (often an API key), and the presets."""
    from urllib.parse import urlsplit
    _, config, _, rpc, _ = _pw()
    url = config.rpc_url()
    env_url = os.environ.get("POLICY_WALLET_RPC_URL") or ""
    result = {"host": urlsplit(url).hostname or "?", "source": config.rpc_source(),
              "external": not rpc.is_loopback(urlsplit(url).hostname),   # a remote operator sees every request
              # what the panel's hint says Reset leads to (own / shared / env / default), and the env var's host only
              "origin": config.rpc_origin(), "reset_to": config.rpc_origin_after_reset(),
              "env_host": (urlsplit(env_url).hostname or "?") if env_url else None,

              "preset": next((pid for pid, _, u in RPC_PRESETS if u == url), None),
              "presets": [{"id": pid, "label": label} for pid, label, _ in RPC_PRESETS]}
    if url == CRAWLER_RPC_URL:
        result["crawler"] = _crawler_status(url)
    return result


def op_rpc_set(params: dict, event) -> dict:
    """Use another RPC from now on: a preset id or a typed URL. It must answer as an allowed chain first.
    https is required except for this computer (an API key in a plain-http URL would travel in clear)."""
    from urllib.parse import urlsplit
    _, config, _, rpc, _ = _pw()
    preset = params.get("preset")
    if preset is not None:
        url = next((u for pid, _, u in RPC_PRESETS if pid == preset), None)
        if url is None:
            raise EngineError("bad_request", "unknown preset")
    else:
        url = _str(params, "url", MAX_RPC_URL_CHARS).strip()
    parts = urlsplit(url)
    local = parts.hostname in ("127.0.0.1", "localhost", "::1")
    if parts.scheme not in ("http", "https") or not parts.hostname or (parts.scheme == "http" and not local):
        raise EngineError("refused", "Use an https:// URL (plain http only for 127.0.0.1 / localhost).")
    try:
        chain = rpc.Rpc(url).chain_id()
    except (rpc.RpcError, ValueError, OSError) as e:
        raise EngineError("rpc", f"That RPC did not answer: {e}") from None
    if chain not in config.ALLOWED_CHAIN_IDS:
        raise EngineError("refused", f"That RPC is chain {chain}; only Sepolia or local anvil are supported.")
    if preset == "rpc-handler" and (chain != config.SEPOLIA_CHAIN_ID or not _crawler_status(url)["reachable"]):
        raise EngineError("refused", "Start the bundled Sepolia RPC Handler before selecting this preset.")
    config.save_rpc_url(url)
    _forget_chain_reads()
    return {"rpc": _rpc_view(), "chain_id": chain}


def op_rpc_reset(params: dict, event) -> dict:
    """Forget the saved choice: POLICY_WALLET_RPC_URL if set, else the local RPC Handler."""
    _, config, _, _, _ = _pw()
    config.save_rpc_url(None)
    _forget_chain_reads()
    return {"rpc": _rpc_view()}


def _artifact() -> tuple[str | None, str]:
    """(creation bytecode, "") or (None, why not). Only a build whose constructor takes the setup is used: an
    older one-argument build would ignore the setup arguments and revert on the ETH sent with them."""
    why = "PolicyWallet bytecode not found: restore contracts/artifacts/PolicyWallet.json from git (or run `forge build` in contracts/)."
    for rel in BYTECODE_SOURCES:
        try:
            raw = json.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(raw, dict):
            continue
        code = raw.get("bytecode")
        code = code.get("object") if isinstance(code, dict) else code
        if not (isinstance(code, str) and code.startswith("0x") and len(code) > 100):
            continue
        try:
            bytes.fromhex(code[2:])
        except ValueError:
            continue
        ctor = raw.get("constructor")    # the owner page export lists the types; forge output has the ABI
        inputs = next((x.get("inputs") or [] for x in raw.get("abi") or []
                       if isinstance(x, dict) and x.get("type") == "constructor"), None)
        if ctor is None and inputs is not None:
            ctor = [i.get("type") for i in inputs]
        # A build from before lending takes a 3-field venue tuple: it would deploy, silently without lending.
        old_venue = bool(inputs) and len(inputs[-1].get("components") or []) != VENUE_FIELDS
        if ctor != SETUP_ARGS or old_venue:
            why = (f"{rel} is an older PolicyWallet build without one-transaction setup. "
                   "Rebuild it: `python contracts/build_artifact.py <solc 0.8.24>` (or `forge build` in contracts/).")
            continue
        return code.lower(), ""
    return None, why


def _bytecode() -> str | None:
    return _artifact()[0]


NFT_CTOR = ["address", "address", "string", "string", "uint32"]   # IcebergNFT(owner, minter, name, symbol, cap)


def _nft_bytecode() -> str:
    for rel in NFT_BYTECODE_SOURCES:
        try:
            raw = json.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
            code = raw["bytecode"]
            code = code.get("object") if isinstance(code, dict) else code
            ctor = next([i.get("type") for i in x.get("inputs", [])] for x in raw.get("abi") or []
                        if isinstance(x, dict) and x.get("type") == "constructor")
            bytes.fromhex(code[2:])
        except (OSError, ValueError, KeyError, TypeError, AttributeError, StopIteration):
            continue
        if isinstance(code, str) and code.startswith("0x") and len(code) > 100 and ctor == NFT_CTOR:
            return code.lower()
    raise EngineError("refused", "IcebergNFT bytecode not found: restore contracts/artifacts/IcebergNFT.json from git "
                                 "(or run `forge build` in contracts/).")


VAULT_CTOR = ["address", "address", "uint256"]   # PrivateVault(hasher, verifier, denomination)


def _vault_bytecode() -> str:
    """This repo's PrivateVault creation code. The app never deploys a vault (see docs/TRUSTED_SETUP.md): the
    code is only simulated with eth_call to check that an address really is this contract."""
    for rel in VAULT_CODE_SOURCES:
        try:
            raw = json.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
            code = raw["bytecode"]
            ctor = next([i.get("type") for i in x.get("inputs", [])] for x in raw.get("abi") or []
                        if isinstance(x, dict) and x.get("type") == "constructor")
            bytes.fromhex(code[2:])
        except (OSError, ValueError, KeyError, TypeError, AttributeError, StopIteration):
            continue
        if isinstance(code, str) and code.startswith("0x") and len(code) > 100 and ctor == VAULT_CTOR:
            return code.lower()
    raise EngineError("refused", "PrivateVault bytecode not found: restore contracts/artifacts/PrivateVault.json "
                                 "from git (or rebuild it with contracts/build_artifact.py).")


def _vault_creation(hasher: str, verifier: str, denomination: int) -> str:
    from eth_abi import encode
    return _vault_bytecode() + encode(VAULT_CTOR, [hasher, verifier, denomination]).hex()


def _check_vault(r, address: str, chain_id) -> dict:
    """A contract is a genuine shared vault when its hasher and verifier are the shared ones on this chain AND its
    code is exactly what this repo's PrivateVault deploys with those settings (the deploy simulated with eth_call,
    compared with eth_getCode). Otherwise it could be anything that accepts deposits, e.g. one that keeps them.
    Used by "set vault". Returns {address, denomination}; raises EngineError."""
    from policy_wallet import receive
    _, _, _, rpc, _ = _pw()
    from eth_utils import to_checksum_address
    parts = receive.shared_parts(chain_id) if isinstance(chain_id, int) else None
    if parts is None:
        raise EngineError("refused", "This chain has no shared vault registry (wallet/vault/deployment.json).")
    address = to_checksum_address(address)
    try:
        (hasher,), (verifier,), (denom,) = r.read_many(address, ("hasher",), ("verifier",), ("denomination",))
        code = r.call("eth_getCode", [address, "latest"])
        expected = r.call("eth_call", [{"data": _vault_creation(hasher, verifier, denom)}, "latest"])
    except rpc.RpcError as e:
        raise EngineError("refused", f"{address} does not answer like a PrivateVault ({e}).") from None
    # Each deployment brings its own hasher and verifier contracts: another address with the SAME code as the
    # registry's (the same Poseidon hasher, the same verification key) is the same vault design, so a newer vault
    # is accepted before wallet/vault/deployment.json lists it. Any other code is refused.
    try:
        same = all(a == b or _same_code(r, a, b) for a, b in ((hasher, parts["hasher"]), (verifier, parts["verifier"])))
    except rpc.RpcError as e:
        raise EngineError("refused", f"Could not read the code of {address}'s hasher or verifier ({e}). Try again.") from None
    if not same:
        raise EngineError("refused", f"{address} uses hasher {hasher} and verifier {verifier}, not the shared ones "
                                     f"({parts['hasher']}, {parts['verifier']}) or copies of them.")
    if not isinstance(code, str) or not isinstance(expected, str) or len(code) < 100 or \
            _without_metadata(code) != _without_metadata(expected):
        raise EngineError("refused", f"The code at {address} is not this repo's PrivateVault.")
    return {"address": address, "denomination": denom}


def _same_code(r, a: str, b: str) -> bool:
    """Two deployed contracts run the same code (solc's metadata trailer aside)."""
    ca, cb = r.call("eth_getCode", [a, "latest"]), r.call("eth_getCode", [b, "latest"])
    return (isinstance(ca, str) and isinstance(cb, str) and len(ca) > 100
            and _without_metadata(ca.lower()) == _without_metadata(cb.lower()))


def _without_metadata(code: str) -> str:
    """Runtime code minus solc's CBOR metadata trailer (a hash of the source file and settings, never executed; its
    length is the last 2 bytes). The same source built in another project differs only there. Code that does not
    end in a well-formed trailer is returned whole, so it must then match exactly."""
    c = code.lower().removeprefix("0x")
    try:
        n = (int(c[-4:], 16) + 2) * 2
    except ValueError:
        return c
    return c[:-n] if 4 < n < len(c) and c[-n:][:2] in ("a1", "a2", "a3") else c   # a CBOR map of 1-3 entries


# ---------------------------------------------------------------- read

def op_list(params: dict, event) -> dict:
    _, config, profiles, _, _ = _pw()
    me = _admin()
    mine = [w for w in profiles.list_profiles() if profiles.belongs_to(w, me)]
    active = config.active_profile()
    return {
        "profiles": mine, "active": active if any(w["id"] == active for w in mine) else None,
        "legacy": profiles.legacy(),
        "rpc_host": _rpc_host(), "rpc": _rpc_view(), "can_deploy": _bytecode() is not None,
        "deploy_problem": None if _bytecode() is not None else _artifact()[1],
        "chains": [{"id": k, "label": v} for k, v in CHAINS.items()],
        "min_password": config.MIN_PASSWORD_LEN, "max_session_days": MAX_SESSION_DAYS,
        # owner actions still waiting for MetaMask: the UI resumes waiting on them after a restart of its view
        "actions": [{**a.public(), "id": a.meta.get("id"), "action": a.meta.get("action")} for a in BRIDGE.open_actions()
                    if str(a.meta.get("admin") or "").lower() == me.lower()],
    }


def _address_book(pid: str | None = None) -> tuple[list[dict], str | None]:
    """Names for addresses, as [{name, address}] sorted by name, or the reason they could not be read. Local file
    only, no RPC. The admin's own book when the admin is logged in; a session's own book for its own wallet
    (pw.chain.details). `pid` is the wallet being shown; names never decide who can be paid."""
    try:
        from agent import wallet_stub
        from . import auth
        if auth.role() == "session":
            from policy_wallet import profiles
            book = wallet_stub.load_address_book(wallet_stub.book_path(profiles.folder(auth.session_id())))
        else:
            book = auth.admin_book()
    except Exception as e:   # noqa: BLE001 - shown in the panel; the wallet's own state is still returned
        return [], f"address book unreadable: {type(e).__name__}: {e}"
    return [{"name": n, "address": str(a)} for n, a in sorted(book.items(), key=lambda x: x[0].lower())], None


def _session_book(pid: str) -> dict:
    """A session wallet's own address book (the names its agent may pay, and the contacts an extracted recipient
    must match). Local file only."""
    from agent import wallet_stub
    _, _, profiles, _, _ = _pw()
    path = wallet_stub.book_path(profiles.folder(pid))
    out = {"contacts": [], "own": path != wallet_stub.ADDRESS_BOOK_PATH, "max": wallet_stub.MAX_CONTACTS, "error": None}
    try:
        book = wallet_stub.load_address_book(path)
        out["contacts"] = [{"name": n, "address": str(a)} for n, a in sorted(book.items(), key=lambda x: x[0].lower())]
    except Exception as e:   # noqa: BLE001 - shown in the panel
        out["error"] = f"address book unreadable: {type(e).__name__}: {e}"
    return out


def _edit_session_book(params: dict, edit) -> dict:
    from agent import wallet_stub
    _, _, profiles, _, _ = _pw()
    pid = _mine(_id(params))["id"]
    try:
        edit(wallet_stub, profiles.folder(pid))
    except (ValueError, OSError) as e:
        raise EngineError("refused", str(e)) from None
    return {"session_book": _session_book(pid)}


def op_session_book_add(params: dict, event) -> dict:
    name, address = _str(params, "name", 100), _str(params, "address", 100)
    return _edit_session_book(params, lambda ws, folder: ws.add_contact(folder, name, address))


def op_session_book_remove(params: dict, event) -> dict:
    name = _str(params, "name", 100)
    return _edit_session_book(params, lambda ws, folder: ws.remove_contact(folder, name))


def op_status(params: dict, event) -> dict:
    """Signer policy from disk and on-chain state through the RPC. RPC problems are returned, not raised,
    so the panel still shows the local half."""
    abi, config, profiles, rpc, signer_policy = _pw()
    pid = _id(params)
    info = _mine(pid)
    raw = _call(profiles.policy_raw, pid)
    # Recipients are the address book (the agent resolves names from it). Their on-chain allowlist flags are NOT
    # read here: that would send every contact to the RPC. The payment step checks the one recipient it pays, and
    # admin.chain.details lists the whole allowlist from the contract's own events (only the wallet address is sent).
    recipients, book_error = _address_book(pid)
    exp = raw.get("sessionExpiresAt")
    out = {
        "profile": info, "rpc_host": _rpc_host(),
        "policy": {
            "per_tx": raw.get("maxEthPerTx"), "daily": raw.get("dailyLimitEth"), "chain_id": raw.get("chainId"),
            "session_expires": exp,
            "session_expires_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(exp)) if exp else None,
        },
        "recipients": recipients, "address_book_error": book_error,
        "session_book": _session_book(pid),
        "private_contacts": [{"name": n, "pv1": v} for n, v in sorted((raw.get("privateRecipients") or {}).items())],
        "chain": None, "rpc_error": None,
        "setup_tokens": _setup_token_choices(raw.get("chainId")),
        "setup_pairs": _setup_pair_choices(raw.get("chainId")),
        "setup_lending": _setup_lending_choices(raw.get("chainId")),
        "shared_vault": _shared_vault(raw.get("chainId")),
    }
    wallet, session_addr = info.get("wallet"), info.get("session_address")
    try:
        r = _rpc(pid)
        out["chain"] = _chain_state(r, rpc, signer_policy, raw, wallet, session_addr)
    except (rpc.RpcError, ValueError, OSError, EngineError) as e:
        out["rpc_error"] = str(e)
    return out


# Reads that only change through an owner action, cached per (RPC, wallet) so opening the
# panel costs one small batch. Public RPCs count every item of a batch toward their rate limit; 12 items per
# open was enough to hit HTTP 429 and its backoff (~20 s). Cleared whenever an owner action finishes.
_STATIC: dict[tuple, dict] = {}
_STATIC_LOCK = threading.Lock()
_VAULT_NOTES: dict[str, int] = {}   # vault address -> denomination (wei); immutable in PrivateVault, so read once
_STATIC_NAMES = ("owner", "guardian", "privateVault", "vaultDailyLimit")


def _forget_chain_reads() -> None:
    with _STATIC_LOCK:
        _STATIC.clear()


def _vault_note(r, rpc, vault: str) -> int | None:
    key = vault.lower()
    if key not in _VAULT_NOTES:
        try:
            (_VAULT_NOTES[key],), = r.read_many(vault, ("denomination",))
        except (rpc.RpcError, ValueError, TypeError):
            return None    # not cached: tried again on the next refresh
    return _VAULT_NOTES[key]


def _chain_state(r, rpc, signer_policy, raw, wallet, session_addr) -> dict:
    key = (r.url, wallet)
    with _STATIC_LOCK:
        static = dict(_STATIC.get(key) or {})
    missing_names = [] if wallet is None or "owner" in static else list(_STATIC_NAMES)

    calls, slots = [], []
    reg = _registry(raw.get("chainId"))
    tokens = list(reg.tokens.values()) if reg is not None and wallet else []
    pairs = _swap_pairs(reg) if tokens else []
    if tokens:
        # Balances change with every payment; limits, router and pair fees only through an owner action (cached).
        calls += [r.read_req(t.address, "balanceOf", wallet) for t in tokens]
        slots += [f"bal:{t.symbol}" for t in tokens]
        if "token_support" not in static:
            calls.append(r.read_req(wallet, "swapRouter")); slots.append("swapRouter")
            calls += [r.read_req(wallet, "tokenLimits", t.address) for t in tokens]
            slots += [f"lim:{t.symbol}" for t in tokens]
            calls += [r.read_req(wallet, "swapFee", reg.pool_side(x), reg.pool_side(y)) for x, y in pairs]
            slots += [f"fee:{x}/{y}" for x, y in pairs]
    lend = reg.lending if reg is not None and wallet else None
    if lend:
        # The position and balances change with every block (interest); pool, floor and limits only by the owner.
        calls += [r.read_req(t.address, "balanceOf", wallet) for t in lend.borrow.values()]
        slots += [f"lbal:{s}" for s in lend.borrow]
        calls.append(r.read_req(lend.pool, "getUserAccountData", wallet)); slots.append("aave")
        if "lending_support" not in static:
            calls += [r.read_req(wallet, "lendingPool"), r.read_req(wallet, "minHealthFactor")]
            slots += ["lendingPool", "minHealthFactor"]
            calls += [r.read_req(wallet, "tokenLimits", t.address) for t in lend.borrow.values()]
            slots += [f"llim:{s}" for s in lend.borrow]
    if "chain_id" not in static:
        calls.append(("eth_chainId", [])); slots.append("chain_id")
    if session_addr:
        calls.append(("eth_getBalance", [session_addr, "latest"])); slots.append("gas")
    if wallet:
        calls += [("eth_getBalance", [wallet, "latest"]),
                  *(r.read_req(wallet, n) for n in ("session", "remainingToday", "paused"))]
        slots += ["balance", "session", "remainingToday", "paused"]
        calls += [r.read_req(wallet, n) for n in missing_names]
        slots += missing_names
    res = dict(zip(slots, r.batch(calls))) if calls else {}
    for must in ("chain_id", "gas", "balance"):
        if isinstance(res.get(must), rpc.RpcError):
            raise res[must]

    if "chain_id" in res:
        static["chain_id"] = int(res["chain_id"], 16)
    chain = {"chain_id": static["chain_id"], "chain_mismatch": static["chain_id"] != raw.get("chainId")}
    if session_addr:
        chain["session_gas_eth"] = signer_policy.wei_to_eth(int(res["gas"], 16))
    if wallet:
        dec = lambda name, v: r.decode_read(wallet, name, v)   # noqa: E731
        for n in missing_names:
            static[n] = dec(n, res[n])[0]
        key_addr, expiry, per_tx, daily = dec("session", res["session"])
        vault = static["privateVault"]
        chain.update({
            "balance_eth": signer_policy.wei_to_eth(int(res["balance"], 16)), "owner": static["owner"],
            "session_key": key_addr, "session_is_ours": bool(session_addr) and key_addr.lower() == session_addr.lower(),
            "session_expires": expiry, "session_expired": expiry <= int(time.time()),
            "session_expires_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(expiry)) if expiry else None,
            "per_tx_eth": signer_policy.wei_to_eth(per_tx), "daily_eth": signer_policy.wei_to_eth(daily),
            "remaining_today_eth": signer_policy.wei_to_eth(dec("remainingToday", res["remainingToday"])[0]),
            "paused": dec("paused", res["paused"])[0], "guardian": static["guardian"],
            "vault": None if vault == ZERO else vault,
            "vault_daily_eth": signer_policy.wei_to_eth(static["vaultDailyLimit"]),
        })
        if vault != ZERO:   # the note size of the vault this wallet uses, so Admin can show an outdated one
            note = _vault_note(r, rpc, vault)
            chain["vault_note_eth"] = None if note is None else signer_policy.wei_to_eth(note)
        if tokens:
            chain["tokens"] = _token_state(r, abi_mod(), reg, tokens, pairs, res, static)
        if lend:
            chain["lending"] = _lending_state(abi_mod(), lend, res, static)
    with _STATIC_LOCK:
        _STATIC[key] = static
    return chain


def abi_mod():
    return _pw()[0]


def _registry(chain_id):
    from policy_wallet import assets
    try:
        return assets.for_chain(int(chain_id)) if chain_id is not None else None
    except (ValueError, OSError):
        return None


def _swap_pairs(reg) -> list:
    from policy_wallet.signer import swap_pairs
    return swap_pairs(reg)


def _token_state(r, abi, reg, tokens, pairs, res, static) -> dict:
    """Token balances, token limits and swap settings for the admin panel. A contract deployed before token support
    reverts the first token view: token_support False (cached until an owner action)."""
    from policy_wallet import assets
    from policy_wallet.signer import _ok, is_revert
    if "token_support" not in static and not _ok(res.get("swapRouter")) and not is_revert(res.get("swapRouter")):
        # A network or provider error (e.g. rate limited): unknown this time, read again next time.
        return {"token_support": None, "tokens": [], "swaps": None, "error": str(res.get("swapRouter"))}
    if "token_support" not in static:
        static["token_support"] = _ok(res.get("swapRouter"))
        if static["token_support"]:
            static["swapRouter"] = abi.decode_return("swapRouter", res["swapRouter"])[0]
            for t in tokens:
                v = res.get(f"lim:{t.symbol}")
                static[f"lim:{t.symbol}"] = abi.decode_return("tokenLimits", v)[:2] if _ok(v) else None
            for x, y in pairs:
                v = res.get(f"fee:{x}/{y}")
                static[f"fee:{x}/{y}"] = abi.decode_return("swapFee", v)[0] if _ok(v) else None
    rows = []
    for t in tokens:
        v = res.get(f"bal:{t.symbol}")
        lim = static.get(f"lim:{t.symbol}")
        rows.append({"symbol": t.symbol, "address": t.address, "decimals": t.decimals,
                     "balance": assets.show(abi.decode_return("balanceOf", v)[0], t.decimals) if _ok(v) else None,
                     "per_tx": assets.show(lim[0], t.decimals) if lim else None,
                     "daily": assets.show(lim[1], t.decimals) if lim else None,
                     "allowed": bool(lim and lim[0])})
    out = {"token_support": static["token_support"], "tokens": rows, "swaps": None}
    if static["token_support"]:
        router = static["swapRouter"]
        out["swaps"] = {
            "enabled": reg.router is not None and router.lower() == reg.router.lower(),
            "router": None if router == ZERO else router, "expected_router": reg.router, "fee": reg.fee,
            "pairs": [{"a": x, "b": y, "allowed": bool(reg.fee) and static.get(f"fee:{x}/{y}") == reg.fee}
                      for x, y in pairs]}
    return out


def _lending_state(abi, lend, res, static) -> dict:
    """Lending settings and the Aave position for the admin panel. A contract deployed before lending reverts
    lendingPool(): lending_support False (cached until an owner action)."""
    from policy_wallet import assets
    from policy_wallet.lending import position
    from policy_wallet.signer import _ok, is_revert
    if "lending_support" not in static:
        v = res.get("lendingPool")
        if not _ok(v) and not is_revert(v):
            return {"lending_support": None, "error": str(v)}
        static["lending_support"] = _ok(v)
        if static["lending_support"]:
            static["lendingPool"] = abi.decode_return("lendingPool", v)[0]
            m = res.get("minHealthFactor")
            static["minHealthFactor"] = abi.decode_return("minHealthFactor", m)[0] if _ok(m) else 0
            for s in lend.borrow:
                x = res.get(f"llim:{s}")
                static[f"llim:{s}"] = abi.decode_return("tokenLimits", x)[:2] if _ok(x) else None
    out = {"lending_support": static["lending_support"], "pool": lend.pool, "faucet": lend.faucet}
    if not static["lending_support"]:
        return out
    floor = static["minHealthFactor"]
    rows = []
    for s, t in lend.borrow.items():
        b, lim = res.get(f"lbal:{s}"), static.get(f"llim:{s}")
        rows.append({"symbol": s, "label": lend.label(s), "address": t.address, "decimals": t.decimals,
                     "balance": assets.show(abi.decode_return("balanceOf", b)[0], t.decimals) if _ok(b) else None,
                     "per_tx": assets.show(lim[0], t.decimals) if lim else None,
                     "daily": assets.show(lim[1], t.decimals) if lim else None, "allowed": bool(lim and lim[0])})
    a = res.get("aave")
    out.update(enabled=static["lendingPool"].lower() == lend.pool.lower(),
               min_health_factor=_show_hf(floor) if floor else None, tokens=rows,
               position=position(abi.decode_return("getUserAccountData", a)) if _ok(a) else None)
    return out


def _token_support_known_missing(wallet: str) -> bool:
    """True when this wallet's contract was already read as having no token functions (deployed before them)."""
    with _STATIC_LOCK:
        return any(k[1] == wallet and v.get("token_support") is False for k, v in _STATIC.items())


# ---------------------------------------------------------------- local edits

def op_create(params: dict, event) -> dict:
    _, _, profiles, _, _ = _pw()
    chain = params.get("chain_id")
    if not isinstance(chain, int) or isinstance(chain, bool):
        raise EngineError("bad_request", "chain_id must be an integer")
    password = params.get("password")
    if not isinstance(password, str) or len(password) > 1024:
        raise EngineError("bad_request", "password must be a string")
    phone = None
    if params.get("phone_token") is not None:
        from . import phone as _phone
        phone = _phone.take_enrolment(params["phone_token"])
    try:
        return {"profile": _call(profiles.create, _str(params, "label", 80), password, chain, phone, _admin())}
    finally:
        password = phone = None   # best effort; Python cannot wipe the string the request JSON was parsed into


def _payments():
    from . import payments
    return payments


def op_activate(params: dict, event) -> dict:
    _, _, profiles, _, _ = _pw()
    pid = _id(params)
    _mine(pid)
    _payments().on_profile_change()   # before the switch: an open payment is cancelled in the old wallet's audit
    _call(profiles.set_active, pid)
    return {"ok": True}


def op_archive(params: dict, event) -> dict:
    _, _, profiles, _, _ = _pw()
    pid = _id(params)
    _mine(pid)
    if pid == _pw()[1].active_profile():
        _payments().on_profile_change()
    _call(profiles.archive, pid)
    return {"ok": True}


def _delete_wallet_runs(pid: str, wallet: str | None) -> None:
    """Remove all run records in `runs/` belonging to wallet `pid` or its contract address."""
    try:
        from agent import runlog
    except ImportError:
        return
    if not runlog.RUNS_DIR.is_dir():
        return
    w_low = str(wallet or "").lower()
    for path in runlog.RUNS_DIR.glob("*.json"):
        try:
            rec = json.loads(at_rest.read_text(path))   # Locked (another account's run) is an OSError: skipped
        except (OSError, ValueError):
            continue
        if not isinstance(rec, dict):
            continue
        tag = rec.get("session")
        pw = rec.get("policy_wallet")
        hit = (
            isinstance(tag, dict) and (tag.get("id") == pid or (w_low and str(tag.get("wallet") or "").lower() == w_low))
        ) or (
            bool(w_low) and isinstance(pw, dict) and str(pw.get("wallet") or "").lower() == w_low
        )
        if hit:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass


def op_delete(params: dict, event) -> dict:
    _, config, profiles, _, _ = _pw()
    pid = _id(params)
    info = _mine(pid)
    for a in BRIDGE.open_actions():
        if a.meta.get("id") == pid:
            BRIDGE.cancel(a.token)
    pay = _payments()
    if pid == config.active_profile() or pay._P.login == pid:
        pay.on_profile_change()
    pay._P.login_fails.pop(pid, None)
    pay._invalidate()
    try:
        from . import conversation
        conversation._C.conv = None
    except Exception:   # noqa: BLE001
        pass
    if info.get("session_address"):
        try:
            from policy_wallet import phone_unlock
            phone_unlock.forget(info["session_address"])
        except Exception:   # noqa: BLE001
            pass
    _forget_chain_reads()
    _delete_wallet_runs(pid, info.get("wallet"))
    _call(profiles.delete, pid)
    return {"ok": True}


def op_adopt(params: dict, event) -> dict:
    _, _, profiles, _, _ = _pw()
    return {"profile": _call(profiles.adopt_legacy, _str(params, "label", 80), _admin())}


def op_private_add(params: dict, event) -> dict:
    _, _, profiles, _, _ = _pw()
    _call(profiles.add_private_contact, _mine(_id(params))["id"], _str(params, "name", 60), _str(params, "pv1", 200))
    return {"ok": True}


def op_private_remove(params: dict, event) -> dict:
    _, _, profiles, _, _ = _pw()
    _call(profiles.remove_private_contact, _mine(_id(params))["id"], _str(params, "name", 60))
    return {"ok": True}


def op_freeze(params: dict, event) -> dict:
    _, _, profiles, _, _ = _pw()
    _call(profiles.freeze, _mine(_id(params))["id"])
    _payments()._invalidate()   # status() reports the local freeze
    return {"ok": True}


def op_unfreeze(params: dict, event) -> dict:
    _, _, profiles, _, _ = _pw()
    _call(profiles.unfreeze_local, _mine(_id(params))["id"])
    _payments()._invalidate()   # status() reports the local freeze
    return {"ok": True, "note": "Local switch cleared. If the wallet is paused on-chain, the owner must also unpause it."}


def _verify_wallet(pid: str, address: str) -> dict:
    """Read owner() and the chain through the RPC before recording a contract address in the profile. Its owner
    must be the logged-in admin: a wallet recorded with another owner would belong to that account (belongs_to)."""
    _, _, profiles, rpc, _ = _pw()
    me = _admin()
    _mine(pid)
    from eth_utils import is_address, to_checksum_address
    if not is_address(address):
        raise EngineError("refused", "Enter a valid 0x address.")
    wallet = to_checksum_address(address)
    r = _rpc(pid)
    try:
        chain = r.chain_id()
        owner = r.read(wallet, "owner")[0]
    except rpc.RpcError as e:
        raise EngineError("rpc", f"Could not read a PolicyWallet at {wallet}: {e}") from None
    if not isinstance(owner, str) or owner.lower() != me.lower():
        raise EngineError("refused", f"That PolicyWallet's owner is {owner}, not the account you are logged in with "
                          f"({me}). Log in with the owner's account to manage it.")
    _call(profiles.record_wallet, pid, wallet, owner, chain)
    return {"wallet": wallet, "owner": owner, "chain_id": chain}


def op_wallet_use(params: dict, event) -> dict:
    return _verify_wallet(_id(params), _str(params, "address", 60))


# ---------------------------------------------------------------- owner actions (MetaMask)

def _eth(signer_policy, v: object, what: str, allow_zero=False) -> int:
    if not isinstance(v, str):
        raise EngineError("bad_request", f"{what} must be a decimal string")
    try:
        wei = signer_policy.eth_to_wei(v.strip())
    except signer_policy.PolicyFileError:
        raise EngineError("refused", f"Enter {what} as a plain ETH amount, e.g. 0.05.") from None
    if wei <= 0 and not allow_zero:
        raise EngineError("refused", f"{what.capitalize()} must be greater than zero.")
    if wei >= 2 ** 128:
        raise EngineError("refused", f"{what.capitalize()} is too large.")
    return wei


def _addr(v: object, what: str, allow_zero=False) -> str:
    from eth_utils import is_address, to_checksum_address
    if isinstance(v, str) and not v.strip() and allow_zero:
        return ZERO
    if not isinstance(v, str) or not is_address(v.strip()):
        raise EngineError("refused", f"Enter a valid 0x address for {what}.")
    a = to_checksum_address(v.strip())
    if a == ZERO and not allow_zero:
        raise EngineError("refused", f"{what.capitalize()} cannot be the zero address.")
    return a


def _setup_token_choices(chain_id) -> list[dict]:
    """Tokens of this chain's list (wallet/assets.<chain>.json) the setup form can give session limits to."""
    reg = _registry(chain_id)
    return [{"symbol": t.symbol, "decimals": t.decimals} for t in reg.tokens.values()] if reg is not None else []


def _setup_lending_choices(chain_id) -> dict | None:
    """This chain's Aave pool for the setup form: the tokens the session key may borrow, the default floor, and
    whether a test faucet exists. None when the chain's list has no lending pool."""
    reg = _registry(chain_id)
    lend = reg.lending if reg is not None else None
    if lend is None:
        return None
    return {"tokens": [{"symbol": s, "label": lend.label(s), "decimals": t.decimals} for s, t in lend.borrow.items()],
            "min_health_factor": DEFAULT_MIN_HEALTH_FACTOR, "faucet": lend.faucet is not None}


def _shared_vault(chain_id) -> dict | None:
    """The private vault every Iceberg wallet on this chain can use ({address, note_eth}), or None."""
    from policy_wallet import receive, signer_policy
    v = receive.vault_info(chain_id) if isinstance(chain_id, int) else None
    return None if v is None else {"address": v["address"], "note_eth": signer_policy.wei_to_eth(v["denomination"])}


def _setup_pair_choices(chain_id) -> list[list[str]]:
    """Swap pairs this chain's list offers ([a, b], ETH for WETH); empty when it has no router, WETH or pool fee."""
    reg = _registry(chain_id)
    if reg is None or reg.router is None or reg.weth is None or not reg.fee:
        return []
    from policy_wallet.signer import swap_pairs
    return [[a, b] for a, b in swap_pairs(reg)]


def _setup_tokens(chain, raw: object, keep_off: bool = False, lending: bool = False) -> list[tuple]:
    """[(token, per_tx units, daily units)] for the token limits typed in a form. A token with both fields empty,
    or both 0, is off (the session key cannot use it): left out, or with keep_off listed as (token, 0, 0) so an
    apply can turn it off. Used by the deploy (constructor `tokens`) and by `apply`. lending: the symbols name the
    lending pool's own tokens (registry `lending.borrow`), not the payment tokens."""
    if raw in (None, []):
        return []
    if not isinstance(raw, list):
        raise EngineError("bad_request", "tokens must be a list")
    from policy_wallet import assets
    reg = _registry(chain)
    out, seen = [], set()
    for row in raw:
        if not isinstance(row, dict):
            raise EngineError("bad_request", "each token limit must be an object")
        per_s, day_s = (str(row.get(k) or "").strip() for k in ("per_tx", "daily"))
        if not per_s and not day_s:
            continue
        listed = None if reg is None else (reg.lending.borrow if reg.lending else None) if lending else reg.tokens
        if not listed:
            raise EngineError("refused", f"This app has no {'lending ' if lending else ''}token list for chain {chain}.")
        try:
            t = (reg.lending.token if lending else reg.token)(str(row.get("symbol") or ""))
        except ValueError as e:
            raise EngineError("refused", str(e)) from None
        if t.symbol in seen:
            raise EngineError("refused", f"{t.symbol} appears twice in the token limits.")
        if not per_s or not day_s:
            raise EngineError("refused", f"{t.symbol}: set both the per-transaction and the daily limit, or leave both empty.")
        per = _token_amount(assets, t, per_s, f"the {t.symbol} per-transaction limit", allow_zero=True)
        day = _token_amount(assets, t, day_s, f"the {t.symbol} daily limit", allow_zero=True)
        seen.add(t.symbol)
        if per == 0 and day == 0:
            if keep_off:
                out.append((t, 0, 0))
            continue
        if per == 0 or day == 0:
            raise EngineError("refused", f"{t.symbol}: set both limits above zero, or both to 0 to keep it off.")
        if per > day:
            raise EngineError("refused", f"{t.symbol}: the per-transaction limit cannot be above the daily limit.")
        out.append((t, per, day))
    return out


def _swap_settings(chain, raw: object) -> tuple[str, str, list[tuple], list[str]]:
    """(router, weth, [(tokenA, tokenB, fee)], readable lines) from a form's {on, pairs: [[a, b], ...]}. The router,
    WETH and pool fee come from this chain's token list, never from the form. Pairs listed are allowed; every other
    pair of the list is not. raw None: swaps off, no pairs."""
    raw = raw if raw is not None else {}
    if not isinstance(raw, dict):
        raise EngineError("bad_request", "swaps must be an object")
    on = raw.get("on") is True
    picked = raw.get("pairs") or []
    if not isinstance(picked, list) or not all(isinstance(p, list) and len(p) == 2 for p in picked):
        raise EngineError("bad_request", "swaps.pairs must be a list of [asset, asset]")
    if not on and not picked:
        return ZERO, ZERO, [], []
    reg = _registry(chain)
    if reg is None or reg.router is None or reg.weth is None or not reg.fee:
        raise EngineError("refused", "This chain's token list has no swap router, WETH or pool fee.")
    from policy_wallet.signer import swap_pairs
    offered = {frozenset(p) for p in swap_pairs(reg)}
    pairs, names = [], []
    for a, b in picked:
        a, b = str(a).upper(), str(b).upper()
        if frozenset((a, b)) not in offered:
            raise EngineError("refused", f"{a}/{b} is not a pair this app offers.")
        try:
            ta, tb = reg.pool_side(a), reg.pool_side(b)
        except ValueError as e:
            raise EngineError("refused", str(e)) from None
        pairs.append((ta, tb, reg.fee))
        names.append(f"{a}/{b}")
    lines = [f"Swaps on through the Uniswap v3 SwapRouter02 at {reg.router} (WETH {reg.weth.address})." if on else
             "Swaps off (pairs below stay allowed for when swaps are turned on)."]
    lines.append(f"Allowed pairs, each through the {reg.fee / 10_000:g}% pool only: " + ", ".join(names) + "."
                 if names else "No swap pair allowed.")
    return (reg.router if on else ZERO), (reg.weth.address if on else ZERO), pairs, lines


def _health_factor(v: object) -> int:
    """'1.5' -> 1.5e18 (the contract's 1e18 = 1.0). From 1.0 (Aave's own liquidation point) to MAX_MIN_HEALTH_FACTOR."""
    from decimal import Decimal, InvalidOperation
    s = str(v if v is not None else DEFAULT_MIN_HEALTH_FACTOR).strip()
    try:
        d = Decimal(s)
    except InvalidOperation:
        raise EngineError("refused", "The health-factor floor must be a number like 1.5.") from None
    if not d.is_finite() or not Decimal(1) <= d <= Decimal(MAX_MIN_HEALTH_FACTOR) or d.as_tuple().exponent < -4:
        raise EngineError("refused", f"The health-factor floor must be from 1.0 to {MAX_MIN_HEALTH_FACTOR}, "
                                     "with at most 4 decimals.")
    return int(d * 10 ** 18)


def _show_hf(wad: int) -> str:
    from decimal import Decimal
    return f"{(Decimal(wad) / 10 ** 18).normalize():f}"


def _lending_settings(chain, raw: object) -> tuple[str, str, int, list[tuple], list[str]]:
    """(pool, pool WETH, floor 1e18, [(token, per_tx, daily)], readable lines) from a form's
    {on, min_health_factor, tokens: [{symbol, per_tx, daily}]}. The pool and its tokens come from this chain's
    registry, never from the form. raw None or off: no pool (the floor is still set when given, for later)."""
    raw = raw if raw is not None else {}
    if not isinstance(raw, dict):
        raise EngineError("bad_request", "lending must be an object")
    on = raw.get("on") is True
    reg = _registry(chain)
    if on and (reg is None or reg.lending is None):
        raise EngineError("refused", "This chain's token list has no lending pool.")
    floor = _health_factor(raw.get("min_health_factor")) if on or raw.get("min_health_factor") is not None else 0
    limits = _setup_tokens(chain, raw.get("tokens"), keep_off=True, lending=True) if reg and reg.lending else []
    if not on:
        return ZERO, ZERO, floor, limits, (["Lending off."] if reg and reg.lending else [])
    from policy_wallet import assets
    lend = reg.lending
    lines = [f"Lending on through the Aave V3 pool at {lend.pool}; ETH is supplied as its WETH ({lend.weth.address}).",
             f"A session-key borrow or withdraw must leave a health factor of at least {_show_hf(floor)} "
             "(Aave liquidates below 1.0). Supplying and borrowing count against the session limits; repaying and "
             "withdrawing do not."]
    allowed = [(t, p, d) for t, p, d in limits if p]
    lines.append("Borrowing allowed: " + "; ".join(f"{lend.label(t.symbol)} at most {assets.show(p, t.decimals)} "
                                                   f"per transaction and {assets.show(d, t.decimals)} per day"
                                                   for t, p, d in allowed) + "." if allowed else
                 "No token may be borrowed by the session key (ETH can still be supplied and withdrawn).")
    return lend.pool, lend.weth.address, floor, limits, lines


def _build(pid: str, action: str, args: dict) -> tuple[str, list[str], dict]:
    """(title, readable lines, tx) for one owner action. tx.owner is the account MetaMask must use (None: any)."""
    abi, _, profiles, _, signer_policy = _pw()
    info = _mine(pid)
    chain = info.get("chain_id")
    wallet, owner = info.get("wallet"), info.get("owner")
    eth = lambda w: signer_policy.wei_to_eth(w) + " ETH"   # noqa: E731
    tx = {"chainId": chain, "to": wallet, "value": "0x0", "deploy": False, "owner": owner}

    def session_args():
        key = info.get("session_address")
        if not key:
            raise EngineError("refused", "This wallet has no session key.")
        per, day = _eth(signer_policy, args.get("per_tx"), "the per-payment limit"), _eth(signer_policy, args.get("daily"), "the daily limit")
        if per > day:
            raise EngineError("refused", "The per-payment limit cannot be above the daily limit.")
        unit_mult = {"minutes": 60, "hours": 3600, "days": 86400}
        if "duration" in args:
            duration = args.get("duration")
            unit = args.get("unit", "days")
            if unit not in unit_mult:
                raise EngineError("bad_request", "unit must be minutes, hours, or days")
        else:
            duration = args.get("days")
            unit = "days"
        max_duration = (MAX_SESSION_DAYS * 86400) // unit_mult[unit]
        if not isinstance(duration, int) or isinstance(duration, bool) or not 1 <= duration <= max_duration:
            raise EngineError("refused", f"Session duration must be 1 to {max_duration} whole {unit}.")
        expiry = int(time.time()) + duration * unit_mult[unit]
        until = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(expiry))
        unit_label = unit[:-1] if duration == 1 else unit
        return key, per, day, expiry, [f"Session key {key} (this wallet's signer).", f"At most {eth(per)} per payment and {eth(day)} per day.",
                                       f"Valid for {duration} {unit_label}, until {until}."]

    if action == "deploy":
        code = _bytecode()
        if code is None:
            raise EngineError("refused", _artifact()[1])
        from eth_abi import encode
        key, per, day, expiry, session_lines = session_args()
        raw = args.get("recipients", [])
        if not isinstance(raw, list):
            raise EngineError("bad_request", "recipients must be a list of addresses")
        recipients = list(dict.fromkeys(_addr(a, "a recipient") for a in raw))   # in order, once each
        if len(recipients) > MAX_SETUP_RECIPIENTS:
            raise EngineError("refused", f"At most {MAX_SETUP_RECIPIENTS} recipients in the setup; allow the rest afterwards.")
        if key.lower() in {a.lower() for a in recipients}:
            raise EngineError("refused", "The session key cannot be a recipient.")
        token_limits = _setup_tokens(chain, args.get("tokens"))
        router, weth, pairs, swap_lines = _swap_settings(chain, args.get("swaps"))
        pool, pool_weth, floor, lend_limits, lend_lines = _lending_settings(chain, args.get("lending"))
        lend_limits = [x for x in lend_limits if x[1]]     # the constructor only sets limits; off is its default
        if {t.address.lower() for t, _, _ in token_limits} & {t.address.lower() for t, _, _ in lend_limits}:
            raise EngineError("refused", "A token appears both as a payment token and as a lending token.")
        cap = signer_policy.eth_to_wei(MAX_FUND_ETH)
        fund = _eth(signer_policy, args.get("fund", "0"), "the amount to fund", allow_zero=True)
        gas = _eth(signer_policy, args.get("gas", "0"), "the gas for the session key", allow_zero=True)
        # A phone wallet's guardian is the key its phone created at pairing (it can only freeze). Not typed here.
        guardian = (info.get("phone") or {}).get("guardian") or ZERO
        guardian_gas = _eth(signer_policy, args.get("guardian_gas", "0"), "the gas for the phone's guardian key", allow_zero=True)
        if guardian == ZERO and guardian_gas:
            raise EngineError("refused", "Only a phone wallet has a guardian to send gas to at setup.")
        if guardian != ZERO and guardian.lower() in {key.lower(), *(a.lower() for a in recipients)}:
            raise EngineError("refused", "The phone's guardian key cannot be the session key or a recipient.")
        if fund > cap or gas > cap or guardian_gas > cap:
            raise EngineError("refused", f"At most {MAX_FUND_ETH} ETH each for funds and gas.")
        # Encoded with a zero owner; the page puts the connected account in that first word. `owner` makes the
        # page refuse any account but the logged-in admin, so the new wallet belongs to the account that made it.
        # Everything after the first word is fixed here and listed on the page.
        tail = encode(SETUP_TYPES, [ZERO, key, expiry, per, day, recipients, gas, guardian, guardian_gas,
                                 [(t.address, tp, td) for t, tp, td in token_limits + lend_limits],
                                 (router, weth, pairs, pool, pool_weth, floor)])[32:]
        tx.update(to=None, data=code, tail="0x" + tail.hex(), deploy=True, owner=_admin(), value=hex(fund + gas + guardian_gas))
        names = {e["address"].lower(): e["name"] for e in _address_book(pid)[0]}
        lines = [f"Deploy a new PolicyWallet on {CHAINS.get(chain, chain)} and set it up, all in this one transaction.",
                 f"Its owner will be {_admin()}, the account you are logged in with.", *session_lines]
        if recipients:
            lines.append(f"Allow {len(recipients)} recipient{'s' if len(recipients) != 1 else ''}: " +
                         ", ".join(f"{names[a.lower()]} ({a})" if a.lower() in names else a for a in recipients) + ".")
        else:
            lines.append("No recipients allowed yet: the session key cannot pay anyone until you allow some.")
        if guardian != ZERO:
            lines.append(f"Guardian: {guardian} (the key on the paired phone). It can freeze this wallet and cancel "
                         f"queued owner actions, nothing else. It gets {eth(guardian_gas)} for gas"
                         + (": with none it cannot send a freeze until you send it some." if not guardian_gas else "."))
        if token_limits:
            from policy_wallet import assets
            lines.append("Token limits for the session key: " +
                         "; ".join(f"{t.symbol} at most {assets.show(per, t.decimals)} per payment and "
                                   f"{assets.show(day, t.decimals)} per day" for t, per, day in token_limits) + ".")
        else:
            lines.append("No token allowed for the session key.")
        lines += swap_lines
        lines += lend_lines
        lines.append(f"Fund the wallet with {eth(fund)} and send {eth(gas)} to the session key for gas "
                     f"(MetaMask shows the total, {eth(fund + gas + guardian_gas)}).")
        lines.append(f"Iceberg records the new address for “{info['label']}” after it reads the owner back on-chain, "
                     "and sets this computer's signer to the same limits.")
        if wallet:
            lines.append(f"This replaces the wallet recorded now ({wallet}); that contract and its funds stay where they are.")
        return "Deploy and set up PolicyWallet", lines, tx

    if not wallet:
        raise EngineError("refused", "Deploy this wallet, or record an existing one, first.")

    if action == "nft_deploy":
        # IcebergNFT(owner, minter, name, symbol). The page puts the connected account in the first word and
        # refuses any account but the wallet's owner, so the collection mints only to that account.
        from eth_abi import encode
        from policy_wallet.nft import COLLECTION_NAME, COLLECTION_SYMBOL, DEFAULT_MAX_MINTS_PER_DAY
        key = info.get("session_address")
        if not key or not owner:
            raise EngineError("refused", "This wallet has no session key or recorded owner.")
        tail = encode(NFT_CTOR, [ZERO, key, COLLECTION_NAME, COLLECTION_SYMBOL, DEFAULT_MAX_MINTS_PER_DAY])[32:]
        tx.update(to=None, data=_nft_bytecode(), tail="0x" + tail.hex(), deploy=True, owner=owner, value="0x0")
        lines = [f"Deploy an NFT collection (ERC-721 \u201c{COLLECTION_NAME}\u201d, {COLLECTION_SYMBOL}) on "
                 f"{CHAINS.get(chain, chain)} for \u201c{info['label']}\u201d.",
                 f"Every token it mints goes to {owner}, the wallet owner's account. That is fixed in the contract.",
                 f"Only this wallet's session key ({key}) can mint, and it cannot move, approve or burn any token. "
                 "You can change or turn off the minter later with the contract's setMinter.",
                 f"At most {DEFAULT_MAX_MINTS_PER_DAY} mints per UTC day, enforced by the contract; you can change "
                 "the cap later from Admin.",
                 "Each mint stores its image and text on-chain, publicly and permanently; the session key pays that gas."]
        if info.get("nft_collection"):
            lines.append(f"This replaces the collection recorded now ({info['nft_collection']}); its tokens stay yours.")
        return "Deploy NFT collection", lines, tx

    if action == "nft_minter":
        # After the session key changed: point the recorded collection's minter at the current key.
        collection, key = info.get("nft_collection"), info.get("session_address")
        if not collection:
            raise EngineError("refused", "Deploy the NFT collection first.")
        if not key or not owner:
            raise EngineError("refused", "This wallet has no session key or recorded owner.")
        tx.update(to=collection, data=abi.encode_call("setMinter", key))
        return "Set NFT minter", [
            f"Let this wallet's current session key ({key}) mint into collection {collection}.",
            "The previous minter can no longer mint. Tokens still go only to your account."], tx

    if action == "nft_cap":
        collection, n = info.get("nft_collection"), args.get("max")
        if not collection:
            raise EngineError("refused", "Deploy the NFT collection first.")
        if not isinstance(n, int) or isinstance(n, bool) or not 0 <= n <= NFT_MAX_CAP:
            raise EngineError("refused", f"The daily mint cap must be a whole number from 0 to {NFT_MAX_CAP}.")
        tx.update(to=collection, data=abi.encode_call("setMaxMintsPerDay", n))
        return "Set NFT mint cap", [
            f"Allow at most {n} mints per UTC day into collection {collection}." if n else
            f"Turn minting off for collection {collection} (cap 0).",
            "The contract enforces this; the agent's signer reads it before preparing a mint."], tx

    if action == "set_session":
        key, per, day, expiry, session_lines = session_args()
        tx["data"] = abi.encode_call("setSession", key, expiry, per, day)
        return "Set session key", [*session_lines, "Replaces any previous session key and updates this computer's signer."], tx
    if action == "apply":
        return _apply(abi, info, args, tx, session_args())
    if action == "revoke_session":
        tx["data"] = abi.encode_call("revokeSession")
        return "Revoke session key", ["The session key can no longer pay from this wallet until a new session is set."], tx
    if action in ("allow", "disallow"):
        a = _addr(args.get("address"), "the recipient")
        tx["data"] = abi.encode_call("setRecipient", a, action == "allow")
        return ("Allow recipient" if action == "allow" else "Remove recipient"), [
            f"{'Allow' if action == 'allow' else 'Stop allowing'} payments to {a}" + (f" ({args['name']})." if isinstance(args.get("name"), str) and args["name"] else ".")], tx
    if action == "set_vault":
        a = _addr(args.get("address", ""), "the vault", allow_zero=True)
        daily = _eth(signer_policy, args.get("daily", "0"), "the private daily limit", allow_zero=True)
        if a != ZERO:   # the session key may deposit up to `daily` a day into it: it must be a real vault
            _check_vault(_rpc(pid), a, chain)
        tx["data"] = abi.encode_call("setPrivateVault", a, daily)
        return "Set private vault", ([f"Private payments go through the PrivateVault at {a}.", f"At most {eth(daily)} per day."]
                                     if a != ZERO else ["Turn private payments off (vault set to the zero address)."]), tx
    if action == "set_guardian":
        a = _addr(args.get("address", ""), "the guardian", allow_zero=True)
        tx["data"] = abi.encode_call("setGuardian", a)
        return "Set guardian", [f"{a} can freeze this wallet (but not unfreeze it)." if a != ZERO else "Remove the guardian."], tx
    if action == "pause":
        tx["data"] = abi.encode_call("pause")
        return "Freeze wallet on-chain", ["No payment can leave this wallet until the owner unfreezes it."], tx
    if action == "unpause":
        tx["data"] = abi.encode_call("unpause")
        return "Unfreeze wallet on-chain", ["Payments are allowed again (within the session limits).",
                                            "The local freeze switch on this computer is cleared automatically."], tx
    if action == "withdraw":
        # Owner execute(): no session limits and no allowlist for the owner. Moves ETH out, e.g. to migrate to a
        # newly deployed wallet. Timelocked once a delay is set (same as every owner action here).
        value = _eth(signer_policy, args.get("amount"), "the amount")
        to = _addr(args.get("to") or _admin(), "the recipient")
        tx["data"] = abi.encode_call("execute", to, value)
        mine = to.lower() == _admin().lower()
        return "Withdraw ETH", [f"Send {eth(value)} from the PolicyWallet ({wallet}) to {to}"
                                + (" (your MetaMask account)." if mine else "."),
                                "The owner is not bound by the session limits or the recipient allowlist."], tx
    if action in ("send_token", "token_limits", "swaps_on", "swaps_off", "swap_pair"):
        return _token_action(abi, info, action, args, tx, wallet)
    if action in ("lending_on", "lending_off", "lending_floor", "lending_limits", "faucet_mint"):
        return _lending_action(abi, info, action, args, tx, wallet)
    if action in ("fund", "gas"):
        value = _eth(signer_policy, args.get("amount"), "the amount")
        if value > signer_policy.eth_to_wei(MAX_FUND_ETH):
            raise EngineError("refused", f"At most {MAX_FUND_ETH} ETH in one top-up.")
        to = wallet if action == "fund" else info.get("session_address")
        tx.update(to=to, data="0x", value=hex(value), owner=None)
        return ("Fund wallet" if action == "fund" else "Send gas to session key"), [
            f"Send {eth(value)} from your MetaMask account to " + ("the PolicyWallet" if action == "fund" else "the session key, which pays gas for every payment") + f" ({to})."], tx
    raise EngineError("bad_request", f"unknown owner action {action!r}")


def _check_multicall(rpc, info: dict, owner, wallet, abi) -> None:
    """Whether the contract has multicall, by an empty batch from the owner. Only a revert with no reason means
    "no such function" (the contract has no fallback); a contract error (e.g. NotOwner when the recorded owner is
    stale) or an RPC failure is reported as what it is."""
    try:
        _rpc(info["id"]).call("eth_call", [{"from": owner, "to": wallet, "data": abi.encode_call("multicall", [])}, "latest"])
        return
    except rpc.RpcError as e:
        if e.transport or e.unreached:
            raise EngineError("rpc", "Could not reach the network to check this wallet's contract. Try again.") from None
        name, data = e.revert, (e.data or "")
        if name == "NotOwner":
            raise EngineError("refused", "The contract says the MetaMask account recorded as owner is not its owner. "
                                         "Reload the wallet in Admin.") from None
        if name is None and data in ("", "0x") and "revert" in str(e).lower():
            raise EngineError("refused", "This PolicyWallet's contract cannot apply several changes in one "
                                         "transaction: it was deployed before 2026-11-30. Deploy a new wallet in "
                                         "Admin (Withdraw moves the ETH over).") from None
        raise EngineError("rpc", f"Could not check this wallet's contract: {name or e}") from None


def _apply(abi, info: dict, args: dict, tx: dict, session) -> tuple[str, list[str], dict]:
    """Everything the session key may do, in ONE owner transaction: the ETH session (limits and expiry, always
    renewed), every token's limits and the swap settings. Only what differs from the contract now is sent; with
    more than one change they go through the contract's multicall (each call still runs as the owner, with its
    own checks: a power-adding change still needs the timelock queue once a delay is set)."""
    from policy_wallet import assets
    _, _, _, rpc, _ = _pw()
    chain, wallet, owner = info.get("chain_id"), info.get("wallet"), info.get("owner")
    key, per, day, expiry, session_lines = session
    tokens = _setup_tokens(chain, args.get("tokens"), keep_off=True)
    router, weth, pairs, swap_lines = _swap_settings(chain, args.get("swaps"))
    reg = _registry(chain)
    from policy_wallet.signer import swap_pairs
    offered = []
    if reg is not None and reg.weth is not None:
        for a, b in swap_pairs(reg):
            offered.append((a, b, reg.pool_side(a), reg.pool_side(b)))
    calls = [abi.encode_call("setSession", key, expiry, per, day)]
    changed = []
    if tokens or offered:
        if _token_support_known_missing(wallet):
            raise EngineError("refused", "This PolicyWallet's contract has no token functions. Deploy a new one.")
        reads = [("tokenLimits", t.address) for t, _, _ in tokens] + [("swapRouter",)] + \
                [("swapFee", ta, tb) for _, _, ta, tb in offered]
        try:
            got = _rpc(info["id"]).read_many(wallet, *reads)
        except rpc.RpcError as e:
            raise EngineError("rpc", f"Could not read the contract's current token and swap settings: {e}") from None
        for (t, p, d), cur in zip(tokens, got):
            if (p, d) != tuple(cur[:2]):
                calls.append(abi.encode_call("setTokenLimits", t.address, p, d))
                changed.append(f"{t.symbol}: " + (f"at most {assets.show(p, t.decimals)} per payment and "
                                                  f"{assets.show(d, t.decimals)} per day" if p else "off"))
        cur_router = got[len(tokens)][0]
        if router == ZERO and cur_router != ZERO:
            calls.append(abi.encode_call("setSwapRouter", ZERO, ZERO))
            changed.append("swaps off")
        elif router != ZERO and cur_router.lower() != router.lower():
            calls.append(abi.encode_call("setSwapRouter", router, weth))
            changed.append("swaps on")
        want = {frozenset((ta.lower(), tb.lower())): fee for ta, tb, fee in pairs}
        for (a, b, ta, tb), cur in zip(offered, got[len(tokens) + 1:]):
            fee = want.get(frozenset((ta.lower(), tb.lower())), 0)
            if cur[0] != fee:
                calls.append(abi.encode_call("setSwapPair", ta, tb, fee))
                changed.append(f"{a}/{b} swaps {'allowed' if fee else 'forbidden'}")
    lend_lines = []
    if "lending" in args:   # a form without the section leaves lending as it is
        lend_lines = _apply_lending(abi, info, args.get("lending"), calls, changed)
    if len(calls) == 1:
        tx["data"] = calls[0]
    else:
        _check_multicall(rpc, info, owner, wallet, abi)
        tx["data"] = abi.encode_call("multicall", [bytes.fromhex(c[2:]) for c in calls])
    lines = [*session_lines,
             ("Also changes: " + "; ".join(changed) + "." if changed else "Token limits and swaps stay as they are."),
             *swap_lines, *lend_lines,
             f"{len(calls)} change{'s' if len(calls) != 1 else ''} in this one transaction; if any fails, none applies."]
    return "Apply session limits and swaps", lines, tx


def _apply_lending(abi, info: dict, raw: object, calls: list, changed: list) -> list[str]:
    """Appends to `calls` what differs between the form's lending section and the contract: the floor first (the
    contract refuses a pool without one), then the pool, then the lending tokens' limits. Lowering the floor and
    turning the pool on are timelocked once a delay is set, like every power-adding change."""
    from policy_wallet import assets
    _, _, _, rpc, _ = _pw()
    chain, wallet = info.get("chain_id"), info.get("wallet")
    pool, pool_weth, floor, limits, lines = _lending_settings(chain, raw)
    reg = _registry(chain)
    if reg is None or reg.lending is None:
        return lines
    reads = [("lendingPool",), ("minHealthFactor",)] + [("tokenLimits", t.address) for t, _, _ in limits]
    try:
        got = _rpc(info["id"]).read_many(wallet, *reads)
    except rpc.RpcError as e:
        if is_revert_error(e):
            raise EngineError("refused", "This PolicyWallet's contract has no lending functions (deployed before "
                                         "them). Deploy a new one to use lending.") from None
        raise EngineError("rpc", f"Could not read the contract's current lending settings: {e}") from None
    cur_pool, cur_floor = got[0][0], got[1][0]
    if floor and floor != cur_floor:
        calls.append(abi.encode_call("setMinHealthFactor", floor))
        changed.append(f"health-factor floor {_show_hf(cur_floor) if cur_floor else 'unset'} → {_show_hf(floor)}")
    if pool == ZERO and cur_pool != ZERO:
        calls.append(abi.encode_call("setLendingPool", ZERO, ZERO))
        changed.append("lending off")
    elif pool != ZERO and cur_pool.lower() != pool.lower():
        calls.append(abi.encode_call("setLendingPool", pool, pool_weth))
        changed.append("lending on")
    for (t, p, d), cur in zip(limits, got[2:]):
        if (p, d) != tuple(cur[:2]):
            calls.append(abi.encode_call("setTokenLimits", t.address, p, d))
            changed.append(f"{reg.lending.label(t.symbol)}: " + (f"at most {assets.show(p, t.decimals)} per "
                                                                 f"transaction and {assets.show(d, t.decimals)} per day"
                                                                 if p else "off"))
    return lines


def is_revert_error(e) -> bool:
    from policy_wallet.signer import is_revert
    return is_revert(e)


def _token_amount(assets, t, v: object, what: str, allow_zero=False) -> int:
    if not isinstance(v, str):
        raise EngineError("bad_request", f"{what} must be a decimal string")
    if allow_zero and v.strip() in ("0", "0.0", ""):
        return 0
    try:
        units = assets.to_units(v, t.decimals)
    except ValueError as e:
        raise EngineError("refused", f"{what.capitalize()}: {e}") from None
    if units >= 2 ** 128:
        raise EngineError("refused", f"{what.capitalize()} is too large.")
    return units


def _token_action(abi, info: dict, action: str, args: dict, tx: dict, wallet: str) -> tuple[str, list[str], dict]:
    """Owner actions for tokens and swaps. The token list, router and pool fee come from the app's registry
    (wallet/assets.<chain>.json), never from the form: the form only picks a symbol and amounts."""
    from policy_wallet import assets
    reg = _registry(info.get("chain_id"))
    if reg is None or not reg.tokens:
        raise EngineError("refused", f"This app has no token list for chain {info.get('chain_id')}.")
    if _token_support_known_missing(wallet):
        raise EngineError("refused", "This PolicyWallet's contract has no token functions (it was deployed before "
                                     "them). Deploy a new one, then move the ETH over with withdraw.")
    show = lambda units, t: f"{assets.show(units, t.decimals)} {t.symbol}"   # noqa: E731

    def tok(key="symbol"):
        try:
            return reg.token(str(args.get(key) or ""))
        except ValueError as e:
            raise EngineError("refused", str(e)) from None

    if action == "send_token":
        t = tok()
        amount = _token_amount(assets, t, args.get("amount"), "the amount")
        to = _addr(args.get("to") or _admin(), "the recipient")
        tx["data"] = abi.encode_call("transferToken", t.address, to, amount)
        mine = to.lower() == _admin().lower()
        return f"Send {t.symbol}", [
            f"Send {show(amount, t)} from the PolicyWallet ({wallet}) to {to}" + (" (your MetaMask account)." if mine else "."),
            f"Token contract {t.address}. The owner is not bound by token limits or the recipient allowlist.",
            "MetaMask shows this as a call to the PolicyWallet with no ETH value; the token moves inside it."], tx
    if action == "token_limits":
        t = tok()
        per = _token_amount(assets, t, args.get("per_tx"), "the per-transaction limit", allow_zero=True)
        day = _token_amount(assets, t, args.get("daily"), "the daily limit", allow_zero=True)
        if (per == 0) != (day == 0):
            raise EngineError("refused", "Set both limits, or both to 0 to stop the session key using this token.")
        if per > day:
            raise EngineError("refused", "The per-transaction limit cannot be above the daily limit.")
        tx["data"] = abi.encode_call("setTokenLimits", t.address, per, day)
        if per == 0:
            return f"Disallow {t.symbol}", [f"The session key can no longer send or swap {t.symbol}."], tx
        return f"Set {t.symbol} limits", [
            f"The session key may send or swap at most {show(per, t)} per transaction and {show(day, t)} per day.",
            "A token payment still needs an allowlisted recipient; a swap's output always comes back to the wallet."], tx
    if action in ("swaps_on", "swaps_off"):
        if action == "swaps_off":
            tx["data"] = abi.encode_call("setSwapRouter", ZERO, ZERO)
            return "Turn swaps off", ["The session key can no longer swap. Takes effect immediately."], tx
        if reg.router is None or reg.weth is None:
            raise EngineError("refused", "This chain's token list has no swap router or WETH.")
        tx["data"] = abi.encode_call("setSwapRouter", reg.router, reg.weth.address)
        return "Turn swaps on", [f"Swaps go through the Uniswap v3 SwapRouter02 at {reg.router}, with WETH at "
                                 f"{reg.weth.address}.", "The wallet approves the router for the exact swap amount "
                                 "and resets the approval to 0 in the same transaction.",
                                 "Each pair must also be allowed (next to this button)."], tx
    if action == "swap_pair":
        a, b = str(args.get("a") or "").upper(), str(args.get("b") or "").upper()
        on = args.get("on") is True
        try:
            ta, tb = reg.pool_side(a), reg.pool_side(b)
        except ValueError as e:
            raise EngineError("refused", str(e)) from None
        if ta == tb:
            raise EngineError("refused", "Choose two different assets.")
        if on and not reg.fee:
            raise EngineError("refused", "This chain's token list has no pool fee.")
        tx["data"] = abi.encode_call("setSwapPair", ta, tb, reg.fee if on else 0)
        if not on:
            return f"Forbid {a}/{b} swaps", [f"The session key can no longer swap between {a} and {b}."], tx
        return f"Allow {a}/{b} swaps", [
            f"Allow swaps between {a} and {b} through the Uniswap v3 pool with the {reg.fee / 10_000:g}% fee only.",
            "Pinning one pool stops a stolen session key from trading through a pool someone set up at another fee "
            "with a fake price. Each swap still counts against the input asset's session limit."], tx
    raise EngineError("bad_request", f"unknown owner action {action!r}")


def _lending_action(abi, info: dict, action: str, args: dict, tx: dict, wallet: str) -> tuple[str, list[str], dict]:
    """Owner actions for lending. The pool, its WETH, its tokens and the faucet come from the registry
    (wallet/assets.<chain>.json `lending`), never from the form."""
    from policy_wallet import assets
    reg = _registry(info.get("chain_id"))
    if reg is None or reg.lending is None:
        raise EngineError("refused", f"This app has no lending pool for chain {info.get('chain_id')}.")
    lend = reg.lending

    def tok():
        try:
            return lend.token(str(args.get("symbol") or ""))
        except ValueError as e:
            raise EngineError("refused", str(e)) from None

    if action == "lending_off":
        tx["data"] = abi.encode_call("setLendingPool", ZERO, ZERO)
        return "Turn lending off", [
            "The session key can no longer supply, withdraw, borrow or repay. Takes effect immediately.",
            "Anything already supplied or borrowed stays in the Aave pool: turn lending on again to withdraw or repay."], tx
    if action == "lending_on":
        tx["data"] = abi.encode_call("setLendingPool", lend.pool, lend.weth.address)
        return "Turn lending on", [
            f"Lending goes through the Aave V3 pool at {lend.pool}; ETH is supplied as its WETH ({lend.weth.address}).",
            "Each call approves the pool for the exact amount and resets the approval to 0 in the same transaction; "
            "whatever is supplied or borrowed always belongs to this wallet.",
            "The health-factor floor must already be set (the contract refuses otherwise)."], tx
    if action == "lending_floor":
        floor = _health_factor(args.get("min_health_factor"))
        tx["data"] = abi.encode_call("setMinHealthFactor", floor)
        return "Set health-factor floor", [
            f"A session-key borrow or withdraw must leave a health factor of at least {_show_hf(floor)}; the contract "
            "checks it with Aave after the call and reverts below it. Aave liquidates below 1.0.",
            "Raising the floor takes effect immediately; lowering it waits for the timelock when one is set."], tx
    if action == "lending_limits":
        t = tok()
        per = _token_amount(assets, t, args.get("per_tx"), "the per-transaction limit", allow_zero=True)
        day = _token_amount(assets, t, args.get("daily"), "the daily limit", allow_zero=True)
        if (per == 0) != (day == 0):
            raise EngineError("refused", "Set both limits, or both to 0 to stop the session key using this token.")
        if per > day:
            raise EngineError("refused", "The per-transaction limit cannot be above the daily limit.")
        tx["data"] = abi.encode_call("setTokenLimits", t.address, per, day)
        name = lend.label(t.symbol)
        if per == 0:
            return f"Disallow {name}", [f"The session key can no longer borrow or supply {name}. Repaying stays possible."], tx
        return f"Set {name} limits", [
            f"The session key may borrow or supply at most {assets.show(per, t.decimals)} {name} per transaction and "
            f"{assets.show(day, t.decimals)} per day (both count together).", f"Token contract {t.address}."], tx
    if action == "faucet_mint":
        if lend.faucet is None:
            raise EngineError("refused", "This network's lending pool has no test-token faucet.")
        t = tok()
        amount = _token_amount(assets, t, args.get("amount"), "the amount")
        if amount > assets.to_units(MAX_FAUCET_MINT, t.decimals):
            raise EngineError("refused", f"At most {MAX_FAUCET_MINT} {t.symbol} from the faucet at once.")
        tx.update(to=lend.faucet, data=abi.encode_call("faucetMint", t.address, wallet, amount), owner=None)
        return f"Get test {t.symbol}", [
            f"Ask Aave's testnet faucet ({lend.faucet}) to mint {assets.show(amount, t.decimals)} {lend.label(t.symbol)} "
            f"to this PolicyWallet ({wallet}).",
            "Test tokens only, worth nothing; useful to repay interest on a test loan. Any account can send this."], tx
    raise EngineError("bad_request", f"unknown owner action {action!r}")


def op_chain_begin(params: dict, event) -> dict:
    pid, action = _id(params), _str(params, "action", 40)
    args = params.get("args") or {}
    if not isinstance(args, dict):
        raise EngineError("bad_request", "args must be an object")
    title, lines, tx = _build(pid, action, args)
    from . import auth
    if auth.phone_online() is False:
        # The page was closed after login: nothing would pick this up and the action would sit "waiting". Refuse now
        # and say how to recover (a new QR reattaches the phone, or the PC's own MetaMask takes over).
        raise EngineError("phone_offline", "The phone page is closed. Press “new phone QR” and scan it again, "
                                           "or press “use this computer instead”.")
    via = "phone" if auth.phone_channel() else "browser"   # the admin logged in from a phone: MetaMask signs there
    try:
        a = BRIDGE.register(title, lines, tx, {"id": pid, "action": action, "via": via, "admin": _admin()})
    except ValueError as e:
        raise EngineError("refused", str(e)) from None
    if via == "phone":
        return {**a.public(), "id": pid, "opened": True}   # no link: the open phone page picks it up (auth.py)
    url = BRIDGE.url(a.token)
    opened = _open(url)
    return {**a.public(), "id": pid, "url": url, "opened": opened}


def _open(url: str) -> bool:
    try:
        return bool(webbrowser.open(url, new=2))
    except webbrowser.Error:
        return False


def op_chain_open(params: dict, event) -> dict:
    a = _my_action(_str(params, "token", 64))
    if a is None or a.state in FINAL:
        raise EngineError("refused", "That owner action is finished. Start it again.")
    if a.meta.get("via") == "phone":
        # The phone page is closed or unreachable: sign with MetaMask on this computer instead. Refused once the
        # phone has sent it (a second signature would be a second transaction).
        if a.state == "sent":
            raise EngineError("refused", "The phone already sent this transaction.")
        BRIDGE.to_browser(a.token)
    return {"opened": _open(BRIDGE.url(a.token))}


def op_chain_cancel(params: dict, event) -> dict:
    a = _my_action(_str(params, "token", 64))
    if a is not None:
        BRIDGE.cancel(a.token)
    return {"ok": True}


def op_chain_wait(params: dict, event) -> dict:
    """Blocks (the engine host runs each request on its own thread) until the page reports something new.
    Returns the action; for a confirmed deploy, also the verified wallet recorded in the profile."""
    token = _str(params, "token", 64)
    seen = params.get("seen", -1)
    if not isinstance(seen, int) or isinstance(seen, bool):
        raise EngineError("bad_request", "seen must be an integer")
    current = _my_action(token)
    if current is None:
        raise EngineError("no_action", "That owner action is gone. Start it again.")
    a = BRIDGE.wait(token, seen, RECEIPT_CHECK_S if current and current.state == "sent" else WAIT_SLICE_S)
    if a is None:
        raise EngineError("no_action", "That owner action is gone. Start it again.")
    if a.state == "sent" and a.version == seen:
        _check_receipt(a)       # the page may have been closed after sending: ask our own RPC
    if a.state in FINAL:
        _forget_chain_reads()   # owner, guardian, vault or recipient flags may have changed
        _payments()._invalidate()   # the Wallet tab's cached status (limits, paused) is out of date too
    out = {**a.public(), "id": a.meta.get("id"), "action": a.meta.get("action"), "recorded": None, "record_error": None}
    if a.state == "confirmed":
        action = a.meta.get("action")
        pid = a.meta["id"]
        if action == "deploy" and not a.meta.get("recorded"):
            try:
                out["recorded"] = _deployed(pid, a.hash, a.contract, a.account)
                a.meta["recorded"] = True
            except EngineError as e:
                out["record_error"] = str(e)
        elif action == "nft_deploy" and not a.meta.get("recorded"):
            try:
                out["recorded"] = _nft_deployed(pid, a.hash, a.contract)
                a.meta["recorded"] = True
            except EngineError as e:
                out["record_error"] = str(e)
        elif action in ("nft_minter", "nft_cap") and not a.meta.get("recorded"):
            try:
                out["recorded"] = _nft_reread(pid, _mine(pid).get("nft_collection"))
                a.meta["recorded"] = True
            except EngineError as e:
                out["record_error"] = str(e)
        if not a.meta.get("signer_synced") and (action != "deploy" or out["recorded"]):
            a.meta["signer_synced"] = True
            _, _, profiles, rpc, _ = _pw()
            try:
                # Any confirmed owner transaction: the signer's copy of the session (limits, expiry) is re-read from
                # the contract, so it matches the chain whatever the action changed. Payments never re-read it.
                out["signer"] = _sync_signer_session(pid)
                if action == "pause":
                    profiles.freeze(pid, by="admin on-chain")
                elif action == "unpause":
                    profiles.unfreeze_local(pid)
            except (profiles.ProfileError, OSError, rpc.RpcError, EngineError) as e:
                out["record_error"] = f"On-chain action confirmed, but the signer was not updated: {e}"
    return out


def _sync_signer_session(pid: str) -> dict:
    """Write the contract's session() (per-payment limit, daily limit, expiry) into this wallet's signer policy. A
    session that is not this wallet's key, or has no limits, is recorded as expired: the signer refuses until set."""
    _, _, profiles, _, signer_policy = _pw()
    info = _mine(pid)
    wallet, mine = info.get("wallet"), str(info.get("session_address") or "")
    if not wallet:
        return {}
    ((key, expiry, per, day),) = _rpc(pid).read_many(wallet, ("session",))
    if not mine or str(key).lower() != mine.lower() or per == 0 or day == 0:
        profiles.set_session_expiry(pid, 0)
        return {"session": "inactive"}
    per_eth, day_eth = signer_policy.wei_to_eth(per), signer_policy.wei_to_eth(day)
    profiles.set_limits(pid, per_eth, day_eth, expires_at=int(expiry), update_expiry=True)
    return {"session": "active", "per_tx_eth": per_eth, "daily_eth": day_eth, "expires": int(expiry)}


def _check_receipt(a) -> None:
    _, _, _, rpc, _ = _pw()
    try:
        receipt = _rpc(a.meta.get("id")).call("eth_getTransactionReceipt", [a.hash])
    except (rpc.RpcError, EngineError):
        return
    if isinstance(receipt, dict) and receipt.get("status") in ("0x1", "0x0"):
        BRIDGE.settle(a.token, receipt["status"] == "0x1", receipt.get("contractAddress"))


def _nft_deployed(pid: str, tx_hash: str, contract: str | None) -> dict:
    """Record a deployed IcebergNFT after re-reading the receipt, owner() and minter() through the engine's RPC:
    it must mint to this wallet's owner, and only this wallet's session key may mint."""
    _, _, _, rpc, _ = _pw()
    r = _rpc(pid)
    try:
        receipt = r.call("eth_getTransactionReceipt", [tx_hash])
        if not isinstance(receipt, dict) or receipt.get("status") != "0x1" or not receipt.get("contractAddress"):
            raise EngineError("refused", "The RPC does not show a successful deploy for that transaction.")
        address = receipt["contractAddress"]
        if contract and address.lower() != contract.lower():
            raise EngineError("refused", "The contract address MetaMask reported does not match the receipt.")
    except rpc.RpcError as e:
        raise EngineError("rpc", f"Could not check the NFT collection through the RPC: {e}") from None
    _await_code(r, rpc, address)
    return _nft_reread(pid, address)


def _nft_reread(pid: str, address: str | None) -> dict:
    """Read owner() and minter() of the collection through the engine's RPC and record it: it must mint to this
    wallet's owner, and only this wallet's current session key may mint (profiles.record_nft_collection)."""
    _, _, profiles, rpc, _ = _pw()
    info = _mine(pid)
    if not address:
        raise EngineError("refused", "This wallet has no NFT collection recorded.")
    r = _rpc(pid)
    try:
        chain = r.chain_id()
        (owner,), (minter,), (cap,) = r.read_many(address, ("owner",), ("minter",), ("maxMintsPerDay",))
    except rpc.RpcError as e:
        raise EngineError("rpc", f"Could not check the NFT collection through the RPC: {e}") from None
    if str(owner).lower() != str(info.get("owner") or "").lower():
        raise EngineError("refused", f"The collection mints to {owner}, not to this wallet's owner {info.get('owner')}.")
    _call(profiles.record_nft_collection, pid, address, owner, minter, chain, cap)
    return {"nft_collection": address, "owner": owner, "minter": minter, "chain_id": chain, "max_mints_per_day": cap}


def _await_code(r, rpc, address: str) -> None:
    """Return once `address` has code at 'latest' through this RPC, or after DEPLOY_STATE_WAIT_S. A receipt can be
    newer than the state that answers eth_call (the RPC Handler serves state up to 2 blocks behind the head), so
    owner() read right after the receipt saw no contract and the deploy was reported as 'no PolicyWallet contract'.
    On timeout the read that follows reports what is wrong."""
    deadline = time.monotonic() + DEPLOY_STATE_WAIT_S
    while True:
        try:
            if r.call("eth_getCode", [address, "latest"]) not in (None, "", "0x"):
                return
        except rpc.RpcError:
            pass
        if time.monotonic() >= deadline:
            return
        time.sleep(DEPLOY_STATE_POLL_S)


def _deployed(pid: str, tx_hash: str, contract: str, account: str | None) -> dict:
    """Trust the page for nothing: re-read the receipt and the owner through the engine's own RPC."""
    _, _, _, rpc, _ = _pw()
    r = _rpc(pid)
    try:
        receipt = r.call("eth_getTransactionReceipt", [tx_hash])
    except rpc.RpcError as e:
        raise EngineError("rpc", f"Could not check the deploy through the RPC: {e}. Record the address by hand.") from None
    if not isinstance(receipt, dict) or receipt.get("status") != "0x1" or not receipt.get("contractAddress"):
        raise EngineError("refused", "The RPC does not show a successful deploy for that transaction.")
    if contract and receipt["contractAddress"].lower() != contract.lower():
        raise EngineError("refused", "The contract address MetaMask reported does not match the receipt.")
    _await_code(r, rpc, receipt["contractAddress"])
    done = _verify_wallet(pid, receipt["contractAddress"])
    if account and done["owner"].lower() != account.lower():
        raise EngineError("refused", "The new wallet's owner is not the account that deployed it.")
    _, _, profiles, _, _ = _pw()
    try:   # lets the on-chain details read the allowlist events from here instead of searching for the deploy
        profiles.remember_deploy_block(pid, done["wallet"], done["chain_id"], int(receipt["blockNumber"], 16))
    except (KeyError, TypeError, ValueError, OSError, profiles.ProfileError):
        pass   # optional: the details panel finds the block itself
    return done


def op_chain_details(params: dict, event) -> dict:
    """Exact on-chain state of one wallet, read at one block (chain_details.py). Read only."""
    from . import chain_details
    _, _, profiles, rpc, signer_policy = _pw()
    pid = _id(params)
    info = _mine(pid)
    raw = _call(profiles.policy_raw, pid)
    r = _rpc(pid)
    before = dict(r.sources)
    try:
        out = _call(chain_details.read, pid, r, rpc, profiles, signer_policy, info, raw.get("chainId"),
                    _served_block())
    except EngineError:
        raise
    except Exception as e:   # noqa: BLE001 - e.g. an ABI decoding error on a malformed reply; shown, not crashed
        raise EngineError("rpc", f"Unexpected reply from the RPC while reading the contract: {type(e).__name__}: {e}") from None
    book, book_error = _address_book(pid)
    names = {e["address"].lower(): e["name"] for e in book}
    out["allowlist"]["entries"] = [{"address": a, "name": names.get(a.lower())} for a in out["allowlist"].pop("addresses")]
    out["address_book_error"] = book_error
    out["rpc_host"] = _rpc_host()
    # How many answers the local RPC Handler did not verify itself (its X-Iceberg-Source header; none from another RPC).
    out["sources"] = {k: r.sources[k] - before.get(k, 0) for k in rpc.SOURCE_LABELS if r.sources[k] - before.get(k, 0)}
    return out


OPS = {
    "admin.rpc.set": op_rpc_set,
    "admin.rpc.reset": op_rpc_reset,
    "admin.list": op_list,
    "admin.status": op_status,
    "admin.create": op_create,
    "admin.activate": op_activate,
    "admin.archive": op_archive,
    "admin.delete": op_delete,
    "admin.adopt": op_adopt,
    "admin.private.add": op_private_add,
    "admin.session_book.add": op_session_book_add,
    "admin.session_book.remove": op_session_book_remove,
    "admin.private.remove": op_private_remove,
    "admin.freeze": op_freeze,
    "admin.unfreeze": op_unfreeze,
    "admin.wallet.use": op_wallet_use,
    "admin.chain.begin": op_chain_begin,
    "admin.chain.wait": op_chain_wait,
    "admin.chain.open": op_chain_open,
    "admin.chain.cancel": op_chain_cancel,
    "admin.chain.details": op_chain_details,
}
