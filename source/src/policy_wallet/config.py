"""Settings and file locations for the PolicyWallet session signer (ported from the pv branch).

The signer runs inside the Iceberg process (single-process design); the signer-side modules (config, keystore,
abi, rpc, signer_policy, note, signer) still import no other Iceberg package except approval.models, so they
stay small and easy to review.
"""

# TUNABLE PARAMETERS
LOCAL_RPC_HANDLER_URL = "http://127.0.0.1:8000/rpc"   # the bundled RPC Handler (rpc-handler/), started with the app
DEFAULT_RPC_URL = LOCAL_RPC_HANDLER_URL               # every chain call goes through it unless another RPC is chosen
ANVIL_CHAIN_ID = 31337             # local tests
SEPOLIA_CHAIN_ID = 11155111
ALLOWED_CHAIN_IDS = frozenset({ANVIL_CHAIN_ID, SEPOLIA_CHAIN_ID})
MAX_GAS_EXECUTE = 200_000          # PolicyWallet.execute; more means something unexpected happened
MAX_GAS_PRIVATE = 3_000_000        # depositToVault (~1.1M on a 20-level vault)
MAX_PRIVATE_NOTES = 10             # notes in one private payment (one approval, one password, one transaction each)
PRIVATE_BATCH_GAS_PCT = 125        # gas of each note in a batch: this % of the first note's estimate (later notes
                                   # land at other tree positions, so their storage writes can cost a little more)
MAX_GAS_PAUSE = 100_000
MAX_GAS_TOKEN = 250_000            # PolicyWallet.transferToken (Sepolia USDC is a proxy; a new holder costs more)
MAX_GAS_MINT = 40_000_000         # IcebergNFT.mint: Sepolia eth_estimateGas measured ~0.5M + ~1,560 gas per URI byte (2.2M at 1 KB, 25.6M at 16 KB), so a full 24,000-byte URI is ~38M. forge's ~5.1M (212 gas/byte) does not match the live chain. Block gas limit is ~200M and the base fee ~0, so this only bounds a runaway estimate
MAX_GAS_SWAP = 1_000_000          # PolicyWallet.swap: wrap/unwrap + approve + Uniswap exactInputSingle; a first
                                  # ETH->USDC swap on Sepolia estimated 604k (estimates count gas before refunds)
MAX_GAS_LEND = 1_000_000          # PolicyWallet.supply/withdraw/borrow/repay: wrap/unwrap + approve + the Aave pool
                                  # call + the health-factor read (Aave V3 supply ~250k, borrow ~350k on a fork)
MAX_GAS_WRAP = 150_000            # PolicyWallet.wrap/unwrap: session checks + WETH deposit/withdraw (~60-90k)
LEND_GAS_PCT = 130                # gas limit of a lending tx: this % of the estimate. Aave's gas depends on state
                                  # that moves between estimate and mining (index updates, the 63/64 rule on the
                                  # pool's nested calls), so an exact estimate can run out on-chain
RPC_TIMEOUT_S = 30
RECEIPT_TIMEOUT_S = 180            # Rpc.wait_receipt (tests)
RECEIPT_WAIT_S = 24                # after a payment is broadcast, the approval waits this long for its receipt (two
                                   # Sepolia blocks) before answering; no receipt by then is reported as "pending"
RECEIPT_WAIT_POLL_S = 2            # ... asking the RPC this often while it waits
RECEIPT_FOLLOW_S = 3600            # an unconfirmed broadcast is asked about again (before each new payment, on wallet
                                   # status reads) for this long; after that it keeps its last state and stays counted
UNKNOWN_RELEASE_S = 36             # an "unknown" broadcast (RPC reply lost or wrong) the node still does not know after
                                   # this long, with its nonce unused, is treated as never sent: nonce and limits freed
SCRYPT_N = 2 ** 17                 # keystore KDF cost (same as pv)
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 256 * 1024 * 1024
MIN_PASSWORD_LEN = 12             # session-key password (set when a wallet is created in the admin panel)
PROFILES_DIR = "profiles"          # one folder per PolicyWallet under root(); see profiles.py
ACTIVE_FILE = "active.json"        # names the profile the agent signs with
RPC_FILE = "rpc.json"              # RPC URL saved before accounts had their own: still the fallback, never written now
RPC_DIR = "rpc"                    # one RPC file per account address (under root(); may hold an API key)

import json

import app_paths
import at_rest
import os
import re
from pathlib import Path

REPO_ROOT = app_paths.app_root()   # shipped files (wallet/ scripts and deployments); read-only
PROFILE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")


def root() -> Path:
    """signer_data/policy_wallet (gitignored), or ICEBERG_SESSION_ROOT. Holds the profiles and the active pointer."""
    return Path(os.environ.get("ICEBERG_SESSION_ROOT") or app_paths.data("signer_data", "policy_wallet"))


def active_profile() -> str | None:
    """Id of the active profile (root()/active.json), or None when the admin panel never made one active."""
    try:
        pid = json.loads((root() / ACTIVE_FILE).read_text(encoding="utf-8")).get("id")
    except (OSError, ValueError, AttributeError):
        return None
    return pid if isinstance(pid, str) and PROFILE_ID.fullmatch(pid) and (root() / PROFILES_DIR / pid).is_dir() else None


def home() -> Path:
    """The folder of the wallet the signer uses:
    ICEBERG_SESSION_HOME if set (tests use a temp folder), else the active profile (profiles.py), else root()
    itself (the single-wallet layout from before profiles existed)."""
    if "ICEBERG_SESSION_HOME" in os.environ:
        return Path(os.environ["ICEBERG_SESSION_HOME"])
    pid = active_profile()
    return root() / PROFILES_DIR / pid if pid else root()


class _Paths:
    """Files the signer keeps. Secrets are encrypted; nothing here holds a usable key on its own."""

    def __init__(self, folder=home):
        self._folder = folder

    keystore = property(lambda self: self._folder() / "session_keystore.json")  # encrypted session key
    policy = property(lambda self: self._folder() / "signer_policy.json")       # the signer's own allowlists and limits
    wallet = property(lambda self: self._folder() / "wallet.json")              # deployed PolicyWallet address (public)
    audit = property(lambda self: self._folder() / "audit.jsonl")               # decisions only, never secrets
    spend = property(lambda self: self._folder() / "spend.json")                # signer-side daily spend
    paused = property(lambda self: self._folder() / "PAUSED")                   # off-chain freeze switch
    nft = property(lambda self: self._folder() / "nft_collection.json")         # IcebergNFT collection (public)


Paths = _Paths()


def paths_in(folder: Path) -> _Paths:
    """The same files for one specific folder (the admin panel reads profiles that are not active)."""
    return _Paths(lambda: folder)


def ensure_home() -> None:
    home().mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(home(), 0o700)
    except OSError:
        pass  # Windows ignores POSIX modes; the folder inherits the user profile ACL


# Set by the engine (iceberg_engine/auth.py): () -> the account address whose RPC applies now, or None. Each account
# has its own RPC choice, so one account's setting (and its API key) never changes what another account uses.
rpc_scope = lambda: None   # noqa: E731
_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")


def _own_rpc_file() -> Path | None:
    who = rpc_scope()
    return root() / RPC_DIR / f"{who.lower()}.json" if isinstance(who, str) and _ADDRESS.fullmatch(who) else None


def _read_rpc(path: Path) -> str | None:
    try:
        url = json.loads(at_rest.read_text(path)).get("url")
    except (OSError, ValueError, AttributeError):
        return None
    return url if isinstance(url, str) and url else None


def saved_rpc_url() -> str | None:
    """The RPC URL this account saved (root()/rpc/<address>.json), else the older shared root()/rpc.json, or None."""
    own = _own_rpc_file()
    return (own and _read_rpc(own)) or _read_rpc(root() / RPC_FILE)


def rpc_source() -> str:
    """Where rpc_url() comes from: "saved" (admin panel), "env" (POLICY_WALLET_RPC_URL) or "default" (the local RPC Handler)."""
    if saved_rpc_url():
        return "saved"
    return "env" if os.environ.get("POLICY_WALLET_RPC_URL") else "default"


def rpc_origin() -> str:
    """Finer than rpc_source(): "own" (this account's file), "shared" (the older root()/rpc.json, which every account
    falls back to), "env" or "default". The admin panel uses it to say what Reset can and cannot change."""
    own = _own_rpc_file()
    if own and _read_rpc(own):
        return "own"
    if _read_rpc(root() / RPC_FILE):
        return "shared"
    return "env" if os.environ.get("POLICY_WALLET_RPC_URL") else "default"


def rpc_origin_after_reset() -> str:
    """What rpc_origin() becomes after Reset (save_rpc_url(None)): it deletes this account's own file, or the shared one
    only when nobody is logged in."""
    if _own_rpc_file() and _read_rpc(root() / RPC_FILE):
        return "shared"
    return "env" if os.environ.get("POLICY_WALLET_RPC_URL") else "default"


def rpc_url() -> str:
    """The admin panel's saved choice, else POLICY_WALLET_RPC_URL, else the local RPC Handler."""
    return saved_rpc_url() or os.environ.get("POLICY_WALLET_RPC_URL", DEFAULT_RPC_URL)


def save_rpc_url(url: str | None) -> None:
    """Save (or with None, forget) the RPC URL. The file may hold an API key: owner-only where the OS allows."""
    path = _own_rpc_file() or root() / RPC_FILE      # nobody logged in (tests, CLI): the old shared file
    if url is None:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(at_rest.seal_for(path, json.dumps({"url": url})) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass   # Windows: the folder inherits the user profile ACL
    tmp.replace(path)
