"""The PolicyWallet session signer, in the Iceberg process (single-process version).

Two phases, so the human approves in the UI and the agent graph can pause between them:

  prepare_*()        called while the agent graph runs (from PolicyWalletAccount). Checks the PAUSED switch,
                     this signer's own policy and the PolicyWallet's on-chain rules, builds the exact
                     transaction and keeps it as a PENDING entry. Returns a PreparedAction (no key involved).
  approve_and_send() called by the approval panel with the password the human typed. Checks the pending
                     entry is the one the human saw (digest), unexpired and unused; decrypts the key, signs,
                     decodes the signed bytes and compares them with what was shown, sends, drops the key.
                     Then it waits (bounded, config.RECEIPT_WAIT_S) for the receipt: "sent" means mined and
                     successful, "failed" mined and reverted, "pending" not mined yet.
  reconcile()        asks the chain about broadcasts whose outcome is still open ("pending", "unknown") and
                     settles them. Runs before every prepare; the engine also calls it on wallet status reads.

The decrypted key exists only inside approve_and_send(). The password is a parameter of that call and is
never stored, logged, cached or put into agent/graph state. A signer object holds only the ENCRYPTED keystore.

Freeze: freeze_offchain() writes the PAUSED switch at once (no password); prepare_pause() builds the
on-chain pause() for the normal approval flow.
"""

# TUNABLE PARAMETERS
PASSWORD_ATTEMPTS = 3          # wrong passwords for one pending payment before it is cancelled
LOCKOUT_AFTER_FAILS = 5        # wrong passwords in a row (any payment) before approvals are locked
LOCKOUT_S = 15 * 60            # how long that lock lasts
PENDING_TTL_S = 300            # a prepared payment must be approved within this time (same as the approval step)
MAX_PENDING = 3                # at most this many payments waiting for approval; more is refused (flooding)
KEEP_FINISHED = 50             # outcomes kept in memory for the agent graph to read back
MAX_NAME_CHARS = 64            # longest address-book name shown on the approval screen (display only)
SWAP_DEADLINE_MARGIN_S = 180   # a swap's on-chain deadline: the approval window plus this (time to be mined)
NONCE_MEMORY_S = 600           # a nonce this signer broadcast is reserved locally this long (RPC "pending" can lag)

import hashlib
import json


import at_rest
import os
import re
import secrets
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from eth_account import Account
from eth_account.typed_transactions import TypedTransaction
from eth_utils import is_address, keccak, to_checksum_address
from hexbytes import HexBytes

from approval.models import PreparedAction, digest

from . import abi, assets, lending, nft
from .config import (LEND_GAS_PCT, MAX_GAS_EXECUTE, MAX_GAS_LEND, MAX_GAS_MINT, MAX_GAS_PAUSE, MAX_GAS_PRIVATE, MAX_GAS_SWAP,
                     MAX_GAS_WRAP,
                     MAX_GAS_TOKEN, MAX_PRIVATE_NOTES, PRIVATE_BATCH_GAS_PCT, Paths,
                     RECEIPT_FOLLOW_S, RECEIPT_WAIT_POLL_S, RECEIPT_WAIT_S, UNKNOWN_RELEASE_S, ensure_home)
from . import phone_unlock
from .keystore import Keystore, KeystoreError, decrypt_key
from .note import NoteError, build_note
from .rpc import Rpc, RpcError
from .signer_policy import PolicyFileError, SignerPolicy, wei_to_eth

ZERO = "0x" + "0" * 40
_TX_HASH = re.compile(r"0x[0-9a-fA-F]{64}")
# A fee estimate simulates the call: a contract refusal there means the payment itself would be refused.
_FEE_REFUSALS = {
    "RecipientNotAllowed": "that address is not on this wallet's allow-list. The owner can add it in Admin → Recipients.",
    "TokenNotAllowed": "this token is not enabled for this wallet.",
    "PerTxLimitExceeded": "the amount is over this wallet's per-payment limit.",
    "TokenPerTxLimitExceeded": "the amount is over this wallet's per-payment limit for this token.",
    "DailyLimitExceeded": "the amount is over what this wallet can still send today.",
    "TokenDailyLimitExceeded": "the amount is over what this wallet can still send of this token today.",
    "SessionExpired": "this wallet's session has expired. The owner can renew it in Admin.",
    "WalletPaused": "this wallet is frozen. Unfreeze it in Admin first.",
    "TransferFailed": "the wallet does not hold enough for this payment.",
    "NotAuthorized": "this wallet's session key is not the one set on the contract. Check the session in Admin.",
    "SwapsDisabled": "swaps are not enabled for this wallet.",
    "PairNotAllowed": "this pair of tokens is not enabled for swaps on this wallet.",
    "WrapDisabled": "wrapping is not turned on for this wallet (it uses the swap WETH, set in Admin → Tokens & swaps).",
}
SPENDS = ("send", "swap", "lend")   # kinds whose ETH value counts against the signer's daily limit
                                    # (swap: only ETH in; lend: only an ETH supply)
COUNTED = ("sent", "pending", "unknown", "partial")   # outcomes that count against the spending limits: on-chain, or
                                                      # maybe on-chain. "failed" and "dropped" moved nothing.
_NOT_MINED_YET = ("Broadcast, but not confirmed yet: the network accepted the transaction and has not mined it. "
                  "Do not pay again; the Wallet tab's payment list shows when it is confirmed or has failed.")


def _ok(out) -> bool:
    """A batch item that is a real eth_call result (not an error, not the empty reply of an address with no code)."""
    return not isinstance(out, RpcError) and out not in (None, "0x", "")


def is_revert(out) -> bool:
    """An eth_call that reverted (or an address with no code), as opposed to a network or provider error."""
    return out in (None, "0x", "") or (isinstance(out, RpcError) and "revert" in str(out).lower())


def swap_pairs(reg) -> list[tuple[str, str]]:
    """Every pair of assets the app can offer for swaps (ETH stands for WETH), each once."""
    assets_ = ["ETH" if s == "WETH" else s for s in reg.tokens]
    return [(x, y) for i, x in enumerate(assets_) for y in assets_[i + 1:]] if reg.weth is not None else []


class SignerError(Exception):
    """The signer cannot start (missing keystore / wallet, wrong chain)."""


class PolicyWalletRefused(ValueError):
    """A payment was refused before anything was signed. ValueError so the executor reports it as a tool error.
    str() is written for the wallet owner (outcome first); `detail` keeps technical context for the audit log."""

    def __init__(self, message: str, detail: str | None = None):
        super().__init__(message)
        self.detail = detail


_FROZEN_LOCAL = "Nothing was sent: this wallet is frozen. Unfreeze it in Admin to make payments again."
_FROZEN_ONCHAIN = "Nothing was sent: this wallet is frozen on-chain. Only the owner can unfreeze it."


def _chain_error(e) -> "PolicyWalletRefused":
    """A chain or RPC failure while preparing: the owner gets the outcome, the audit log the RPC detail."""
    return PolicyWalletRefused("Nothing was sent: the network rejected this or could not be reached. Try again in a "
                               "moment.", detail=f"chain error: {e.revert or e}")


@dataclass
class Result:
    status: str                     # sent | pending | failed | unknown | dropped | partial | bad_password | declined |
                                    # rejected | locked | retry
                                    # sent: mined and successful (receipt status 1; extra.block)
                                    # pending: the RPC accepted it, no receipt yet; reconcile() settles it later
                                    # failed: mined and reverted (receipt status 0): nothing was paid
                                    # dropped: a pending / unknown broadcast the chain never got; its nonce is free
                                    # partial: a private batch stopped after some notes were sent (extra.tx_hashes)
                                    # retry: the RPC could not be reached and nothing was sent; the payment stays
                                    # open, so the user can approve again before it expires
                                    # unknown: signed and maybe broadcast (reply lost/odd); tx_hash = local hash
    reason: str | None = None
    tx_hash: str | None = None
    extra: dict = field(default_factory=dict)

    def to_json(self) -> dict:
        out = {"status": self.status, **self.extra}
        if self.reason is not None:
            out["reason"] = self.reason
        if self.tx_hash is not None:
            out["tx_hash"] = self.tx_hash
        return out


@dataclass(frozen=True)
class FeeCondition:
    to: str
    value_wei: int
    limit_wei: int
    quoted_wei: int
    operator: str
    expected: bool

    def changed(self, fee_wei: int) -> bool:
        from operator import eq, ge, gt, le, lt, ne

        compare = {"eq": eq, "ne": ne, "ge": ge, "gt": gt, "le": le, "lt": lt}[self.operator]
        return compare(fee_wei, self.limit_wei) != self.expected

    def readback(self, fee_wei: int) -> str:
        symbol = {"gt": ">", "ge": "≥", "lt": "<", "le": "≤", "eq": "=", "ne": "≠"}[self.operator]
        result = self.expected != self.changed(fee_wei)
        return f"Primary transfer fee {wei_to_eth(fee_wei)} ETH {symbol} {wei_to_eth(self.limit_wei)} ETH is {str(result).lower()}."


@dataclass
class _Pending:
    kind: str                       # send | private | pause | token | swap
    tx: dict
    tx_hash: str                    # unsigned tx hash
    expect: tuple                   # (function name, args) the signed calldata must decode to
    prepared: PreparedAction
    digest: str
    expires_at: float
    value_wei: int = 0
    to: str | None = None
    attempts: int = 0
    result: Result | None = None
    target: str | None = None       # the contract the tx calls when it is not the PolicyWallet (nft: the collection)
    fee_condition: FeeCondition | None = None
    more: list = field(default_factory=list)   # private batch: further (tx, unsigned hash, expect), sent after `tx`
    sent_at: float = 0.0            # when it was handed to the RPC (0: never)
    charged_wei: int = 0            # what the daily spend record holds for this payment ...
    charged_day: str = ""           # ... and the UTC day it was added to
    watchers: list = field(default_factory=list)   # fn(outcome dict), called when the chain changes the outcome


def _nonces(entry) -> list[int]:
    """Every nonce an entry's transactions use: its own, then a private batch's further ones."""
    more = getattr(entry, "more", None) or []
    return [n for n in (entry.tx.get("nonce"), *(t.get("nonce") for t, _, _ in more)) if isinstance(n, int)]


def _sent_nonces(entry: "_Pending") -> list[int]:
    """Nonces of this entry the RPC accepted (mined, failed on-chain or still on their way): all of them, or the
    accepted prefix of a batch that stopped part way. An "unknown" or "dropped" broadcast reserves none."""
    if entry.result is None or entry.result.status not in ("sent", "pending", "failed", "partial"):
        return []
    extra = getattr(entry.result, "extra", None) or {}
    if "broadcast" in extra:        # a batch settled from its receipts: tx_hashes then lists only the notes paid
        return _nonces(entry)[:extra["broadcast"]]
    if entry.result.status == "partial":
        return _nonces(entry)[:len(extra.get("tx_hashes", []))]
    return _nonces(entry)


def _hashes(entry: "_Pending") -> list[str]:
    """Hashes of the transactions of this entry that were handed to the RPC (a batch: the accepted notes)."""
    r = entry.result
    return list(r.extra.get("tx_hashes") or ([r.tx_hash] if r.tx_hash else []))


def _open(entry: "_Pending", now: float) -> bool:
    """Handed to the RPC, and the chain's verdict is still missing: reconcile() asks about it. A "dropped" one is
    asked about too, in case it shows up late."""
    r = entry.result
    if r is None or not entry.sent_at or now - entry.sent_at > RECEIPT_FOLLOW_S or not r.tx_hash:
        return False
    return r.status in ("pending", "unknown", "dropped") or (r.status in ("sent", "partial") and not r.extra.get("mined"))


def _next_nonce(rpc_nonce: int, pending: dict, now: float) -> int:
    """The RPC's pending nonce, raised past any nonce this signer broadcast recently. A load-balanced or slow
    RPC can still report a just-sent nonce as free; reusing it would collide with the payment already sent.
    Only nonces the RPC accepted count (_sent_nonces): skipping past a nonce that never reached the chain would
    leave a gap and the new transaction stuck."""
    used = [n for e in pending.values() if e.expires_at > now - NONCE_MEMORY_S for n in _sent_nonces(e)]
    return max([rpc_nonce, *(n + 1 for n in used)])


def _apr(rate_ray: int) -> str:
    """Aave's per-year rate (ray, 1e27 = 100%) -> '3.12'."""
    return f"{rate_ray * 100 / 10 ** 27:.2f}"


_LEND_ERRORS = {
    "HealthFactorTooLow": "this would leave the health factor below this wallet's floor",
    "LendingDisabled": "lending is not turned on for this wallet",
    "TokenNotAllowed": "this token has no limit set for this wallet",
    "TokenPerTxLimitExceeded": "this is over the wallet's per-transaction limit for the token",
    "TokenDailyLimitExceeded": "this is over the wallet's daily limit for the token",
    "PerTxLimitExceeded": "this is over the wallet's per-payment ETH limit",
    "DailyLimitExceeded": "this is over the wallet's daily ETH limit",
    "TokenCallFailed": "the token refused the approval or the transfer (the wallet may not hold enough)",
}


def _wrap_explain(e: RpcError) -> str | None:
    """A failed wrap/unwrap simulation. No revert reason: the contract has no wrap() (deployed before it existed)."""
    if e.revert is None and is_revert(e):
        return ("the wallet contract refused it without a reason. A contract deployed before wrapping existed does "
                "that: deploy a new one in Admin")
    meaning = _FEE_REFUSALS.get(e.revert or "")
    return meaning.rstrip(".") if meaning else None


def _lend_explain(e: RpcError) -> str | None:
    """A failed lending simulation: the wallet's own error, or Aave's error code, as a sentence."""
    return _LEND_ERRORS.get(e.revert or "") or lending.aave_reason(getattr(e, "data", None))


def _usdc_spent(entry: "_Pending") -> int:
    """USDC base units this payment gives up (a USDC token send, or a swap selling USDC); 0 otherwise."""
    payload = entry.prepared.payload if isinstance(entry.prepared.payload, dict) else {}
    p = payload.get("call") if isinstance(payload.get("call"), dict) else {}
    if entry.kind == "token" and str(p.get("symbol", "")).upper() == "USDC":
        return int(p.get("amount") or 0)
    if entry.kind == "swap" and str(p.get("assetIn", "")).upper() == "USDC":
        return int(p.get("amountIn") or 0)
    if entry.kind == "lend" and p.get("action") == "supply" and str(p.get("asset", "")).upper() == "USDC":
        return int(p.get("expectedAmount") or 0)    # Cedar checked it against the USDC rules when prepared
    return 0


_AUDIT_LOCK = threading.Lock()
GENESIS_HASH = "0" * 64


def _entry_hash(line: dict) -> str:
    body = {k: v for k, v in line.items() if k != "entry_hash"}
    return hashlib.sha256(json.dumps(body, default=str, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _last_hash(path) -> str:
    """entry_hash of the last audit line (a legacy line without one: the SHA-256 of its text); GENESIS_HASH for a new log."""
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - 65536))
            tail = fh.read().splitlines()
    except OSError:
        return GENESIS_HASH
    last = next((l for l in reversed(tail) if l.strip()), None)
    if last is None:
        return GENESIS_HASH
    try:
        h = json.loads(at_rest.unseal(last.decode("utf-8"))).get("entry_hash")
        if isinstance(h, str) and len(h) == 64:
            return h
    except (ValueError, AttributeError, UnicodeError, OSError):
        pass
    return hashlib.sha256(last).hexdigest()


class SessionSigner:
    def __init__(self, rpc: Rpc):
        ensure_home()
        self.rpc = rpc
        try:
            self.keystore = Keystore.load(Paths.keystore)
        except (KeystoreError, OSError, ValueError, KeyError) as e:
            raise SignerError(f"This wallet has no readable session key ({Paths.keystore}). "
                              "Create a new wallet in Admin, or copy the whole wallet folder again.") from e
        self.address = to_checksum_address(self.keystore.address)
        self.policy = SignerPolicy.load(Paths.policy)
        try:
            self.wallet = to_checksum_address(json.loads(at_rest.read_text(Paths.wallet))["address"])
        except (OSError, ValueError, KeyError, TypeError):
            raise SignerError("This wallet has no contract yet: in Admin, use \"deploy and set up\" "
                              "or record an existing one with \"use address\".") from None
        try:
            rpc_chain = rpc.chain_id()
        except RpcError as e:
            raise SignerError(str(e)) from None
        if rpc_chain != self.policy.chain_id:
            raise SignerError(f"RPC is chain {rpc_chain}, signer policy expects {self.policy.chain_id}")
        self.lock = threading.RLock()       # the engine runs each request on its own thread
        self._pending: dict[str, _Pending] = {}
        self._fails = 0
        self._locked_until = 0.0

    # ---- audit / spend ----
    def audit(self, event: str, **data) -> None:
        line = {"ts": datetime.now(timezone.utc).isoformat(), "event": event, **data}
        with _AUDIT_LOCK:
            line["prev_hash"] = _last_hash(Paths.audit)     # hash chain: an edited or deleted earlier line breaks it
            line["entry_hash"] = _entry_hash(line)          # (history.verify_audit_chain); legacy lines are chained by text
            with open(Paths.audit, "a", encoding="utf-8") as fh:
                fh.write(at_rest.seal_line(json.dumps(line, default=str)) + "\n")

    @staticmethod
    def _today() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")

    def spent_today(self) -> int:
        """ETH (wei) this signer sent today. No file yet: 0. A file that cannot be read, or is not exactly
        {"date": "YYYY-MM-DD", "spentWei": "<non-negative integer>"}, refuses instead of counting as zero
        (which would reset the daily limit)."""
        try:
            text = at_rest.read_text(Paths.spend)   # Locked (OSError): refuses below
        except FileNotFoundError:
            return 0
        except OSError as e:
            raise PolicyWalletRefused("Nothing was sent: this wallet's daily spending record can't be read, so I "
                                      "won't sign anything until it is fixed.",
                                      detail=f"{Paths.spend}: {type(e).__name__}") from None
        try:
            s = json.loads(text)
            date, wei = s["date"], s["spentWei"]
            if not isinstance(date, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
                raise ValueError("date")
            if isinstance(wei, str) and wei.isascii() and wei.isdigit():
                wei = int(wei)
            if type(wei) is not int or wei < 0:
                raise ValueError("spentWei")
        except (ValueError, KeyError, TypeError):
            raise PolicyWalletRefused("Nothing was sent: this wallet's daily spending record is damaged, so I "
                                      "won't sign anything until it is fixed.", detail=str(Paths.spend)) from None
        return wei if date == self._today() else 0

    def _mints_waiting(self, now: float) -> int:
        """Mints prepared and still waiting for approval: all of them could be approved."""
        return sum(1 for e in self._pending.values() if e.kind == "nft" and e.result is None and e.expires_at > now)

    def _add_spend(self, wei: int) -> None:
        """Atomic: a crash leaves the old record or the new one, never a half-written file. `wei` is negative
        when a counted payment turned out to have failed or never arrived (_sync_spend)."""
        tmp = Paths.spend.with_name(Paths.spend.name + ".tmp")
        tmp.write_text(at_rest.seal(json.dumps({"date": self._today(),
                                                "spentWei": str(max(0, self.spent_today() + wei))})),
                       encoding="utf-8")
        os.replace(tmp, Paths.spend)

    def _sync_spend(self, pid: str, entry: "_Pending") -> None:
        """Make the daily spend record match this payment's outcome: counted while it is or may be on-chain
        (COUNTED), taken back once the chain shows it failed or never arrived. A charge made on an earlier UTC
        day left with that day's record: nothing to take back today, and nothing to add a second time."""
        want = entry.value_wei if entry.kind in SPENDS and entry.result.status in COUNTED else 0
        today = self._today()
        have = entry.charged_wei
        if want == have or (have and entry.charged_day != today):
            return
        try:
            self._add_spend(want - have)
            entry.charged_wei, entry.charged_day = want, today
        except (OSError, PolicyWalletRefused) as e:
            entry.result.extra["bookkeeping_error"] = f"daily spend not recorded ({type(e).__name__})"
            print(f"[policy_wallet] spend record failed for {pid}: {type(e).__name__}", file=sys.stderr)

    def _reload_config(self, entry: "_Pending") -> str | None:
        """Re-read signer_policy.json and wallet.json right before signing, so an edit made while the preview
        was open applies to this approval. Returns why it must not be signed, or None."""
        try:
            policy = SignerPolicy.load(Paths.policy)
        except (PolicyFileError, OSError, ValueError) as e:
            return f"the signer policy cannot be read ({e})"
        if policy.chain_id != entry.tx["chainId"]:
            return (f"the signer policy is now for chain {policy.chain_id}, this payment was prepared for "
                    f"{entry.tx['chainId']}")
        try:
            wallet = to_checksum_address(json.loads(at_rest.read_text(Paths.wallet))["address"])
        except (OSError, ValueError, KeyError, TypeError):
            return "the wallet's contract address cannot be read"
        if wallet != self.wallet:
            return "the wallet's contract address changed after this payment was prepared"
        self.policy = policy
        return None

    # ---- on-chain reads ----
    def read(self, name: str, *args):
        return self.rpc.read(self.wallet, name, *args)

    def frozen(self) -> str | None:
        if Paths.paused.exists():
            return _FROZEN_LOCAL
        if self.read("paused")[0]:
            return _FROZEN_ONCHAIN
        return None

    def _session_problem(self, session: tuple | None = None) -> str | None:
        key, expiry, _, _ = session or self.read("session")
        if key != self.address:
            return ("Nothing was sent: this app's session key is no longer the wallet's active key (it may have been "
                    "revoked). Set up the session key again in Admin.")
        if int(datetime.now(timezone.utc).timestamp()) >= expiry:
            return "Nothing was sent: this wallet's session key has expired on-chain. Renew it in Admin."
        return None

    def status(self) -> dict:
        """Public information only."""
        # One HTTP request (JSON-RPC batch): public RPCs rate-limit per request.
        (balance, session, vault, remaining, paused) = self.rpc.batch([
            ("eth_getBalance", [self.wallet, "latest"]),
            *(self.rpc.read_req(self.wallet, n) for n in ("session", "privateVault", "remainingToday", "paused"))])
        if isinstance(balance, RpcError):
            raise balance
        key, expiry, per_tx, daily = self.rpc.decode_read(self.wallet, "session", session)
        vault = self.rpc.decode_read(self.wallet, "privateVault", vault)[0]
        remaining = self.rpc.decode_read(self.wallet, "remainingToday", remaining)[0]
        paused = self.rpc.decode_read(self.wallet, "paused", paused)[0]
        out = {
            "wallet": self.wallet, "session_address": self.address, "session_active": key == self.address,
            "chain_id": self.policy.chain_id, "session_expires": expiry,
            "per_tx_eth": wei_to_eth(per_tx), "daily_eth": wei_to_eth(daily),
            "remaining_today_eth": wei_to_eth(remaining),
            "balance_eth": wei_to_eth(int(balance, 16)),
            "frozen_offchain": Paths.paused.exists(), "frozen_onchain": paused,
            "private_enabled": vault != ZERO,
            "private_recipients": sorted(self.policy.private_recipients),
            "locked": self._locked_until > time.time(),
        }
        if vault != ZERO:
            out["private_vault"] = vault
            denom, vault_left = self.rpc.batch([self.rpc.read_req(vault, "denomination"),
                                                self.rpc.read_req(self.wallet, "vaultRemainingToday")])
            out["private_note_eth"] = wei_to_eth(self.rpc.decode_read(vault, "denomination", denom)[0])
            out["private_max_notes"] = MAX_PRIVATE_NOTES
            out["private_remaining_today_eth"] = wei_to_eth(
                self.rpc.decode_read(self.wallet, "vaultRemainingToday", vault_left)[0])
        return out

    def token_status(self) -> dict:
        """Token balances, per-token session limits and whether swaps are on, in ONE HTTP request.
        token_support is False for a contract deployed before token support (its views revert), None when this
        chain has no token list."""
        reg = assets.for_chain(self.policy.chain_id)
        if reg is None or not reg.tokens:
            return {"token_support": None, "tokens": [], "swaps": None}
        toks = list(reg.tokens.values())
        calls = [self.rpc.read_req(self.wallet, "swapRouter")]
        for t in toks:
            calls += [self.rpc.read_req(t.address, "balanceOf", self.wallet),
                      self.rpc.read_req(self.wallet, "tokenLimits", t.address),
                      self.rpc.read_req(self.wallet, "tokenRemainingToday", t.address)]
        pairs = swap_pairs(reg)
        calls += [self.rpc.read_req(self.wallet, "swapFee", reg.pool_side(x), reg.pool_side(y)) for x, y in pairs]
        res = self.rpc.batch(calls)
        if not _ok(res[0]):
            if not is_revert(res[0]):   # e.g. rate limited: unknown, not "old contract"
                return {"token_support": None, "tokens": [], "swaps": None, "error": str(res[0])}
            return {"token_support": False, "tokens": [], "swaps": None}
        router = abi.decode_return("swapRouter", res[0])[0]
        rows = []
        for i, t in enumerate(toks):
            bal, lim, left = res[1 + 3 * i: 4 + 3 * i]
            row = {"symbol": t.symbol, "address": t.address, "decimals": t.decimals, "balance": None,
                   "per_tx": None, "daily": None, "remaining_today": None, "allowed": False}
            if _ok(bal):
                row["balance"] = assets.show(abi.decode_return("balanceOf", bal)[0], t.decimals)
            if _ok(lim) and _ok(left):
                per_tx, daily, _, _ = abi.decode_return("tokenLimits", lim)
                row.update(per_tx=assets.show(per_tx, t.decimals), daily=assets.show(daily, t.decimals),
                           remaining_today=assets.show(abi.decode_return("tokenRemainingToday", left)[0], t.decimals),
                           allowed=per_tx > 0)
            rows.append(row)
        fees = res[1 + 3 * len(toks):]
        allowed_pairs = [list(pair) for pair, f in zip(pairs, fees)
                         if _ok(f) and reg.fee and abi.decode_return("swapFee", f)[0] == reg.fee]
        enabled = reg.router is not None and router.lower() == reg.router.lower()
        return {"token_support": True, "tokens": rows,
                "swaps": {"enabled": enabled, "router": None if router == ZERO else router,
                          "expected_router": reg.router, "fee": reg.fee, "pairs": allowed_pairs}}

    # ---- phase 1: prepare ----
    def _build(self, data: str, max_gas: int, to: str | None = None, *, strict_fees: bool = False,
               explain=None) -> dict:
        """`explain(RpcError) -> sentence | None`: names a failed simulation's reason for the user (lending)."""
        to = to or self.wallet
        options = {"strict_fees": True} if strict_fees else {}
        gas, max_fee, tip, nonce = self.rpc.tx_inputs(self.address, to, data, **options)
        if isinstance(gas, RpcError) and explain is not None and (why := explain(gas)):
            raise PolicyWalletRefused(f"Nothing was sent: {why}.", detail=f"simulation reverted: {gas.revert or gas}")
        if isinstance(gas, RpcError):
            what = "the wallet contract" if to == self.wallet else f"the contract {to}"
            raise PolicyWalletRefused("Nothing was sent: the network says this transaction would fail, so I didn't "
                                      "prepare it.", detail=f"{what} would reject this: {gas.revert or gas}") from None
        if gas > max_gas:
            raise PolicyWalletRefused("Nothing was sent: this transaction would cost far more network fee than "
                                      "expected, so I didn't prepare it.",
                                      detail=f"gas estimate {gas:,} above the cap of {max_gas:,} "
                                             "(policy_wallet/config.py MAX_GAS_*)")
        nonce = _next_nonce(nonce, self._pending, time.time())
        if (why := self._nonce_held(nonce, time.time())):   # before the approval card and the password
            raise PolicyWalletRefused(why)
        return {"type": 2, "chainId": self.policy.chain_id, "nonce": nonce, "to": to,
                "value": 0, "gas": gas, "maxFeePerGas": max_fee, "maxPriorityFeePerGas": tip, "data": data,
                "accessList": []}

    @staticmethod
    def unsigned_hash(tx: dict) -> str:
        return "0x" + TypedTransaction.from_dict(tx).hash().hex()

    def _drop_expired(self, now: float) -> None:
        for pid in [p for p, e in self._pending.items() if e.result is None and now >= e.expires_at]:
            self._finish(pid, Result("rejected", "Nothing was sent: the approval window closed. Send the request again."))
        done = [p for p, e in self._pending.items() if e.result is not None]
        for pid in done[:-KEEP_FINISHED]:
            del self._pending[pid]

    def _common_checks(self, now: float, *extra: tuple, allow_frozen: bool = False) -> list[tuple]:
        """Pending / freeze / session checks. `extra` view reads (name, *args) on the wallet go in the SAME HTTP
        request as the paused and session reads. Returns [paused, *extra results]."""
        self._drop_expired(now)
        self.reconcile()    # settle earlier broadcasts first: a failed or never-sent one frees its nonce and limits
        if sum(e.result is None for e in self._pending.values()) >= MAX_PENDING:
            raise PolicyWalletRefused(f"Nothing was sent: {MAX_PENDING} payments are already waiting for your "
                                      "approval. Approve or decline them first.")
        if not allow_frozen and Paths.paused.exists():
            raise PolicyWalletRefused(_FROZEN_LOCAL)
        if not allow_frozen:
            ok, why = self.policy.check_expiry(int(now))
            if not ok:
                raise PolicyWalletRefused(why)
        paused, session, *rest = self.rpc.read_many(self.wallet, ("paused",), ("session",), *extra)
        if not allow_frozen and paused[0]:
            raise PolicyWalletRefused(_FROZEN_ONCHAIN)
        if (why := self._session_problem(session)):
            raise PolicyWalletRefused(why)
        return [paused, *rest]

    def _register(self, kind: str, tx: dict, expect: tuple, action: str, summary: list[str], call: dict,
                  now: float, value_wei: int = 0, to: str | None = None, audit: dict | None = None,
                  target: str | None = None, more: list[tuple] | None = None,
                  fee_condition: FeeCondition | None = None) -> PreparedAction:
        """`more`: further (tx, unsigned hash, expect) sent after `tx` under the same approval (a private batch).
        Every transaction's hash is in the payload, so the approval digest covers all of them."""
        pid = "pw-" + secrets.token_hex(8)
        h = self.unsigned_hash(tx)
        more = list(more or [])
        payload = {
            "pendingId": pid, "wallet": self.wallet, "sessionKey": self.address, "chainId": tx["chainId"],
            "nonce": tx["nonce"], "gas": tx["gas"], "maxFeePerGas": str(tx["maxFeePerGas"]),
            "maxPriorityFeePerGas": str(tx["maxPriorityFeePerGas"]), "data": tx["data"], "txHash": h, "call": call,
        }
        txs = [tx, *(t for t, _, _ in more)]
        max_fee = sum(t["gas"] * t["maxFeePerGas"] for t in txs)
        if more:
            payload["batch"] = [{"nonce": t["nonce"], "gas": t["gas"], "data": t["data"], "txHash": th}
                                for t, th, _ in more]
            where = (f"Chain {tx['chainId']} · {len(txs)} transactions, nonces {tx['nonce']}–{txs[-1]['nonce']} · "
                     f"tx hashes {', '.join([h, *(th for _, th, _ in more)])}")
        else:
            where = f"Chain {tx['chainId']} · nonce {tx['nonce']} · tx hash {h}"
        summary = [*summary, f"Max fee {wei_to_eth(max_fee)} ETH (paid by the session key {self.address})", where]
        prepared = PreparedAction("tx", action, payload, tuple(summary), expires_at=now + PENDING_TTL_S)
        self._pending[pid] = _Pending(kind, tx, h, expect, prepared, digest(prepared), now + PENDING_TTL_S,
                                      value_wei, to, target=target, more=more, fee_condition=fee_condition)
        self.audit("prepared", pendingId=pid, kind=kind, txHash=h, **({"to": to, "valueWei": str(value_wei)}
                                                                      if kind == "send" else {}), **(audit or {}))
        return prepared

    def estimate_transfer_fee(self, to: str, value_wei: int) -> int:
        """Read-only maximum fee estimate for the same contract call a native send prepares."""
        if not is_address(to) or type(value_wei) is not int or value_wei <= 0:
            raise PolicyWalletRefused("I couldn't estimate the network fee: it needs a recipient address and an amount "
                                      "above zero.")
        data = abi.encode_call("execute", to_checksum_address(to), value_wei)
        return self._fee_estimate(data, MAX_GAS_EXECUTE, "this payment")

    def estimate_token_transfer_fee(self, symbol: str, to: str, amount: int) -> int:
        """Read-only maximum fee estimate for the transferToken call prepare_send_token would sign (one RPC batch;
        nothing is prepared or signed). The network simulates the call, so the contract's own checks apply."""
        try:
            t = self._registry().token(symbol)
        except ValueError as e:
            raise PolicyWalletRefused(f"I couldn't estimate the network fee: {e}") from None
        if not is_address(to) or type(amount) is not int or not 0 < amount < 2 ** 128:
            raise PolicyWalletRefused("I couldn't estimate the network fee: it needs a recipient address and an amount "
                                      "above zero.")
        data = abi.encode_call("transferToken", t.address, to_checksum_address(to), amount)
        return self._fee_estimate(data, MAX_GAS_TOKEN, f"this {t.symbol} payment")

    def estimate_swap_fee(self, asset_in: str, asset_out: str, amount_in: int) -> int:
        """Read-only maximum fee estimate for the swap call prepare_swap would sign, at today's quote and the
        default slippage limit (an eth_call for the quote and one RPC batch; nothing is prepared or signed)."""
        reg = self._registry()
        a, b = str(asset_in).strip().upper(), str(asset_out).strip().upper()
        try:
            same = reg.pool_side(a) == reg.pool_side(b)
        except ValueError as e:
            raise PolicyWalletRefused(f"I couldn't estimate the network fee: {e}") from None
        if same:
            raise PolicyWalletRefused("I couldn't estimate the network fee: choose two different assets.")
        if type(amount_in) is not int or not 0 < amount_in < 2 ** 128:
            raise PolicyWalletRefused("I couldn't estimate the network fee: the amount must be more than zero.")
        if reg.router is None or not reg.fee:
            raise PolicyWalletRefused("I couldn't estimate the network fee: swaps are not supported on this network.")
        quoted = self.quote(a, b, amount_in)
        min_out = max(1, quoted * (10_000 - assets.DEFAULT_SLIPPAGE_BPS) // 10_000)
        deadline = int(time.time()) + PENDING_TTL_S + SWAP_DEADLINE_MARGIN_S
        data = abi.encode_call("swap", reg.onchain(a), reg.onchain(b), amount_in, min_out, deadline)
        return self._fee_estimate(data, MAX_GAS_SWAP, "this swap")

    def _fee_estimate(self, data: str, max_gas: int, what: str) -> int:
        """Gas x maximum fee per gas of `data` sent by the session key, simulated by the network. A contract refusal
        (recipient not allowed, over a limit, expired session) is explained instead of surfacing the raw revert."""
        try:
            gas, fee_per_gas = self.rpc.estimate_transfer_fee_inputs(self.address, self.wallet, data)
        except RpcError as e:
            why = _FEE_REFUSALS.get(e.revert or "")
            if why is None and "insufficient funds" in str(e).lower():
                why = "the session key has too little ETH for gas. Top it up in Admin → Gas."
            if why is None and (e.transport or e.unreached):
                why = "the network could not be reached. Try again in a moment."
            if why is None:
                why = (f"the network rejected a test run of {what}. The wallet may not hold enough, or the payment is "
                       "over a limit or not allowed.")
            raise PolicyWalletRefused(f"I couldn't estimate the network fee: {why}", detail=str(e.revert or e)) from None
        if not 0 < gas <= max_gas or fee_per_gas <= 0:
            raise PolicyWalletRefused("I couldn't estimate the network fee: the network returned an invalid estimate. "
                                      "Try again in a moment.")
        return gas * fee_per_gas

    def prepare_send(self, to: str, value_wei: int, name: str | None = None, *,
                     fee_condition: FeeCondition | None = None) -> PreparedAction:
        """`name` is display only (the address book's name for `to`, from the caller). Who may be paid is decided by
        the contract's on-chain allowlist, read here and enforced again by the contract itself."""
        if not is_address(to) or type(value_wei) is not int or value_wei <= 0:
            raise PolicyWalletRefused("Nothing was sent: a payment needs a recipient address and an amount above zero.")
        to = to_checksum_address(to)
        name = name if isinstance(name, str) and name.isprintable() and 0 < len(name) <= MAX_NAME_CHARS else None
        now = time.time()
        with self.lock:
            try:
                _, (allowed,), (remaining,) = self._common_checks(now, ("isAllowedRecipient", to),
                                                                  ("remainingToday",))
                ok, why = self.policy.check_send(value_wei, self.policy.chain_id, self.spent_today())
                if not ok:
                    raise PolicyWalletRefused(why)
                if not allowed:
                    raise PolicyWalletRefused(f"Nothing was sent: {to} is not on this wallet's allow-list. The owner "
                                              "can add it in Admin → Recipients (signed in MetaMask).")
                if value_wei > remaining:
                    raise PolicyWalletRefused(f"Nothing was sent: this is over the wallet's on-chain daily limit "
                                              f"({wei_to_eth(remaining)} ETH left today).")
                options = {"strict_fees": True} if fee_condition is not None else {}
                tx = self._build(abi.encode_call("execute", to, value_wei), MAX_GAS_EXECUTE, **options)
            except RpcError as e:
                raise _chain_error(e) from None
            except PolicyWalletRefused as e:
                self.audit("rejected", kind="send", to=to, reason=str(e), detail=e.detail)
                raise
            call = {"function": "execute", "to": to, "valueWei": str(value_wei), "recipientName": name}
            condition_summary = []
            if fee_condition is not None:
                reviewed_fee = tx["gas"] * tx["maxFeePerGas"] if (to.lower(), value_wei) == (fee_condition.to.lower(), fee_condition.value_wei) else fee_condition.quoted_wei
                if fee_condition.changed(reviewed_fee):
                    raise PolicyWalletRefused(f"Nothing was sent: the network fee changed since you asked. "
                                              f"{fee_condition.readback(reviewed_fee)} Send the request again.")
                call["feeCondition"] = {
                    "primaryRecipient": fee_condition.to, "primaryValueWei": str(fee_condition.value_wei),
                    "thresholdWei": str(fee_condition.limit_wei), "quotedWei": str(reviewed_fee),
                    "operator": fee_condition.operator, "comparisonResult": fee_condition.expected,
                }
                condition_summary = [fee_condition.readback(reviewed_fee),
                                     "This payment was selected by the fee comparison."]
            return self._register(
                "send", tx, ("execute", (to, value_wei)), "policy_wallet_send",
                [f"Send {wei_to_eth(value_wei)} ETH to {f'{name} ({to})' if name else to}",
                 f"From PolicyWallet {self.wallet}",
                 f"On-chain limit left today: {wei_to_eth(remaining)} ETH", *condition_summary],
                call, now, value_wei, to, fee_condition=fee_condition)

    def prepare_private(self, recipient: str, notes: int = 1) -> PreparedAction:
        """`notes` fixed-size notes for `recipient`, approved together: one card, one password, then one
        depositToVault transaction per note on consecutive nonces (approve_and_send sends them in order)."""
        name = recipient.strip().lower()
        now = time.time()
        if type(notes) is not int or not 1 <= notes <= MAX_PRIVATE_NOTES:
            raise PolicyWalletRefused(f"Nothing was sent: a private payment is 1 to {MAX_PRIVATE_NOTES} notes.")
        with self.lock:
            try:
                _, (vault,), (remaining,) = self._common_checks(now, ("privateVault",), ("vaultRemainingToday",))
                pv1 = self.policy.private_recipients.get(name)
                if pv1 is None:
                    raise PolicyWalletRefused(f"Nothing was sent: {name} is not one of your private contacts. Add them "
                                              "in Admin first.")
                if vault == ZERO:
                    raise PolicyWalletRefused("Nothing was sent: private payments are not turned on for this wallet.")
                amount = self.rpc.read(vault, "denomination")[0]
                total = amount * notes
                if total > remaining:
                    raise PolicyWalletRefused(f"Nothing was sent: {wei_to_eth(total)} ETH is over your private daily "
                                              f"limit ({wei_to_eth(remaining)} ETH left today).")
                if notes > 1 and total > self.rpc.balance(self.wallet):
                    raise PolicyWalletRefused(f"Nothing was sent: the wallet holds less than {wei_to_eth(total)} ETH.")
                try:
                    built = [build_note(pv1, amount) for _ in range(notes)]
                except NoteError as e:
                    raise PolicyWalletRefused("Nothing was sent: I couldn't build the private payment on this computer.",
                                              detail=str(e)) from None
                calls = [abi.encode_call("depositToVault", c, ct) for c, ct in built]
                tx = self._build(calls[0], MAX_GAS_PRIVATE)
                more = []
                if notes > 1:
                    # Estimated once, on today's state: later notes take other tree positions, hence the margin.
                    tx["gas"] = min(MAX_GAS_PRIVATE, tx["gas"] * PRIVATE_BATCH_GAS_PCT // 100)
                    for i, data in enumerate(calls[1:], start=1):
                        t = {**tx, "nonce": tx["nonce"] + i, "data": data}
                        more.append((t, self.unsigned_hash(t), ("depositToVault", built[i])))
            except RpcError as e:
                raise _chain_error(e) from None
            except PolicyWalletRefused as e:
                self.audit("rejected", kind="private", recipient=name, reason=str(e), detail=e.detail)
                raise
            # The notes' secrets are not kept: only the commitments, which become public on-chain anyway.
            how = "one note" if notes == 1 else f"{notes} notes of {wei_to_eth(amount)} ETH, one transaction each"
            lines = [f"Send {wei_to_eth(total)} ETH privately to {name} ({how}, private address "
                     f"{pv1[:13]}…{pv1[-6:]})",
                     f"From PolicyWallet {self.wallet} via private vault {vault}",
                     f"PUBLIC after this: your wallet deposited {wei_to_eth(total)} ETH into the vault"
                     + (f" in {notes} deposits" if notes > 1 else ""),
                     f"NOT public: that it is for {name}"]
            if notes > 1:
                lines.append("Several deposits close together, later withdrawn together, can be matched by timing: "
                             "the fewer people use the vault, the easier")
            lines.append(f"Private limit left today: {wei_to_eth(remaining)} ETH")
            return self._register(
                "private", tx, ("depositToVault", built[0]), "policy_wallet_private_send", lines,
                {"function": "depositToVault", "vault": vault, "amountWei": str(total), "noteWei": str(amount),
                 "notes": notes, "recipientName": name, "commitment": str(built[0][0]),
                 **({"commitments": [str(c) for c, _ in built]} if notes > 1 else {})},
                now, total, more=more)

    # ---- tokens and swaps ----
    def _registry(self) -> "assets.Registry":
        reg = assets.for_chain(self.policy.chain_id)
        if reg is None or not reg.tokens:
            raise PolicyWalletRefused(f"Nothing was sent: tokens are not supported on chain {self.policy.chain_id}.")
        return reg

    @staticmethod
    def _chain_refusal(e: RpcError) -> PolicyWalletRefused:
        """A token view that reverts with no reason: a contract deployed before token support."""
        if e.revert is None and is_revert(e):
            return PolicyWalletRefused("Nothing was sent: this wallet's contract is too old to hold tokens. Deploy a "
                                       "new one in Admin and move the funds over.", detail="token view reverted")
        return _chain_error(e)

    def prepare_send_token(self, symbol: str, to: str, amount: int, name: str | None = None) -> PreparedAction:
        """Send `amount` (token units) of an allowlisted token to an allowlisted recipient. `name` is display only,
        as in prepare_send; the contract enforces the token allowlist, the recipient allowlist and the token limits."""
        reg = self._registry()
        try:
            t = reg.token(symbol)
        except ValueError as e:
            raise PolicyWalletRefused(f"Nothing was sent: {e}") from None
        if not is_address(to) or type(amount) is not int or amount <= 0 or amount >= 2 ** 128:
            raise PolicyWalletRefused("Nothing was sent: a token payment needs a recipient address and an amount "
                                      "above zero.")
        to = to_checksum_address(to)
        contracts = {a.lower() for a in (*(x.address for x in reg.tokens.values()), reg.router, self.wallet)
                     if isinstance(a, str)}
        if to.lower() in contracts:
            raise PolicyWalletRefused("Nothing was sent: tokens sent to a token, exchange or wallet contract are lost. "
                                      "Choose a person's address.")
        name = name if isinstance(name, str) and name.isprintable() and 0 < len(name) <= MAX_NAME_CHARS else None
        show = lambda units: f"{assets.show(units, t.decimals)} {t.symbol}"   # noqa: E731
        now = time.time()
        with self.lock:
            try:
                try:
                    _, (allowed,), (remaining,), (per_tx, _, _, _) = self._common_checks(
                        now, ("isAllowedRecipient", to), ("tokenRemainingToday", t.address), ("tokenLimits", t.address))
                    (balance,) = self.rpc.read(t.address, "balanceOf", self.wallet)
                except RpcError as e:
                    raise self._chain_refusal(e) from None
                if per_tx == 0:
                    raise PolicyWalletRefused(f"Nothing was sent: {t.symbol} has no limit set for this wallet, so it "
                                              "can't be sent. The owner sets token limits in Admin -> Tokens & swaps.")
                if not allowed:
                    raise PolicyWalletRefused(f"Nothing was sent: {to} is not on this wallet's allow-list. The owner "
                                              "can add it in Admin -> Recipients (signed in MetaMask).")
                if amount > per_tx:
                    raise PolicyWalletRefused(f"Nothing was sent: this is over the wallet's on-chain limit of "
                                              f"{show(per_tx)} per payment.")
                if amount > remaining:
                    raise PolicyWalletRefused(f"Nothing was sent: this is over the wallet's on-chain daily limit "
                                              f"({show(remaining)} left today).")
                if amount > balance:
                    raise PolicyWalletRefused(f"Nothing was sent: the wallet holds only {show(balance)}.")
                tx = self._build(abi.encode_call("transferToken", t.address, to, amount), MAX_GAS_TOKEN)
            except RpcError as e:
                raise _chain_error(e) from None
            except PolicyWalletRefused as e:
                self.audit("rejected", kind="token", to=to, asset=t.symbol, reason=str(e), detail=e.detail)
                raise
            return self._register(
                "token", tx, ("transferToken", (t.address, to, amount)), "policy_wallet_send_token",
                [f"Send {show(amount)} to {f'{name} ({to})' if name else to}",
                 f"From PolicyWallet {self.wallet}",
                 f"On-chain {t.symbol} limit left today: {show(remaining)}",
                 f"Token contract {t.address}"],
                {"function": "transferToken", "token": t.address, "symbol": t.symbol, "to": to,
                 "amount": str(amount), "decimals": t.decimals, "recipientName": name},
                now, 0, to, {"to": to, "asset": t.symbol, "amount": str(amount), "decimals": t.decimals})

    def quote(self, asset_in: str, asset_out: str, amount_in: int) -> int:
        """Expected output of a swap, from the Uniswap v3 QuoterV2 (one eth_call through the RPC; changes nothing)."""
        reg = self._registry()
        if reg.quoter is None:
            raise PolicyWalletRefused("I couldn't get a swap price: swaps are not supported on this network.")
        try:
            return self.rpc.read(reg.quoter, "quoteExactInputSingle",
                                 (reg.pool_side(asset_in), reg.pool_side(asset_out), amount_in, reg.fee, 0))[0]
        except RpcError as e:
            raise PolicyWalletRefused("I couldn't get a swap price for this amount. Try a different amount, or try "
                                      "again in a moment.", detail=f"quoter: {e.revert or e}") from None
        except ValueError as e:
            raise PolicyWalletRefused(f"I couldn't get a swap price: {e}") from None

    def prepare_swap(self, asset_in: str, asset_out: str, amount_in: int,
                     slippage_bps: int = assets.DEFAULT_SLIPPAGE_BPS) -> PreparedAction:
        """Swap `amount_in` (units of asset_in; "ETH" = wei) for asset_out through the owner's router and pinned pool.
        The minimum output is the quote now minus `slippage_bps`; the output always comes back to the wallet."""
        reg = self._registry()
        a, b = str(asset_in).strip().upper(), str(asset_out).strip().upper()
        try:
            dec_in = 18 if a == "ETH" else reg.token(a).decimals
            dec_out = 18 if b == "ETH" else reg.token(b).decimals
            pool_in, pool_out = reg.pool_side(a), reg.pool_side(b)
        except ValueError as e:
            raise PolicyWalletRefused(f"I didn't swap anything: {e}") from None
        if pool_in == pool_out:
            raise PolicyWalletRefused("I didn't swap anything: ETH and WETH are the same asset, so that would be "
                                      "wrapping, not a swap. Ask to wrap or unwrap instead."
                                      if {a, b} == {"ETH", "WETH"} else
                                      "I didn't swap anything: choose two different assets.")
        if type(amount_in) is not int or amount_in <= 0 or amount_in >= 2 ** 128:
            raise PolicyWalletRefused("I didn't swap anything: the amount must be more than zero.")
        if type(slippage_bps) is not int or not 0 <= slippage_bps <= assets.MAX_SLIPPAGE_BPS:
            raise PolicyWalletRefused(f"I didn't swap anything: the price tolerance must be 0 to "
                                      f"{assets.MAX_SLIPPAGE_BPS / 100:g}%.")
        if reg.router is None or not reg.fee:
            raise PolicyWalletRefused("I didn't swap anything: swaps are not supported on this network.")
        show_in = lambda u: f"{assets.show(u, dec_in)} {a}"     # noqa: E731
        show_out = lambda u: f"{assets.show(u, dec_out)} {b}"   # noqa: E731
        now = time.time()
        with self.lock:
            try:
                limit_reads = [("remainingToday",)] if a == "ETH" else [("tokenRemainingToday", pool_in),
                                                                          ("tokenLimits", pool_in)]
                try:
                    _, (router,), (fee,), (remaining,), *lim = self._common_checks(
                        now, ("swapRouter",), ("swapFee", pool_in, pool_out), *limit_reads)
                except RpcError as e:
                    raise self._chain_refusal(e) from None
                if router.lower() != reg.router.lower():
                    raise PolicyWalletRefused("I didn't swap anything: swaps are not turned on for this wallet. The "
                                              "owner enables them in Admin -> Tokens & swaps." if router == ZERO else
                                              "I didn't swap anything: this wallet uses a different exchange than "
                                              "this app expects.",
                                              detail=f"wallet router {router}, app router {reg.router}")
                if fee != reg.fee:
                    raise PolicyWalletRefused(f"I didn't swap anything: swapping {a} for {b} is not allowed on this "
                                              "wallet. The owner allows the pair in Admin -> Tokens & swaps.")
                if lim and lim[0][0] == 0:
                    raise PolicyWalletRefused(f"I didn't swap anything: {a} has no limit set for this wallet. The owner "
                                              "sets token limits in Admin -> Tokens & swaps.")
                if lim and amount_in > lim[0][0]:
                    raise PolicyWalletRefused(f"I didn't swap anything: this is over the wallet's on-chain limit of "
                                              f"{show_in(lim[0][0])} per swap.")
                if amount_in > remaining:
                    raise PolicyWalletRefused(f"I didn't swap anything: this is over the wallet's on-chain daily limit "
                                              f"({show_in(remaining)} left today).")
                if a == "ETH":
                    ok, why = self.policy.check_send(amount_in, self.policy.chain_id, self.spent_today())
                    if not ok:
                        raise PolicyWalletRefused(why)
                    balance = self.rpc.balance(self.wallet)
                else:
                    balance = self.rpc.read(pool_in, "balanceOf", self.wallet)[0]
                if amount_in > balance:
                    raise PolicyWalletRefused(f"I didn't swap anything: the wallet holds only {show_in(balance)}.")
                quoted = self.quote(a, b, amount_in)
                min_out = quoted * (10_000 - slippage_bps) // 10_000
                if quoted == 0 or min_out == 0:
                    raise PolicyWalletRefused("I didn't swap anything: this amount would get nothing back. Try a larger "
                                              "amount.")
                deadline = int(now) + PENDING_TTL_S + SWAP_DEADLINE_MARGIN_S
                args = (reg.onchain(a), reg.onchain(b), amount_in, min_out, deadline)
                tx = self._build(abi.encode_call("swap", *args), MAX_GAS_SWAP)
            except RpcError as e:
                raise _chain_error(e) from None
            except PolicyWalletRefused as e:
                self.audit("rejected", kind="swap", assetIn=a, assetOut=b, reason=str(e), detail=e.detail)
                raise
            until = datetime.fromtimestamp(deadline, timezone.utc).strftime("%H:%M UTC")
            args = tuple(to_checksum_address(x) if isinstance(x, str) else x for x in args)
            return self._register(
                "swap", tx, ("swap", args), "policy_wallet_swap",
                [f"Swap {show_in(amount_in)} for at least {show_out(min_out)}",
                 f"Quoted {show_out(quoted)} now · slippage limit {slippage_bps / 100:g}% · "
                 f"Uniswap v3 pool fee {reg.fee / 10_000:g}%",
                 f"The {b} comes back to this PolicyWallet: the contract sends swap output nowhere else",
                 f"From PolicyWallet {self.wallet}",
                 f"Counts against today's {a} limit: {show_in(remaining)} left before this swap",
                 f"Must be mined before {until}, otherwise it fails and nothing is swapped"],
                {"function": "swap", "assetIn": a, "assetOut": b, "amountIn": str(amount_in), "minOut": str(min_out),
                 "quoted": str(quoted), "decimalsIn": dec_in, "decimalsOut": dec_out, "deadline": deadline,
                 "slippageBps": slippage_bps, "router": reg.router},
                now, amount_in if a == "ETH" else 0, None,
                {"assetIn": a, "assetOut": b, "amountIn": str(amount_in), "minOut": str(min_out), "quoted": str(quoted),
                 "decimalsIn": dec_in, "decimalsOut": dec_out})

    # ---- ETH <-> WETH inside the wallet (PolicyWallet.wrap / unwrap) ----
    def prepare_wrap(self, amount_wei: int) -> PreparedAction:
        """Wrap `amount_wei` of the wallet's ETH into its WETH (the swap WETH, PolicyWallet.weth)."""
        return self._prepare_wrap("wrap", amount_wei)

    def prepare_unwrap(self, amount_wei: int) -> PreparedAction:
        """Unwrap `amount_wei` of the wallet's WETH back into ETH."""
        return self._prepare_wrap("unwrap", amount_wei)

    def _prepare_wrap(self, fn: str, amount: int) -> PreparedAction:
        """The value stays in the wallet, so no spending limit is used (the contract checks none either); spending
        the result later is held to that asset's limits (ETH limits, or WETH's token limits). Needs the swap WETH
        set on-chain and equal to this chain's registry WETH, so the card never names an unknown token "WETH"."""
        src, dst = ("ETH", "WETH") if fn == "wrap" else ("WETH", "ETH")
        if type(amount) is not int or amount <= 0 or amount >= 2 ** 128:
            raise PolicyWalletRefused(f"I didn't {fn} anything: the amount must be more than zero.")
        reg = assets.for_chain(self.policy.chain_id)
        expected = reg.weth.address if reg is not None and reg.weth is not None else None
        if expected is None:
            raise PolicyWalletRefused(f"I didn't {fn} anything: wrapping is not supported on this network.")
        now = time.time()
        with self.lock:
            try:
                try:
                    _, (weth,) = self._common_checks(now, ("weth",))
                except RpcError as e:
                    raise self._chain_refusal(e) from None
                if weth == ZERO:
                    raise PolicyWalletRefused(f"I didn't {fn} anything: wrapping is not turned on for this wallet. It "
                                              "uses the swap WETH, which the owner sets in Admin -> Tokens & swaps.")
                if weth.lower() != expected.lower():
                    raise PolicyWalletRefused(f"I didn't {fn} anything: this wallet's WETH is not the one this app "
                                              "expects.", detail=f"wallet weth {weth}, app weth {expected}")
                held = self.rpc.balance(self.wallet) if fn == "wrap" else self.rpc.read(weth, "balanceOf",
                                                                                         self.wallet)[0]
                if amount > held:
                    raise PolicyWalletRefused(f"I didn't {fn} anything: the wallet holds only "
                                              f"{assets.show(held, 18)} {src}.")
                tx = self._build(abi.encode_call(fn, amount), MAX_GAS_WRAP, explain=_wrap_explain)
            except RpcError as e:
                raise _chain_error(e) from None
            except PolicyWalletRefused as e:
                self.audit("rejected", kind="wrap", function=fn, reason=str(e), detail=e.detail)
                raise
            shown = assets.show(amount, 18)
            later = ("spending the WETH later counts against its token limit" if fn == "wrap" else
                     "spending the ETH later counts against the ETH limits")
            return self._register(
                "wrap", tx, (fn, (amount,)), f"policy_wallet_{fn}",
                [f"{fn.capitalize()} {shown} {src} into {dst}",
                 f"The {dst} stays in this PolicyWallet {self.wallet}: nothing leaves it",
                 f"Uses no spending limit; {later}"],
                {"function": fn, "amount": str(amount), "decimals": 18, "assetIn": src, "assetOut": dst,
                 "weth": weth},
                now, 0, None, {"function": fn, "amount": str(amount)})

    # ---- lending (Aave V3 through PolicyWallet.supply/withdraw/borrow/repay) ----
    def _lending_venue(self) -> "assets.Lending":
        reg = assets.for_chain(self.policy.chain_id)
        if reg is None or reg.lending is None:
            raise PolicyWalletRefused(f"Nothing was sent: lending is not supported on chain {self.policy.chain_id}.")
        return reg.lending

    @staticmethod
    def _lend_asset(lend: "assets.Lending", symbol: str) -> tuple[str, "assets.Token", str]:
        """(address PolicyWallet takes, the pool's token, display name). ETH is supplied as the pool's WETH."""
        s = str(symbol).strip().upper()
        if s == "ETH":
            return ZERO, lend.weth, "ETH"
        t = lend.token(s)
        return t.address, t, lend.label(s)

    def _reserves(self, lend: "assets.Lending", tokens: list) -> tuple[tuple, dict]:
        """(getUserAccountData, {token address: reserve facts}) in two RPC batches. Facts: config, rates (ray),
        price (USD 8 decimals), the wallet's supply and debt, the reserve's totals and liquidity."""
        first = [self.rpc.read_req(lend.pool, "getUserAccountData", self.wallet)]
        for t in tokens:
            first += [self.rpc.read_req(lend.pool, "getReserveData", t.address),
                      self.rpc.read_req(lend.oracle, "getAssetPrice", t.address)]
        res = self.rpc.batch(first)
        account = self.rpc.decode_read(lend.pool, "getUserAccountData", res[0])
        facts, second = {}, []
        for i, t in enumerate(tokens):
            r = self.rpc.decode_read(lend.pool, "getReserveData", res[1 + 2 * i])
            price = self.rpc.decode_read(lend.oracle, "getAssetPrice", res[2 + 2 * i])[0]
            a_tok, v_tok = r[8], r[10]
            facts[t.address] = {"config": r[0], "supply_rate": r[2], "borrow_rate": r[4], "price": price,
                                "aToken": a_tok, "debtToken": v_tok}
            second += [self.rpc.read_req(a_tok, "balanceOf", self.wallet), self.rpc.read_req(v_tok, "balanceOf", self.wallet),
                       self.rpc.read_req(a_tok, "totalSupply"), self.rpc.read_req(v_tok, "totalSupply"),
                       self.rpc.read_req(t.address, "balanceOf", a_tok)]
        res = self.rpc.batch(second)
        for i, t in enumerate(tokens):
            f = facts[t.address]
            sup, debt, tot_s, tot_d, liq = res[5 * i: 5 * i + 5]
            f.update(supplied=self.rpc.decode_read(f["aToken"], "balanceOf", sup)[0],
                     debt=self.rpc.decode_read(f["debtToken"], "balanceOf", debt)[0],
                     total_supplied=self.rpc.decode_read(f["aToken"], "totalSupply", tot_s)[0],
                     total_debt=self.rpc.decode_read(f["debtToken"], "totalSupply", tot_d)[0],
                     liquidity=self.rpc.decode_read(t.address, "balanceOf", liq)[0])
        return account, facts

    def lending_position(self) -> dict:
        """The wallet's Aave position, per asset, with the floor and what can still be borrowed safely. Read only."""
        lend = self._lending_venue()
        try:
            try:
                (pool,), (floor,) = self.rpc.read_many(self.wallet, ("lendingPool",), ("minHealthFactor",))
            except RpcError as e:
                if e.revert is None and is_revert(e):
                    return {"lending_support": False, "enabled": False}
                raise
            tokens = [lend.weth, *lend.borrow.values()]
            account, facts = self._reserves(lend, tokens)
            toks = list(lend.borrow.values())
            eth, *outs = self.rpc.batch([("eth_getBalance", [self.wallet, "latest"]),
                                         *(self.rpc.read_req(x.address, "balanceOf", self.wallet) for x in toks)])
            if isinstance(eth, RpcError):
                raise eth
            eth = int(eth, 16)
            held = {x.address: self.rpc.decode_read(x.address, "balanceOf", o)[0] for x, o in zip(toks, outs)}
        except RpcError as e:
            raise _chain_error(e) from None
        rows = []
        for sym, t in [("ETH", lend.weth), *lend.borrow.items()]:
            f = facts[t.address]
            row = {"symbol": sym, "label": "ETH" if sym == "ETH" else lend.label(sym), "decimals": t.decimals,
                   "supplied": assets.show(f["supplied"], t.decimals), "debt": assets.show(f["debt"], t.decimals),
                   "wallet_balance": assets.show(eth if sym == "ETH" else held[t.address], t.decimals),
                   "supply_apr_pct": _apr(f["supply_rate"]), "borrow_apr_pct": _apr(f["borrow_rate"])}
            if sym != "ETH":
                row["max_borrow_now"] = assets.show(
                    lending.max_borrow_at(account, floor, t.decimals, f["price"]) if floor else 0, t.decimals)
                row["borrow_problem"] = lending.reserve_problem("borrow", f["config"], t.decimals, 1,
                                                                f["total_supplied"], f["total_debt"])
            rows.append(row)
        return {"lending_support": True, "enabled": pool.lower() == lend.pool.lower(),
                "min_health_factor": lending.show_hf(floor) if floor else None,
                "position": lending.position(account), "assets": rows}

    def prepare_lend(self, action: str, symbol: str, amount: int | str) -> PreparedAction:
        """Supply, withdraw, borrow or repay `amount` (units of the asset; "ETH" = wei) through the owner's Aave pool.
        `amount` "max" withdraws everything supplied or repays all debt. Everything stays this wallet's: the
        contract builds the pool call with the wallet as the owner of the position and the receiver."""
        lend = self._lending_venue()
        if action not in lending.ACTIONS:
            raise PolicyWalletRefused(f"Nothing was sent: unknown lending action {action!r}.")
        try:
            onchain, t, name = self._lend_asset(lend, symbol)
        except ValueError as e:
            raise PolicyWalletRefused(f"Nothing was sent: {e}") from None
        if onchain == ZERO and action in ("borrow", "repay"):
            raise PolicyWalletRefused("Nothing was sent: ETH is collateral here; it can be supplied and withdrawn, not "
                                      f"borrowed. Borrowable: {', '.join(lend.label(s) for s in lend.borrow) or 'nothing'}.")
        everything = amount == "max"
        if everything and action not in ("withdraw", "repay"):
            raise PolicyWalletRefused(f"Nothing was sent: \"all\" works for withdraw and repay only; {action} needs "
                                      "an amount.")
        if not everything and (type(amount) is not int or not 0 < amount < 2 ** 128):
            raise PolicyWalletRefused("Nothing was sent: the amount must be more than zero.")
        units = lending.MAX_UINT if everything else amount
        show = lambda u: f"{assets.show(u, t.decimals)} {name}"   # noqa: E731
        spends = action in ("supply", "borrow")
        now = time.time()
        with self.lock:
            try:
                limit_reads = [] if not spends else ([("remainingToday",)] if onchain == ZERO else
                                                     [("tokenRemainingToday", onchain), ("tokenLimits", onchain)])
                try:
                    _, (pool,), (floor,), *lim = self._common_checks(now, ("lendingPool",), ("minHealthFactor",),
                                                                     *limit_reads)
                except RpcError as e:
                    if e.revert is None and is_revert(e):
                        raise PolicyWalletRefused("Nothing was sent: this wallet's contract was deployed before "
                                                  "lending. Deploy a new one in Admin and move the funds over.",
                                                  detail="lending view reverted") from None
                    raise
                if pool == ZERO:
                    raise PolicyWalletRefused("Nothing was sent: lending is not turned on for this wallet. The owner "
                                              "turns it on in Admin -> Lending.")
                if pool.lower() != lend.pool.lower():
                    raise PolicyWalletRefused("Nothing was sent: this wallet uses a different lending pool than this "
                                              "app expects.", detail=f"wallet pool {pool}, app pool {lend.pool}")
                remaining = None
                if spends:
                    remaining = lim[0][0]
                    if onchain != ZERO:
                        per_tx = lim[1][0]
                        if per_tx == 0:
                            raise PolicyWalletRefused(f"Nothing was sent: {name} has no limit set for this wallet. "
                                                      "The owner sets it in Admin -> Lending.")
                        if units > per_tx:
                            raise PolicyWalletRefused(f"Nothing was sent: this is over the wallet's on-chain limit of "
                                                      f"{show(per_tx)} per transaction.")
                    if units > remaining:
                        raise PolicyWalletRefused(f"Nothing was sent: this is over the wallet's on-chain daily limit "
                                                  f"({show(remaining)} left today).")
                    if onchain == ZERO:
                        ok, why = self.policy.check_send(units, self.policy.chain_id, self.spent_today())
                        if not ok:
                            raise PolicyWalletRefused(why)
                account, facts = self._reserves(lend, [t])
                f = facts[t.address]
                held = self.rpc.balance(self.wallet) if onchain == ZERO else self.rpc.read(t.address, "balanceOf",
                                                                                          self.wallet)[0]
                hf_now = account[5] if account[1] else None
                problem = lending.reserve_problem(action, f["config"], t.decimals, 0 if everything else units,
                                                  f["total_supplied"], f["total_debt"])
                if problem:
                    raise PolicyWalletRefused(f"Nothing was sent: {problem}.")
                expected = units     # what moves, for the card and the health-factor estimate
                if action == "supply" and units > held:
                    raise PolicyWalletRefused(f"Nothing was sent: the wallet holds only {show(held)}.")
                if action == "withdraw":
                    if f["supplied"] == 0:
                        raise PolicyWalletRefused(f"Nothing was sent: this wallet has no {name} supplied to Aave.")
                    expected = f["supplied"] if everything else units
                    if expected > f["supplied"]:
                        raise PolicyWalletRefused(f"Nothing was sent: this wallet has only {show(f['supplied'])} "
                                                  "supplied.")
                    if expected > f["liquidity"]:
                        raise PolicyWalletRefused(f"Nothing was sent: Aave holds only {show(f['liquidity'])} of this "
                                                  "asset right now (the rest is lent out).")
                    if everything and account[1]:
                        raise PolicyWalletRefused(f"Nothing was sent: the wallet still owes {lending.show_usd(account[1])} "
                                                  "USD on Aave, so all the collateral can't be withdrawn. Repay "
                                                  "first, or withdraw a smaller amount.")
                if action == "borrow":
                    if account[0] == 0:
                        raise PolicyWalletRefused("Nothing was sent: this wallet has no collateral on Aave. Supply "
                                                  "ETH first.")
                    if units > f["liquidity"]:
                        raise PolicyWalletRefused(f"Nothing was sent: Aave holds only {show(f['liquidity'])} to lend "
                                                  "right now.")
                if action == "repay":
                    if f["debt"] == 0:
                        raise PolicyWalletRefused(f"Nothing was sent: this wallet owes no {name}.")
                    expected = f["debt"] if everything else min(units, f["debt"])
                    if not everything and units > f["debt"]:
                        raise PolicyWalletRefused(f"Nothing was sent: the wallet owes only {show(f['debt'])}. Say "
                                                  "\"repay all\" to clear the debt.")
                    if expected > held:
                        raise PolicyWalletRefused(f"Nothing was sent: the wallet holds {show(held)} but this needs "
                                                  f"{show(expected)}." + (" Test tokens are in Admin -> Lending "
                                                                          "(faucet)." if lend.faucet else ""))
                hf_after = lending.health_after(account, action, expected, t.decimals, f["price"])
                if action in ("borrow", "withdraw") and hf_after is not None and hf_after < floor:
                    most = (lending.max_borrow_at(account, floor, t.decimals, f["price"]) if action == "borrow" else
                            lending.max_withdraw_at(account, floor, t.decimals, f["price"]) or 0)
                    raise PolicyWalletRefused(
                        f"Nothing was sent: this would leave a health factor of about {lending.show_hf(hf_after)}, "
                        f"below this wallet's floor of {lending.show_hf(floor)}. The most that keeps it above the "
                        f"floor right now is about {show(most)}.")
                fn = {"supply": "supply", "withdraw": "lendWithdraw", "borrow": "borrow", "repay": "repay"}[action]
                tx = self._build(abi.encode_call(fn, onchain, units), MAX_GAS_LEND, explain=_lend_explain)
                tx["gas"] = min(MAX_GAS_LEND, tx["gas"] * LEND_GAS_PCT // 100)
            except RpcError as e:
                raise _chain_error(e) from None
            except PolicyWalletRefused as e:
                self.audit("rejected", kind="lend", action=action, asset=t.symbol, reason=str(e), detail=e.detail)
                raise
            amount_s = ("everything supplied (about " + show(expected) + " now)" if action == "withdraw" else
                        "all debt (about " + show(expected) + " now, plus interest until mined)") if everything \
                else show(units)
            hf_line = (f"Health factor {lending.show_hf(hf_now) or 'none (no debt)'} -> about "
                       f"{lending.show_hf(hf_after) or 'none (no debt)'} · wallet floor {lending.show_hf(floor)}, "
                       "Aave liquidates below 1.0")
            lines = {
                "supply": [f"Supply {amount_s} to Aave" + (" as collateral (wrapped into Aave's WETH)" if onchain == ZERO
                                                           else ""),
                           f"Earns about {_apr(f['supply_rate'])}% a year now (variable)",
                           f"Withdrawable back to this PolicyWallet{' as ETH' if onchain == ZERO else ''}; the "
                           "supply always belongs to this wallet"],
                "withdraw": [f"Withdraw {amount_s} from Aave back to this PolicyWallet"
                             + (" as ETH" if onchain == ZERO else "")],
                "borrow": [f"Borrow {amount_s} from Aave at a variable rate (about {_apr(f['borrow_rate'])}% a year now)",
                           f"The {name} comes to this PolicyWallet; the debt is this wallet's and grows with interest"],
                "repay": [f"Repay {amount_s} of this wallet's {name} debt on Aave"],
            }[action]
            lines.append(hf_line)
            if spends:
                lines.append(f"On-chain {name} limit left today: {show(remaining)}")
            lines.append(f"Aave V3 pool {lend.pool} · from PolicyWallet {self.wallet}")
            call = {"function": fn, "action": action, "asset": t.symbol if onchain != ZERO else "ETH",
                    "assetAddress": onchain, "amount": "max" if everything else str(units),
                    "expectedAmount": str(expected), "decimals": t.decimals, "label": name, "pool": lend.pool,
                    "healthFactorBefore": lending.show_hf(hf_now), "healthFactorAfter": lending.show_hf(hf_after),
                    "minHealthFactor": lending.show_hf(floor)}
            return self._register(
                "lend", tx, (fn, (to_checksum_address(onchain), units)), f"policy_wallet_{action}", lines, call, now,
                units if action == "supply" and onchain == ZERO else 0, None,
                {"action": action, "asset": call["asset"], "amount": call["amount"], "decimals": t.decimals})

    # ---- NFT mint (IcebergNFT, contracts/src/IcebergNFT.sol) ----
    def nft_collection(self) -> str:
        """The collection recorded for this wallet by the admin panel (after it read owner() and minter() on-chain)."""
        try:
            raw = json.loads(at_rest.read_text(Paths.nft))
        except FileNotFoundError:
            raise PolicyWalletRefused("Nothing was minted: this wallet has no NFT collection yet. The owner deploys "
                                      "one in Admin -> NFT collection.") from None
        except (OSError, ValueError):
            raise PolicyWalletRefused("Nothing was minted: this wallet's NFT collection record is damaged. Deploy the "
                                      "collection again in Admin.", detail=str(Paths.nft)) from None
        address = raw.get("address") if isinstance(raw, dict) else None
        if not (isinstance(address, str) and is_address(address)) or raw.get("chainId") != self.policy.chain_id:
            raise PolicyWalletRefused("Nothing was minted: this wallet's NFT collection is for another network or "
                                      "its record is damaged. Deploy the collection again in Admin.")
        address = to_checksum_address(address)
        if address in (self.wallet, self.address):
            raise PolicyWalletRefused("Nothing was minted: this wallet's NFT collection record is wrong. Deploy the "
                                      "collection again in Admin.", detail="collection record names the wallet itself")
        return address

    def prepare_mint_nft(self, uri: bytes) -> PreparedAction:
        """Mint one token with `uri` (policy_wallet.nft.token_uri) into this wallet's IcebergNFT collection. The
        collection mints only to its owner, fixed when it was deployed; the session key just pays the gas. What the
        approval card shows is read back from `uri` itself and from the chain, not taken from the caller."""
        try:
            info = nft.describe_uri(uri)
        except nft.NftContentError as e:
            raise PolicyWalletRefused(f"Nothing was minted: {e}.") from None
        collection = self.nft_collection()
        now = time.time()
        with self.lock:
            try:
                _, (wallet_owner,) = self._common_checks(now, ("owner",))
                try:
                    (minter,), (owner,), (supply,), (cap,), (left,) = self.rpc.read_many(
                        collection, ("minter",), ("owner",), ("totalSupply",), ("MAX_URI_BYTES",), ("mintsLeftToday",))
                except RpcError as e:
                    raise PolicyWalletRefused(f"Nothing was minted: I couldn't read this wallet's NFT collection "
                                              f"{collection}. Check that it is deployed on this network.",
                                              detail=str(e.revert or e)) from None
                if minter != self.address:
                    raise PolicyWalletRefused("Nothing was minted: this app is not allowed to mint in the collection. "
                                              "The owner sets it again in Admin -> NFT collection.",
                                              detail=f"collection minter {minter}, session key {self.address}")
                if owner != wallet_owner:
                    raise PolicyWalletRefused(f"Nothing was minted: the collection mints to {owner}, not to this "
                                              f"wallet's owner {wallet_owner}. Deploy a collection from the owner's "
                                              "account.")
                if len(uri) > cap:
                    raise PolicyWalletRefused(f"Nothing was minted: the image and text are too large for the collection "
                                              f"({len(uri):,} bytes, at most {cap:,}).")
                if left <= self._mints_waiting(now):     # the collection's daily cap (UTC day), set by the owner
                    raise PolicyWalletRefused(f"Nothing was minted: the collection allows no more mints today ({left} "
                                              f"left, {self._mints_waiting(now)} waiting for approval). The owner can "
                                              "raise the limit in Admin -> NFT collection.")
                tx = self._build(abi.encode_call("mint", uri), MAX_GAS_MINT, to=collection)
            except RpcError as e:
                raise _chain_error(e) from None
            except PolicyWalletRefused as e:
                self.audit("rejected", kind="nft", collection=collection, reason=str(e), detail=e.detail)
                raise
            fmt = info["mime"].split("/")[1].upper()
            return self._register(
                "nft", tx, ("mint", (uri,)), "policy_wallet_mint_nft",
                [f"Mint NFT \u201c{info['name']}\u201d as token #{supply + 1} of collection {collection}",
                 f"It goes to {owner}, the wallet owner's account: the collection cannot mint to anyone else",
                 f"Image {info['width']}x{info['height']} {fmt}, {info['image_bytes']:,} bytes, "
                 f"SHA-256 {info['image_sha256']}",
                 f"Description: {info['description'] or '(none)'}",
                 "PUBLIC AND PERMANENT: the image, name and description are stored on-chain. Anyone can read them "
                 "and they cannot be deleted",
                 "No ETH or token leaves the PolicyWallet; only the gas below is spent"],
                {"function": "mint", "collection": collection, "owner": owner, "tokenId": supply + 1,
                 "name": info["name"], "description": info["description"], "imageMime": info["mime"],
                 "width": info["width"], "height": info["height"], "imageBytes": info["image_bytes"],
                 "imageSha256": info["image_sha256"], "uriBytes": len(uri)},
                now, 0, None, {"collection": collection, "imageSha256": info["image_sha256"], "uriBytes": len(uri)},
                target=collection)

    def freeze_offchain(self, source: str) -> None:
        """Instant, no password: from now on nothing is signed except the on-chain pause()."""
        if not Paths.paused.exists():
            Paths.paused.write_text(json.dumps({"ts": datetime.now(timezone.utc).isoformat(), "by": source}) + "\n",
                                    encoding="utf-8")
        with self.lock:
            for pid, e in self._pending.items():
                if e.result is None and e.kind != "pause":
                    self._finish(pid, Result("rejected", "Nothing was sent: the wallet was frozen."))
        self.audit("freeze_offchain", by=source)

    def prepare_pause(self) -> PreparedAction | None:
        """The on-chain pause(), for approval. None if it is already paused on-chain."""
        now = time.time()
        with self.lock:
            try:
                (paused,), = self._common_checks(now, allow_frozen=True)
                if paused:
                    return None
                tx = self._build(abi.encode_call("pause"), MAX_GAS_PAUSE)
            except RpcError as e:
                raise _chain_error(e) from None
            return self._register(
                "pause", tx, ("pause", ()), "policy_wallet_pause",
                ["Freeze the PolicyWallet ON-CHAIN (pause): stops even a stolen session key",
                 "Already frozen in this app (PAUSED switch). Only the OWNER can unfreeze.",
                 f"Wallet {self.wallet}"],
                {"function": "pause"}, now)

    # ---- phase 2: approve ----
    def _finish(self, pid: str, result: Result) -> Result:
        entry = self._pending[pid]
        entry.result = result        # first: a failed audit write must not leave the payment open (re-signable)
        try:
            self.audit(result.status, pendingId=pid, kind=entry.kind, txHash=entry.tx_hash,
                       **({"sentTx": result.tx_hash} if result.tx_hash else {}),
                       **({"reason": result.reason} if result.reason else {}))
        except OSError as e:
            result.extra["bookkeeping_error"] = f"audit log not written ({type(e).__name__})"
            print(f"[policy_wallet] audit write failed for {pid}: {type(e).__name__}", file=sys.stderr)
        return result

    def cancel(self, pending_id: str, reason: str = "declined by the user") -> None:
        with self.lock:
            entry = self._pending.get(pending_id)
            if entry is not None and entry.result is None:
                self._finish(pending_id, Result("declined", reason))

    def outcome(self, pending_id: str) -> dict | None:
        """The final result of a pending payment (public data only), or None while it is still waiting."""
        with self.lock:
            entry = self._pending.get(pending_id)
            if entry is None or entry.result is None:
                return None
            value = entry.value_wei
            if entry.result.status == "partial":   # only the notes that went out
                value = int(entry.prepared.payload["call"]["noteWei"]) * int(entry.result.extra.get("notes_sent", 0))
            out = {**entry.result.to_json(), "kind": entry.kind, "valueWei": str(value),
                   "usdcUnits": str(_usdc_spent(entry)), "approvedTxHash": entry.tx_hash}
            if entry.kind == "nft":     # where the minted token will be: the UI shows it so the owner can find it
                call = entry.prepared.payload.get("call", {})
                out["nft"] = {"collection": call.get("collection"), "tokenId": call.get("tokenId")}
            return out

    def approve_and_send(self, pending_id: str, approved_digest: str, password: str) -> Result:
        """The only place the key is decrypted. `password` is used once and not kept."""
        with self.lock:
            entry = self._pending.get(pending_id)
            if entry is None:
                return Result("rejected", "Nothing was sent: this payment is no longer waiting for approval.")
            if entry.result is not None:
                return entry.result
            now = time.time()
            if now >= entry.expires_at:
                return self._finish(pending_id, Result("rejected", "Nothing was sent: the approval window closed. Send the request again."))
            if entry.kind != "pause":
                ok, why = self.policy.check_expiry(int(now))
                if not ok:
                    return self._finish(pending_id, Result("rejected", why))
            if approved_digest != entry.digest or digest(entry.prepared) != entry.digest:
                return self._finish(pending_id, Result("rejected", "Nothing was sent: this is not the payment you were "
                                                                   "shown. Send the request again."))
            if self._locked_until > now:
                return Result("locked", f"too many wrong passwords: approvals are locked for "
                                        f"{int(self._locked_until - now) // 60 + 1} min")
            if not password:
                return self._finish(pending_id, Result("declined", "declined by the user"))
            if (why := self._reload_config(entry)):
                return self._finish(pending_id, Result("rejected", f"{why}; nothing was signed"))
            phone_secret = phone_unlock.secret_for(self.address) if self.keystore.needs_phone else None
            if self.keystore.needs_phone and phone_secret is None:
                # Not a wrong password: no attempt is counted and the payment stays open until it expires.
                password = None
                return Result("locked", "the phone unlock has ended: unlock this wallet from your phone again")
            try:
                key = decrypt_key(self.keystore, password, phone_secret)
            except KeystoreError:
                entry.attempts += 1
                self._fails += 1
                self.audit("password_failed", pendingId=pending_id, attempt=entry.attempts)
                if self._fails >= LOCKOUT_AFTER_FAILS:
                    self._locked_until = now + LOCKOUT_S
                    self.audit("locked", seconds=LOCKOUT_S)
                if entry.attempts >= PASSWORD_ATTEMPTS:
                    return self._finish(pending_id, Result("declined", "too many wrong passwords; nothing was signed"))
                return Result("bad_password", f"wrong password ({PASSWORD_ATTEMPTS - entry.attempts} attempt(s) left)")
            finally:
                password = phone_secret = None
            self._fails = 0
            try:
                problem = None
                now = time.time()    # unlocking can take seconds (KDF, phone): check the deadlines again
                if now >= entry.expires_at:
                    problem = "Nothing was sent: the approval window closed while the wallet was unlocking. Send the request again."
                elif entry.kind != "pause" and not (exp := self.policy.check_expiry(int(now)))[0]:
                    problem = exp[1]
                elif entry.kind != "pause" and (why := self.frozen()):
                    problem = f"{why} It was frozen while waiting for your approval."
                elif entry.kind in SPENDS and entry.value_wei > 0:
                    ok, why = self.policy.check_send(entry.value_wei, self.policy.chain_id, self.spent_today())
                    problem = None if ok else why
                if not problem:
                    self.reconcile()     # an earlier broadcast may have landed, failed or been released since
                    problem = self._nonce_taken(pending_id, entry)
                if problem:
                    return self._finish(pending_id, Result("rejected", problem))
                if (condition := entry.fee_condition) is not None:
                    fresh_fee = self.estimate_transfer_fee(condition.to, condition.value_wei)
                    if condition.changed(fresh_fee):
                        return self._finish(pending_id, Result(
                            "rejected", f"{condition.readback(fresh_fee)} The selected branch changed. "
                            "Run the request again to review the new payment."))
                    now = time.time()
                    if now >= entry.expires_at or not self.policy.check_expiry(int(now))[0] or self.frozen():
                        return self._finish(pending_id, Result(
                            "rejected", "approval expired or wallet froze during the fee check"))
                if entry.kind != "pause" and (problem := self._final_authorization(entry)):
                    return self._finish(pending_id, Result("rejected", problem))
                raw = self._sign_and_check(key, entry)
                # A private batch: every note signed and checked now, while the key is unlocked, sent after the first.
                rest = [self._sign_and_check(key, entry, t, th, ex) for t, th, ex in entry.more]
            except RpcError as e:
                if e.transport or e.unreached:   # a network problem before signing, not a refusal: keep it open
                    self.audit("rpc_unavailable", pendingId=pending_id, stage="checks")
                    return Result("retry", f"{e}; nothing was signed. Approve again to retry")
                return self._finish(pending_id, Result("rejected", f"{e}; nothing was sent"))
            except PolicyWalletRefused as e:
                return self._finish(pending_id, Result("rejected", str(e)))
            finally:
                key = None
            signed_hash = "0x" + keccak(HexBytes(raw)).hex().removeprefix("0x")
            rest_hashes = ["0x" + keccak(HexBytes(r)).hex().removeprefix("0x") for r in rest]
            try:   # durable intent BEFORE the irreversible step: the local hash identifies it if the reply is lost
                self.audit("submitting", pendingId=pending_id, kind=entry.kind, txHash=entry.tx_hash,
                           signedTx=signed_hash, nonce=entry.tx["nonce"],
                           **({"batchSignedTx": rest_hashes} if rest else {}))
            except OSError as e:
                return self._finish(pending_id, Result("rejected", f"the audit log cannot be written "
                                                                   f"({type(e).__name__}); nothing was sent"))
            try:
                reply = self.rpc.send_raw(raw)
            except RpcError as e:
                if e.unreached:   # the connection never opened: certainly not broadcast; re-signing gives the same bytes
                    self.audit("rpc_unavailable", pendingId=pending_id, stage="send", signedTx=signed_hash)
                    return Result("retry", f"{e}; nothing was sent. Approve again to retry")
                if getattr(e, "transport", False) or "already known" in str(e).lower():
                    result = Result("unknown", "the transaction was signed and may have been broadcast, but the "
                                               f"RPC reply was lost ({e}). Check this hash before paying again",
                                    tx_hash=signed_hash)
                else:
                    return self._finish(pending_id, Result("rejected", "chain refused the transaction: "
                                                                       f"{e.revert or e}"))
            else:
                if isinstance(reply, str) and _TX_HASH.fullmatch(reply) and reply.lower() == signed_hash.lower():
                    result = Result("sent", tx_hash=signed_hash)
                else:
                    result = Result("unknown", "the RPC did not return this transaction's hash. Check this hash "
                                               "before paying again", tx_hash=signed_hash)
            if rest:
                result = self._send_rest(pending_id, result, rest, rest_hashes)
            entry.sent_at = time.time()
            self._finish(pending_id, result)    # the outcome is kept before any further bookkeeping
            self._sync_spend(pending_id, entry)  # broadcast or maybe broadcast: counted, so the daily limit errs on
            if result.status in ("sent", "partial"):   # the safe side; taken back if the chain shows it failed
                self._await_receipts(pending_id, entry)
            return entry.result

    # ---- after the broadcast: what the chain did with it ----
    def on_settle(self, pending_id: str, fn) -> None:
        """`fn(outcome dict)` is called each time the chain changes this payment's outcome after it was first
        reported (pending -> sent / failed, unknown -> sent / failed / dropped ...). policy_wallet.flow uses it to
        keep the Cedar ledgers in line."""
        with self.lock:
            entry = self._pending.get(pending_id)
            if entry is not None:
                entry.watchers.append(fn)

    def unsettled(self) -> bool:
        """True while reconcile() has something to ask the chain about (so callers can skip the RPC request)."""
        with self.lock:
            return bool(self._to_ask(time.time()))

    def _to_ask(self, now: float) -> list[tuple]:
        """(pendingId, entry) of every open broadcast. A "dropped" one is left alone once a later payment was
        accepted with its nonce: the two can never both be mined, and when the later one is byte-identical (same
        nonce, call and fees give the same hash) its receipt belongs to that later payment, not to this one."""
        reused = {n for e in self._pending.values() for n in _sent_nonces(e)}
        return [(pid, e) for pid, e in self._pending.items()
                if _open(e, now) and not (e.result.status == "dropped" and e.tx["nonce"] in reused)]

    def reconcile(self) -> list[str]:
        """Ask the chain (ONE HTTP request) about every broadcast whose outcome is still open and settle what it
        shows. Returns the pendingIds whose outcome changed. Never raises for an RPC problem: nothing changes then.

        mined, status 1          -> "sent"
        mined, status 0          -> "failed": nothing was paid, the daily spend is taken back
        the node knows the tx    -> "pending" (an "unknown" one was broadcast after all); its nonce stays reserved
        the node does not know it, the account's latest and pending nonce are both still at or below its nonce,
        and UNKNOWN_RELEASE_S ("unknown") or NONCE_MEMORY_S ("pending") passed since the broadcast
                                 -> "dropped": never sent. Its nonce is free for the next payment (which therefore
                                    can never land together with it) and the daily spend is taken back.
        anything else (nonce consumed but no receipt, RPC error, too early) -> unchanged, still counted."""
        with self.lock:
            now = time.time()
            todo = self._to_ask(now)
            if not todo:
                return []
            hashes = [_hashes(e) for _, e in todo]
            try:
                latest, queued, receipts, known = self.rpc.tx_states(self.address, [h for hs in hashes for h in hs])
            except RpcError:
                return []
            changed, at = [], 0
            for (pid, entry), hs in zip(todo, hashes):
                part = slice(at, at + len(hs))
                at += len(hs)
                if self._judge(pid, entry, latest, queued, receipts[part], known[part], now):
                    changed.append(pid)
            return changed

    def _await_receipts(self, pid: str, entry: "_Pending") -> None:
        """Right after a broadcast the RPC accepted: wait up to RECEIPT_WAIT_S for the receipt(s), so the answer
        to the approval is the real outcome. No receipt by then: "pending", settled later by reconcile()."""
        deadline = time.monotonic() + RECEIPT_WAIT_S
        while True:
            try:        # receipts only: whether the node still knows the transaction matters later, in reconcile()
                receipts = self.rpc.receipts(_hashes(entry))
                self._judge(pid, entry, 0, 0, receipts, [None] * len(receipts), time.time())
            except RpcError:
                pass                    # the node cannot be asked right now: the same as no receipt yet
            if entry.result.extra.get("mined") or time.monotonic() + RECEIPT_WAIT_POLL_S > deadline:
                break
            time.sleep(RECEIPT_WAIT_POLL_S)
        if entry.result.status == "sent" and not entry.result.extra.get("mined"):
            self._set(pid, entry, Result("pending", _NOT_MINED_YET, entry.result.tx_hash, dict(entry.result.extra)))

    def _judge(self, pid: str, entry: "_Pending", latest, queued, receipts: list, known: list, now: float) -> bool:
        """Apply what the node said about one open entry (see reconcile). True when its outcome changed."""
        old = entry.result
        nonce = entry.tx["nonce"]
        if receipts and all(isinstance(r, dict) for r in receipts):
            new = self._mined(entry, receipts)
        elif old.status == "dropped" or any(isinstance(x, RpcError) for x in (latest, queued, *receipts, *known)):
            return False        # a released one only comes back with a receipt; an RPC error decides nothing
        elif any(isinstance(x, dict) for x in (*receipts, *known)):
            if old.status != "unknown":
                return False
            new = Result("pending", _NOT_MINED_YET, old.tx_hash, dict(old.extra))    # the node has it after all
        elif (old.status in ("pending", "unknown") and latest <= nonce and queued <= nonce
              and now - entry.sent_at >= (UNKNOWN_RELEASE_S if old.status == "unknown" else NONCE_MEMORY_S)):
            new = Result("dropped", "Not sent: this transaction never reached the network (the node does not know "
                                    "it and its transaction number is unused), so nothing was paid. Run the "
                                    "request again if you still want to pay.", old.tx_hash, dict(old.extra))
        else:
            return False
        self._set(pid, entry, new)
        return True

    def _mined(self, entry: "_Pending", receipts: list[dict]) -> Result:
        """The outcome once every broadcast transaction of the entry has a receipt."""
        old, hashes, total = entry.result, _hashes(entry), 1 + len(entry.more)
        good = [h for h, r in zip(hashes, receipts) if r.get("status") == "0x1"]
        failed = len(hashes) - len(good)
        extra = {**old.extra, "mined": True}
        try:
            extra["block"] = max(int(r["blockNumber"], 16) for r in receipts)
        except (KeyError, TypeError, ValueError):
            pass
        if entry.more:
            extra.setdefault("broadcast", len(hashes))     # nonces used, also by notes that failed
        why = ""
        if failed:
            bad = next(i for i, r in enumerate(receipts) if r.get("status") != "0x1")
            why = self._why_reverted(entry, bad, receipts[bad])
        if not good:
            return Result("failed", f"Not paid: the transaction was mined but failed on-chain{why}. Nothing left "
                                    "the wallet; only the network fee was spent.", old.tx_hash, extra)
        if len(good) == total:
            return Result("sent", None, old.tx_hash, extra)
        # a private batch of which only some notes were paid (the rest failed on-chain or were never sent)
        extra.update(tx_hashes=good, notes_sent=len(good), notes=total)
        if failed:
            reason = (f"{len(good)} of {total} notes were paid; {failed} failed on-chain{why}. Ask again for the "
                      "remaining amount.")
        elif old.status == "partial":
            reason = old.reason
        else:
            reason = f"{len(good)} of {total} notes were paid; the others were not sent. Ask again for the remaining amount."
        return Result("partial", reason, good[0], extra)

    def _why_reverted(self, entry: "_Pending", index: int, receipt: dict) -> str:
        """' (reverted: Name, what it means)' when the node gives the reason on a replay of the call, else ''."""
        txs = [entry.tx, *(t for t, _, _ in entry.more)]
        try:
            tx = txs[index]
            name = self.rpc.revert_reason(self.address, tx["to"], tx["data"], receipt.get("blockNumber") or "latest")
        except Exception:  # noqa: BLE001 - the reason is a courtesy; the outcome does not depend on it
            name = None
        if not name:
            return ""
        meaning = _FEE_REFUSALS.get(name)
        return f" (reverted: {name}, {meaning.rstrip('.')})" if meaning else f" (reverted: {name})"

    def _set(self, pid: str, entry: "_Pending", new: Result) -> None:
        """The chain changed a broadcast payment's outcome: keep it, log it (history.py lists a payment by its
        "sent" line), bring the daily spend in line and tell the watchers (the Cedar ledgers)."""
        old, entry.result = entry.result, new
        all_paid = (new.status in ("sent", "partial") and new.extra.get("mined")
                    and len(_hashes(entry)) == new.extra.get("broadcast", len(_hashes(entry))))
        try:
            if new.status == "sent" and old.status in ("unknown", "dropped"):
                self.audit("sent", pendingId=pid, kind=entry.kind, txHash=entry.tx_hash, sentTx=new.tx_hash)
            self.audit("confirmed" if all_paid else new.status, pendingId=pid, kind=entry.kind, txHash=entry.tx_hash,
                       sentTx=new.tx_hash, was=old.status,
                       **({"block": new.extra["block"]} if "block" in new.extra else {}),
                       **({"reason": new.reason} if new.reason else {}))
        except OSError as e:
            new.extra["bookkeeping_error"] = f"audit log not written ({type(e).__name__})"
            print(f"[policy_wallet] audit write failed for {pid}: {type(e).__name__}", file=sys.stderr)
        self._sync_spend(pid, entry)
        for fn in list(entry.watchers):
            try:
                fn(self.outcome(pid))
            except Exception as e:  # noqa: BLE001 - a ledger hook must not undo the settled outcome
                new.extra["bookkeeping_error"] = f"spending ledger not updated ({type(e).__name__})"
                print(f"[policy_wallet] settle hook failed for {pid}: {type(e).__name__}", file=sys.stderr)

    def settle_logged(self, pending_id: str, kind: str, tx_hash: str) -> str | None:
        """A broadcast an earlier run of the app logged as "pending" and never settled (the app closed first):
        read its receipt and log "confirmed" or "failed". None while there is no receipt. Raises RpcError.
        Only the log changes: that run's spend and ledger charges stay (they age out), the safe side."""
        (receipt,) = self.rpc.receipts([tx_hash])
        if isinstance(receipt, RpcError):
            raise receipt
        if receipt is None:
            return None
        event = "confirmed" if receipt.get("status") == "0x1" else "failed"
        with self.lock:
            self.audit(event, pendingId=pending_id, kind=kind, sentTx=tx_hash, was="pending", late=True)
        return event

    # ---- private vault: receive ----
    def receive_private(self, password: str, dry: bool = False) -> dict:
        """Find the private-vault notes addressed to this wallet and (unless `dry`) withdraw them into the PolicyWallet.

        Not a payment: nothing leaves the wallet, so there is no approval card; the typed password is the approval.
        The money always goes to this wallet's own contract (bound into the proof), never to another address.
        The session key (decrypted only inside this call) pays the gas of each withdraw transaction.
        Returns a dict with `status`: nothing | all_spent | found (dry) | received | partial | no_gas | no_vault |
        refused | bad_password | locked. Never raises for an expected problem."""
        from . import receive
        with self.lock:
            now = time.time()
            if self._locked_until > now:
                return {"status": "locked", "reason": f"too many wrong passwords: locked for "
                                                      f"{int(self._locked_until - now) // 60 + 1} min"}
            vaults = receive.known_vaults(self.policy.chain_id)
            if not vaults:
                return {"status": "no_vault", "reason": "there is no shared private vault on this chain"}
            if (why := self.frozen()):
                return {"status": "refused", "reason": why}
            if not password:
                return {"status": "bad_password", "reason": "type the session-key password"}
            phone_secret = phone_unlock.secret_for(self.address) if self.keystore.needs_phone else None
            if self.keystore.needs_phone and phone_secret is None:
                password = None
                return {"status": "locked", "reason": "the phone unlock has ended: unlock this wallet from your phone again"}
            try:
                key = decrypt_key(self.keystore, password, phone_secret)
            except KeystoreError:
                self._fails += 1
                self.audit("password_failed", pendingId=None, attempt=self._fails)
                if self._fails >= LOCKOUT_AFTER_FAILS:
                    self._locked_until = now + LOCKOUT_S
                    self.audit("locked", seconds=LOCKOUT_S)
                return {"status": "bad_password", "reason": "wrong password"}
            finally:
                password = phone_secret = None
            self._fails = 0
            try:
                return self._receive(key, vaults, dry)
            except (receive.ReceiveError, RpcError, PolicyWalletRefused) as e:
                return {"status": "refused", "reason": str(getattr(e, "revert", None) or e)}
            finally:
                key = None

    def _receive(self, key: bytes, vaults: list[dict], dry: bool) -> dict:
        """Every shared vault (the current one first): find this wallet's notes, then withdraw up to
        receive.MAX_NOTES_PER_RECEIVE of them in total. Amounts are summed in wei: vaults differ in note size."""
        from . import receive
        found = []   # (vault, deposits, spent, notes) per vault
        for vault in vaults:
            deposits, spent = receive.fetch_events(self.rpc, vault)
            res = receive.find(key, deposits, spent)
            found.append((vault, deposits, spent, res["notes"]))
        receive.cache_pv1(Paths.keystore.parent, res["pv1"])
        notes = [n for *_, ns in found for n in ns]
        unspent = [n for n in notes if not n["spent"]]
        out = {"pv1": res["pv1"], "vault": vaults[0]["address"], "note_wei": str(vaults[0]["denomination"]),
               "vaults": [{"address": v["address"], "note_wei": str(v["denomination"]), "deposits": len(d),
                           "found": len(ns), "unspent": sum(not n["spent"] for n in ns)} for v, d, _, ns in found],
               "deposits": sum(len(d) for _, d, _, _ in found), "found": len(notes), "unspent": len(unspent),
               "unspent_wei": str(sum(int(n["amount"]) for n in unspent)), "received_wei": "0",
               "sent": [], "errors": []}
        if not notes:
            return {**out, "status": "nothing"}
        if not unspent:
            return {**out, "status": "all_spent"}
        if dry:
            return {**out, "status": "found"}
        gas_money = self.rpc.balance(self.address)
        if gas_money == 0:
            return {**out, "status": "no_gas", "reason": f"the session key {self.address} has no ETH for gas"}
        budget, received = receive.MAX_NOTES_PER_RECEIVE, 0
        for vault, deposits, spent, ns in found:
            if budget <= 0 or out["errors"] or not any(not n["spent"] for n in ns):
                continue
            proofs = receive.find(key, deposits, spent, recipient=self.wallet, prove=True, limit=budget)["proofs"]
            amounts = {n["leafIndex"]: int(n["amount"]) for n in ns}
            for proof in proofs:
                budget -= 1
                try:
                    ints = lambda xs: [int(x) for x in xs]  # noqa: E731
                    data = abi.encode_call("withdraw", ints(proof["a"]), [ints(r) for r in proof["b"]], ints(proof["c"]),
                                           int(proof["root"]), int(proof["nullifier"]), self.wallet)
                    tx = self._build(data, receive.MAX_GAS_WITHDRAW, to=vault["address"])
                    if tx["gas"] * tx["maxFeePerGas"] > self.rpc.balance(self.address):
                        out["errors"].append("the session key does not have enough ETH for gas")
                        break
                    raw = bytes(Account.sign_transaction(tx, key).raw_transaction)
                    tx_hash = self.rpc.send_raw("0x" + raw.hex())
                    self.audit("private_withdraw", txHash=tx_hash, leafIndex=proof["leafIndex"], vault=vault["address"])
                    receipt = self.rpc.wait_receipt(tx_hash)
                    if receipt.get("status") == "0x1":
                        out["sent"].append(tx_hash)
                        received += amounts.get(proof["leafIndex"], 0)
                    else:
                        out["errors"].append(f"{tx_hash} failed on-chain")
                except (RpcError, PolicyWalletRefused) as e:
                    out["errors"].append(str(getattr(e, "revert", None) or e))
                    break
        out["received_wei"] = str(received)
        status = ("received" if out["sent"] and not out["errors"] and len(out["sent"]) == len(unspent)
                  else "partial" if out["sent"] else "refused")
        if status == "refused":
            out["reason"] = out["errors"][0] if out["errors"] else "nothing was withdrawn"
        return {**out, "status": status}

    def _nonce_taken(self, pending_id: str, entry: "_Pending") -> str | None:
        """Two payments prepared side by side get the same pending nonce. Once one is signed, the other would
        replace it or fail: refuse it, the user prepares it again with a fresh nonce. The caller runs reconcile()
        first, so a broadcast the chain never got ("dropped") no longer holds its nonce."""
        mine = set(_nonces(entry))
        now = time.time()
        for pid, other in self._pending.items():
            if pid == pending_id or other.result is None:
                continue
            if other.result.status == "unknown":
                if (why := self._held_by(other, mine, now)):
                    return why.replace("Nothing was sent: ", "", 1) + " Nothing was signed."
            elif (taken := mine & set(_sent_nonces(other))):
                return (f"another payment already used nonce {min(taken)}; nothing was signed. "
                        "Run the request again")
        return None

    def _held_by(self, other: "_Pending", nonces: set, now: float) -> str | None:
        """Why `nonces` cannot be used while the "unknown" broadcast `other` may still land (only its first
        transaction may have gone out: a batch stops there), or None. Signing a second transaction with that nonce
        now could replace the first, or lose to it after the password was typed."""
        if not set(_nonces(other)[:1]) & nonces:
            return None
        left = int(UNKNOWN_RELEASE_S - (now - other.sent_at)) + 1
        when = (f"If the network still does not show it in about {left} s, it is cancelled and you can pay again; "
                "ask again then." if left > 1 else
                "The network could not confirm yet whether it arrived; ask again in a moment.")
        return (f"Nothing was sent: an earlier payment may still be on its way (transaction {other.result.tx_hash}), "
                f"and a new one now could collide with it or pay twice. {when}")

    def _nonce_held(self, nonce: int, now: float) -> str | None:
        """Prepare time: the nonce the next transaction would get is still held by an "unknown" broadcast."""
        for other in self._pending.values():
            if other.result is not None and other.result.status == "unknown" and (why := self._held_by(other, {nonce}, now)):
                return why
        return None

    def _final_authorization(self, entry: "_Pending") -> str | None:
        """The owner's off-chain (Cedar) rules, checked again at the signing boundary. Set by
        policy_wallet.flow as `authorize_send(kind, to, value_wei, chain_id, prepared) -> reason | None`:
        rules, the clock and the 24h total can change while the preview is open. Any failure refuses."""
        check = getattr(self, "authorize_send", None)
        if check is None:
            return None
        try:
            return check(entry.kind, entry.to, entry.value_wei, entry.tx["chainId"], entry.prepared)
        except Exception as e:  # noqa: BLE001 - fail closed
            return f"the spending rules could not be checked ({type(e).__name__}); nothing was signed"

    def _send_rest(self, pending_id: str, first: Result, rest: list[str], hashes: list[str]) -> Result:
        """Broadcast the remaining notes of a private batch in nonce order, only after the first was accepted.
        Stops at the first problem: the notes already accepted stay sent ("partial"), the rest are never sent
        (their nonces stay free, so the next payment simply reuses them)."""
        n = len(rest) + 1
        if first.status != "sent":
            first.reason = f"{first.reason} The other {n - 1} notes were not sent."
            return first
        sent = [first.tx_hash]
        for raw, h in zip(rest, hashes):
            problem = None
            try:
                reply = self.rpc.send_raw(raw)
                if not (isinstance(reply, str) and reply.lower() == h.lower()):
                    problem = f"the RPC did not return the hash of note {len(sent) + 1}; check {h} before paying again"
            except RpcError as e:
                if e.unreached:
                    problem = f"note {len(sent) + 1} was not sent ({e})"
                elif getattr(e, "transport", False) or "already known" in str(e).lower():
                    problem = f"note {len(sent) + 1} may have been broadcast, the reply was lost ({e}); check {h}"
                else:
                    problem = f"the chain refused note {len(sent) + 1}: {e.revert or e}"
            if problem:
                self.audit("batch_stopped", pendingId=pending_id, sent=len(sent), of=n, reason=problem)
                return Result("partial", f"{len(sent)} of {n} notes sent; {problem}. The rest were not sent: "
                                         "ask again for the remaining amount.", tx_hash=first.tx_hash,
                              extra={"tx_hashes": sent, "notes_sent": len(sent), "notes": n})
            sent.append(h)
        return Result("sent", tx_hash=first.tx_hash, extra={"tx_hashes": sent, "notes_sent": n, "notes": n})

    def _sign_and_check(self, key: bytes, entry: _Pending, tx: dict | None = None, tx_hash: str | None = None,
                        expect: tuple | None = None) -> str:
        """Sign, then decode the signed bytes and require they match exactly what was approved. `tx`, `tx_hash`
        and `expect` name one of a batch's further transactions (default: the entry's own)."""
        tx, tx_hash, expect = tx or entry.tx, tx_hash or entry.tx_hash, expect or entry.expect
        signed = Account.sign_transaction(tx, key)
        raw = bytes(signed.raw_transaction)
        back = TypedTransaction.from_bytes(HexBytes(raw)).as_dict()
        unsigned = {k: back[k] for k in ("chainId", "nonce", "to", "value", "gas", "maxFeePerGas",
                                         "maxPriorityFeePerGas", "data", "accessList")}
        unsigned["type"] = 2
        unsigned["to"] = to_checksum_address(unsigned["to"])
        unsigned["data"] = "0x" + bytes(unsigned["data"]).hex()
        unsigned["accessList"] = list(unsigned["accessList"])
        name, args = abi.decode_call(unsigned["data"])
        if not (self.unsigned_hash(unsigned) == tx_hash and unsigned["to"] == (entry.target or self.wallet)
                and unsigned["value"] == 0 and (name, args) == expect):
            raise PolicyWalletRefused("signed transaction does not match the approved one")
        return "0x" + raw.hex()
