"""AGENT side of the PolicyWallet integration (single process).

- PolicyWalletAccount: the wallet the executor uses when "Use PolicyWallet" is on. Its own address is the
  PolicyWallet contract. A send does NOT sign: it asks the in-process SessionSigner to PREPARE the exact
  transaction and returns the PreparedAction. The graph then pauses for the human (policy_wallet.flow), and the
  approval panel calls SessionSigner.approve_and_send() with the password.
- policy_plan() (defined in .plans, re-exported): code-built plans for "privately send ...", "freeze my wallet",
  "show my wallet limits". Privacy is chosen only when the user's own words ask for it (pv rule).

This module never sees the password or the decrypted key.
"""

# TUNABLE PARAMETERS
MAX_PREPARED_PER_RUN = 1      # one PolicyWallet approval per request (a private batch of notes is one approval)
QUOTE_TTL_S = 60              # a quote older than this is not used for a swap (the signer re-quotes anyway)
HISTORY_ROWS_SHOWN = 10       # "show my transaction history": newest entries listed in the answer

import time
from dataclasses import dataclass, field

from agent.wallet_stub import StubWallet
from core import Address, Wei, parse_address
from core.tool_specs import LEND_ALL_WORDS, LENDING_ACTIONS
from executor.models import TransactionHistory

from . import assets
from .config import MAX_PRIVATE_NOTES
from .plans import policy_plan  # noqa: F401  (re-exported for callers)
from .signer_policy import eth_to_wei, wei_to_eth


@dataclass(frozen=True)
class PolicyWalletQuote:
    """get_swap_quote's result in PolicyWallet mode. prepare_swap takes the assets and the amount from it and
    quotes again in the signer, so the minimum output is computed from the price at preparation time."""
    asset_in: str
    asset_out: str
    amount_in: int
    amount_out: int
    dec_in: int
    dec_out: int
    expires_at: float

    def __str__(self) -> str:
        return (f"Quote: {assets.show(self.amount_in, self.dec_in)} {self.asset_in} -> "
                f"{assets.show(self.amount_out, self.dec_out)} {self.asset_out} · Uniswap v3 · PolicyWallet")


def _utc(ts) -> str:
    from datetime import datetime, timezone
    try:
        return datetime.fromisoformat(ts).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError):
        return "time unknown"


@dataclass(frozen=True)
class PolicyWalletHistory(TransactionHistory):
    """get_transaction_history's result in PolicyWallet mode: what this wallet's session key broadcast, from the
    signer's own log (the Payments page's local list). No RPC: nothing about the wallet leaves the computer."""

    def __str__(self) -> str:
        items, total = self.page["items"], self.page["index"]["total"]
        if not items:
            return "No transactions from this wallet's session yet."
        lines = [f"{_utc(h.get('confirmed_at'))} · {h['kind']} · {h.get('amount') or '?'}"
                 + (f" to {h['to']}" if h.get("to") else "") for h in items]
        more = f" (newest {len(items)} of {total})" if total > len(items) else ""
        return f"Sent from this wallet{more}:" + "".join("\n" + line for line in lines)


@dataclass
class PolicyWalletAccount(StubWallet):
    """The PolicyWallet as the executor's wallet. own_address = the contract (where the funds are).

    The signer is a plain attribute, not a dataclass field, so checkpointed graph state never carries it."""

    policy_wallet = True          # duck-typed marker read by executor.node
    chain_id: int = 0
    status: dict = field(default_factory=dict)
    prepared_ids: list = field(default_factory=list)

    @classmethod
    def connect(cls, signer) -> "PolicyWalletAccount":
        return cls.from_status(signer, signer.status())

    @classmethod
    def from_status(cls, signer, s: dict) -> "PolicyWalletAccount":
        """The account from a status the caller already read (the engine caches it: each read is 1-2 RPC calls)."""
        account = cls(own_address=parse_address(s["wallet"]), chain_id=int(s["chain_id"]), status=dict(s))
        object.__setattr__(account, "_signer", signer)
        return account

    def fresh(self) -> "PolicyWalletAccount":
        """A new account for one graph run (an edit re-runs interpret and must be able to prepare again)."""
        account = PolicyWalletAccount(own_address=self.own_address, contacts=dict(self.contacts),
                                      contact_dates=dict(self.contact_dates),
                                      chain_id=self.chain_id, status=dict(self.status))
        object.__setattr__(account, "_signer", self.signer)
        object.__setattr__(account, "_nft_image", self.nft_image)
        object.__setattr__(account, "_private_mode", self.private_mode)
        return account

    @property
    def private_mode(self) -> bool:
        """The user switched private mode on for this request (a UI click): the planner may then plan `private_send`.
        A plain attribute like the signer: never in graph state or the run record."""
        return getattr(self, "_private_mode", False)

    def with_private_mode(self, on: bool) -> "PolicyWalletAccount":
        object.__setattr__(self, "_private_mode", bool(on))
        return self

    @property
    def nft_image(self) -> bytes | None:
        """The image file the user attached to this request for an NFT mint. A plain attribute like the signer:
        it never enters checkpointed graph state or the run record."""
        return getattr(self, "_nft_image", None)

    def with_nft_image(self, raw: bytes | None) -> "PolicyWalletAccount":
        object.__setattr__(self, "_nft_image", raw)
        return self

    @property
    def signer(self):
        signer = getattr(self, "_signer", None)
        if signer is None:
            raise ValueError("I couldn't reach this wallet's signer, so nothing was done. Reopen the wallet and try again.")
        return signer

    def payment_history(self) -> list[dict]:
        """Payments this wallet already sent (its local audit log), for the validator's history checks."""
        from .config import Paths
        from .history import sent_payments
        names = {a: n for n, a in self.contacts.items()}
        out = sent_payments(Paths.audit)
        for h in out:
            try:
                h["contact_id"] = names.get(parse_address(h["to"]))
            except ValueError:
                pass
        return out

    def transaction_history(self, address: Address) -> PolicyWalletHistory:
        """This wallet's own sends, swaps, Aave actions and wraps, newest first, from the signer's local log. The
        log only knows what this app's session key sent: another address has no history here."""
        from .config import Paths
        from .history import activity
        if parse_address(str(address)) != parse_address(str(self.own_address)):
            raise ValueError("I can only show this wallet's own transaction history.")
        rows = list(reversed(activity(Paths.audit)))
        return PolicyWalletHistory({"items": rows[:HISTORY_ROWS_SHOWN],
                                    "index": {"source": "signer log", "total": len(rows)}})

    def _track(self, prepared):
        self.prepared_ids.append(prepared.payload["pendingId"])
        return prepared

    def _one_only(self) -> None:
        if len(self.prepared_ids) >= MAX_PREPARED_PER_RUN:
            raise ValueError("I prepared only the first transaction: one wallet transaction per request. Ask for the next "
                             "one separately.")

    def discard(self, reason: str = "the request did not finish") -> None:
        """Cancel payments prepared by this run that will never reach approval (e.g. a later step failed)."""
        for pid in self.prepared_ids:
            self.signer.cancel(pid, reason)

    def get_balance(self, address: Address) -> Wei:
        if address != self.own_address:
            raise ValueError("I can only show this PolicyWallet's own balance, not another address's.")
        return Wei(eth_to_wei(self.signer.status()["balance_eth"]))

    def estimate_transfer_fee(self, to: Address, amount: Wei) -> Wei:
        return Wei(self.signer.estimate_transfer_fee(str(to), amount.value))

    def send_transaction(self, to: Address, amount: Wei, *, fee_condition=None):
        self._one_only()
        # The address book's name for `to` is shown on the approval card; it does not decide who can be paid.
        name = next((n for n, a in self.contacts.items() if a == to), None)
        options = {"fee_condition": fee_condition} if fee_condition is not None else {}
        prepared = self._track(self.signer.prepare_send(str(to), amount.value, name, **options))
        self.would_send.append((to, amount))
        return prepared

    def action(self, name: str, args: dict):
        if name == "get_wallet_limits":
            s = self.signer.status()
            parts = [f"{s['per_tx_eth']} ETH per payment", f"{s['daily_eth']} ETH per day",
                     f"{s['remaining_today_eth']} ETH left today",
                     "FROZEN" if s["frozen_offchain"] or s["frozen_onchain"] else "not frozen"]
            if s.get("private_enabled"):
                parts.append(f"private notes of {s['private_note_eth']} ETH, "
                             f"{s['private_remaining_today_eth']} ETH private left today")
            return "PolicyWallet limits: " + "; ".join(parts)
        self._one_only()
        if name == "freeze_wallet":
            self.signer.freeze_offchain("agent")
            prepared = self.signer.prepare_pause()
            if prepared is None:
                return "Wallet frozen in this app, and it is already frozen on-chain. Only the owner can unfreeze."
            return self._track(prepared)
        if name == "private_send":
            s = self.signer.status()
            if not s.get("private_enabled"):
                raise ValueError("Nothing was sent: private payments are not turned on for this wallet. The owner sets them up "
                                 "in Admin.")
            note = eth_to_wei(s["private_note_eth"])
            notes, left = divmod(args["amount"].value, note)
            if left or not 1 <= notes <= MAX_PRIVATE_NOTES:
                raise ValueError(f"Nothing was sent: a private payment must be a multiple of {wei_to_eth(note)} ETH, "
                                 f"at most {wei_to_eth(note * MAX_PRIVATE_NOTES)} ETH.")
            return self._track(self.signer.prepare_private(args["to"], notes))
        raise ValueError("I couldn't prepare this request correctly, so nothing was done. Try again, or rephrase it.")

    def contact_action(self, name: str, args: dict):
        """save_contact / remove_contact: the approval card for an edit of the logged-in wallet's own address book.
        Nothing is written here (policy_wallet.contact_edit.apply runs after approval)."""
        from . import config, contact_edit, profiles
        pid = config.active_profile()
        if pid is None:
            raise ValueError("Nothing was changed: no wallet is open. Log in to a wallet first.")
        paid = [str(h["to"]) for h in self.payment_history() if h.get("to")]
        return contact_edit.prepare(name, args, profile=pid, folder=profiles.folder(pid), paid=paid)

    def _decimals(self, symbol: str) -> int:
        reg = assets.for_chain(self.chain_id)
        if symbol == "ETH":
            return 18
        if reg is None:
            raise ValueError(f"Nothing was done: tokens are not supported on chain {self.chain_id}.")
        return reg.token(symbol).decimals

    def lend_amount(self, asset, amount) -> tuple[str, int | str]:
        """(symbol, base units or "max") for a lending tool. ETH has 18 decimals; a borrowable token has the
        decimals of Aave's own test token (assets.Lending), not of the payment token with the same symbol."""
        symbol = str(asset).strip().upper()
        text = _number(amount, symbol)
        if text.strip().lower() in LEND_ALL_WORDS:
            return symbol, "max"
        reg = assets.for_chain(self.chain_id)
        if reg is None or reg.lending is None:
            raise ValueError(f"Nothing was done: lending is not supported on chain {self.chain_id}.")
        lend = reg.lending
        if symbol != "ETH" and symbol not in lend.borrow:
            raise ValueError(f"Nothing was done: on Aave this wallet supplies ETH as collateral and borrows "
                             f"{', '.join(lend.label(s) for s in lend.borrow) or 'nothing'}; {symbol} is not one of them.")
        try:
            return symbol, assets.to_units(text, 18 if symbol == "ETH" else lend.token(symbol).decimals)
        except ValueError as e:
            raise ValueError(f"Nothing was done: {e}.") from None

    def asset_action(self, name: str, args: dict):
        """The asset tools (core.tool_specs): the contract holds the tokens and the session key signs
        transferToken / swap / wrap / Aave calls."""
        if name == "get_token_balance":
            symbol = str(args["asset"]).strip().upper()
            row = next((t for t in self.signer.token_status().get("tokens", []) if t["symbol"] == symbol), None)
            if row is None or row["balance"] is None:
                raise ValueError(f"I couldn't read this wallet's {symbol} balance. Try again in a moment.")
            return f"{row['balance']} {symbol}"
        if name == "get_swap_quote":
            a, b = str(args["asset_in"]).strip().upper(), str(args["asset_out"]).strip().upper()
            dec_in, dec_out = self._decimals(a), self._decimals(b)
            amount = assets.to_units(_number(args["amount"], a), dec_in)
            return PolicyWalletQuote(a, b, amount, self.signer.quote(a, b, amount), dec_in, dec_out,
                                     time.time() + QUOTE_TTL_S)
        if name == "estimate_token_transfer_fee":
            symbol = str(args["asset"]).strip().upper()
            units = assets.to_units(_number(args["amount"], symbol), self._decimals(symbol))
            return f"{wei_to_eth(self.signer.estimate_token_transfer_fee(symbol, str(args['to']), units))} ETH"
        if name == "estimate_swap_fee":
            a, b = str(args["asset_in"]).strip().upper(), str(args["asset_out"]).strip().upper()
            units = assets.to_units(_number(args["amount"], a), self._decimals(a))
            return f"{wei_to_eth(self.signer.estimate_swap_fee(a, b, units))} ETH"
        if name == "get_lending_position":
            return _position_text(self.signer.lending_position())
        self._one_only()
        if name in ("prepare_wrap_eth", "prepare_unwrap_weth"):   # ETH <-> WETH inside the wallet (18 decimals each)
            asset = "ETH" if name == "prepare_wrap_eth" else "WETH"
            units = assets.to_units(_number(args["amount"], asset), 18)
            prepare = self.signer.prepare_wrap if name == "prepare_wrap_eth" else self.signer.prepare_unwrap
            return self._track(prepare(units))
        if name == "prepare_send_token":
            symbol = str(args["asset"]).strip().upper()
            to = args["to"]
            label = next((n for n, a in self.contacts.items() if a == to), None)
            return self._track(self.signer.prepare_send_token(
                symbol, str(to), assets.to_units(_number(args["amount"], symbol), self._decimals(symbol)), label))
        if name == "prepare_mint_nft":
            from .nft import NftContentError, build
            if not self.nft_image:
                raise ValueError("Nothing was minted: attach the image first (+ context -> attach files: PNG, JPEG, GIF or "
                                 "WebP).")
            try:
                _, uri, _, _ = build(self.nft_image, args["name"], args.get("description", ""))
            except NftContentError as e:
                raise ValueError(f"Nothing was minted: {e}.") from None
            return self._track(self.signer.prepare_mint_nft(uri))
        if name == "prepare_swap":
            quote = args["quote"]
            if type(quote) is not PolicyWalletQuote or time.time() >= quote.expires_at:
                raise ValueError("I didn't swap anything: the quote expired. Ask for a fresh quote.")
            return self._track(self.signer.prepare_swap(quote.asset_in, quote.asset_out, quote.amount_in,
                                                        args["max_slippage_bps"]))
        if name in LENDING_ACTIONS:
            symbol, units = self.lend_amount(args["asset"], args["amount"])
            return self._track(self.signer.prepare_lend(LENDING_ACTIONS[name], symbol, units))
        raise ValueError("I couldn't prepare this request correctly, so nothing was done. Try again, or rephrase it.")


def _position_text(pos: dict) -> str:
    """SessionSigner.lending_position() -> the answer to "show my Aave position"."""
    if not pos.get("lending_support"):
        return ("This wallet's contract was deployed before lending existed. Deploy a new one in Admin and move the "
                "funds over to use Aave.")
    p = pos["position"]
    head = (f"Aave position: collateral ${p['collateral_usd']}, debt ${p['debt_usd']}, health factor "
            f"{p['health_factor'] or 'none (no debt)'}; this wallet's floor {pos['min_health_factor'] or 'not set'}")
    parts = [head + ("" if pos["enabled"] else " · lending is OFF for this wallet (the owner turns it on in Admin -> "
                                               "Lending)")]
    for a in pos["assets"]:
        if a["symbol"] == "ETH":
            parts.append(f"ETH: {a['supplied']} supplied (about {a['supply_apr_pct']}% a year), "
                         f"{a['wallet_balance']} in the wallet")
        else:
            line = (f"{a['label']}: {a['debt']} borrowed (about {a['borrow_apr_pct']}% a year), "
                    f"{a['wallet_balance']} in the wallet")
            line += (f"; cannot borrow now: {a['borrow_problem']}" if a.get("borrow_problem") else
                     f"; up to about {a['max_borrow_now']} more keeps the health factor above the floor")
            parts.append(line)
    return "\n".join(parts)


def _number(amount, symbol: str) -> str:
    """The typed amount without a trailing unit that names the same asset ("0.01 ETH" for ETH -> "0.01"). Any other
    unit stays, so to_units refuses it instead of reading 10 USDC as 10 ETH."""
    text = str(amount).strip()
    head, _, unit = text.rpartition(" ")
    if head and unit.upper() == symbol.upper():
        return head.strip()
    if text.upper().endswith(symbol.upper()) and text[: -len(symbol)].strip().replace(".", "", 1).isdigit():
        return text[: -len(symbol)].strip()
    return text

