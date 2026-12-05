"""In-process Transaction Security Module (replaces the old dual-process TCP signer).

Holds the independent PolicyEngine (Cedar rulebook), Send Ledger and pending rule proposals.
Called directly by the deterministic interpreter and trusted UI via hardwired Python method
calls—no localhost server, no IPC sockets, no session keys, and no HMAC challenge-response
protocol. The PolicyWallet signer signs real transactions; execute_transaction() here only
records a simulated send (tests and offline runs).

Security invariants:
1. Policy enforcement at point of execution: execute_transaction() validates all fields,
   freezes an immutable ValidatedTransaction, re-runs PolicyEngine.authorize() under the
   write lock against the live rulebook and 24h ledger, checks explicit human approval
   (when required), and only then mints an ApprovedTransaction and records the send.
2. No TOCTOU: the exact ValidatedTransaction checked by PolicyEngine is the one in the ticket.
3. Explicit human approval for rule changes: propose_rule() generates a one-time 8-digit
   confirmation code delivered only to the trusted UI callback (on_code), never to the
   agent/CedarConnector. confirm_rule() and reject_rule() require that code; 3 wrong
   attempts drop the proposal.
4. Fail closed: any invalid argument, disallowed chain_id, unexpected calldata, policy
   denial or missing/expired human approval aborts without recording in the ledger.
"""

# TUNABLE PARAMETERS
PROPOSAL_TTL_S = 600     # an undecided proposal expires after this long, freeing the single slot
MAX_VALUE_DIGITS = 80    # value_wei longer than this is rejected before int() parsing
CODE_DIGITS = 8          # one-time confirmation code length for rule changes
MAX_CODE_ATTEMPTS = 3    # wrong confirmation code attempts before dropping the proposal

import hmac
import secrets
import threading
import time
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core import Address, TypeErrorInPlan, Wei, format_wei, parse_address

from . import store
from .ledger import WINDOW_S, Ledger
from .transaction import ApprovedTransaction, ValidatedTransaction, _mint_approved_transaction
from .policy import PolicyEngine, Proposal, Verdict
from .conditions import PolicyRefusal
from .rules import PolicyError


def _new_code() -> str:
    return f"{secrets.randbelow(10 ** CODE_DIGITS):0{CODE_DIGITS}d}"


def _code_matches(expected: str, given: object) -> bool:
    if not isinstance(given, str):
        return False
    return hmac.compare_digest(expected.encode("utf-8"), given.encode("utf-8"))


class ProposalPending(PolicyError):
    """A proposal is already waiting for the owner. Carries it, so the UI can show it again."""

    def __init__(self, proposal: Proposal):
        super().__init__(
            f"proposal {proposal.id} is still waiting for your decision; accept or reject it first. "
            "This edit was discarded."
        )
        self.proposal = proposal


@dataclass(frozen=True)
class TransactionApproval:
    """Explicit human approval bound to a specific ValidatedTransaction digest and expiry."""

    tx_digest: str
    expires_at: float
    approved_by: str = "human"


def create_transaction_approval(
    to: Address,
    amount: Wei,
    chain_id: int,
    data: str = "0x",
    *,
    ttl_s: float = 300.0,
    now: float | None = None,
) -> TransactionApproval:
    """Create a human approval bound to the exact canonical transaction digest."""
    tx = ValidatedTransaction(to=to, value_wei=amount, chain_id=chain_id, data=data)
    t = time.time() if now is None else now
    return TransactionApproval(tx_digest=tx.digest(), expires_at=t + ttl_s)


@dataclass(frozen=True)
class TransactionResult:
    """Outcome of execute_transaction()."""

    allowed: bool
    reasons: tuple[str, ...]
    errors: tuple[str, ...]
    explanation: str
    tx: ValidatedTransaction | None = None
    tx_hash: str | None = None
    ticket: ApprovedTransaction | None = None


class _RWLock:
    """Many readers or one writer. A waiting writer blocks new readers, so writers are not starved.
    Not reentrant: never take it again from code that already holds it."""

    def __init__(self) -> None:
        self._c = threading.Condition(threading.Lock())
        self._readers = 0
        self._writer = False
        self._writers_waiting = 0

    @contextmanager
    def read(self):
        with self._c:
            while self._writer or self._writers_waiting:
                self._c.wait()
            self._readers += 1
        try:
            yield
        finally:
            with self._c:
                self._readers -= 1
                if not self._readers:
                    self._c.notify_all()

    @contextmanager
    def write(self):
        with self._c:
            self._writers_waiting += 1
            try:
                while self._writer or self._readers:
                    self._c.wait()
            finally:
                self._writers_waiting -= 1
            self._writer = True
        try:
            yield
        finally:
            with self._c:
                self._writer = False
                self._c.notify_all()


class TransactionSecurityModule:
    """In-process Transaction Security Module: independent rulebook + ledger."""

    def __init__(
        self,
        engine: PolicyEngine,
        rules_path: Path | None = None,
        on_proposal: Callable[[Proposal], None] | None = None,
        ledger: Ledger | None = None,
        clock: Callable[[], float] = time.time,
        on_code: Callable[[str, str], None] | None = None,
        *,
        allow_contract_calls: bool = False,
        require_human_approval: bool = False,
        usdc_ledger: Ledger | None = None,
        nft_ledger: Ledger | None = None,
        on_audit: Callable[[str, dict], None] | None = None,
    ):
        self.on_audit = on_audit      # (event, details): rule changes are recorded here (KI-016); a failing callback never blocks the change
        self.engine = engine
        self.ledger = ledger if ledger is not None else Ledger()
        self.usdc_ledger = usdc_ledger if usdc_ledger is not None else Ledger()   # USDC base units, for usdc_spent_24h
        self.nft_ledger = nft_ledger if nft_ledger is not None else Ledger()      # 1 per NFT mint, for nft_mints_24h
        self.clock = clock
        self.rules_path = rules_path
        self.on_proposal = on_proposal
        self.on_code = on_code
        self.allow_contract_calls = allow_contract_calls
        self.require_human_approval = require_human_approval
        self.pending: dict[str, tuple[Proposal, float]] = {}
        self._codes: dict[str, list] = {}  # proposal id -> [code, attempts left]; never exposed to agent
        self.sent: list[tuple[Address, Wei]] = []
        self._used_approvals: set[tuple[str, float]] = set()   # (tx_digest, expires_at) of approvals already spent (single use)
        self.approved_tickets: list[ApprovedTransaction] = []
        self._lock = _RWLock()
        self._validating = False
        self._closed = False

    # ---- locking helpers ----

    @contextmanager
    def _read(self):
        with self._lock.read():
            self._check_open()
            yield

    @contextmanager
    def _write(self):
        with self._lock.write():
            self._check_open()
            yield

    def _check_open(self) -> None:
        if self._closed:
            raise PolicyError("the transaction security module is shutting down")

    def close(self) -> None:
        """Wait for operations in flight, then refuse every new one."""
        with self._lock.write():
            self._closed = True

    # ---- rulebook queries ----

    def current_rules(self) -> list[dict]:
        with self._read():
            return self.engine.current_rules()

    def rules_snapshot(self) -> tuple[list[dict], int]:
        with self._read():
            return self.engine.current_rules(), self.engine.version

    def list_pending(self) -> list[Proposal]:
        with self._read():
            return [p for p, _ in self._live().values()]

    # ---- rule proposal & explicit human approval ----

    def propose_rule(self, edit: Any) -> Proposal:
        """Validate a rule edit and store it as pending with a one-time confirmation code."""
        with self._write():
            self._expire()
            if self.pending:
                raise ProposalPending(next(iter(self.pending.values()))[0])
            if self._validating:
                raise PolicyError("another proposal is being checked right now; try again in a moment")
            self._validating = True
            snapshot = (self.engine.rules, self.engine.version)
        try:
            p = self.engine.propose(edit, snapshot)
            with self._write():
                if p.base_version != self.engine.version:
                    raise PolicyError("rules changed while this proposal was being checked; propose again")
                code = _new_code()
                self.pending[p.id] = (p, time.monotonic())
                self._codes[p.id] = [code, MAX_CODE_ATTEMPTS]
        finally:
            with self._lock.write():
                self._validating = False
        for callback, args in ((self.on_proposal, (p,)), (self.on_code, (p.id, code))):
            if callback is not None:
                try:
                    callback(*args)
                except Exception:  # noqa: BLE001 - UI callback failure must not corrupt stored proposal
                    pass
        return p

    def audit_rule_change(self, event: str, **details) -> None:
        if self.on_audit is not None:
            try:
                self.on_audit(event, details)
            except Exception:  # noqa: BLE001 - the audit sink must not corrupt a committed rule change
                pass

    def confirm_ui(self, proposal_id: str) -> tuple[Proposal, int]:
        """Apply a pending proposal directly from the trusted UI after explicit human Accept."""
        return self._confirm_impl(proposal_id, code=None)

    def reject_ui(self, proposal_id: str) -> bool:
        """Reject and drop a pending proposal directly from the trusted UI."""
        return self._reject_impl(proposal_id, code=None)

    def confirm_rule(self, proposal_id: str, code: str) -> tuple[Proposal, int]:
        """Apply a pending proposal after verifying a one-time confirmation code."""
        if not isinstance(proposal_id, str) or not isinstance(code, str):
            raise PolicyError("proposal_id and confirmation code must be strings")
        return self._confirm_impl(proposal_id, code=code)

    def reject_rule(self, proposal_id: str, code: str) -> bool:
        """Reject and drop a pending proposal after verifying a one-time confirmation code."""
        if not isinstance(proposal_id, str) or not isinstance(code, str):
            raise PolicyError("proposal_id and confirmation code must be strings")
        return self._reject_impl(proposal_id, code=code)

    def _confirm_impl(self, proposal_id: str, *, code: str | None) -> tuple[Proposal, int]:
        if not isinstance(proposal_id, str):
            raise PolicyError("proposal_id must be a string")
        with self._write():
            self._expire()
            entry = self.pending.get(proposal_id)
            if entry is None:
                raise PolicyError(f"no pending proposal {proposal_id!r} (expired, rejected or never made)")
            if code is not None:
                self._check_code(proposal_id, code)
            p = entry[0]
            try:
                self.engine.check_commit(p)
            except PolicyError:
                self._drop(proposal_id)
                raise
            if self.rules_path is not None:
                try:
                    store.save(p.new_rules, self.engine.version + 1, self.rules_path)
                except OSError as e:
                    raise PolicyError(
                        f"could not save the rules, so nothing was changed. The proposal is still "
                        f"pending: accept again. ({type(e).__name__}: {e})"
                    ) from None
            self.engine.commit(p)
            self._drop(proposal_id)
            self.audit_rule_change("rule_confirmed", proposal=proposal_id, via="ui_accept" if code is None else "one_time_code",
                        version=self.engine.version, rules=len(self.engine.rules))
            return p, len(self.engine.rules)

    def _reject_impl(self, proposal_id: str, *, code: str | None) -> bool:
        if not isinstance(proposal_id, str):
            raise PolicyError("proposal_id must be a string")
        with self._write():
            self._expire()
            if proposal_id not in self.pending:
                return False
            if code is not None:
                self._check_code(proposal_id, code)
            self._drop(proposal_id)
            return True

    def _check_code(self, pid: str, code: str) -> None:
        """Write lock held. Wrong code decrements attempts; 3 failures drop the proposal."""
        rec = self._codes[pid]
        if _code_matches(rec[0], code):
            return
        rec[1] -= 1
        if rec[1] <= 0:
            self._drop(pid)
            raise PolicyError("wrong confirmation code too many times: the proposal was dropped; propose again")
        raise PolicyError(f"wrong confirmation code ({rec[1]} attempt(s) left)")

    # ---- transaction validation & execution ----

    def _validate_tx(
        self,
        to: Address,
        amount: Wei,
        chain_id: int | None,
        data: str,
    ) -> ValidatedTransaction:
        if type(to) is not Address or type(amount) is not Wei:
            raise PolicyError("to must be an Address and amount a Wei")
        if amount.value <= 0:
            raise PolicyRefusal("Nothing was sent: the amount must be more than zero.")
        resolved_chain = self.engine.chain_id if chain_id is None else chain_id
        if type(resolved_chain) is not int or resolved_chain != self.engine.chain_id:
            raise PolicyRefusal(f"Nothing was sent: this payment is for chain {resolved_chain!r}, but your spending rules "
                                f"are set for chain {self.engine.chain_id}.")
        if not isinstance(data, str):
            raise PolicyError("transaction data must be a hex string")
        normalized_data = data.lower()
        if not self.allow_contract_calls and normalized_data != "0x":
            raise PolicyError("contract interactions (non-empty calldata) are not permitted")
        try:
            return ValidatedTransaction(to=to, value_wei=amount, chain_id=resolved_chain, data=normalized_data)
        except ValueError as e:
            raise PolicyError(str(e)) from None

    def check_send(
        self,
        to: Address,
        amount: Wei,
        *,
        chain_id: int | None = None,
        data: str = "0x",
        recipient_is_untrusted_email: bool = False,
    ) -> tuple[Verdict, str]:
        """Dry run against the committed rulebook (read-only; records nothing)."""
        with self._read():
            tx = self._validate_tx(to, amount, chain_id, data)
            now = self.clock()
            spent = self.ledger.spent_since(now - WINDOW_S)
            v = self.engine.authorize(
                tx.to, tx.value_wei, spent, now,
                recipient_is_untrusted_email=recipient_is_untrusted_email,
            )
            explanation = "" if v.allowed else self.engine.explain(v, spent_24h=spent)
            return v, explanation

    def usdc_gap(self) -> str | None:
        """Why a USDC spend cannot be checked, or None. An ETH amount rule has no meaning for USDC, so an ETH
        per-send / 24h limit without its USDC counterpart refuses USDC (fail closed): add a USDC limit in Rules."""
        have = {(c.source, c.field) for rule in self.engine.rules for c in rule.conditions}
        for eth, usdc, what in ((("ethereum_transaction", "value"), ("usdc_transaction", "value"), "per-send"),
                                (("system", "spent_24h"), ("system", "usdc_spent_24h"), "24-hour")):
            if eth in have and usdc not in have:
                return (f"Nothing was sent: you have an ETH {what} limit but no USDC {what} limit, so USDC is blocked. "
                        "Add a USDC limit in Rules.")
        return None

    def check_usdc_spend(self, to: Address, units: int, *, chain_id: int | None = None) -> tuple[Verdict, str]:
        """Dry run of a USDC spend (`units` base units given up to `to`: a token send, or the router for a swap)
        against the USDC limits and the recipient rules."""
        with self._read():
            gap = self.usdc_gap()
            if gap is not None:
                return Verdict(False, (), (gap,)), gap
            if type(to) is not Address or type(units) is not int or units <= 0 or units >= 2 ** 128:
                raise PolicyError("to must be an Address and the USDC amount a positive whole number of base units")
            if chain_id is not None and chain_id != self.engine.chain_id:
                raise PolicyRefusal(f"Nothing was sent: this payment is for chain {chain_id!r}, but your spending rules "
                                    f"are set for chain {self.engine.chain_id}.")
            now = self.clock()
            spent = self.usdc_ledger.spent_since(now - WINDOW_S).value
            eth_spent = self.ledger.spent_since(now - WINDOW_S)
            v = self.engine.authorize(to, Wei(0), eth_spent, now, usdc_units=units, usdc_spent_24h_before=spent)
            return v, "" if v.allowed else self.engine.explain(v, usdc_spent_24h=spent)

    def check_nft_mint(self, owner: Address, *, chain_id: int | None = None) -> tuple[Verdict, str]:
        """Dry run of one NFT mint against the rules. Cedar sees the token's receiver (the wallet owner) as the
        recipient, value 0, and nft_mints_24h = mints recorded in the last 24h + this one, so recipient, hour and
        mint-count rules apply; ETH and USDC amount rules see 0."""
        with self._read():
            if type(owner) is not Address:
                raise PolicyError("owner must be an Address")
            if chain_id is not None and chain_id != self.engine.chain_id:
                raise PolicyRefusal(f"Nothing was minted: this is for chain {chain_id!r}, but your spending rules are set "
                                    f"for chain {self.engine.chain_id}.")
            now = self.clock()
            count = self.nft_ledger.spent_since(now - WINDOW_S).value + 1
            v = self.engine.authorize(owner, Wei(0), self.ledger.spent_since(now - WINDOW_S), now, nft_mints_24h=count)
            return v, "" if v.allowed else self.engine.explain(v)

    def authorize_email_action(self, action: str, authenticated: bool = True) -> Verdict:
        """Evaluate read-only Gmail actions against Cedar policy."""
        with self._read():
            return self.engine.authorize_email_action(action, authenticated=authenticated)

    def check_proposal(
        self,
        proposal_id: str,
        to: Address,
        amount: Wei,
        *,
        chain_id: int | None = None,
        data: str = "0x",
    ) -> tuple[Verdict, str]:
        """Dry run under a pending proposal's rules (read-only; records nothing)."""
        with self._read():
            entry = self._live().get(proposal_id) if isinstance(proposal_id, str) else None
            if entry is None:
                raise PolicyError(f"no pending proposal {proposal_id!r} (expired, rejected or never made)")
            p = entry[0]
            tx = self._validate_tx(to, amount, chain_id, data)
            now = self.clock()
            v = self.engine.authorize(tx.to, tx.value_wei, self.ledger.spent_since(now - WINDOW_S), now, proposal=p)
            explanation = "" if v.allowed else self.engine.explain(v, p.new_rules)
            return v, explanation

    def execute_transaction(
        self,
        to: Address,
        amount: Wei,
        *,
        chain_id: int | None = None,
        data: str = "0x",
        human_approval: TransactionApproval | None = None,
    ) -> TransactionResult:
        """Validate arguments, enforce policy + human approval under write lock, and record a simulated send.

        The exact ValidatedTransaction checked by PolicyEngine is minted into an ApprovedTransaction; the
        returned tx_hash is "SIMULATED:<digest prefix>" (nothing is broadcast: the PolicyWallet signer sends
        real transactions).
        """
        with self._write():
            tx = self._validate_tx(to, amount, chain_id, data)
            now = self.clock()
            spent = self.ledger.spent_since(now - WINDOW_S)
            v = self.engine.authorize(tx.to, tx.value_wei, spent, now)
            if not v.allowed:
                return TransactionResult(
                    allowed=False,
                    reasons=v.reasons,
                    errors=v.errors,
                    explanation=self.engine.explain(v, spent_24h=spent),
                )
            if self.require_human_approval:
                if not isinstance(human_approval, TransactionApproval):
                    return TransactionResult(
                        allowed=False,
                        reasons=(),
                        errors=("missing_human_approval",),
                        explanation="Nothing was sent: this payment needs your approval before it can be signed.",
                    )
                if human_approval.tx_digest != tx.digest():
                    return TransactionResult(
                        allowed=False,
                        reasons=(),
                        errors=("approval_digest_mismatch",),
                        explanation="Nothing was sent: the approval does not match this payment. Review it and approve again.",
                    )
                if now >= human_approval.expires_at:
                    return TransactionResult(
                        allowed=False,
                        reasons=(),
                        errors=("approval_expired",),
                        explanation="Nothing was sent: the approval expired. Approve the payment again.",
                    )
                if (human_approval.tx_digest, human_approval.expires_at) in self._used_approvals:
                    return TransactionResult(
                        allowed=False,
                        reasons=(),
                        errors=("approval_already_used",),
                        explanation="this human approval was already used for a transaction",
                    )
            ticket = _mint_approved_transaction(tx, now)
            tx_hash = f"SIMULATED:{ticket.tx_digest[:16]}"
            self.ledger.record(now, tx.value_wei)
            self.sent.append((tx.to, tx.value_wei))
            if self.require_human_approval:
                self._used_approvals.add((human_approval.tx_digest, human_approval.expires_at))
            self.approved_tickets.append(ticket)
            return TransactionResult(
                allowed=True,
                reasons=v.reasons,
                errors=(),
                explanation="",
                tx=tx,
                tx_hash=tx_hash,
                ticket=ticket,
            )

    def _live(self) -> dict[str, tuple[Proposal, float]]:
        now = time.monotonic()
        return {k: v for k, v in self.pending.items() if now - v[1] <= PROPOSAL_TTL_S}

    def _drop(self, pid: str) -> None:
        self.pending.pop(pid, None)
        self._codes.pop(pid, None)

    def _expire(self) -> None:
        now = time.monotonic()
        for pid in [k for k, (_, t) in self.pending.items() if now - t > PROPOSAL_TTL_S]:
            self._drop(pid)


# Backwards-compatible alias for internal references
Signer = TransactionSecurityModule


def _parse_send(to_raw: Any, value_raw: Any) -> tuple[Address, Wei]:
    if (
        not isinstance(to_raw, str)
        or not isinstance(value_raw, str)
        or not value_raw.isdigit()
        or len(value_raw) > MAX_VALUE_DIGITS
    ):
        raise ValueError("to must be an address string and value_wei a decimal string")
    try:
        return parse_address(to_raw), Wei(int(value_raw, 10))
    except TypeErrorInPlan as e:
        raise ValueError(str(e)) from None
