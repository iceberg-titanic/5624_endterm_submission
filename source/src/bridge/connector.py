"""CedarConnector: the agent's interface to the in-process TransactionSecurityModule.

Checks CaMeL provenance labels, then invokes hardwired methods on TransactionSecurityModule.
Security invariant: CedarConnector has NO confirm_ui(), reject_ui(), confirm_rule(), reject_rule(), or commit().
"""

# TUNABLE PARAMETERS
from executor.check import SEND_TO_ALLOWED, SEND_AMOUNT_ALLOWED, SEND_GUARD_ALLOWED
from core import Label as _L

TRUSTED_CALLERS = frozenset({_L.PLLM, _L.SYSTEM})
PROPOSE_ALLOWED = frozenset({_L.PLLM, _L.USER})
AUTHORIZE_ALLOWED = SEND_TO_ALLOWED | SEND_AMOUNT_ALLOWED | SEND_GUARD_ALLOWED | {_L.SYSTEM}
QLLM_CONTENT = frozenset({_L.QLLM, _L.DOCUMENT, _L.PASTED, _L.UNTRUSTED_EMAIL, _L.TOOL})   # untrusted content allowed only via a Q-LLM extraction
UNTRUSTED_RECIPIENT_SOURCES = frozenset({_L.UNTRUSTED_EMAIL, _L.DOCUMENT, _L.PASTED, _L.QLLM})  # recipient must be a contact
UNTRUSTED_SOURCE_TEXT = ("Nothing was sent: the recipient or amount came from text I can't trust for payments. "
                         "Type them in your request, or use a saved contact.")
GENERIC_DENIAL_TEXT = "I couldn't prepare this request correctly, so nothing was done. Try again, or rephrase it."
NO_RULE_TEXT = "Nothing was sent: your spending rules did not allow this."
EMAIL_DENIED_TEXT = "I didn't read your email: your settings do not allow email access for this request."

from dataclasses import dataclass
from typing import Any

from core import Address, Label, Labeled, Wei, union
from signing.core import TransactionApproval, TransactionSecurityModule
from signing.conditions import PolicyRefusal
from signing.rules import PolicyError


class SendDenied(RuntimeError):
    """The TransactionSecurityModule refused the send."""


def _names(labels: frozenset[Label]) -> str:
    return ", ".join(sorted(l.value for l in labels))


def _request_labels(
    caller: object,
    inputs: tuple[object, ...],
    allowed: frozenset[Label],
    guard: frozenset[Label] = frozenset(),
) -> frozenset[Label]:
    if not isinstance(caller, Label):
        raise PolicyError(f"caller must be a Label, got {caller!r}")
    if caller not in TRUSTED_CALLERS:
        raise PolicyError(f"caller {caller.value!r} is not trusted to reach the transaction security module")
    if not all(isinstance(v, Labeled) for v in inputs):
        raise PolicyError("inputs must be Labeled values")
    if not isinstance(guard, frozenset) or not all(isinstance(l, Label) for l in guard):
        raise PolicyError("guard must be a frozenset of Label")
    # Each input and the guard are checked on their own labels (as executor.check does): a QLLM label on one of
    # them must not admit raw DOCUMENT / PASTED provenance on another.
    for part in (*(v.labels for v in inputs), guard):
        eff_allowed = (allowed | QLLM_CONTENT) if (allowed is AUTHORIZE_ALLOWED and _L.QLLM in part) else allowed
        bad = part - eff_allowed
        if bad:
            raise PolicyError(f"request derives from disallowed source(s): {_names(bad)}")
    labels = union(*inputs) | guard | {caller}
    bad = labels - (AUTHORIZE_ALLOWED | QLLM_CONTENT if allowed is AUTHORIZE_ALLOWED else allowed)
    if bad:
        raise PolicyError(f"request derives from disallowed source(s): {_names(bad)}")
    return labels


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    reasons: tuple[str, ...]
    errors: tuple[str, ...] = ()
    labels: frozenset[Label] = frozenset()
    explanation: str = ""

    def __bool__(self) -> bool:
        # A caller that writes `if not verdict:` must see a denial as falsy (a dataclass is always truthy).
        return self.allowed


@dataclass(frozen=True)
class Proposal:
    id: str
    readback: tuple[str, ...]
    loosens: bool
    cedar_json: str
    labels: frozenset[Label]


def _user_text(e: Exception) -> str:
    """What the owner sees for a refusal raised below the connector: the signer's own owner-facing text, the
    untrusted-source rule, or a generic line (programmer errors stay in Verdict.errors)."""
    if isinstance(e, PolicyRefusal):
        return str(e)
    if isinstance(e, PolicyError) and "disallowed source" in str(e):
        return UNTRUSTED_SOURCE_TEXT
    return GENERIC_DENIAL_TEXT


def _check_send_args(to: Any, amount: Any) -> None:
    if type(to) is not Address or type(amount) is not Wei:
        raise PolicyError("to must be an Address and amount a Wei")


class CedarConnector:
    def __init__(self, security_module: TransactionSecurityModule, *, validate_transfers=False):
        self.validate_transfers = validate_transfers
        if not isinstance(security_module, TransactionSecurityModule):
            raise TypeError("CedarConnector requires a TransactionSecurityModule instance")
        self.security_module = security_module

    def propose(self, edit: Labeled, *, caller: Label) -> Proposal:
        labels = _request_labels(caller, (edit,), PROPOSE_ALLOWED)
        p = self.security_module.propose_rule(edit.value)
        return Proposal(p.id, p.readback, p.loosens, p.cedar_json, labels)

    def is_authorized(
        self,
        to: Labeled,
        amount: Labeled,
        *,
        caller: Label,
        guard: frozenset[Label] = frozenset(),
        chain_id: int | None = None,
        data: str = "0x",
        recipient_is_untrusted_email: bool = False,
    ) -> Verdict:
        try:
            labels = _request_labels(caller, (to, amount), AUTHORIZE_ALLOWED, guard)
        except PolicyError as e:
            return Verdict(False, (), (str(e),), explanation=_user_text(e))
        try:
            _check_send_args(to.value, amount.value)
            # A recipient taken from untrusted content (email, a document or pasted text) is held to the same
            # Cedar rule: allowed only when it is a known contact.
            untrusted = recipient_is_untrusted_email or bool(to.labels & UNTRUSTED_RECIPIENT_SOURCES)
            v, explanation = self.security_module.check_send(to.value, amount.value, chain_id=chain_id, data=data, recipient_is_untrusted_email=untrusted)
            return Verdict(v.allowed, v.reasons, v.errors, labels, explanation)
        except (PolicyError, KeyError, TypeError, ValueError) as e:
            return Verdict(False, (), (str(e),), labels, _user_text(e))

    def is_email_action_authorized(self, action: str, authenticated: bool = True) -> Verdict:
        """Evaluate read-only email actions (search_emails, read_email) with Cedar."""
        try:
            v = self.security_module.authorize_email_action(action, authenticated=authenticated)
        except PolicyError as e:
            return Verdict(False, (), (str(e),), frozenset(), EMAIL_DENIED_TEXT)
        if v.allowed:
            return Verdict(True, v.reasons, v.errors, frozenset(), "")
        return Verdict(False, v.reasons, v.errors, frozenset(), EMAIL_DENIED_TEXT)

    def explain(self, verdict: Verdict) -> str:
        """Owner-facing reason for a denial. Diagnostics stay in verdict.reasons / verdict.errors."""
        return verdict.explanation or NO_RULE_TEXT

    def send_eth(
        self,
        to: Address,
        amount: Wei,
        *,
        chain_id: int | None = None,
        data: str = "0x",
        human_approval: TransactionApproval | None = None,
    ) -> str:
        try:
            _check_send_args(to, amount)
            res = self.security_module.execute_transaction(
                to,
                amount,
                chain_id=chain_id,
                data=data,
                human_approval=human_approval,
            )
        except PolicyError as e:
            raise SendDenied(_user_text(e)) from None
        if not res.allowed:
            raise SendDenied(res.explanation or NO_RULE_TEXT)
        return res.tx_hash or f"APPROVED:{res.tx.digest()[:16]}"

    def prepare_transfer(self, segments, plan, sends, extractions, wallet, step=None, token=None):
        """token: {"symbol", "units", "amount", "contract"} for an ERC-20 send (sends then holds base units as Wei).
        Cedar's ETH limits do not apply to it: the USDC limits are checked where the token action is prepared."""
        from access_layer import refused, validate_transfer
        chain_id = self.security_module.engine.chain_id
        wallet_chain = getattr(wallet, "chain_id", None)
        if type(wallet_chain) is int and wallet_chain and wallet_chain != chain_id:
            # Cedar, Stage 6 and the signer must all judge the same network.
            return refused("WRONG_CHAIN", f"Nothing was sent: your wallet is on chain {wallet_chain}, but your spending "
                                          f"rules are set for chain {chain_id}.")
        try:
            # Stage 6 has no view of the Cedar rulebook (P1/P2 read the session policy). Re-run Cedar here so a
            # review is never issued for a send the owner's rules block, whoever calls this.
            for to, amount in (sends if token is None else ()):
                v, explanation = self.security_module.check_send(to, amount)
                if not v.allowed:
                    return refused("CEDAR_POLICY", explanation or NO_RULE_TEXT)
        except PolicyError as e:
            return refused("CEDAR_POLICY", _user_text(e))
        try:
            return validate_transfer(segments, plan, sends, extractions, wallet, chain_id, step=step, token=token)
        except (ValueError, KeyError, TypeError, ArithmeticError) as e:
            if getattr(e, "code", None) == "HISTORY_UNAVAILABLE":   # policy_wallet.history.HistoryUnavailable
                return refused("HISTORY_UNAVAILABLE", str(e))
            return refused("INVALID_TRANSFER", "Nothing was sent: I couldn't confirm this payment matches your "
                                               "request. Try again, or rephrase it.")

    def current_rules(self) -> list[dict]:
        try:
            return self.security_module.current_rules()
        except PolicyError:
            return []
