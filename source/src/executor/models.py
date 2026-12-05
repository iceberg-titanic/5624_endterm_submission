# TUNABLE PARAMETERS

"""Data types shared by the executor parts: inputs (ExecContext), outputs (ExecResult) and errors."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from core.segments import ExecResult, ExtractionRecord, PlanError, Segment, StepRecord, ToolCall  # noqa: F401 - re-exported
from core.labels import Label, Labeled
from core.types import Address, Wei
from .check import COULD_NOT_PREPARE, Denied, Decision, check as _check_fn

@dataclass(frozen=True)
class TransactionHistory:
    """One page of a wallet's transaction history, as a get_transaction_history backend returns it."""
    page: dict

    def __str__(self) -> str:
        return f"{len(self.page['items'])} Sepolia history entries"


class StepError(PlanError):
    """A PlanError whose `message` is written for the user. `detail` keeps the technical cause for logs and
    debug views (it is part of str(e), never of `message`)."""

    def __init__(self, step_id: str | None, code: str, message: str, detail: str = ""):
        super().__init__(step_id, code, message)
        self.detail = detail
        if detail:
            self.args = (f"[{step_id}] {code}: {message} [{detail}]",)

    def __reduce__(self):
        return type(self), (self.step_id, self.code, self.message, self.detail)


def plan_bug(step_id: str | None, code: str, detail: str) -> StepError:
    """The plan itself is malformed (a planner mistake the user cannot fix): a generic message, cause in detail."""
    return StepError(step_id, code, COULD_NOT_PREPARE, detail)


class PolicyDenied(Exception):
    """A tool call was refused by policy. Ends the run with status 'denied'."""

    def __init__(self, denial: Denied):
        super().__init__(denial.reason)
        self.denial = denial


class ExtractResult(Protocol):
    """What ctx.extract returns (agent.qllm.Extraction satisfies this). Typed here so the
    interpreter does not import the Q-LLM package."""
    status: str
    value: Any
    raw_outputs: tuple[str, ...]
    error: str | None


GetBalance = Callable[[Address], Wei]
SendTransaction = Callable[[Address, Wei], Any]
ExtractFn = Callable[[str, str, str], ExtractResult]   # (untrusted text, field, question)
PolicyCheck = Callable[[str, Mapping[str, Labeled], frozenset[Label]], Decision]
ScreenFn = Callable[[int, str], "str | None"]          # (segment index, text) -> reason to refuse, or None


@dataclass
class ExecContext:
    segments: Sequence[Segment]
    own_address: Address
    contacts: Mapping[str, Address]       # names are matched case-insensitively
    get_balance: GetBalance
    send_transaction: SendTransaction     # its return value is passed through untouched
    check: PolicyCheck = _check_fn
    extract: ExtractFn | None = None      # Q-LLM; None -> plans with extract steps end in error
    screen: ScreenFn | None = None        # Prompt Guard gate before each Q-LLM call; None -> no gate
    screen_tool_text: Callable[[str], "str | None"] | None = None   # same gates for an email body read at runtime
    # wallet tools; None -> the tool ends the plan with an error
    get_transaction_history: Callable[[Address], TransactionHistory] | None = None
    estimate_transfer_fee: Callable[[Address, Wei], Wei] | None = None
    execute_asset: Callable[[str, dict], Any] | None = None   # (tool name, resolved args) -> result
    search_emails: Callable[[str, int], list[dict]] | None = None
    read_email: Callable[[str], dict[str, Any]] | None = None
    extract_email_payment: Any | None = None
    validate_send: Callable[[Any, str, Address, Wei], Any] | None = None   # inline deterministic transfer validation (ETH: (ex, sid, to, wei); ERC-20: same plus token=<spec dict>)
    wallet_action: Callable[[str, dict], Any] | None = None   # PolicyWallet tools (policy_wallet.specs); None -> unavailable
    edit_contact: Callable[[str, dict], Any] | None = None    # session address-book edits (policy_wallet.contact_edit)
    send_with_fee_condition: Callable[[Any, str, Address, Wei], Any] | None = None
