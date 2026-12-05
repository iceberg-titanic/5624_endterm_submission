"""Shared types for the sanitization tiers and executor.

Merges sanitization/models.py (Source, Severity, Segment, Finding, RawSegment, SanitizationResult)
with executor/models.py primitives (PlanError, StepRecord, ToolCall, ExtractionRecord, ExecResult).
"""

# TUNABLE PARAMETERS

from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any, Literal


class Source(str, Enum):
    """Where a piece of text came from. Set by the caller (UI), never inferred from content."""

    USER = "user"          # typed by the wallet owner: the only source allowed to supply action args
    PASTED = "pasted"      # pasted blob the user did not type
    DOCUMENT = "document"  # file contents
    WEB = "web"            # fetched page
    TOOL = "tool"          # output of an RPC/tool call


class Severity(IntEnum):
    """Ordered: the pipeline decision is the max severity across all findings."""

    INFO = 0     # recorded for audit / downstream nodes, no effect
    WARN = 1     # text was changed or looks odd; continue
    CLARIFY = 2  # ask the user before going further
    REJECT = 3   # stop the request

@dataclass(frozen=True)
class RawSegment:
    source: Source
    content: str | bytes
    format: Literal["pdf"] | None = None  # set by attachment ingress


@dataclass(frozen=True)
class Finding:
    tier: int
    code: str
    severity: Severity
    segment: int  # index into the segment list
    detail: str
    start: int | None = None
    end: int | None = None
    view: str = "raw"
    library_severity: str | None = None


@dataclass
class Segment:
    """Sanitized text. Later span checks (verify node) run against this text, not the raw input."""

    source: Source
    text: str
    format: Literal["pdf"] | None = None

    @property
    def trusted(self) -> bool:
        return self.source is Source.USER


@dataclass
class SanitizationResult:
    segments: list[Segment]
    findings: list[Finding] = field(default_factory=list)
    policy_version: str = "iceberg-unicode-1"
    glyphguard_version: str = "0.3.0"
    unicode_version: str = "18.0.0"

    @property
    def max_severity(self) -> Severity:
        return max((f.severity for f in self.findings), default=Severity.INFO)

    @property
    def decision(self) -> str:
        sev = self.max_severity
        if sev is Severity.REJECT:
            return "reject"
        if sev is Severity.CLARIFY:
            return "clarify"
        return "pass"


# --- Executor types ---

class PlanError(Exception):
    """Plan is malformed or a step failed. Ends the run with status 'error'."""

    def __init__(self, step_id: str | None, code: str, message: str):
        super().__init__(f"[{step_id}] {code}: {message}")
        self.step_id, self.code, self.message = step_id, code, message


@dataclass(frozen=True)
class StepRecord:
    id: str
    op: str
    value: str | None          # human-readable result; None when skipped
    labels: tuple[str, ...]
    skipped: bool = False


@dataclass(frozen=True)
class ToolCall:
    step_id: str
    fn: str
    args: dict[str, "Labeled"]
    result: "Labeled"


@dataclass(frozen=True)
class ExtractionRecord:
    """One Q-LLM call, for audit/UI. Never fed back to the planner."""
    step_id: str
    segment: int
    field: str
    question: str
    status: str                   # found | not_found | failed
    value: str | None
    raw_outputs: tuple[str, ...]
    error: str | None
    inputs: tuple[str, ...] = ()   # exact Q-LLM messages (contain the untrusted text)
    system: str = ""
    seconds: float = 0.0           # wall-clock of this Q-LLM call


@dataclass(frozen=True)
class Flag:
    """A warning the user must see at approval. The plan still runs: code noticed something odd about an
    amount (not a whole amount in the user's text, scaled by arithmetic, ...); it did not block."""
    code: str
    message: str               # code-written, shown to the user
    step_id: str | None = None


@dataclass
class ExecResult:
    status: Literal["ok", "denied", "error"]
    trace: list[StepRecord] = field(default_factory=list)
    calls: list[ToolCall] = field(default_factory=list)   # every tool call that ran, in order
    error: PlanError | None = None
    denial: Any = None   # policy.Denied (imported lazily to avoid circular deps)
    extractions: list[ExtractionRecord] = field(default_factory=list)
    flags: list[Flag] = field(default_factory=list)       # warnings for the approval screen; never blocking
    skipped_condition: str | None = None  # informational outcome when no conditional send ran
