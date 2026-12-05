"""Types for the approve phase.

PreparedAction is the contract between simulate (producer, not built yet), approve and execute.
The user approves its digest; execute recomputes the digest and refuses on any mismatch, so nothing
can change between "user saw it" and "wallet signed it".
"""

import hashlib
import json
from dataclasses import dataclass, field
from typing import Literal

Kind = Literal["tx", "message", "typed_data", "permission"]
Decision = Literal["approve", "reject", "edit", "expired", "invalid"]


@dataclass(frozen=True)
class RiskFlag:
    code: str     # e.g. first_time_recipient, address_poisoning, unlimited_approve
    high: bool    # high flags must be acknowledged one by one, no blind click-through
    detail: str
    content: str = ""   # source text the user must read before acknowledging (e.g. the invoice a Q-LLM read)


@dataclass(frozen=True)
class PreparedAction:
    kind: Kind
    action: str             # intent action name, e.g. prepare_send_eth
    payload: dict           # exactly what will be signed / applied; JSON-serializable
    summary: tuple[str, ...]  # decoded effects in plain words, e.g. "-0.5 ETH to 0x5290…"
    risk_flags: tuple[RiskFlag, ...] = ()
    expires_at: float | None = None


def digest(prepared: PreparedAction) -> str:
    """SHA-256 of canonical JSON of what will be signed. Local integrity binding, not an on-chain hash."""
    fields = {"kind": prepared.kind, "action": prepared.action, "payload": prepared.payload}
    if prepared.expires_at is not None:
        fields["expires_at"] = prepared.expires_at
    canonical = json.dumps(
        fields,
        sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def view_digest(prepared: PreparedAction) -> str:
    """SHA-256 of what the human reads about the action: summary lines and risk flags. digest() binds only what is
    signed (the signer computes it before risk flags are added); this one is frozen when the preview is built, so
    a summary or flag changed between preview and decision is refused (approval.node.evaluate)."""
    fields = {"summary": list(prepared.summary),
              "risk_flags": [[f.code, bool(f.high), f.detail] + ([f.content] if f.content else [])
                             for f in prepared.risk_flags]}
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass(frozen=True)
class ApprovalRequest:
    digest: str
    issued_at: float
    expires_at: float
    required_acks: tuple[str, ...]
    preview: dict  # what the UI shows; also the interrupt() payload
    view_digest: str = ""   # view_digest(prepared) when the preview was built; "" = not bound (older checkpoints)


@dataclass(frozen=True)
class ApprovalResult:
    decision: Decision
    digest: str | None     # set only when approved; execute must match it
    reason: str = ""
    edit_text: str | None = None
    decided_at: float = field(default=0.0)

    @property
    def approved(self) -> bool:
        return self.decision == "approve"
