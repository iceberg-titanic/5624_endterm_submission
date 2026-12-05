"""Graph node: approve. Pauses the graph with interrupt() until the human answers.

Needs a checkpointer to pause/resume: Must use InMemorySaver (in-process, nothing leaves the machine).
The resume value must come from the wallet UI, typed by the human. Never from the model.

Expected resume value:
    {"decision": "approve", "digest": "<digest shown in preview>", "acknowledged": ["<code>", ...]}
    {"decision": "reject"}
    {"decision": "edit", "edit_text": "<new request text>"}

Fails closed: malformed response, expired request, digest mismatch, or missing acknowledgement
all end as not approved.



We need to work more on this to ensure that approval covers every single thing.
There is a hash for each transaction which maps user approval to it but we need to take care attacks on this.
"""

import math
import time
from typing import Literal

from langgraph.types import interrupt
from pydantic import BaseModel, ConfigDict, ValidationError

from security import RawSegment, Source

from .models import ApprovalRequest, ApprovalResult, PreparedAction, digest, view_digest


class _Response(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    decision: Literal["approve", "reject", "edit"]
    digest: str | None = None
    acknowledged: list[str] = []
    edit_text: str | None = None


def evaluate(request: ApprovalRequest, prepared: PreparedAction, raw_response: object, now: float) -> ApprovalResult:
    def result(decision, reason, **kw) -> ApprovalResult:
        return ApprovalResult(decision, kw.pop("digest", None), reason, decided_at=now, **kw)

    try:
        resp = _Response.model_validate(raw_response)
    except ValidationError as e:
        return result("invalid", "Nothing was sent: the approval reply could not be read. Send the request again.")

    if not (math.isfinite(now) and math.isfinite(request.expires_at)) or now >= request.expires_at:   # NaN must fail closed (KI-023)
        return result("expired", "Nothing was sent: the approval window closed. Send the request again.")
    if digest(prepared) != request.digest:
        return result("invalid", "Nothing was sent: the payment changed after you saw it. Send the request again.")
    if request.view_digest and view_digest(prepared) != request.view_digest:
        return result("invalid", "Nothing was sent: the details or warnings changed after you saw them. Send the "
                                 "request again.")

    if resp.decision == "reject":
        return result("reject", "Nothing was sent: you declined it.")
    if resp.decision == "edit":
        if not resp.edit_text or not resp.edit_text.strip():
            return result("invalid", "Nothing was sent: your edit was empty. Type the changed request and try again.")
        return result("edit", "user edited the request", edit_text=resp.edit_text)

    if resp.digest != request.digest:
        return result("invalid", "Nothing was sent: what you approved does not match the payment shown. Send the "
                                 "request again.")
    missing = set(request.required_acks) - set(resp.acknowledged)
    if missing:
        return result("invalid", "Nothing was sent: you have not confirmed every warning on the approval card. Tick "
                                 "each one, then approve again.")
    return result("approve", "approved by user", digest=request.digest)


def approve_node(state: dict) -> dict:
    """Reads state["approval_request"], state["prepared"]. Writes state["approval"] (+ raw_input on edit)."""
    request: ApprovalRequest = state["approval_request"]
    response = interrupt(request.preview)
    approval = evaluate(request, state["prepared"], response, time.time())

    update: dict = {"approval": approval}
    if approval.decision == "edit":
        # New USER text replaces the old; untrusted context (pasted, web, ...) is kept.
        kept = [s for s in state["raw_input"] if s.source is not Source.USER]
        update["raw_input"] = [RawSegment(Source.USER, approval.edit_text), *kept]
    return update


def route_after_approve(state: dict) -> Literal["execute", "sanitize", "respond"]:
    decision = state["approval"].decision
    if decision == "approve":
        return "execute"
    if decision == "edit":
        return "sanitize"
    return "respond"
