"""Graph node: request_approval. Builds the preview and freezes digest + timestamps into state.

Separate from approve_node because LangGraph re-runs a node from the top when an interrupt resumes.
Anything computed before interrupt() inside approve_node (e.g. issued_at) would be recomputed on
resume, so the expiry window would never close. Storing it here makes it fixed.
"""

# TUNABLE PARAMETERS
AMOUNT_FLAGS_NEED_ACK = True   # executor/verifier warnings (amount not written with a unit, scaled by arithmetic, ...)
                               # must be ticked by the user one by one; False shows them without a required tick

import time

from security import Severity

from .models import ApprovalRequest, PreparedAction, digest, view_digest

APPROVAL_TTL_SECONDS = 300
INJECTION_ACK = "injection_suspected"


def build_request(state: dict, now: float) -> ApprovalRequest:
    prepared: PreparedAction = state["prepared"]
    injection = state.get("injection")
    sanitized = state.get("sanitized")
    d = digest(prepared)
    expires_at = now + APPROVAL_TTL_SECONDS
    if prepared.expires_at is not None:
        expires_at = min(expires_at, prepared.expires_at)

    required = list(dict.fromkeys(f.code for f in prepared.risk_flags if f.high))
    amount_flags = _amount_flags(state)   # the plan ran, but code saw something odd about an amount
    if AMOUNT_FLAGS_NEED_ACK:
        required += [c for c in dict.fromkeys(f["code"] for f in amount_flags) if c not in required]
    if injection is not None and injection.suspected:
        required.append(INJECTION_ACK)

    preview = {
        "grounding": _grounding(state),
        "action": prepared.action,
        "kind": prepared.kind,
        "summary": list(prepared.summary),
        "payload": prepared.payload,  # full, untruncated: full addresses, full calldata
        "risk_flags": [{"code": f.code, "high": f.high, "detail": f.detail, **({"content": f.content} if f.content else {})}
                       for f in prepared.risk_flags]
                      + amount_flags,
        "injection_flags": [
            {"code": f.code, "segment": f.segment, "source": f.source, "match": f.match}
            for f in (injection.flags if injection is not None else [])
        ],
        "input_warnings": [
            {"code": f.code, "detail": f.detail}
            for f in (sanitized.findings if sanitized is not None else [])
            if f.severity >= Severity.WARN
        ],
        "required_acks": required,
        "digest": d,
        "expires_at": expires_at,
    }
    return ApprovalRequest(d, now, expires_at, tuple(required), preview, view_digest(prepared))


def _grounding(state: dict) -> list[dict]:
    """Per field of the payment: the user's words it came from (ok) or none / different words (flag). See verify/trace.py."""
    from verify.trace import as_dicts
    return as_dicts(getattr(state.get("verify"), "trace", None) or ())


def _amount_flags(state: dict) -> list[dict]:
    """Executor warnings (core.Flag) and verifier warnings as approval risk flags."""
    out: dict[str, list[str]] = {}
    for f in getattr(state.get("exec"), "flags", None) or ():
        out.setdefault(f.code, []).append(f.message)
    for w in getattr(state.get("verify"), "warnings", None) or ():   # the checker's non-blocking findings
        out.setdefault(w.code, []).append(w.user_message)
    return [{"code": code, "high": AMOUNT_FLAGS_NEED_ACK, "detail": " ".join(dict.fromkeys(msgs))}
            for code, msgs in out.items()]


def request_approval_node(state: dict) -> dict:
    """Reads state["prepared"] (+ injection, sanitized for the preview). Writes state["approval_request"]."""
    return {"approval_request": build_request(state, time.time())}
