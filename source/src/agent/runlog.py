# TUNABLE PARAMETERS
from pathlib import Path

import app_paths

RUNS_DIR = app_paths.data("runs")  # <data dir>/runs/, gitignored in a checkout
MAX_CONTENT_CHARS = 20_000  # per input segment in the record; longer text is truncated
DIGEST_KEYS = ("sha256", "digest", "hash")   # keys whose 64-hex values are hashes, not keys: never redacted
KEEP_EMAIL_BODIES = False   # False: a fetched email body is stored as its sha256 and length only (privacy, audit G-01)
KEEP_DOCUMENT_BODIES = False   # False: a PDF document segment (and every echo of it) is stored as its sha256 and length only (BUG-022)
DOCUMENT_SCRUB_MIN_CHARS = 8   # echoes of a PDF body shorter than this are not string-replaced (they would corrupt unrelated text)
EMAIL_SENSITIVE_KEYS = frozenset({"body", "snippet", "subject", "from", "sender", "to", "cc", "bcc", "reply_to", "reply-to"})   # email fields stored as sha256 + length only (matched case-insensitively); id, threadId, date stay
EMAIL_DATE_YEARS = (1970, 2100)   # an email Date outside these years is not a date: it is stored as sha256 + length
EMAIL_DATE_MAX_CHARS = 64         # longest Date header text that is parsed at all
EMAIL_DATE_WORDS = frozenset({"mon", "tue", "wed", "thu", "fri", "sat", "sun", "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug",
                              "sep", "oct", "nov", "dec", "ut", "utc", "gmt", "z", "t", "est", "edt", "cst", "cdt", "mst", "mdt", "pst", "pdt"})   # the only words a stored Date may contain
EMAIL_SCRUB_MIN_CHARS = 8   # echoes of a non-body email field (subject, sender, ...) shorter than this are not string-replaced inside longer text

"""One JSON file per pipeline run: input, every stage's output, and the planner's plan.

Records contain the user's prompt text in plain form on local disk. Nothing is sent anywhere.
Anything that looks like a private key or seed phrase (security.secret_scan) is replaced by a marker in every
string of the record before it is returned or written; sanitize also rejects such input before any model runs.
"""

import dataclasses
import enum
import hashlib
import json


import at_rest
import os
import email.utils
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel

from llm import PLANNER_HOST, PLANNER_MODEL, QLLM_HOST, QLLM_MODEL
from executor.models import TransactionHistory
from security import Source, secret_scan, visible_text


def _stub(text: str) -> dict:
    return {"sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(), "chars": len(text)}


def _safe_email_date(value) -> str | None:
    """A Date header as canonical UTC `YYYY-MM-DDTHH:MM:SSZ`, or None unless the whole text is a plain date: a short
    string of digits, date punctuation and only month / weekday / zone words, that parses, in a sane year. The header
    is attacker text, so the original is never stored: only this canonical form, or a digest."""
    if not isinstance(value, str) or not 6 <= len(value) <= EMAIL_DATE_MAX_CHARS:
        return None
    if any(w.lower() not in EMAIL_DATE_WORDS for w in re.findall(r"[A-Za-z]+", value)) or re.search(r"[^A-Za-z0-9 ,:+\-()./]", value):
        return None
    try:
        dt = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError, OverflowError):
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt is None or not EMAIL_DATE_YEARS[0] <= dt.year <= EMAIL_DATE_YEARS[1]:
        return None
    dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _date_field(value):
    """What is stored for an email Date: the canonical timestamp, or the digest stub when it is not a plain date."""
    if value is None or (isinstance(value, dict) and set(value) == {"sha256", "chars"}):
        return value
    safe = _safe_email_date(value)
    return safe if safe is not None else _stub(value if isinstance(value, str) else str(value))


_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")


def _is_email(obj) -> bool:
    return isinstance(obj, dict) and "email_id" in obj


def _no_email_body(obj):
    """A fetched or listed email (a dict with email_id, or a list holding some) without its body, snippet, subject and
    address headers: each becomes {sha256, chars}. Ids, threadId and date stay."""
    if KEEP_EMAIL_BODIES:
        return obj
    if isinstance(obj, (list, tuple)):
        return [_no_email_body(v) for v in obj] if any(_is_email(v) or isinstance(v, (list, tuple)) for v in obj) else obj
    if not _is_email(obj):
        return obj
    out = {}
    for k, v in obj.items():
        if isinstance(k, str) and k.lower() == "date":
            v = _date_field(v)
        elif isinstance(k, str) and k.lower() in EMAIL_SENSITIVE_KEYS:
            if isinstance(v, str):
                v = _stub(v)
            elif isinstance(v, (list, tuple)) and v and all(isinstance(x, str) for x in v):
                v = _stub("\n".join(v))
        out[k] = v
    return out


def _emails_in(obj, depth: int = 4):
    """Every email dict held by a call argument or result (the dict itself, or in nested lists / dicts)."""
    if _is_email(obj):
        yield obj
    elif depth and isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _emails_in(v, depth - 1)
    elif depth and isinstance(obj, dict):
        for v in obj.values():
            yield from _emails_in(v, depth - 1)


def _email_secrets(calls) -> tuple[list[tuple[str, str]], list[tuple[str, int]]]:
    """What to find again in strings that echo a fetched email (trace values, Q-LLM prompts):
    whole-value forms [(str(original), str(scrubbed))] and field texts [(text, min_chars)], longest first."""
    wholes: dict[str, str] = {}
    fields: dict[str, int] = {}
    for c in calls:
        for labeled in (c.result, *(getattr(c, "args", None) or {}).values()):
            value = getattr(labeled, "value", None)
            found = list(_emails_in(value))
            if not found:
                continue
            if isinstance(value, (dict, list, tuple)):
                wholes[str(value)] = str(_no_email_body(value))
            for e in found:
                for k, v in e.items():
                    if isinstance(k, str) and k.lower() == "date" and isinstance(v, str) and v and _safe_email_date(v) is None:
                        fields.setdefault(v, 1)   # a hostile Date: also found as a bare string (trace values)
                    if not (isinstance(k, str) and k.lower() in EMAIL_SENSITIVE_KEYS):
                        continue
                    for text in ([v] if isinstance(v, str) else [x for x in v if isinstance(x, str)] if isinstance(v, (list, tuple)) else []):
                        if not text:
                            continue
                        fields.setdefault(text, 1 if k.lower() == "body" else EMAIL_SCRUB_MIN_CHARS)
                        header = {"sender": "From", "subject": "Subject"}.get(k.lower())
                        if header:   # the extractor prompt prepends these two header lines to the body
                            fields.setdefault(f"{header}: {text}", 1)
    return (sorted(wholes.items(), key=lambda kv: len(kv[0]), reverse=True),
            sorted(fields.items(), key=lambda kv: len(kv[0]), reverse=True))


def email_refs(calls) -> list[dict]:
    """The emails a run listed or read, by what is safe to keep: step, tool, id, date and the candidate addresses.
    Structured, so the UI can build an email card from a saved record that holds no sender, subject or body."""
    out, seen = [], set()
    for c in calls:
        if c.fn not in ("search_emails", "read_email"):
            continue
        for e in _emails_in(getattr(c.result, "value", None)):
            key = (c.step_id, e.get("email_id"))
            if key in seen:
                continue
            seen.add(key)
            out.append({"step": c.step_id, "fn": c.fn, "id": str(e.get("email_id")), "date": _date_field(e.get("date")),
                        "candidates": [a for a in (e.get("candidate_addresses") or ()) if isinstance(a, str) and _ADDRESS.fullmatch(a)]})
    return out


def _scrub_email_text(text: str, secrets_) -> str:
    wholes, fields = secrets_
    for orig, scrubbed in wholes:
        text = text.replace(orig, scrubbed)
    for f, min_chars in fields:
        if len(f) >= min_chars and f in text:
            marker = _body_marker(f)
            text = text.replace(repr(f), marker).replace(f, marker)
    return text


def _body_marker(text: str) -> str:
    """The sha256 + length marker that replaces a body in a string (same shape _scrub_trace writes)."""
    return str({"sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(), "chars": len(text)})


def _is_pdf(source, fmt) -> bool:
    return source in (Source.DOCUMENT, Source.DOCUMENT.value) and fmt == "pdf"


def _document_bodies(state: dict) -> list[str]:
    """Every text form of a PDF segment (raw, sanitized, display view), longest first, to find echoes of it."""
    found: set[str] = set()
    for s in state.get("raw_input") or []:
        if _is_pdf(s.source, s.format) and isinstance(s.content, str):
            found.add(s.content)
    san = state.get("sanitized")
    for s in (getattr(san, "segments", None) or []):
        if _is_pdf(s.source, s.format):
            found.update((s.text, visible_text(s.text)))
    return sorted((b for b in found if len(b) >= DOCUMENT_SCRUB_MIN_CHARS), key=len, reverse=True)


def _scrub_documents(obj, bodies: list[str]):
    """Replace every occurrence of a PDF body in any string of the record (spotlighted llm_input, Q-LLM prompts,
    StepRecord.value = str(...) of a value holding it, previews). repr() forms first: str(dict) prints them."""
    if isinstance(obj, str):
        for b in bodies:
            if b in obj or repr(b) in obj:
                marker = _body_marker(b)
                obj = obj.replace(repr(b), marker).replace(b, marker)
        return obj
    if isinstance(obj, dict):
        return {k: _scrub_documents(v, bodies) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_documents(v, bodies) for v in obj]
    return obj


def _jsonable(obj):
    obj = _no_email_body(obj)
    if isinstance(obj, BaseModel):
        return obj.model_dump()
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {k: _jsonable(v) for k, v in dataclasses.asdict(obj).items()}
    if isinstance(obj, enum.Enum):
        return obj.value
    if isinstance(obj, dict):
        return {k: _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, bytes):
        return f"<{len(obj)} bytes>"
    return obj


_BODY_MARKER = re.compile(r"\{'sha256': '[0-9a-f]{64}', 'chars': \d+\}")


def _redact_text(text: str) -> str:
    """secret_scan.redact, except a body marker's sha256 is a hash, not a key (it would read as a 64-hex private key)."""
    marks = _BODY_MARKER.findall(text)
    if not marks:
        return secret_scan.redact(text)
    out = secret_scan.redact(_BODY_MARKER.split(text)[0])
    for mark, rest in zip(marks, _BODY_MARKER.split(text)[1:]):
        out += mark + secret_scan.redact(rest)
    return out


def redact(obj, key: str = ""):
    """A copy of a JSON-able record with secret-looking text replaced (values under DIGEST_KEYS are kept)."""
    if isinstance(obj, str):
        return obj if any(d in key.lower() for d in DIGEST_KEYS) else _redact_text(obj)
    if isinstance(obj, dict):
        return {k: redact(v, str(k)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v, key) for v in obj]
    return obj


def _hidden_doc(segment) -> bool:
    return not KEEP_DOCUMENT_BODIES and _is_pdf(segment.source, segment.format)


def _runtime_guard_error(ex) -> str | None:
    """Why Prompt Guard could not screen a fetched email at run time (it never reaches state["prompt_guard"], which
    only holds the request-segment scan); read from the exec error the executor already raised, or None."""
    err = _error_record(getattr(ex, "error", None))
    if err is None:
        return None
    text = f"{err.get('code') or ''} {err.get('message') or ''}"
    return err["message"] if "prompt_guard" in text.lower().replace(" ", "_") and "could not scan" in text else None


def _prompt_guard_record(pg, runtime_error: str | None = None) -> dict:
    # "not_needed": no untrusted text, the classifier was correctly not loaded (not the same as "not installed").
    available = pg.model_sha256 is not None or any(v.status != "error" for v in pg.verdicts)
    verdicts = _jsonable(pg.verdicts)
    if not KEEP_DOCUMENT_BODIES:   # the excerpt is the start of the triggering text
        verdicts = [{**v, "excerpt": _body_marker(v["excerpt"])} if v.get("source") == "document" and v.get("excerpt") else v
                    for v in verdicts]
    out = {
        "suspected": pg.suspected,
        "verdicts": verdicts,
        "model_sha256": pg.model_sha256,
        "model_available": available if pg.verdicts else None,
        "model_status": "not_needed" if not pg.verdicts else ("available" if available else "unavailable"),
    }
    if runtime_error is not None:   # BUG-005: the classifier failed on a fetched email during the run
        out.update(model_available=False, model_status="unavailable", runtime_error=runtime_error)
    return out


def _input_content(s):
    if not KEEP_DOCUMENT_BODIES and _is_pdf(s.source, s.format) and isinstance(s.content, str):
        return _body_marker(s.content)
    return s.content[:MAX_CONTENT_CHARS] if isinstance(s.content, str) else _jsonable(s.content)


def build_record(state: dict, elapsed_s: float, label: str | None = None) -> dict:
    record = _build_record(state, elapsed_s, label)
    if not KEEP_DOCUMENT_BODIES:
        record = _scrub_documents(record, _document_bodies(state))
    return redact(record)


def _build_record(state: dict, elapsed_s: float, label: str | None = None) -> dict:
    now = datetime.now(timezone.utc)
    san, inj, pllm = state.get("sanitized"), state.get("injection"), state.get("pllm")
    pg = state.get("prompt_guard")
    ex, wallet = state.get("exec"), state.get("wallet")
    return {
        "run_id": now.strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:6],
        "created_at": now.isoformat(),
        "elapsed_s": round(elapsed_s, 3),
        "label": label,
        "model": {"planner": PLANNER_MODEL, "planner_host": PLANNER_HOST, "qllm": QLLM_MODEL, "qllm_host": QLLM_HOST},
        "hashes": None if pllm is None else {   # which prompt and schema produced this plan
            "planner_prompt_sha256": hashlib.sha256(pllm.system.encode()).hexdigest() if pllm.system else None,
            "planner_schema_sha256": getattr(pllm, "schema_sha256", "") or None},
        "input": [
            {"source": s.source.value,
             **({"format": s.format} if s.format else {}),
             "content": _input_content(s)}
            for s in state["raw_input"]
        ],
        "sanitize": None if san is None else {
            "decision": san.decision,
            "policy_version": san.policy_version,
            "glyphguard_version": san.glyphguard_version,
            "unicode_version": san.unicode_version,
            "inspection_previews": [_body_marker(s.text) if _hidden_doc(s) else visible_text(s.text) for s in san.segments],
            "segments": [{**d, "text": _body_marker(s.text)} if _hidden_doc(s) else d
                         for s, d in zip(san.segments, _jsonable(san.segments))],
            "findings": _jsonable(san.findings),
        },
        "injection": None if inj is None else {
            "suspected": inj.suspected,
            "flags": _jsonable(inj.flags),
            "llm_input": inj.llm_input,
        },
        "prompt_guard": None if pg is None else _prompt_guard_record(pg, _runtime_guard_error(ex)),
        "pllm": None if pllm is None else {
            "kind": pllm.kind,
            "plan": pllm.plan,
            "message": pllm.message,
            "error": getattr(pllm, "error", None),     # failed: the technical cause behind `message`
            "attempts": pllm.attempts,
            "raw_outputs": list(pllm.raw_outputs),
            "input": pllm.input,
            "prompts": list(pllm.prompts),
            "system": pllm.system,
            "edit": getattr(pllm, "edit", None),
            "intents": list(getattr(pllm, "intents", ())),
            "router": getattr(pllm, "router", None),   # router prompt, its JSON output, schema, seconds
            "ask": getattr(pllm, "ask", None),         # clarify: the fields asked for, for agent.answer_merge
        },
        "policy": _policy_record(state.get("policy")),
        "verify": _verify_record(state.get("verify")),
        "exec": None if ex is None else _exec_record(ex, wallet),
        # the interpreter's verdict (ALLOW / REJECT / CLARIFY ...) and its reply, so a CLARIFY can be answered
        "interpreter": None if not isinstance(review := state.get("wallet_review"), dict) else {
            "verdict": review.get("verdict"), "reply": review.get("reply"), "ask": review.get("ask")},
        **({"stage_timings": _jsonable(state["stage_timings"])} if state.get("stage_timings") is not None else {}),
        "approval": _approval_record(state),
        "stopped_at": _stopping_stage(state),
    }


def _approval_record(state: dict) -> dict | None:
    """Approval-stage fields: the decision, digests and which acknowledgements were required. No raw bodies:
    risk-flag `content` (source text the user read) and the transaction calldata are left out."""
    approval, prepared, request = state.get("approval"), state.get("prepared"), state.get("approval_request")
    if all(x is None for x in (approval, prepared, request)):
        return None
    out: dict = {}
    if approval is not None:
        out["decision"] = getattr(approval, "decision", None)
        out["approved_digest"] = getattr(approval, "digest", None)
        out["reason"] = getattr(approval, "reason", None)
        out["decided_at"] = getattr(approval, "decided_at", None)
        out["edited"] = bool(getattr(approval, "edit_text", None))
    if request is not None:
        acks = list(getattr(request, "required_acks", ()) or ())
        out["request"] = {"digest": getattr(request, "digest", None), "view_digest": getattr(request, "view_digest", None),
                          "expires_at": getattr(request, "expires_at", None), "required_acks": acks}
        # evaluate() approves only when every required acknowledgement was given
        out["acks_status"] = ("none_required" if not acks else
                              "acknowledged" if getattr(approval, "decision", None) == "approve" else "not_satisfied")
    if prepared is not None:
        from approval import digest as prepared_digest
        flags = [{"code": getattr(f, "code", None), "high": getattr(f, "high", None), "detail": getattr(f, "detail", None)}
                 for f in (getattr(prepared, "risk_flags", ()) or ())]
        try:
            pd = prepared_digest(prepared)
        except Exception:   # noqa: BLE001 - a checkpoint-restored object of another shape: the record is still written
            pd = None
        out["prepared"] = {"kind": getattr(prepared, "kind", None), "action": getattr(prepared, "action", None),
                           "digest": pd, "summary": list(getattr(prepared, "summary", ()) or ()), "risk_flags": flags}
    return out


def _stopping_stage(state: dict) -> str | None:
    """The stage that ended the run. state["stopped_at"] is overwritten by the terminal `respond` stub, so for that
    case (and a paused or declined approval) the stage is read from what the nodes left in state."""
    raw = state.get("stopped_at")
    approval, ex = state.get("approval"), state.get("exec")
    if approval is not None and getattr(approval, "decision", None) != "approve":
        return "approve"                      # rejected / edited / expired / invalid
    if (raw in (None, "interpret") and approval is None and state.get("prepared") is not None
            and getattr(ex, "status", None) in (None, "ok")):
        return "approve"                      # a prepared action waiting for the human's decision
    if raw != "respond":
        return raw
    verify, pllm, san = state.get("verify"), state.get("pllm"), state.get("sanitized")
    if verify is not None:
        return "verify_plan"
    if pllm is not None:
        return "pllm_plan"
    if san is not None and getattr(san, "decision", "pass") != "pass":
        return "sanitize"
    return raw


def _verify_record(v) -> dict | None:
    if v is None:
        return None
    issue = lambda i: {"code": i.code, "step": i.step_id, "message": i.user_message, "detail": i.feedback,  # noqa: E731
                       "repairable": i.repairable}
    return {"status": v.status, "message": v.message, "readback": list(v.readback), "canonical": list(v.canonical),
            "issues": [issue(i) for i in v.issues], "warnings": [issue(i) for i in v.warnings], "repaired": v.repaired,
            "first_issues": [issue(i) for i in v.first_issues],
            "grounding": _grounding_record(v)}


def _grounding_record(v) -> list[dict]:
    from verify.trace import as_dicts
    return as_dicts(getattr(v, "trace", None) or ())


def _policy_record(outcome) -> dict | None:
    if outcome is None:
        return None
    p = outcome.proposal
    return {"status": outcome.status, "error": outcome.error, "id": None if p is None else p.id, "labels": None if p is None else sorted(l.value for l in p.labels),
            "readback": None if p is None else list(p.readback),
            "loosens": None if p is None else p.loosens,
            "cedar_json": None if p is None else json.loads(p.cedar_json)}


def _json_safe(obj: Any) -> Any:
    """Recursively normalize objects into JSON-serializable primitives."""
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if isinstance(obj, dict):
        return {str(k): _json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [_json_safe(v) for v in obj]
    return str(obj)


def _labeled(t) -> dict:
    value = {"value": str(_no_email_body(t.value)), "labels": sorted(l.value for l in t.labels)}
    if isinstance(t.value, TransactionHistory):
        value["history"] = t.value.page
    elif isinstance(t.value, dict) and "have_enough_information" in t.value:
        value["extraction"] = _json_safe(t.value)
    return value


def _scrub_trace(trace, calls):
    """Step records hold str(result.value): a fetched email dict printed whole, body, snippet, subject and sender
    included. Each of those in the strings becomes the same sha256/length marker _no_email_body uses."""
    if KEEP_EMAIL_BODIES or not isinstance(trace, list):
        return trace
    found = _email_secrets(calls)
    return [{**rec, "value": _scrub_email_text(rec["value"], found)} if isinstance(rec, dict) and isinstance(rec.get("value"), str) else rec
            for rec in trace]


_CANDIDATE_BLOCK = re.compile(r"Candidate addresses:\n(.*?)\n\nDATA-", re.S)
_CANDIDATE_LINE = re.compile(r"^\[\d+\]: (0x[0-9a-fA-F]{40})$", re.M)


def _candidates_in(inputs) -> list[str]:
    """The addresses the Q-LLM was offered to choose from, read from the code-written block of its prompt (before the
    DATA marker, so a line forged inside the untrusted text is not counted)."""
    first = inputs[0] if isinstance(inputs, list) and inputs and isinstance(inputs[0], str) else ""
    m = _CANDIDATE_BLOCK.search(first)
    return [a for a in _CANDIDATE_LINE.findall(m.group(1)) if _ADDRESS.fullmatch(a)] if m else []


def _scrub_extractions(extractions: list[dict], calls) -> list[dict]:
    """ExtractionRecord.inputs are the exact Q-LLM prompts, the fetched email text inside them: same markers.
    (A PDF in them is scrubbed by build_record's _scrub_documents; pasted text is stored whole in `input` too.)"""
    if KEEP_EMAIL_BODIES:
        return extractions
    found = _email_secrets(calls)
    if not found[0] and not found[1]:
        return extractions
    return [{**e, **{k: [_scrub_email_text(x, found) if isinstance(x, str) else x for x in e[k]]
                     for k in ("inputs", "raw_outputs") if isinstance(e.get(k), list)}} for e in extractions]


def _error_record(err) -> dict | None:
    """The exec error; a checkpoint-restored one may be a plain string ("PlanError('[s1] c: m')")."""
    if err is None:
        return None
    if isinstance(err, str):
        return {"step": None, "code": None, "message": err}
    return {"step": getattr(err, "step_id", None), "code": getattr(err, "code", None), "message": getattr(err, "message", str(err))}


def _exec_record(ex, wallet) -> dict:
    extractions = [{**e, "candidates": _candidates_in(e.get("inputs"))}
                   for e in _scrub_extractions(_jsonable(ex.extractions), ex.calls)]
    return {
        "status": ex.status,
        "skipped_condition": ex.skipped_condition,
        "error": _error_record(ex.error),
        "denial": None if ex.denial is None else ex.denial.reason,
        "trace": _scrub_trace(_jsonable(ex.trace), ex.calls),
        "calls": [{"step": c.step_id, "fn": c.fn, "args": {k: _labeled(v) for k, v in c.args.items()},
                   "result": _labeled(c.result)} for c in ex.calls],
        "extractions": extractions,
        "emails": email_refs(ex.calls),
        "flags": [{"step": f.step_id, "code": f.code, "message": f.message} for f in ex.flags],
        "qllm_stats": qllm_stats(extractions),
        "would_send": [] if wallet is None else [{"to": str(to), "amount": str(amt), "wei": str(amt.value)}
                                                 for to, amt in wallet.would_send],
        "contacts": {} if wallet is None else {n: str(a) for n, a in wallet.contacts.items()},
    }


def qllm_stats(extractions: list[dict]) -> dict:
    """Per-run Q-LLM health: call counts by status and time spent. A rising `failed` share across runs
    means the model, its server or the prompt has degraded (scenario E4)."""
    n = len(extractions)
    count = lambda s: sum(1 for e in extractions if e.get("status") == s)    # noqa: E731
    failed = count("failed")
    return {"calls": n, "found": count("found"), "not_found": count("not_found"), "failed": failed,
            "failure_rate": round(failed / n, 3) if n else 0.0,
            "seconds": round(sum(e.get("seconds", 0.0) or 0.0 for e in extractions), 3)}


def recent_qllm_health(runs_dir: Path | None = None, limit: int = 50) -> dict:
    """qllm_stats summed over the newest `limit` run records (older records are recomputed from their
    extractions). Unreadable files are counted in `unreadable`, never raised."""
    total = {"runs": 0, "calls": 0, "found": 0, "not_found": 0, "failed": 0, "seconds": 0.0, "unreadable": 0}
    for path in list_runs(runs_dir, limit):   # None: RUNS_DIR as it is now (so a test can point it elsewhere)
        try:
            ex = json.loads(at_rest.read_text(path)).get("exec")
        except (OSError, ValueError):
            total["unreadable"] += 1
            continue
        if not ex or not ex.get("extractions"):
            continue
        s = ex.get("qllm_stats") or qllm_stats(ex["extractions"])
        total["runs"] += 1
        for k in ("calls", "found", "not_found", "failed", "seconds"):
            total[k] += s[k]
    total["failure_rate"] = round(total["failed"] / total["calls"], 3) if total["calls"] else 0.0
    total["seconds"] = round(total["seconds"], 3)
    return total


def save(record: dict, runs_dir: Path | None = None) -> Path:
    runs_dir = RUNS_DIR if runs_dir is None else runs_dir
    runs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = runs_dir / f"{record['run_id']}.json"
    record = redact(record)   # also covers fields added after build_record (payments, conversation)
    # ASCII escaping makes hidden characters visible on disk; records still contain sensitive text.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(at_rest.seal_for(path, json.dumps(record, indent=2, ensure_ascii=True)))
    return path


def list_runs(runs_dir: Path | None = None, limit: int = 50) -> list[Path]:
    runs_dir = RUNS_DIR if runs_dir is None else runs_dir
    if not runs_dir.exists():
        return []
    return sorted(runs_dir.glob("*.json"), reverse=True)[:limit]
