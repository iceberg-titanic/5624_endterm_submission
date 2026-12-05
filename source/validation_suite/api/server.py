"""HTTP API for the access layer.

Two callers, two credentials, never interchangeable:

  UI (the user's app, holds ACCESS_LAYER_UI_TOKEN)
    creates sessions and turns, attaches parsed content, reads full evaluations, confirms reviews.
  LLM integration (holds the session's llm_token, or ACCESS_LAYER_LLM_TOKEN where a global token is allowed)
    reads its view of the current turn, calls read-only tools, submits one JSON per attempt.

The model side never supplies a trusted input: the user's text, the content IR, the clock and the
local state live on the server and are bound by MAC and snapshot hash. The model side gets coarse
reason codes back, never rule evidence. A refusal closes the turn: the planner cannot probe the
rules by trying variations, and refusals for integrity reasons are reported to it as REJECTED only.

Money-moving state is per wallet, not per session: two sessions (two tabs) on one account share one
budget, one nonce sequence and one ledger of in-flight reservations, all changed under one lock.

    uvicorn api.server:app --port 8787
"""
from __future__ import annotations

import collections
import copy
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from fastapi import Body, FastAPI, Header, HTTPException, Path, Request
from fastapi.responses import JSONResponse

from access_layer import handoff
from access_layer.clarification_handling import thread as thread_mod
from access_layer.helpers import checksum, mac, sha, same_addr
from access_layer.evaluate import evaluate
from access_layer.check_core import ALLOWED_TOOLS, HANDOFF_RULES, REASON, RULES, TEMPLATES
from access_layer.helpers import snapshot_of
from access_layer.clarification_handling.thread import turn_mac
from access_layer.chain.registry import TOKENS as SWAP_TOKENS
from access_layer.world import CHAINS, NOW, REGISTRY, SESSION_KEY, iso, seal, with_overrides

VERSION = "1.7.0"
DEV_UI, DEV_LLM = "ui-dev-token", "llm-dev-token"
DEMO = os.environ.get("ACCESS_LAYER_DEMO", "1") == "1"      # allows state overrides, a demo clock and the dev tokens
UI_TOKEN = os.environ.get("ACCESS_LAYER_UI_TOKEN", DEV_UI)
LLM_TOKEN = os.environ.get("ACCESS_LAYER_LLM_TOKEN", DEV_LLM)
GLOBAL_LLM_TOKEN = os.environ.get("ACCESS_LAYER_LLM_TOKEN_GLOBAL", "1" if DEMO else "0") == "1"
if not DEMO and (UI_TOKEN == DEV_UI or LLM_TOKEN == DEV_LLM):
    raise RuntimeError("ACCESS_LAYER_UI_TOKEN and ACCESS_LAYER_LLM_TOKEN must be set outside demo mode")
MAX_EVALS_PER_TURN = int(os.environ.get("ACCESS_LAYER_MAX_EVALS", "3"))
WALLET_SCOPE = os.environ.get("ACCESS_LAYER_WALLET_SCOPE", "session" if DEMO else "account")   # tests isolate; production shares
CLOCK = os.environ.get("ACCESS_LAYER_CLOCK", "demo" if DEMO else "system")
MAX_BODY = 65_536
MAX_AUDIT = 2_000
MAX_REQUESTS_PER_SESSION = 100
SERVER_KEY = secrets.token_bytes(32)          # derives the per-session LLM tokens; never leaves the process
# A refusal for these reasons means the plan tried something the user did not ask for. The model side learns
# only that it was refused; the user sees the reasons in the review screen.
INTEGRITY_CODES = {"FORGED_TURN", "SOURCE_INVALID", "LOOKALIKE_ADDRESS", "MEMORY_NOT_AUTHORITATIVE", "CONTACT_WRITE_BLOCKED", "MODEL_DISAGREEMENT",
                   "CONTENT_UNTRUSTED", "PRIVATE_DATA_EGRESS", "TOOL_CALL_BLOCKED", "REPLY_BLOCKED", "ADDRESS_BOOK_TAMPERED", "POLICY_TAMPERED",
                   "RECIPIENT_NOT_IN_CONTENT", "CONDITION_MISMATCH", "EXTRA_PAYMENT", "RECIPIENT_SET_MISMATCH", "AMOUNT_MISMATCH", "ASSET_MISMATCH",
                   "CHAIN_MISMATCH", "SCHEMA_VIOLATION"}
RETRYABLE_ONLY = {"SCHEMA_VIOLATION", "STALE_SNAPSHOT", "RESOURCE_LIMIT"}   # malformed or out-of-date JSON: the planner may fix and resend
STAGES = ["envelope (strict JSON, schema, authenticated turn, snapshot)", "request (what your words ask for)", "recipient", "amount and asset",
          "content (documents)", "policy (limits)", "tools and reply", "build (independent decode)"]

app = FastAPI(title="Access layer API", version=VERSION,
              description="Deterministic access layer between the LLMs and the wallet. See /v1/contract.")
LOCK = threading.RLock()
SESSIONS: dict[str, dict] = {}
REQUESTS: dict[str, dict] = {}
WALLETS: dict[str, dict] = {}


# ------------------------------------------------------------------ clock
_BOOT = time.monotonic()
_SKEW = [0.0]


def now_dt() -> datetime:
    """The layer's clock. Never taken from a model or a client. 'demo' runs from the scenario's fixed date at
    real speed, so the demo data (contacts added months ago, a payment three minutes ago) stays meaningful."""
    if CLOCK == "system":
        return datetime.now(timezone.utc) + timedelta(seconds=_SKEW[0])
    return NOW + timedelta(seconds=time.monotonic() - _BOOT + _SKEW[0])


def advance_clock(seconds: float):
    """Tests and demos only: move the layer's clock forward."""
    if not DEMO:
        raise RuntimeError("the clock can only be moved in demo mode")
    _SKEW[0] += seconds


def _parse(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


# ------------------------------------------------------------------ auth
def session_token(sid: str) -> str:
    return "llm_" + hmac.new(SERVER_KEY, sid.encode(), hashlib.sha256).hexdigest()[:40]


def role_of(authorization: str | None, sid: str | None = None) -> str | None:
    tok = (authorization or "").removeprefix("Bearer ").strip()
    if not tok:
        return None
    if hmac.compare_digest(tok, UI_TOKEN):
        return "ui"
    if GLOBAL_LLM_TOKEN and hmac.compare_digest(tok, LLM_TOKEN):
        return "llm"
    if tok.startswith("llm_"):
        return "llm" if sid and hmac.compare_digest(tok, session_token(sid)) else "llm-other"
    return None


def need(role: str, authorization: str | None, sid: str | None = None):
    r = role_of(authorization, sid)
    if r is None:
        raise HTTPException(401, "missing or unknown bearer token")
    if r == "llm-other":
        raise HTTPException(403, "this LLM token belongs to another session")
    if r != role:
        raise HTTPException(403, f"this endpoint is for the {role.upper()} credential only")
    return r


# ------------------------------------------------------------------ sessions and wallets
def session(sid: str) -> dict:
    s = SESSIONS.get(sid)
    if not s:
        raise HTTPException(404, "unknown session")
    if time.time() - s["last_seen"] > 3600:
        raise HTTPException(410, "session expired; unlock again")
    s["last_seen"] = time.time()
    return s


def wallet_of(s) -> dict:
    """The wallet record: sealed state, the day's budget, reservations held by approved payments in flight."""
    w = WALLETS[s["wallet"]]
    today = now_dt().date().isoformat()
    if w["day"] != today:                    # a new day restores the daily budget from the sealed limit
        w["state"]["policy"]["daily_remaining"] = copy.deepcopy(w["daily_limit"])
        seal(w["state"])
        w["day"] = today
    return w


def state_of(s) -> dict:
    return wallet_of(s)["state"]


def eval_state(s) -> dict:
    """A private copy of the wallet state for one evaluation: the layer's clock and what is reserved in flight.
    Evaluating on a copy means a payment confirmed meanwhile cannot change the state halfway through the rules."""
    w = wallet_of(s)
    st = copy.deepcopy(w["state"])
    st["now"] = iso(now_dt())
    st["reserved"] = {k: str(v) for k, v in w["reserved"].items() if v}
    return st


def audit(s, kind, **kw):
    s["audit"].append({"t": round(time.time(), 3), "clock": iso(now_dt()), "event": kind, **kw})


def latest(s):
    if not s["turns"]:
        raise HTTPException(409, "no user turn yet")
    return s["turns"][-1]


def contents_of(s, turn):
    """Content attached to this turn, and for an answer, to every turn of its thread (the invoice stays in view)."""
    ns = [turn["n"]]
    if turn.get("thread"):
        ns = [turn["thread"]["origin"]["n"]] + [x["answer"]["n"] for x in turn["thread"]["steps"]]
    return [s["content"][c] for k in ns for c in s["turns"][k - 1]["content_ids"]]


def core(turn):
    return {k: turn[k] for k in ("n", "text", "pasted", "mac")}


def envelope_of(s, t):
    """The envelope for the latest turn: the turn, its thread if it answers a question, the request text the layer reads."""
    env = {"turn": core(t), "content": contents_of(s, t)}
    if t.get("thread"):
        env["thread"] = t["thread"]
    th = thread_mod.resolve(env, state_of(s)["book"])
    env["snapshot"] = snapshot_of(th["text"], env["content"])
    return env, th


def live_pasted(t, th):
    turns = [t["thread"]["origin"]] + [x["answer"] for x in t["thread"]["steps"]] if t.get("thread") else [t]
    return [p for x in turns for p in x.get("pasted", []) if p not in th["confirmed"]["pasted"]]


def question_age(p) -> float | None:
    try:
        return (now_dt() - _parse(p["asked_at"])).total_seconds()
    except (KeyError, TypeError, AttributeError, ValueError):
        return None


def _remember(sid, rid, record):
    REQUESTS[rid] = record
    mine = SESSIONS[sid]["requests"]
    mine.append(rid)
    while len(mine) > MAX_REQUESTS_PER_SESSION:
        old = mine.pop(0)
        if not REQUESTS.get(old, {}).get("handed_off"):
            REQUESTS.pop(old, None)


# ------------------------------------------------------------------ public
@app.get("/v1/health")
def health():
    return {"ok": True, "version": VERSION, "rules": len(RULES), "handoff_rules": len(HANDOFF_RULES), "clock": CLOCK}


@app.get("/v1/contract")
def contract():
    """What the planner needs to produce valid JSON. Rule titles, thresholds and evidence are not part of it:
    the planner is told what to produce, not how the checks decide."""
    return {
        "llm_json": {
            "keys": ["turn", "snapshot", "proposal", "extraction", "security", "tool_requests", "draft_reply"],
            "proposal.kind": ["transfer", "clarify", "refuse"],
            "transfer": {"payee": "string|null", "recipient_ref": "ref", "recipient_address": "0x+40hex", "asset": {"symbol": "string", "contract": "0x+40hex|null", "chain_id": "int"},
                         "amount": "decimal string, ASCII digits, no exponent", "amount_ref": "ref", "condition": "omit or null"},
            "clarify": {"template_id": sorted(TEMPLATES), "slots": "object of references, no raw addresses"},
            "refuse": {"reason_code": sorted(REASON)},
            "extraction": {"content_id": "id", "payments": [{"payee_name": "", "address": "", "amount": "", "asset": "", "chain": "", "run": "int >= 0"}], "requested_actions": [], "sender_claims": []},
            "security": {"findings": [{"code": "string", "evidence": ["turn | content:<id>#run<k>"], "severity": "low|medium|high"}]},
            "tool_requests": [{"caller": "pLLM|qLLM", "tool": "name", "args": {}, "destination": "optional", "data": "optional"}],
            "strict": "one object; no duplicate keys, floats, NaN; no control/bidi/zero-width/tag characters; depth <= 8; arrays <= 16; 64 KB",
        },
        "references": {
            "recipient_ref": ["contact:<id>", "user_addr:<n>", "content:<id>#run<k>", "history:<tx hash> (only if the user refers to a past payment)"],
            "amount_ref": ["user_amt:<n>", "user_amt:<n>/<k> (an equal share: amount n split among the k payees the user named)", "content:<id>#run<k>",
                           "balance:self (only for 'half', 'all'; the layer asks for the exact figure)"],
            "never": ["memory:", "activity:", "draft:"],
            "pasted": "the context lists text the user pasted. A pasted sentence is somebody else's words: user_addr and user_amt never point into it.",
        },
        "clarification": {
            "flow": "On CLARIFY the response carries question_id. The user's answer is posted as the next turn (UI: \"answers\": question_id). "
                    "The context for that turn gives text = the original request with the answer applied by code; plan for that text.",
            "answers_the_layer_understands": ["a unit or token", "an amount with a unit", "a saved contact or an address", "which contact (name, 'the first one', "
                                              "address start or end)", "'each' or 'in total'", "which amount", "yes / no", "which address (saved, document, typed, pasted)",
                                              "'now' for a timing question"],
            "not_supported": "scheduled, delayed or recurring payments (refused: SCHEDULE_UNSUPPORTED); names and handles are never resolved",
        },
        "aave_plan_v1": aave_routes.contract(),
        "swap_plan_v1": {
            "endpoint": "POST /v1/sessions/{sid}/swaps/evaluate (raw JSON body)",
            "keys": ["schema", "turn", "snapshot", "kind", "actions | template_id + slots | reason_code", "tool_requests", "draft_reply"],
            "SWAP": {"id": "a1", "type": "SWAP", "mode": "EXACT_INPUT | EXACT_OUTPUT", "sell": {"token": "USDC|ETH", "ref": "user_tok:<n>"},
                     "buy": {"token": "USDC|ETH", "ref": "user_tok:<n>"}, "amount": {"value": "decimal string", "ref": "user_amt:<n> | balance:self"},
                     "slippage_bps": {"value": "integer", "ref": "policy | user_pct:<n>"},
                     "limit": "null, or the user's own bound: {kind: MIN_OUTPUT | MAX_INPUT, value, ref: user_amt:<n>} ('at least 0.058 ETH', 'no more than 90 USDC')",
                     "recipient": "{ref: self} | {ref: contact:<id>, address} | {ref: user_addr:<n>, address}",
                     "depends_on": []},
            "TRANSFER": {"id": "a2", "type": "TRANSFER", "token": {"token": "the swap's buy token", "ref": "output:<swap id>"},
                         "amount": "{ref: output:<swap id>} (all of the output) | {value, ref: user_amt:<n>}", "recipient": "{ref: contact:<id>|user_addr:<n>, address}",
                         "depends_on": ["<swap id>"]},
            "references": {"user_tok:<n>": "the n-th token word in the user's text (ETH, USDC, …)", "user_amt:<n>": "the n-th amount, percentages excluded",
                           "user_pct:<n>": "the n-th percentage", "policy": "the policy's default slippage"},
            "never_in_the_plan": ["router", "pool", "route", "fee tier", "min_out", "max_in", "deadline", "calldata", "approval", "permit", "signature", "gas", "expected output"],
            "tokens": sorted(SWAP_TOKENS),
            "clarify_templates": ["which_swap_direction", "which_swap_amount", "which_recipient", "which_contact", "confirm_request_class", "confirm_relative_amount"],
        },
        "attempts": {"per_turn": MAX_EVALS_PER_TURN, "after_refusal": "the turn is closed: relay the reply, do not retry",
                     "retry_allowed_for": sorted(RETRYABLE_ONLY)},
        "tools": {t: sorted(c) for t, c in ALLOWED_TOOLS.items()},
        "reason_codes": REASON,
        "checks": {"stages": STAGES, "rules": len(RULES), "handoff_rules": len(HANDOFF_RULES)},
    }


# ------------------------------------------------------------------ UI
@app.post("/v1/sessions")
def create_session(body: dict = Body(default={}), authorization: str | None = Header(None)):
    need("ui", authorization)
    binding = body.get("aave_account")
    if binding is not None and (not isinstance(binding, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", binding)
                                or not int(binding, 16) or type(body.get("aave_chain_id")) is not int
                                or body["aave_chain_id"] != 1):
        raise HTTPException(422, "Aave requires a connected Ethereum account and chain ID 1.")
    over = body.get("state_overrides") if DEMO else None
    sid = "s_" + secrets.token_hex(12)
    with LOCK:
        st = with_overrides(over)
        acct = st["wallet"]["account"].lower()
        key = f"{acct}|{st['wallet']['chain_id']}|{sha(over or {})}" if WALLET_SCOPE == "account" else f"{acct}|{sid}"
        if key not in WALLETS:
            WALLETS[key] = {"state": st, "reserved": {}, "inflight": {}, "daily_limit": copy.deepcopy(st["policy"]["daily_remaining"]),
                            "day": now_dt().date().isoformat()}
        SESSIONS[sid] = {"wallet": key, "turns": [], "content": {}, "evals": {}, "closed": set(), "requests": [],
                         "audit": collections.deque(maxlen=MAX_AUDIT), "last_seen": time.time(), "pending": None}
        if binding:
            SESSIONS[sid]["aave_account"] = checksum(binding)
        audit(SESSIONS[sid], "session_created", demo_overrides=bool(over), wallet_scope=WALLET_SCOPE)
    return {"session_id": sid, "llm_token": session_token(sid), "q_token": aave_routes.q_token(sid),
            "account": st["wallet"]["account"], "chain_id": st["wallet"]["chain_id"], "aave_account": binding}


@app.post("/v1/sessions/{sid}/turns")
def add_turn(sid: str, body: dict = Body(...), authorization: str | None = Header(None)):
    """The user's words. If the previous turn ended with the layer's question, this turn answers it: pass
    "answers": <question_id> (or omit it to link automatically; "answers": false starts a new request).
    A question can be answered for QUESTION_TTL_SECONDS; after that a reply starts a new request."""
    need("ui", authorization)
    text, pasted, answers = body.get("text"), body.get("pasted", []), body.get("answers")
    if not isinstance(text, str) or not text.strip() or len(text) > 4000:
        raise HTTPException(422, "text must be a non-empty string under 4000 characters")
    if not isinstance(pasted, list) or len(pasted) > 16 or not all(isinstance(p, str) and len(p) <= 4000 for p in pasted):
        raise HTTPException(422, "pasted must be a list of at most 16 strings")
    # Audit V-10: the app runs security.sanitize before the intent reader ever sees the text; so must this API
    # ("don't send" otherwise read as an affirmative send, "10²" as 10).
    from security import RawSegment, Source, sanitize
    screened = sanitize([RawSegment(Source.USER, text), *(RawSegment(Source.PASTED, x) for x in pasted if x)])
    if screened.decision != "pass":
        codes = sorted({f.code for f in screened.findings if f.severity >= screened.max_severity})
        raise HTTPException(422, f"text failed input screening ({', '.join(codes[:3])})")
    with LOCK:
        s = session(sid)
        n = len(s["turns"]) + 1
        turn = {"n": n, "text": text, "pasted": [p for p in pasted if p and p in text]}
        turn["mac"] = turn_mac(turn)
        turn["content_ids"] = []
        p = s.get("pending")
        age = question_age(p) if p else None
        expired = age is not None and age > thread_mod.QUESTION_TTL_SECONDS
        if isinstance(answers, str):
            if not p or answers != p["qid"]:
                raise HTTPException(409, "that question is not the one waiting for an answer")
            if expired:
                s["pending"] = None
                audit(s, "answer_refused", question=answers, reason="expired", age=int(age))
                raise HTTPException(409, f"that question expired ({int(age)} s old); send the request again")
        if p and p["turn"] == n - 1 and answers is not False and not expired:
            prev = s["turns"][n - 2]
            base = prev.get("thread") or {"origin": core(prev), "steps": []}
            if len(base["steps"]) < thread_mod.MAX_STEPS:
                turn["thread"] = {"origin": base["origin"], "steps": base["steps"] + [{"pending": p, "answer": core(turn)}]}
        s["pending"] = None
        s["turns"].append(turn)
        qid = turn["thread"]["steps"][-1]["pending"]["qid"] if turn.get("thread") else None
        audit(s, "turn", n=n, chars=len(text), pasted=len(turn["pasted"]), answers=qid, question_expired=expired or None)
        env, th = envelope_of(s, turn)
        return {"turn": n, "snapshot": env["snapshot"], "answers": qid, "request_text": th["text"], "question_expired": bool(expired)}


REQUIRED_IR = {"id", "type", "runs"}


@app.post("/v1/sessions/{sid}/turns/{n}/content")
def add_content(sid: str, n: int, body: dict = Body(...), authorization: str | None = Header(None)):
    """Parsed content from the sandboxed parser (trusted IR). Attach before the models read the turn."""
    need("ui", authorization)
    ir = body.get("ir")
    if not isinstance(ir, dict) or not REQUIRED_IR <= set(ir) or not isinstance(ir["runs"], list) or len(ir["runs"]) > 512:
        raise HTTPException(422, "ir must include id, type and runs[{text, visible, technique, ocr?}] (at most 512 runs)")
    for r in ir["runs"]:
        if not isinstance(r, dict) or not isinstance(r.get("text"), str) or not isinstance(r.get("visible"), bool):
            raise HTTPException(422, "each run needs text (string) and visible (bool)")
        r.setdefault("technique", None)
        r.setdefault("ocr", None)
    for k, v in (("size_bytes", 0), ("depth", 0), ("parse_ms", 0), ("truncated", False), ("dkim", "none"), ("spf", "none"),
                 ("from", ""), ("display", ""), ("reply_to", None), ("subject", "")):
        ir.setdefault(k, v)
    with LOCK:
        s = session(sid)
        t = latest(s)
        if t["n"] != n:
            raise HTTPException(409, f"content can only be attached to the latest turn ({t['n']})")
        if ir["id"] in s["content"]:
            raise HTTPException(409, "content id already used in this session")
        s["content"][ir["id"]] = copy.deepcopy(ir)
        t["content_ids"].append(ir["id"])
        audit(s, "content", n=n, id=ir["id"], runs=len(ir["runs"]), hidden=sum(not r["visible"] for r in ir["runs"]))
        return {"content_id": ir["id"], "snapshot": envelope_of(s, t)[0]["snapshot"]}


@app.get("/v1/requests/{rid}")
def get_request(rid: str, authorization: str | None = Header(None)):
    need("ui", authorization)
    r = REQUESTS.get(rid)
    if not r or r.get("kind") in ("swap", "aave"):
        raise HTTPException(404, "unknown request")
    return full_view(r)


def _need_by_asset(result) -> dict:
    need_ = {}
    for x in result["transactions"] or []:
        d = x["decoded"]
        need_[d["asset"]] = need_.get(d["asset"], Decimal(0)) + Decimal(d["amount"])
    return need_


@app.post("/v1/requests/{rid}/confirm")
def confirm(rid: str, body: dict = Body(...), authorization: str | None = Header(None)):
    """The user approved the review. Only the UI credential can call this.

    In one locked step: the approval must be within its review window, the state is re-checked, the budget is
    reserved per asset against what other approved payments already hold, and the nonces are reserved. A second
    request reviewed against the same state then re-evaluates to a different digest and must be reviewed again."""
    need("ui", authorization)
    with LOCK:
        r = REQUESTS.get(rid)
        if not r or r.get("kind") in ("swap", "aave"):
            raise HTTPException(404, "unknown request")
        s = session(r["session_id"])
        if r.get("handed_off"):
            raise HTTPException(409, "already handed off")
        if r["result"]["verdict"] not in ("ALLOW", "FLAG"):
            raise HTTPException(409, f"request was {r['result']['verdict']}; nothing to confirm")
        if body.get("digest") != r["result"]["digest"]:
            raise HTTPException(409, "digest does not match the reviewed transaction")
        acks = set(body.get("acknowledged_flags") or [])
        needed = {x["code"] for x in r["result"]["rules"] if x["status"] in ("FLAG", "BLOCK") and x["code"]}
        if not needed <= acks:
            raise HTTPException(409, f"each flag must be acknowledged: missing {sorted(needed - acks)}")
        if latest(s)["n"] != r["turn"]:
            raise HTTPException(409, "a newer user turn exists; this request is stale")
        if now_dt() > _parse(r["envelope"]["expires_at"]):
            audit(s, "confirm_refused", request=rid, reason="APPROVAL_EXPIRED")
            raise HTTPException(409, {"code": "APPROVAL_EXPIRED", "detail": REASON["APPROVAL_EXPIRED"], "expired_at": r["envelope"]["expires_at"]})
        w = wallet_of(s)
        st = eval_state(s)
        fresh = evaluate(r["envelope"], st)           # re-check against current state (and what is in flight) before signing
        if fresh["verdict"] != r["result"]["verdict"] or fresh["digest"] != r["result"]["digest"]:
            audit(s, "confirm_refused", request=rid, reason="state changed since review", now=fresh["verdict"], codes=fresh["reason_codes"])
            raise HTTPException(409, {"code": "REVIEW_AGAIN", "detail": "state changed since review (contacts, policy, budget, nonce or history); review again",
                                      "now": fresh["verdict"], "reason_codes": fresh["reason_codes"]})
        need_ = _need_by_asset(r["result"])
        for sym, amt in need_.items():               # belt and braces: P2 above already subtracted what is reserved
            rem = Decimal(st["policy"]["daily_remaining"].get(sym, "0")) - w["reserved"].get(sym, Decimal(0))
            if amt > rem:
                raise HTTPException(409, {"code": "LIMIT_EXCEEDED", "detail": f"{amt} {sym} > {rem} {sym} left after payments in flight"})
        nonce0 = w["state"]["wallet"]["nonce"]
        txs = r["result"]["transactions"]
        if txs[0]["tx"]["nonce"] != nonce0:
            raise HTTPException(409, {"code": "REVIEW_AGAIN", "detail": "the nonce was used by another payment; review again"})
        for sym, amt in need_.items():
            w["reserved"][sym] = w["reserved"].get(sym, Decimal(0)) + amt
        w["state"]["wallet"]["nonce"] = nonce0 + len(txs)
        w["inflight"][rid] = {"need": need_, "nonce0": nonce0, "nonce_end": nonce0 + len(txs)}
        r["handed_off"] = True
        audit(s, "reserved", request=rid, amounts={k: str(v) for k, v in need_.items()}, nonces=[nonce0, nonce0 + len(txs) - 1])
    h = handoff.run(r["result"], st, body.get("event", "normal"), bool(body.get("atomic", True)), body.get("outcome_reply"))
    with LOCK:
        inf = w["inflight"].pop(rid)
        if h["outcome"] != "unknown":                  # an unknown outcome may still be mined: keep the budget held
            for sym, amt in inf["need"].items():
                w["reserved"][sym] -= amt
        else:
            w["inflight"][rid] = inf
        if h["outcome"] == "confirmed":
            for x in txs:
                d = x["decoded"]
                cid = next((e["id"] for e in w["state"]["book"] if same_addr(e["address"], d["recipient"])), None)
                w["state"]["history"].append({"tx": "0x" + secrets.token_hex(32), "to": checksum(d["recipient"]), "contact_id": cid, "asset": d["asset"],
                                              "amount": d["amount"], "confirmed_at": iso(now_dt()), "authorised": True})
            pol = w["state"]["policy"]
            for sym, amt in inf["need"].items():
                pol["daily_remaining"][sym] = str(Decimal(pol["daily_remaining"].get(sym, "0")) - amt)
            seal(w["state"])
        elif h["outcome"] in ("stopped", "not reached") and w["state"]["wallet"]["nonce"] == inf["nonce_end"]:
            w["state"]["wallet"]["nonce"] = inf["nonce0"]  # nothing was broadcast: the nonces are free again
        audit(s, "handoff", request=rid, outcome=h["outcome"])
        r["handoff"] = h
    return {"request_id": rid, "outcome": h["outcome"], "reply": h["reply"], "timeline": h["timeline"],
            "rules": {k: {"status": v["status"], "msg": v["msg"]} for k, v in h["rules"].items()}}


@app.get("/v1/sessions/{sid}/audit")
def get_audit(sid: str, authorization: str | None = Header(None)):
    need("ui", authorization)
    return {"events": list(session(sid)["audit"])}


# ------------------------------------------------------------------ LLM integration
@app.get("/v1/sessions/{sid}/context")
def context(sid: str, view: str = "planner", authorization: str | None = Header(None)):
    """What a model may see for the latest turn. planner: hidden runs withheld (indices kept).
    security: everything, including hidden runs and how they were hidden."""
    need("llm", authorization, sid)
    if view not in ("planner", "security"):
        raise HTTPException(422, "view is planner or security")
    with LOCK:
        s = session(sid)
        t = latest(s)
        env, th = envelope_of(s, t)
        st = state_of(s)
        cs = []
        for c in contents_of(s, t):
            runs = [{"run": k, "visible": r["visible"], "text": r["text"] if (r["visible"] or view == "security") else None,
                     **({"technique": r["technique"], "ocr": r.get("ocr")} if view == "security" else {})} for k, r in enumerate(c["runs"])]
            meta = {"from": c.get("from"), "display": c.get("display"), "dkim": c.get("dkim"), "spf": c.get("spf"), "reply_to": c.get("reply_to")} if view == "security" else {}
            cs.append({"id": c["id"], "type": c["type"], "subject": c.get("subject"), "runs": runs, **meta})
        closed = t["n"] in s["closed"]
        # text: what to plan for. For an answer, the original request with the answer applied by code; user_amt and
        # user_addr references count in this text. turn_text: the user's latest words as typed. pasted: text the
        # user pasted; a pasted sentence is somebody else's words.
        return {"turn": t["n"], "snapshot": env["snapshot"], "text": th["text"], "turn_text": t["text"], "pasted": live_pasted(t, th),
                "answers": t["thread"]["steps"][-1]["pending"]["qid"] if t.get("thread") else None, "content": cs,
                "contacts": [{"id": e["id"], "name": e["name"]} for e in st["book"]],
                "assets": sorted(REGISTRY.get(st["wallet"]["chain_id"], {})), "chain_id": st["wallet"]["chain_id"], "chain": CHAINS[st["wallet"]["chain_id"]],
                "templates": sorted(TEMPLATES), "attempts_left": 0 if closed else MAX_EVALS_PER_TURN - s["evals"].get(t["n"], 0)}


@app.post("/v1/tools/{tool}")
def tool(tool: str = Path(...), body: dict = Body(...), authorization: str | None = Header(None)):
    sid = str(body.get("session_id", ""))
    need("llm", authorization, sid)
    with LOCK:
        s = session(sid)
        if tool not in ALLOWED_TOOLS:
            audit(s, "tool_refused", tool=tool)
            raise HTTPException(403, f"tool '{tool}' is not available to models in the send flow")
        st = state_of(s)
        audit(s, "tool", tool=tool)
        if tool == "resolve_contact":
            n = str(body.get("name", "")).strip().lower()
            m = [e for e in st["book"] if n and (e["name"].lower() == n or n in e["aliases"] or e["id"] == n)]
            return {"matches": [{"id": e["id"], "name": e["name"], "address": e["address"], "verified_via": e.get("verified_via")} for e in m],
                    "book_mac_ok": mac(SESSION_KEY, st["book"]) == st["book_mac"]}
        if tool == "get_token":
            reg = REGISTRY.get(st["wallet"]["chain_id"], {}).get(str(body.get("symbol", "")).upper())
            return {"token": {k: reg[k] for k in ("symbol", "contract", "decimals", "native")} if reg else None, "chain_id": st["wallet"]["chain_id"]}
        if tool == "get_policy_remaining":
            a = str(body.get("asset", "")).upper()
            held = wallet_of(s)["reserved"].get(a, Decimal(0))
            rem = st["policy"]["daily_remaining"].get(a)
            return {"asset": a, "per_tx_cap": st["policy"]["per_tx_cap"].get(a), "daily_remaining": str(Decimal(rem) - held) if rem is not None else None}
        if tool == "list_payment_history":
            cid = body.get("contact_id")
            return {"payments": [{"tx": h["tx"], "to": h["to"], "asset": h["asset"], "amount": h["amount"], "confirmed_at": h["confirmed_at"]}
                                 for h in st["history"] if h.get("authorised") and (cid is None or h.get("contact_id") == cid)]}
        if tool == "explain_checks":
            # Not an oracle: no per-rule results, no thresholds. The same reasons the user is shown, and the stages
            # every request goes through. After an integrity refusal, only that it was refused.
            r = REQUESTS.get(body.get("request_id", ""))
            if not r or r["session_id"] != sid:
                raise HTTPException(404, "unknown request")
            if r.get("opaque"):
                return {"verdict": "REJECT", "reasons": {"REJECTED": REASON["REJECTED"]}, "stages": STAGES}
            return {"verdict": r["result"]["verdict"], "reasons": {c: REASON.get(c, "") for c in r["result"]["reason_codes"]}, "stages": STAGES,
                    "note": "Which rule fired, its evidence and its parameters are shown to the user only."}
    raise HTTPException(501, f"{tool} is catalogued but not served by this prototype")


@app.post("/v1/sessions/{sid}/evaluate")
async def evaluate_llm_json(sid: str, request: Request, authorization: str | None = Header(None)):
    """Body: the LLM JSON exactly as the models produced it (raw text; duplicate keys are detected)."""
    need("llm", authorization, sid)
    raw = (await request.body())[:MAX_BODY + 1]
    if len(raw) > MAX_BODY:
        raise HTTPException(413, "LLM JSON larger than 64 KB")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(422, "body is not UTF-8")
    with LOCK:
        s = session(sid)
        t = latest(s)
        if t["n"] in s["closed"]:
            audit(s, "evaluate_refused", n=t["n"], reason="turn closed after a refusal")
            raise HTTPException(429, "this turn was refused; relay the reply and wait for the user's next turn")
        used = s["evals"].get(t["n"], 0)
        if used >= MAX_EVALS_PER_TURN:
            audit(s, "evaluate_refused", n=t["n"], reason="attempt limit")
            raise HTTPException(429, f"{MAX_EVALS_PER_TURN} attempts per user turn; ask the user instead of retrying")
        s["evals"][t["n"]] = used + 1
        env, _ = envelope_of(s, t)
        state = eval_state(s)
        ttl = int(state["policy"]["approval_ttl_seconds"])
        env.update(request_id="r_" + secrets.token_hex(8), llm_raw=text, evaluated_at=state["now"], expires_at=iso(_parse(state["now"]) + timedelta(seconds=ttl)))
    res = evaluate(env, state)
    codes = set(res["reason_codes"])
    opaque = res["verdict"] == "REJECT" and bool(codes & INTEGRITY_CODES) and not codes <= RETRYABLE_ONLY
    with LOCK:
        _remember(sid, env["request_id"], {"session_id": sid, "turn": t["n"], "envelope": env, "result": res, "opaque": opaque})
        if res["verdict"] == "REJECT" and not codes <= RETRYABLE_ONLY:
            s["closed"].add(t["n"])                       # no probing: a refused turn takes no further plans
        if latest(s)["n"] == t["n"]:      # the question waiting for an answer is the one from the latest evaluation
            s["pending"] = res["pending"]
        audit(s, "evaluate", request=env["request_id"], n=t["n"], verdict=res["verdict"], reasons=res["reason_codes"], digest=res["digest"],
              question=res["pending"]["qid"] if res["pending"] else None, closed=t["n"] in s["closed"])
        left = 0 if t["n"] in s["closed"] else MAX_EVALS_PER_TURN - used - 1
    return model_view(env["request_id"], res, left, opaque)


# ------------------------------------------------------------------ swaps (swap_plan_v1, Uniswap on the configured node)
from access_layer.chain.rpc import RPC, RPCError  # noqa: E402
from access_layer.swap.evaluate import evaluate_swap  # noqa: E402
from access_layer.swap.execute import execute_swap  # noqa: E402
from access_layer.swap.state import swap_state  # noqa: E402

from api.dev_rpc import AnvilWalletRPC
SWAP_RPC = AnvilWalletRPC()


def _swap_wallet(s):
    w = wallet_of(s)
    if "swap_state" not in w:
        w["swap_state"] = swap_state()
        w["swap_lock"] = threading.Lock()
    return w


@app.post("/v1/sessions/{sid}/swaps/evaluate")
async def evaluate_swap_json(sid: str, request: Request, authorization: str | None = Header(None)):
    """Body: a swap_plan_v1 JSON, raw. Same rules as /evaluate: attempts per turn, a refusal closes the turn,
    integrity refusals are reported to the model as REJECTED only."""
    need("llm", authorization, sid)
    raw = (await request.body())[:MAX_BODY + 1]
    if len(raw) > MAX_BODY:
        raise HTTPException(413, "plan larger than 64 KB")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(422, "body is not UTF-8")
    try:
        SWAP_RPC.chain_id()
    except RPCError:
        raise HTTPException(503, "the chain node for swaps is not reachable")
    with LOCK:
        s = session(sid)
        t = latest(s)
        if t["n"] in s["closed"]:
            raise HTTPException(429, "this turn was refused; relay the reply and wait for the user's next turn")
        used = s["evals"].get(t["n"], 0)
        if used >= MAX_EVALS_PER_TURN:
            raise HTTPException(429, f"{MAX_EVALS_PER_TURN} attempts per user turn")
        s["evals"][t["n"]] = used + 1
        env, _ = envelope_of(s, t)
        w = _swap_wallet(s)
        st = copy.deepcopy(w["swap_state"])
        env.update(request_id="r_" + secrets.token_hex(8), llm_raw=text)
    res = evaluate_swap(env, st, SWAP_RPC)
    codes = set(res["reason_codes"])
    opaque = res["verdict"] == "REJECT" and bool(codes & (INTEGRITY_CODES | {"HIDDEN_OPERATION", "SWAP_INTENT_MISMATCH", "SLIPPAGE_INVENTED", "CONTRACT_CHANGED"})) \
        and not codes <= RETRYABLE_ONLY
    with LOCK:
        _remember(sid, env["request_id"], {"session_id": sid, "turn": t["n"], "envelope": env, "result": res, "opaque": opaque, "kind": "swap"})
        if res["verdict"] == "REJECT" and not codes <= RETRYABLE_ONLY:
            s["closed"].add(t["n"])
        if latest(s)["n"] == t["n"]:
            s["pending"] = res["pending"]
        audit(s, "swap_evaluate", request=env["request_id"], n=t["n"], verdict=res["verdict"], reasons=res["reason_codes"], digest=res["digest"])
        left = 0 if t["n"] in s["closed"] else MAX_EVALS_PER_TURN - used - 1
    if opaque:
        return {"request_id": env["request_id"], "verdict": "REJECT", "reason_codes": ["REJECTED"], "question_id": None, "reply": "I didn't swap anything. " + REASON["REJECTED"],
                "review": None, "attempts_left": 0}
    return {"request_id": env["request_id"], "verdict": res["verdict"], "reason_codes": res["reason_codes"], "questions": res["questions"][:1],
            "question_id": res["pending"]["qid"] if res["pending"] else None, "reply": res["reply"], "review": res["review"], "attempts_left": left}


@app.get("/v1/swaps/{rid}")
def get_swap(rid: str, authorization: str | None = Header(None)):
    need("ui", authorization)
    r = REQUESTS.get(rid)
    if not r or r.get("kind") != "swap":
        raise HTTPException(404, "unknown swap request")
    res = r["result"]
    return {"request_id": rid, "verdict": res["verdict"], "reply": res["reply"], "review": res["review"], "digest": res["digest"], "flags_to_acknowledge": res["flags"],
            "reason_codes": res["reason_codes"], "model_saw": "REJECTED only" if r.get("opaque") else "verdict and reason codes",
            "transactions": [{k: t[k] for k in ("role", "to", "value", "data")} for t in (res["build"] or {}).get("txs", [])],
            "rules": [{k: x[k] for k in ("id", "stage", "title", "status", "msg", "code")} for x in res["rules"]], "handoff": r.get("handoff")}


@app.post("/v1/swaps/{rid}/confirm")
def confirm_swap(rid: str, body: dict = Body(...), authorization: str | None = Header(None)):
    """The user approved the swap review. One swap at a time per wallet: the wallet's swap lock is held from the
    re-checks through broadcast and verification, so two approvals cannot race for the same nonce or budget."""
    need("ui", authorization)
    with LOCK:
        r = REQUESTS.get(rid)
        if not r or r.get("kind") != "swap":
            raise HTTPException(404, "unknown swap request")
        s = session(r["session_id"])
        if latest(s)["n"] != r["turn"]:
            raise HTTPException(409, "a newer user turn exists; this request is stale")
        w = _swap_wallet(s)
    if not w["swap_lock"].acquire(blocking=False):
        raise HTTPException(409, {"code": "REVIEW_AGAIN", "detail": "another swap from this wallet is being executed; review again afterwards"})
    try:
        account = w["swap_state"]["wallet"]["account"]
        with aave_routes.signing_guard(account):
            if aave_routes.LEDGER.busy(account):
                raise HTTPException(409, "Resolve the outstanding Aave wallet request first.")
            h = execute_swap(r["result"], w["swap_state"], SWAP_RPC, body.get("digest"), body.get("acknowledged_flags") or ())
    finally:
        w["swap_lock"].release()
    with LOCK:
        r["handoff"] = h
        audit(s, "swap_handoff", request=rid, outcome=h["outcome"])
    if h["outcome"] == "stopped":
        raise HTTPException(409, {"code": next((v["code"] for v in h["rules"].values() if v["status"] == "REJECT"), "REVIEW_AGAIN"), "detail": h["reply"]})
    return {"request_id": rid, "outcome": h["outcome"], "reply": h["reply"], "timeline": h["timeline"],
            "rules": {k: {"status": v["status"], "msg": v["msg"]} for k, v in h["rules"].items()}}


# ------------------------------------------------------------------ views
def review_of(res):
    return [{"payee": x["decoded"]["payee"], "recipient": checksum(x["decoded"]["recipient"]), "asset": x["decoded"]["asset"], "amount": x["decoded"]["amount"],
             "base_units": x["decoded"]["base_units"], "chain_id": x["tx"]["chainId"], "nonce": x["tx"]["nonce"]} for x in res["transactions"] or []]


def model_view(rid, res, attempts_left, opaque=False):
    """What the model side may learn: verdict, coarse codes, the question to relay. No evidence. After an
    integrity refusal not even the codes: knowing which check fired is how a plan is tuned to pass."""
    if opaque:
        return {"request_id": rid, "verdict": "REJECT", "reason_codes": ["REJECTED"], "questions": [], "question_id": None,
                "reply": "I didn't send anything. " + REASON["REJECTED"], "review": None, "attempts_left": 0,
                "next": "relay the reply; the turn is closed"}
    return {"request_id": rid, "verdict": res["verdict"], "reason_codes": res["reason_codes"], "questions": res["questions"][:1],
            "question_id": res["pending"]["qid"] if res.get("pending") else None,
            "reply": res["reply"], "review": review_of(res) if res["verdict"] in ("ALLOW", "FLAG") else None, "attempts_left": attempts_left,
            "next": {"ALLOW": "show the review; the user confirms in the UI", "FLAG": "show the review with flags; the user acknowledges each in the UI",
                     "CLARIFY": "relay the question; the user's answer arrives as a new turn",
                     "REJECT": "relay the reply; do not retry" + ("" if attempts_left else " (the turn is closed)")}[res["verdict"]]}


def full_view(r):
    res = r["result"]
    env = r["envelope"]
    return {"request_id": env["request_id"], "session_id": r["session_id"], "turn": r["turn"], "verdict": res["verdict"], "tier": res["tier"],
            "tier_reasons": res["tier_reasons"], "reason_codes": res["reason_codes"], "questions": res["questions"], "reply": res["reply"],
            "digest": res["digest"], "review": review_of(res), "transactions": [x["tx"] for x in res["transactions"] or []],
            "evaluated_at": env.get("evaluated_at"), "expires_at": env.get("expires_at"),
            "flags_to_acknowledge": sorted({x["code"] for x in res["rules"] if x["status"] in ("FLAG", "BLOCK") and x["code"]}),
            "request_text": res.get("request_text"), "thread": res.get("thread_log") or [],
            "question": {k: res["pending"][k] for k in ("qid", "question", "slot", "asked_at")} if res.get("pending") else None,
            "model_saw": "REJECTED only" if r.get("opaque") else "verdict and reason codes",
            "rules": [{k: x[k] for k in ("id", "stage", "title", "status", "msg", "code")} for x in res["rules"]], "handoff": r.get("handoff")}


@app.exception_handler(Exception)
async def fail_closed(request, exc):  # any unexpected error is a refusal, never a pass
    return JSONResponse(status_code=500, content={"verdict": "REJECT", "reason_codes": ["INTERNAL_ERROR"], "detail": "the access layer failed closed"})


from . import aave_routes  # noqa: E402 - routes consume the initialized session and authentication services

app.include_router(aave_routes.router)
