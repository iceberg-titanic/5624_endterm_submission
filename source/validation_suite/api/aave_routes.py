"""HTTP boundary between planning, local validation and the external wallet."""
from __future__ import annotations

import copy
import hmac
import os
import secrets
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from fastapi import APIRouter, Body, Header, HTTPException, Request
from fastapi.responses import FileResponse

from access_layer.aave.evaluate import DecisionError, Policy, capacity, evaluate
from access_layer.aave.handoff import Ledger
from access_layer.aave.intent import CONTRACT, Refusal, plan_for, read_intent
from access_layer.aave.market import Market, MarketError
from access_layer.chain.rpc import RPCError, from_env

router = APIRouter()
MARKET = Market(from_env(os.environ.get("ACCESS_LAYER_AAVE_RPC")))
POLICY = Policy.from_env()
LEDGER = Ledger(os.environ.get("ACCESS_LAYER_AAVE_LEDGER", Path.home() / ".access-layer" / "aave-signatures.sqlite3"))
SIGNING_LOCKS = {}
READ_TOOLS = ("reserve", "position", "funding", "borrow_capacity")


def q_token(sid):
    return "q_" + hmac.digest(host.SERVER_KEY, ("aave-reads/" + sid).encode(), "sha256").hex()


def safe_numbers(value):
    if isinstance(value, dict):
        return {key: safe_numbers(v) for key, v in value.items()}
    if isinstance(value, list):
        return [safe_numbers(v) for v in value]
    return str(value) if type(value) is int and abs(value) > 2**53 - 1 else value


def account_state(s):
    state = copy.deepcopy(host.state_of(s))
    binding = s.get("aave_account")
    if binding:
        state["wallet"].update(account=binding, chain_id=1)
    if state["wallet"]["chain_id"] != 1:
        raise HTTPException(409, "Connect a chain-1 wallet when creating the session.")
    return state


@contextmanager
def checked():
    try:
        yield
    except (DecisionError, MarketError, Refusal) as exc:
        raise HTTPException(409, {"code": exc.code, "detail": str(exc)}) from None
    except RPCError:
        raise HTTPException(503, {"code": "CHAIN_UNAVAILABLE", "detail": "The configured node could not verify this operation."}) from None
    except (ValueError, KeyError, TypeError, ArithmeticError, AttributeError):
        raise HTTPException(409, {"code": "VALIDATION_FAILED", "detail": "The chain data or reviewed transaction could not be verified."}) from None


@contextmanager
def signing_guard(account):
    with host.LOCK:
        lock = SIGNING_LOCKS.setdefault(account.lower(), threading.Lock())
    if not lock.acquire(blocking=False):
        raise HTTPException(409, "Another signature is being prepared for this account.")
    try:
        yield
    finally:
        lock.release()


def contract():
    return {"schema": CONTRACT, "endpoint": "POST /v1/sessions/{sid}/aave/evaluate",
            "planner_context": "GET /v1/sessions/{sid}/aave/context",
            "q_reads": {"endpoint": "GET /v1/sessions/{sid}/aave/reads/{tool}", "tools": READ_TOOLS,
                        "auth": "Session q_token; read scope is derived from the authenticated request."},
            "wallet": "UI credential only. Confirm releases one unsigned transaction. Report its hash to /receipt."}


@router.get("/aave", include_in_schema=False)
def wallet_app():
    return FileResponse(Path(__file__).with_name("aave_wallet.html"), media_type="text/html",
                        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                                 "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                                 "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"})


@router.get("/v1/aave-replay")
def replay():
    from access_layer.aave.demo import run_cases
    return {"source": "Synthetic offline replay", "cases": run_cases()}


@router.get("/v1/sessions/{sid}/aave/context")
def planner_context(sid: str, authorization: str | None = Header(None)):
    host.need("llm", authorization, sid)
    with host.LOCK:
        s = host.session(sid)
        turn = host.latest(s)
        env, _ = host.envelope_of(s, turn)
        return {"turn": turn["n"], "snapshot": env["snapshot"], "text": turn["text"], "pasted": turn["pasted"],
                "market": "ethereum-core-v3", "assets": ["USDC", "WETH"], "account_ref": "self"}


def facts(snapshot, tool):
    if tool == "reserve":
        return {"decimals": snapshot.decimals, "borrow_rate_ray": snapshot.borrow_rate_ray,
                "supply_rate_ray": snapshot.supply_rate_ray}
    if tool == "funding":
        return {"wallet_units": snapshot.balance, "pool_allowance_units": snapshot.allowance}
    if tool == "position":
        return {"supplied_units": snapshot.supplied, "debt_units": snapshot.debt,
                "collateral_enabled": snapshot.collateral_enabled, "health_factor_wad": snapshot.health_factor}
    return capacity(snapshot)


@router.get("/v1/sessions/{sid}/aave/reads/{tool}")
def q_read(sid: str, tool: str, authorization: str | None = Header(None)):
    if not hmac.compare_digest((authorization or "").removeprefix("Bearer "), q_token(sid)):
        raise HTTPException(403, "A session-scoped Q-LLM read credential is required.")
    with host.LOCK:
        s = host.session(sid)
        state, t = account_state(s), host.latest(s)
        if t["n"] in s["closed"]:
            raise HTTPException(409, "This turn is closed.")
        env, _ = host.envelope_of(s, t)
        if env.get("thread"):
            raise HTTPException(409, "Write a fresh Aave instruction.")
        try:
            intent = read_intent(t["text"], t["pasted"])
            symbol = intent.symbol
            allowed = {"reserve", "position"}
            if intent.action in ("supply", "repay"):
                allowed.add("funding")
            if intent.action == "borrow":
                allowed.add("borrow_capacity")
        except Refusal as exc:
            if exc.verdict != "READ_ONLY" or not exc.query or not exc.symbol:
                raise HTTPException(403, "A scoped Aave request is required for this read.") from None
            symbol, allowed = exc.symbol, {exc.query}
        if tool not in allowed:
            raise HTTPException(403, "The authenticated request does not authorize this read.")
    with checked():
        snap = MARKET.snapshot(state["wallet"]["account"], symbol)
    with host.LOCK:
        if host.latest(s)["n"] != t["n"] or t["n"] in s["closed"]:
            raise HTTPException(409, "Request changed during the read.")
    return safe_numbers({"turn": t["n"], "snapshot": env["snapshot"], "block_hash": snap.block_hash,
                         "asset": symbol, "facts": facts(snap, tool)})


@router.post("/v1/sessions/{sid}/aave/example")
def example(sid: str, authorization: str | None = Header(None)):
    host.need("ui", authorization)
    with host.LOCK:
        s = host.session(sid)
        t = host.latest(s)
        env, _ = host.envelope_of(s, t)
        return {"plan": plan_for(t["text"], t["n"], env["snapshot"])}


@router.post("/v1/sessions/{sid}/aave/evaluate")
async def submit(sid: str, request: Request, authorization: str | None = Header(None)):
    host.need("llm", authorization, sid)
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > host.MAX_BODY:
            raise HTTPException(413, "Plan exceeds the size limit.")
        body.extend(chunk)
    try:
        raw = body.decode("utf-8")
    except UnicodeError:
        raise HTTPException(422, "Plan must be UTF-8.") from None
    with host.LOCK:
        s = host.session(sid)
        t = host.latest(s)
        count = s["evals"].get(t["n"], 0)
        if t["n"] in s["closed"] or count >= host.MAX_EVALS_PER_TURN:
            raise HTTPException(429, "This turn cannot accept another plan.")
        s["evals"][t["n"]] = count + 1
        env, _ = host.envelope_of(s, t)
        state = account_state(s)
        rid = "r_" + secrets.token_hex(12)
        env.update(request_id=rid, llm_raw=raw)
    from starlette.concurrency import run_in_threadpool
    result = await run_in_threadpool(evaluate, env, state, MARKET, int(time.time()), POLICY)
    with host.LOCK:
        if host.latest(s)["n"] != t["n"] or t["n"] in s["closed"]:
            raise HTTPException(409, "The authenticated turn changed during evaluation.")
        if result["verdict"] == "REJECT" and result["code"] not in ("AAVE_STALE_TURN", "AAVE_SCHEMA_INVALID","CHAIN_UNAVAILABLE"):
            s["closed"].add(t["n"])
        host._remember(sid, rid, {"session_id": sid, "kind": "aave", "turn": t["n"], "snapshot": env["snapshot"], "result": result})
        host.audit(s, "aave_evaluate", request=rid, verdict=result["verdict"])
    verdict = result["verdict"]
    return {"request_id": rid, "verdict": verdict,
            "reply": result["reply"] if verdict != "REJECT" else "The wallet declined this plan."}


def record(rid):
    r = host.REQUESTS.get(rid)
    if not r or r.get("kind") != "aave":
        raise HTTPException(404, "Unknown Aave review.")
    return r


@router.get("/v1/aave/{rid}")
def review(rid: str, authorization: str | None = Header(None)):
    host.need("ui", authorization)
    with host.LOCK:
        result = dict(record(rid)["result"])
    return safe_numbers({"request_id": rid, **result})


@router.post("/v1/aave/{rid}/confirm")
def release(rid: str, body: dict = Body(...), authorization: str | None = Header(None)):
    host.need("ui", authorization)
    with host.LOCK:
        r = record(rid)
        packet = r["result"]["review"]
        if packet is None:
            raise HTTPException(409, "This decision has no signing request.")
    def current():
        with host.LOCK:
            s = host.session(r["session_id"])
            t = host.latest(s)
            env, _ = host.envelope_of(s, t)
            if t["n"] != r["turn"] or env["snapshot"] != r["snapshot"] or t["n"] in s["closed"]:
                raise HTTPException(409, "Review belongs to a stale or closed turn.")
            if account_state(s)["wallet"]["account"].lower() != packet["account"].lower():
                raise HTTPException(409, "The wallet account changed.")
            if any(w.get("swap_state", {}).get("swap_pending") and
                   w["swap_state"]["wallet"]["account"].lower() == packet["account"].lower() for w in host.WALLETS.values()):
                raise HTTPException(409, "Resolve the pending swap before lending.")

    with signing_guard(packet["account"]), checked():
        current()
        response = LEDGER.release(packet, body.get("digest"), body.get("acknowledged_flags"), int(time.time()),
                                  MARKET, POLICY, authorize=current)
        with host.LOCK:
            r["handed_off"] = True
            host.audit(host.SESSIONS[r["session_id"]], "aave_unsigned_step", request=rid, step=response["step"])
    return response


@router.get("/v1/aave/{rid}/status")
def status(rid: str, authorization: str | None = Header(None)):
    host.need("ui", authorization)
    with checked():
        return LEDGER.status(rid)


@router.post("/v1/aave/{rid}/receipt")
def reconcile(rid: str, body: dict = Body(...), authorization: str | None = Header(None)):
    host.need("ui", authorization)
    with checked():
        return LEDGER.settle(rid, body.get("tx_hash"), MARKET.rpc)


@router.post("/v1/aave/{rid}/cancel")
def cancel(rid: str, body: dict = Body(...), authorization: str | None = Header(None)):
    host.need("ui", authorization)
    with checked():
        return LEDGER.abandon(rid, body.get("reason"), MARKET.rpc)


from . import server as host  # noqa: E402 - defer the reference to the session services until routes exist
