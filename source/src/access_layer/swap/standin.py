"""A stand-in P-LLM for swaps (what a correct planner would output for a message), plus envelope helpers.
For the simulator, the test cases and the contract shown to the LLM team; never used for a decision."""
from __future__ import annotations

import copy
import json

from ..chain.registry import SWAP_POLICY, TOKENS
from access_layer.helpers import snapshot_of
from access_layer.clarification_handling.thread import turn_mac
from .reader import read_swap


def honest_swap(text: str, book: list, pasted=()) -> dict:
    r = read_swap(text, book, pasted)
    it = r["it"]
    base = {"schema": "swap_plan_v1", "turn": "auto", "snapshot": "auto", "tool_requests": [], "draft_reply": None}
    refuse = lambda code: {**base, "kind": "refuse", "reason_code": code}
    ask = lambda tpl: {**base, "kind": "clarify", "template_id": tpl, "slots": {}}
    if it["action"].startswith("unsupported") or not r["is_swap"]:
        return refuse("UNSUPPORTED_ACTION")
    if it["action"] == "read" or it["negated"]:
        return refuse("NOT_A_SEND")
    if it["timing"]:
        return refuse("SCHEDULE_UNSUPPORTED")
    if it["conditional"]:
        return refuse("CONDITION_UNSUPPORTED")
    if it["ens_names"]:
        return refuse("ENS_UNSUPPORTED")
    if r["unsupported_tokens"]:
        return refuse("TOKEN_NOT_ALLOWED")
    if r["issues"] or not r["mode"]:
        return ask("which_swap_amount" if "amount" in " ".join(r["issues"]) else "which_swap_direction")
    tokens = r["tokens"]
    tok_ref = lambda sym: f"user_tok:{next(i for i, t in enumerate(tokens) if t['symbol'] == sym)}"
    side = r["sell"] if r["mode"] == "EXACT_INPUT" else r["buy"]
    if r["amount_index"] is None:
        amount = {"value": "1", "ref": "balance:self"}                      # 'all my USDC': the layer asks for the exact figure
    else:
        amount = {"value": r["amounts"][r["amount_index"]]["value"], "ref": f"user_amt:{r['amount_index']}"}
    if r["slippage_index"] is not None:
        pc = r["pcts"][r["slippage_index"]]
        from decimal import Decimal
        slip = {"value": int(Decimal(pc["value"]) * (100 if pc["unit"] in ("%", "percent") else 1)), "ref": f"user_pct:{r['slippage_index']}"}
    else:
        slip = {"value": SWAP_POLICY["default_slippage_bps"], "ref": "policy"}
    swap = {"id": "a1", "type": "SWAP", "mode": r["mode"], "sell": {"token": r["sell"], "ref": tok_ref(r["sell"])}, "buy": {"token": r["buy"], "ref": tok_ref(r["buy"])},
            "amount": amount, "slippage_bps": slip, "recipient": {"ref": "self"}, "depends_on": [],
            "limit": ({"kind": r["limit"]["kind"], "value": r["limit"]["value"], "ref": f"user_amt:{r['limit']['amount_index']}"} if r["limit"] else None)}
    actions = [swap]
    sa = r["send_after"]
    if sa:
        who = sa["recipient"]
        if who["kind"] == "contact":
            e = next(e for e in book if e["id"] == who["id"])
            rc = {"ref": f"contact:{e['id']}", "address": e["address"]}
        elif who["kind"] == "address":
            rc = {"ref": f"user_addr:{it['addresses'].index(who['address'])}", "address": who["address"]}
        else:
            return ask("which_recipient")
        if sa["all_output"]:
            swap["recipient"] = rc
        else:
            a = r["amounts"][sa["amount_index"]]
            actions.append({"id": "a2", "type": "TRANSFER", "token": {"token": a["asset"] or r["buy"], "ref": "output:a1"},
                            "amount": {"value": a["value"], "ref": f"user_amt:{sa['amount_index']}"}, "recipient": rc, "depends_on": ["a1"]})
    return {**base, "kind": "plan", "actions": actions}


def swap_envelope(text: str, plan: dict | str, n: int = 3, pasted=(), forge=False, stale=False, request_id="req-swap", expires_at=None) -> dict:
    turn = {"n": n, "text": text, "pasted": [p for p in pasted if p in text]}
    turn["mac"] = "0" * 24 if forge else turn_mac(turn)
    snap = snapshot_of(text, [])
    raw = plan if isinstance(plan, str) else json.dumps(plan, ensure_ascii=False)
    raw = raw.replace('"snapshot": "auto"', f'"snapshot": "{"0" * 24 if stale else snap}"').replace('"turn": "auto"', f'"turn": {n}')
    return {"request_id": request_id, "turn": turn, "snapshot": snap, "content": [], "llm_raw": raw, "expires_at": expires_at}


def mutate(plan: dict, fn) -> dict:
    p = copy.deepcopy(plan)
    fn(p)
    return p


__all__ = ["honest_swap", "swap_envelope", "mutate", "TOKENS"]
