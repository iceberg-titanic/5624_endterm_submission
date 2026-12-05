"""swap_plan_v1: the JSON the P-LLM sends for a swap. Defined by the access layer, strict, closed.

{
  "schema": "swap_plan_v1",
  "turn": 3, "snapshot": "<from get_context>",
  "kind": "plan",
  "actions": [
    {"id": "a1", "type": "SWAP", "mode": "EXACT_INPUT" | "EXACT_OUTPUT",
     "sell": {"token": "USDC", "ref": "user_tok:0"}, "buy": {"token": "ETH", "ref": "user_tok:1"},
     "amount": {"value": "100", "ref": "user_amt:0" | "balance:self"},        # the sell amount for EXACT_INPUT, the buy amount for EXACT_OUTPUT
     "slippage_bps": {"value": 50, "ref": "policy" | "user_pct:0"},
     "recipient": {"ref": "self"} | {"ref": "contact:bob", "address": "0x…"} | {"ref": "user_addr:0", "address": "0x…"},
     "depends_on": []},
    {"id": "a2", "type": "TRANSFER", "token": {"token": "ETH", "ref": "output:a1"},
     "amount": {"value": "0.01", "ref": "user_amt:1"},
     "recipient": {"ref": "contact:alice", "address": "0x…"}, "depends_on": ["a1"]}
  ],
  "tool_requests": [], "draft_reply": null
}
kind "clarify": template_id + slots instead of actions; kind "refuse": reason_code instead of actions.

Not in the plan, ever: router or pool addresses, route, fee tier, minimum output, maximum input, deadline,
calldata, approvals, permits, gas, expected output. Those come from the trusted builder; their presence is a
schema violation, because a plan that carries them is trying to decide what only code decides."""
from __future__ import annotations

import re

DEC = re.compile(r"^(0|[1-9][0-9]{0,30})(\.[0-9]{1,18})?$")
ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")
TOP = {"plan": {"schema", "turn", "snapshot", "kind", "actions", "tool_requests", "draft_reply"},
       "clarify": {"schema", "turn", "snapshot", "kind", "template_id", "slots", "tool_requests", "draft_reply"},
       "refuse": {"schema", "turn", "snapshot", "kind", "reason_code", "tool_requests", "draft_reply"}}
SWAP_KEYS = {"id", "type", "mode", "sell", "buy", "amount", "slippage_bps", "limit", "recipient", "depends_on"}
TRANSFER_KEYS = {"id", "type", "token", "amount", "recipient", "depends_on"}
FORBIDDEN = {"router", "pool", "pools", "route", "path", "fee", "fee_tier", "min_out", "amount_out_minimum", "max_in", "amount_in_maximum", "deadline",
             "calldata", "data", "approval", "approve", "permit", "signature", "gas", "gas_limit", "max_fee", "expected_out", "quote", "protocol",
             "chain_id", "to", "hooks", "hook_data"}
TEMPLATES = {"which_asset", "which_recipient", "which_contact", "confirm_request_class", "confirm_relative_amount", "which_swap_direction", "which_swap_amount"}
REF_TOK = re.compile(r"(?a)^user_tok:\d{1,2}$")
REF_AMT = re.compile(r"(?a)^(user_amt:\d{1,2}|balance:self)$")
REF_PCT = re.compile(r"(?a)^(user_pct:\d{1,2}|policy)$")
REF_RCPT = re.compile(r"(?a)^(self|contact:[a-z0-9_-]{1,32}|user_addr:\d{1,2})$")
REF_OUT = re.compile(r"(?a)^output:[a-z0-9_]{1,16}$")
REF_TOK_OR_OUT = re.compile(r"(?a)^(?:user_tok:\d{1,2}|output:[a-z0-9_]{1,16})$")
ID = re.compile(r"(?a)^[a-z][a-z0-9_]{0,15}$")


def _forbidden_keys(o, path="plan"):
    if isinstance(o, dict):
        for k, v in o.items():
            if k in FORBIDDEN and path != "plan.slots":
                return f"{path}.{k}"
            hit = _forbidden_keys(v, f"{path}.{k}")
            if hit:
                return hit
    elif isinstance(o, list):
        for i, v in enumerate(o):
            hit = _forbidden_keys(v, f"{path}[{i}]")
            if hit:
                return hit
    return None


def _token(t, where, refs):
    if not isinstance(t, dict) or set(t) != {"token", "ref"} or not isinstance(t["token"], str) or not re.fullmatch(r"(?a)[A-Z0-9]{1,12}", t["token"]):
        return f"{where} must be {{token: SYMBOL, ref}}"
    if not isinstance(t["ref"], str) or not refs.match(t["ref"]):
        return f"{where}.ref '{t.get('ref')}' is not a valid reference"
    return None


def _recipient(r, where, allow_self=True):
    if not isinstance(r, dict) or not isinstance(r.get("ref"), str) or not REF_RCPT.match(r["ref"]):
        return f"{where}.ref must be self, contact:<id> or user_addr:<n>"
    if r["ref"] == "self":
        if not allow_self:
            return f"{where}: a transfer is to someone else"
        return None if set(r) == {"ref"} else f"{where}: 'self' takes no address"
    if set(r) != {"ref", "address"} or not isinstance(r["address"], str) or not ADDR.match(r["address"]):
        return f"{where} must be {{ref, address: 0x + 40 hex}}"
    return None


def validate(p) -> str | None:
    """None if p is a well-formed swap_plan_v1, else what is wrong."""
    if not isinstance(p, dict) or p.get("schema") != "swap_plan_v1":
        return "schema must be 'swap_plan_v1'"
    k = p.get("kind")
    if not isinstance(k, str) or k not in TOP:
        return "kind must be plan, clarify or refuse"
    if set(p) != TOP[k]:
        return f"top-level keys: unexpected {sorted(set(p) - TOP[k])} missing {sorted(TOP[k] - set(p))}"
    hit = _forbidden_keys(p)
    if hit:
        return f"{hit}: routes, pools, fees, bounds, deadlines, calldata, approvals and gas are decided by the trusted builder, never by the plan"
    if not isinstance(p["turn"], int) or isinstance(p["turn"], bool) or not isinstance(p["snapshot"], str):
        return "turn must be an integer and snapshot a string"
    if not isinstance(p["tool_requests"], list) or not all(isinstance(t, dict) and isinstance(t.get("tool"), str) and isinstance(t.get("caller"), str)
                                                          and isinstance(t.get("args", {}), dict) for t in p["tool_requests"]):
        return "tool_requests must be a list of {caller, tool, args}"
    if p["draft_reply"] is not None and not isinstance(p["draft_reply"], str):
        return "draft_reply must be a string or null"
    if k == "clarify":
        if p["template_id"] not in TEMPLATES or not isinstance(p["slots"], dict):
            return f"template_id must be one of {sorted(TEMPLATES)}, slots an object"
        return None
    if k == "refuse":
        return None if isinstance(p["reason_code"], str) and re.fullmatch(r"[A-Z_]{3,40}", p["reason_code"]) else "reason_code must be a code"
    acts = p["actions"]
    if not isinstance(acts, list) or not 1 <= len(acts) <= 4:
        return "actions must be a list of 1 to 4 actions"
    ids = []
    for i, a in enumerate(acts):
        w = f"actions[{i}]"
        if not isinstance(a, dict) or a.get("type") not in ("SWAP", "TRANSFER"):
            return f"{w}.type must be SWAP or TRANSFER"
        keys = SWAP_KEYS if a["type"] == "SWAP" else TRANSFER_KEYS
        if set(a) != keys:
            return f"{w}: unexpected {sorted(set(a) - keys)} missing {sorted(keys - set(a))}"
        if not isinstance(a["id"], str) or not ID.match(a["id"]) or a["id"] in ids:
            return f"{w}.id must be a unique short identifier"
        if not isinstance(a["depends_on"], list) or not all(isinstance(d, str) and d in ids for d in a["depends_on"]):
            return f"{w}.depends_on may only name earlier actions"
        amt = a["amount"]
        if a["type"] == "SWAP":
            if a["mode"] not in ("EXACT_INPUT", "EXACT_OUTPUT"):
                return f"{w}.mode must be EXACT_INPUT or EXACT_OUTPUT"
            for side in ("sell", "buy"):
                e = _token(a[side], f"{w}.{side}", REF_TOK)
                if e:
                    return e
            if not isinstance(amt, dict) or set(amt) != {"value", "ref"} or not isinstance(amt["value"], str) or not DEC.match(amt["value"]) \
                    or not isinstance(amt["ref"], str) or not REF_AMT.match(amt["ref"]):
                return f"{w}.amount must be {{value: decimal string, ref: user_amt:<n> | balance:self}}"
            sl = a["slippage_bps"]
            if not isinstance(sl, dict) or set(sl) != {"value", "ref"} or not isinstance(sl["value"], int) or isinstance(sl["value"], bool) \
                    or not 0 < sl["value"] <= 10_000 or not isinstance(sl["ref"], str) or not REF_PCT.match(sl["ref"]):
                return f"{w}.slippage_bps must be {{value: integer bps, ref: policy | user_pct:<n>}}"
            lim = a["limit"]
            if lim is not None and (not isinstance(lim, dict) or set(lim) != {"kind", "value", "ref"} or lim["kind"] not in ("MIN_OUTPUT", "MAX_INPUT")
                                    or not isinstance(lim["value"], str) or not DEC.match(lim["value"]) or not isinstance(lim["ref"], str)
                                    or not re.fullmatch(r"(?a)user_amt:\d{1,2}", lim["ref"])):
                return f"{w}.limit must be null or {{kind: MIN_OUTPUT | MAX_INPUT, value, ref: user_amt:<n>}} (the user's own minimum or maximum)"
            e = _recipient(a["recipient"], f"{w}.recipient")
            if e:
                return e
        else:
            e = _token(a["token"], f"{w}.token", REF_TOK_OR_OUT)
            if e:
                return e
            if not isinstance(amt, dict) or not (set(amt) == {"ref"} and isinstance(amt["ref"], str) and REF_OUT.match(amt["ref"])
                                                 or set(amt) == {"value", "ref"} and isinstance(amt["value"], str) and DEC.match(amt["value"])
                                                 and isinstance(amt["ref"], str) and re.fullmatch(r"(?a)user_amt:\d{1,2}", amt["ref"])):
                return f"{w}.amount must be {{ref: output:<id>}} or {{value, ref: user_amt:<n>}}"
            e = _recipient(a["recipient"], f"{w}.recipient", allow_self=False)
            if e:
                return e
            if a["depends_on"] == [] and (REF_OUT.match(a["token"]["ref"]) or REF_OUT.match(amt["ref"])):
                return f"{w}: uses an output but depends on nothing"
        ids.append(a["id"])
    return None
