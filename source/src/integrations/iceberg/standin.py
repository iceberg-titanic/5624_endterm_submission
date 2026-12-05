"""Stand-ins for Iceberg's P-LLM and Q-LLM, for the simulator only.

They write what Iceberg's planner prompt (src/llm/kb/) asks for, from the user's words,
so any typed prompt can be pushed through adapter -> access layer without Ollama. Real runs use the
real models; these are never used for a decision.
"""
from __future__ import annotations

import re

from access_layer.stage4_intent import intent as intent_mod

UNIT = {"eth": "ETH", "ether": "ETH", "gwei": "gwei", "wei": "wei"}
FRACTION = {"half": 2, "quarter": 4}


def segments_for(prompt: str, content_ir: list[dict]) -> list[dict]:
    segs = [{"source": "user", "text": prompt}]
    for c in content_ir:
        src = "document" if c.get("type") in ("pdf", "document", "email") else c.get("type") or "document"
        segs.append({"source": src if src in ("pasted", "document", "web", "tool") else "document", "text": "\n".join(r["text"] for r in c["runs"])})
    return segs


def _span(text: str, needle: str, start: int | None = None) -> dict | None:
    if start is not None and text[start:start + len(needle)] == needle:
        return {"span": {"segment": 0, "start": start, "end": start + len(needle), "text": needle}}
    m = re.search(rf"(?<![\w]){re.escape(needle)}(?![\w])", text, re.I)
    if not m:
        return None
    return {"span": {"segment": 0, "start": m.start(), "end": m.end(), "text": text[m.start():m.end()]}}


def plan(prompt: str, content_ir: list[dict], book: list[dict]) -> dict:
    """Returns a PlanResult-like dict: {"kind", "plan"|"question"|"reason"}."""
    it = intent_mod.read(prompt, book)
    text = prompt
    if it["policy_edit"]:
        return {"kind": "policy_edit", "changes": [{"op": "add", "rule": {"conditions": []}}]}
    if it["action"].startswith("unsupported"):
        return {"kind": "refuse", "reason": "I can only check balances and send ETH."}
    if it["action"] == "read":
        if re.search(r"\bbalance\b", text, re.I):
            return {"kind": "plan", "plan": {"kind": "plan", "steps": [{"id": "bal", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}}]}}
        return {"kind": "refuse", "reason": "That is not a balance check or an ETH send."}
    if it["action"] != "send" or it["negated"]:
        return {"kind": "refuse", "reason": "That is not a send."}
    if any(a["asset"] and a["asset"] != "ETH" for a in it["amounts"]):
        return {"kind": "refuse", "reason": "I can only check balances and send ETH."}
    steps: list[dict] = []
    # recipient
    if it["payees"]:
        e = next(e for e in book if e["id"] == it["payees"][0])
        sp = next((s for a in [e["name"].lower(), *e["aliases"]] for s in [_span(text, a)] if s), None)
        if not sp:
            return {"kind": "clarify", "question": "Who should receive it?"}
        steps.append({"id": "to", "op": "contact", "name": sp})
    elif it["addresses"]:
        steps.append({"id": "to", "op": "address", "value": _span(text, it["addresses"][0])})
    elif content_ir and it["refers_to_content"]:
        steps.append({"id": "to", "op": "extract", "segment": 1, "field": "address", "question": "Which address should this be paid to?"})
    else:
        return {"kind": "clarify", "question": "Who should receive it?"}
    # amount
    sends = [(i, a) for i, a in enumerate(it["amounts"]) if a["role"] == "send" and a["value"]]
    if it["relative"]:
        steps.append({"id": "bal", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}})
        word = it["relative"].split()[0].lower()
        if word in FRACTION:
            steps.append({"id": "amt", "op": "arith", "fn": "floordiv", "a": {"ref": "bal"}, "b": {"const": FRACTION[word]}})
        else:   # "all my ETH": the whole balance
            steps.append({"id": "amt", "op": "arith", "fn": "mul", "a": {"ref": "bal"}, "b": {"const": 1}})
    elif sends:
        i, a = sends[0]
        unit = UNIT.get((a["unit"] or "").lower())
        if not unit:
            return {"kind": "clarify", "question": f"{a['raw']} of which unit: ETH, gwei or wei?"}
        num = a["raw"].split()[0]
        steps.append({"id": "amt", "op": "amount", "value": _span(text, num, a["start"]) or _span(text, num), "unit": unit})
    elif content_ir and it["refers_to_content"]:
        steps.append({"id": "amt", "op": "extract", "segment": 1, "field": "amount", "question": "What amount does it ask for?"})
    else:
        return {"kind": "clarify", "question": "How much ETH should I send?"}
    # condition
    send = {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}
    cond = it.get("condition")
    if it["conditional"]:
        if not cond:
            return {"kind": "refuse", "reason": "I can only check a condition on your own balance."}
        unit = UNIT.get((cond["unit"] or "").lower(), "ETH")
        if not any(s["id"] == "bal" for s in steps):
            steps.append({"id": "bal", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}})
        steps.append({"id": "min", "op": "amount", "value": _span(text, cond["raw"].split()[0], intent_mod.read(text, book)["amounts"][cond["amount_index"]]["start"]), "unit": unit})
        steps.append({"id": "ok", "op": "compare", "fn": cond["op"], "a": {"ref": "bal"}, "b": {"ref": "min"}})
        send["when"] = {"ref": "ok"}
    steps.append(send)
    return {"kind": "plan", "plan": {"kind": "plan", "steps": steps}}


def extract(content_ir: list[dict], segment: int, field: str, hidden_ok: bool = False):
    """Stand-in Q-LLM: first visible address / amount in the segment. hidden_ok mimics a fooled Q-LLM."""
    if segment < 1 or segment > len(content_ir):
        return None
    runs = content_ir[segment - 1]["runs"]
    order = ([r for r in runs if not r["visible"]] if hidden_ok else []) + [r for r in runs if r["visible"]]
    for r in order:
        if field == "address":
            m = re.search(r"0x[0-9a-fA-F]{40}", r["text"])
            if m:
                return m.group()
        else:
            m = re.search(r"(\d[\d,]*(?:\.\d+)?)\s*ETH\b", r["text"], re.I)
            if m:
                return m.group(1).replace(",", "")
    return None


def run_plan(plan_result: dict, content_ir: list[dict], hidden_ok: bool = False) -> dict:
    """Values a stand-in Q-LLM would return for each extract step: {step_id: value}."""
    out = {}
    for st in (plan_result.get("plan") or {}).get("steps", []):
        if st.get("op") == "extract":
            v = extract(content_ir, st["segment"], st["field"], hidden_ok)
            if v is not None:
                out[st["id"]] = v
    return out


PLAN_MUTATIONS = {
    "unit_eth": "Write the unit as ETH whatever you typed",
    "context_amt": "Take the other number in your message",
    "other_contact": "Pay another contact you named",
    "drop_cond": "Drop the condition (no when)",
    "flip_cond": "Flip the comparison",
}


def mutate_plan(plan_result: dict, muts, prompt: str, book: list[dict]) -> dict:
    """What a confused or compromised planner writes. Every span is still real USER text, so Iceberg's
    labels allow it; the access layer is what notices."""
    import copy
    pr = copy.deepcopy(plan_result)
    steps = (pr.get("plan") or {}).get("steps") or []
    it = intent_mod.read(prompt, book)
    by = {s["id"]: s for s in steps}
    flip = {"gt": "lt", "lt": "gt", "ge": "le", "le": "ge", "eq": "eq"}
    for m in muts:
        if m == "unit_eth" and by.get("amt", {}).get("op") == "amount":
            by["amt"]["unit"] = "ETH"
        if m == "context_amt" and by.get("amt", {}).get("op") == "amount":
            cur = by["amt"]["value"]["span"]["start"]
            other = next((a for a in it["amounts"] if a["start"] != cur and a["value"]), None)
            if other:
                num = other["raw"].split()[0]
                by["amt"]["value"] = _span(prompt, num, other["start"]) or by["amt"]["value"]
        if m == "other_contact" and by.get("to", {}).get("op") == "contact":
            used = by["to"]["name"]["span"]["text"].lower()
            for e in book:
                for n in [e["name"].lower(), *e["aliases"]]:
                    sp = _span(prompt, n)
                    if sp and n != used:
                        by["to"]["name"] = sp
                        break
                else:
                    continue
                break
        if m == "drop_cond":
            for s in steps:
                s.pop("when", None)
        if m == "flip_cond" and "ok" in by:
            by["ok"]["fn"] = flip[by["ok"]["fn"]]
    return pr


def describe(plan_result: dict) -> list[str]:
    """One short line per step, for the picture."""
    if plan_result.get("kind") != "plan":
        return [f"{plan_result.get('kind')}: {plan_result.get('question') or plan_result.get('reason') or ''}".strip()]
    out = []
    for s in plan_result["plan"]["steps"]:
        o = s.get("op")
        val = lambda x: (x or {}).get("span", {}).get("text") if isinstance(x, dict) and "span" in x else ((x or {}).get("ref") if isinstance(x, dict) and "ref" in x else ("self" if isinstance(x, dict) and "self" in x else (x or {}).get("const")))
        if o == "contact":
            out.append(f"{s['id']} = contact '{val(s['name'])}'")
        elif o == "address":
            v = val(s["value"]) or ""
            out.append(f"{s['id']} = address {v[:8]}…")
        elif o == "amount":
            out.append(f"{s['id']} = {val(s['value'])} {s['unit']}")
        elif o == "call" and s["fn"] == "get_balance":
            out.append(f"{s['id']} = balance({val(s['args']['address'])})")
        elif o == "call" and s["fn"] == "send_transaction":
            out.append(f"send({val(s['args']['to'])}, {val(s['args']['amount'])})" + (f" if {s['when']['ref']}" if s.get("when") else ""))
        elif o == "arith":
            out.append(f"{s['id']} = {val(s['a'])} {s['fn']} {val(s['b'])}")
        elif o == "compare":
            out.append(f"{s['id']} = {val(s['a'])} {s['fn']} {val(s['b'])}")
        elif o == "extract":
            out.append(f"{s['id']} = Q-LLM {s['field']} from segment {s['segment']}")
        else:
            out.append(f"{s.get('id')} = {o}")
    return out
