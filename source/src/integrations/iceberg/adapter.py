"""Iceberg plan -> access-layer JSON.

Iceberg's P-LLM writes a step plan (contact / address / amount / call / arith / compare / extract, with
span, ref, self and const operands). Its executor runs the plan and calls send_transaction(to, amount).
This module turns that plan, plus the values the executor actually produced, into the one JSON object
the access layer reads (proposal.transfers with recipient_ref / amount_ref / condition).

It does not import Iceberg. Plans are plain dicts; executor values are passed in as plain values.
Nothing here decides safety: every reference it writes is re-checked by the layer against the user's
own words, the sealed address book and the content IR. A wrong mapping can only make the layer refuse.

Mapping
  contact(span in USER text)          -> recipient_ref contact:<book id>, payee = book name
  address(span in USER text)          -> recipient_ref user_addr:<k>   (k-th address in the user's text)
  extract(segment i, field)           -> content:<id>#run<k>           (the run that holds the value)
  amount(span in USER text, unit)     -> amount_ref user_amt:<n>       (n-th amount the second reader found)
  arith over get_balance(self)        -> amount_ref balance:self       (layer asks the user to confirm the figure)
  when -> compare(get_balance(self), amount)   -> condition {subject: balance:self, op, amount, amount_ref}
  when {"not": c} (otherwise branch)         -> the same condition with the negated op
  two sends (if / otherwise)                -> the one the executor ran (sent["step"])
Anything else (self as recipient, other people's balances, a compare on extracted values) is written as
an unsupported reference so the layer rejects it with a clear reason, never silently dropped.
"""
from __future__ import annotations

# TUNABLE PARAMETERS
NATIVE = "ETH"              # the native asset; an ERC-20 send (prepare_send_token) names its own symbol
SEND_FNS = ("send_transaction", "prepare_send_token")
WEI_PER_ETH = 10 ** 18
UNIT_DECIMALS = {"ETH": 18, "gwei": 9, "wei": 0}
INVERT = {"gt": "lt", "lt": "gt", "ge": "le", "le": "ge", "eq": "eq"}
NEGATE = {"gt": "le", "ge": "lt", "lt": "ge", "le": "gt"}   # when {"not": c}: the otherwise branch
HIDDEN_STYLE = (r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*[01](?:\.\d+)?px|"
                r"color\s*:\s*(?:#fff(?:fff)?|white)\b|opacity\s*:\s*0(?:\.0+)?\b")   # CSS that hides text

import json
import re
from decimal import Decimal
from typing import Any

from access_layer.stage4_intent import intent as intent_mod
from access_layer.helpers import checksum
from access_layer.world import REGISTRY

ADDR = re.compile(r"0x[0-9a-fA-F]{40}")
_HIDDEN = [   # (technique, pattern whose last group is the hidden text); the same blocks security.views decodes
    ("css_hidden", re.compile(r"<(\w+)[^>]*style\s*=\s*[\"'][^\"']*(?:" + HIDDEN_STYLE + r")[^\"']*[\"'][^>]*>(.*?)</\1>",
                              re.S | re.I)),
    ("html_comment", re.compile(r"<!--(.*?)-->", re.S)),
    ("markdown_comment", re.compile(r"^\[//\]:\s*#\s*\((.*)\)\s*$", re.M)),
]
NUMBER = re.compile(r"\d[\d,]*(?:\.\d+)?")


class Val:
    """A resolved plan value with the provenance the layer needs."""

    def __init__(self, kind: str, value: Any, ref: str | None = None, payee: str | None = None, note: str = ""):
        self.kind, self.value, self.ref, self.payee, self.note = kind, value, ref, payee, note

    def __repr__(self):
        return f"Val({self.kind}, {self.value!r}, ref={self.ref!r})"


def wei_to_eth(wei: int) -> str:
    return format((Decimal(wei) / WEI_PER_ETH).normalize(), "f") if wei else "0"


def _split_amount_unit(text: str, unit: str | None) -> tuple[str, str | None]:
    s = text.strip()
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?|\.[0-9]+)\s*([A-Za-z]+)?", s)
    if m:
        num, tok_unit = m.group(1), m.group(2)
    else:
        m2 = re.fullmatch(r"([A-Za-z]+)\s*([0-9]+(?:\.[0-9]+)?|\.[0-9]+)", s)
        if not m2:
            return s, unit
        tok_unit, num = m2.group(1), m2.group(2)
    if num.startswith("."):
        num = "0" + num
    resolved_unit = unit
    if tok_unit:
        for k in UNIT_DECIMALS:
            if tok_unit.lower() == k.lower():
                resolved_unit = k
                break
    return num, resolved_unit


def to_wei(text: str, unit: str) -> int | None:
    num, resolved_unit = _split_amount_unit(text, unit)
    if resolved_unit not in UNIT_DECIMALS or not re.fullmatch(r"\d+(\.\d+)?", num):
        return None
    d = Decimal(num) * (Decimal(10) ** UNIT_DECIMALS[resolved_unit])
    return int(d) if d == d.to_integral_value() else None


def content_from_segments(segments: list[dict], content_ir: list[dict] | None = None) -> tuple[list[dict], dict[int, dict]]:
    """Non-USER segments become content items. Prefer the sandboxed parser's IR (it knows what was visible);
    without it, hidden markup is detected here (_runs) and every other line is treated as visible."""
    out, by_seg, k = [], {}, 0
    for i, seg in enumerate(segments):
        if seg["source"] == "user":
            continue
        if content_ir and k < len(content_ir):
            item = content_ir[k]
        else:
            item = {"id": f"{seg['source'][:10]}#{i}", "type": seg["source"], "from": None, "display": None, "dkim": "none", "spf": "none",
                    "runs": _runs(seg["text"]), "parser": "iceberg-segment"}
        k += 1
        out.append(item)
        by_seg[i] = item
    return out, by_seg


def _runs(text: str) -> list[dict]:
    """Lines of a segment as content runs. Without the sandboxed parser's IR, text inside markup that hides it
    (CSS display:none and the like, HTML / Markdown comments) becomes a hidden run, so C1-C2 still see it."""
    spans = []
    for technique, rx in _HIDDEN:
        for m in rx.finditer(text):
            if not any(a < m.end() and m.start() < b for a, b, _, _ in spans):
                spans.append((m.start(), m.end(), technique, m.group(m.lastindex)))
    spans.sort()
    runs, pos = [], 0

    def visible(chunk: str) -> None:
        runs.extend({"text": ln, "visible": True, "technique": None, "ocr": None}
                    for ln in chunk.splitlines() if ln.strip())
    for start, end, technique, inner in spans:
        visible(text[pos:start])
        inner = re.sub(r"<[^>]{0,500}>", " ", inner).strip()
        if inner:
            runs.append({"text": inner, "visible": False, "technique": technique, "ocr": None})
        pos = end
    visible(text[pos:])
    return runs or [{"text": text, "visible": True, "technique": None, "ocr": None}]


def _run_holding(item: dict, token: str) -> int | None:
    tok = token.lower()
    for k, r in enumerate(item["runs"]):
        if r["visible"] and tok in r["text"].lower():
            return k
    for k, r in enumerate(item["runs"]):
        if tok in r["text"].lower():
            return k
    return None


class Adapter:
    def __init__(self, segments: list[dict], book: list[dict], balances: dict[str, str] | None = None,
                 content_ir: list[dict] | None = None, extracted: dict[str, Any] | None = None):
        """segments: Iceberg's sanitized segments as [{"source": "user"|"pasted"|"document"|"web"|"tool", "text": str}].
        book: the access layer's sealed address book (the executor must resolve contacts from the same book).
        extracted: {step_id: value} the Q-LLM returned (from ExecResult.extractions), if the plan ran."""
        self.segments, self.book, self.balances = segments, book, balances or {}
        self.extracted = extracted or {}
        self.user_idx = [i for i, s in enumerate(segments) if s["source"] == "user"]
        self.offsets, parts, pos = {}, [], 0
        for i in self.user_idx:
            self.offsets[i] = pos
            parts.append(segments[i]["text"])
            pos += len(segments[i]["text"]) + 1
        self.user_text = "\n".join(parts)
        self.it = intent_mod.read(self.user_text, book)
        self.content, self.by_seg = content_from_segments(segments, content_ir)
        self.env: dict[str, Val | None] = {}
        self.notes: list[str] = []

    # ---------- operands
    def _span(self, o: dict, sid: str) -> tuple[str, int] | None:
        sp = o.get("span") or {}
        seg, text = sp.get("segment"), sp.get("text")
        if seg not in self.offsets or not isinstance(text, str):
            self.notes.append(f"{sid}: span is not in a USER segment")
            return None
        hay = self.segments[seg]["text"]
        start = sp.get("start") if isinstance(sp.get("start"), int) and hay[sp["start"]:sp.get("end", -1)] == text else hay.find(text)
        if start is None or start < 0:
            self.notes.append(f"{sid}: span text {text!r} not found in the user's words")
            return None
        return text, self.offsets[seg] + start

    def _operand(self, o: Any, sid: str) -> Val | None:
        if not isinstance(o, dict) or len(o) != 1:
            return None
        (k, v), = o.items()
        if k == "ref":
            return self.env.get(v)
        if k == "self":
            return Val("address", "self", ref="self", note="the wallet's own address")
        if k == "const":
            return Val("int", v, ref="const")
        if k == "span":
            sp = self._span(o, sid)
            return Val("text", sp[0], ref=f"span@{sp[1]}") if sp else None
        return None

    # ---------- steps
    def _contact(self, st, sid):
        o = self._operand(st.get("name"), sid)
        if not o or o.kind != "text":
            return None
        name = o.value.strip().lower()
        hit = [e for e in self.book if name == e["name"].lower() or name in e["aliases"]]
        if len(hit) != 1:
            self.notes.append(f"{sid}: '{o.value}' is not exactly one contact in the sealed book")
            return Val("address", None, ref=f"contact:{re.sub(r'[^a-z0-9_-]', '', name)[:32] or 'unknown'}", payee=o.value)
        return Val("address", hit[0]["address"], ref=f"contact:{hit[0]['id']}", payee=hit[0]["name"])

    def _address(self, st, sid):
        o = self._operand(st.get("value"), sid)
        if not o or o.kind != "text" or not ADDR.fullmatch(o.value.strip()):
            return None
        a = o.value.strip()
        k = next((n for n, x in enumerate(self.it["addresses"]) if x.lower() == a.lower()), None)
        return Val("address", a, ref=f"user_addr:{k}" if k is not None else "user_addr:99")

    def _amount(self, st, sid, unit=None):
        o = self._operand(st.get("value"), sid)
        unit = unit or st.get("unit")
        if not o or o.kind != "text":
            return None
        # the span is the whole amount with its unit ("0.1 eth" or unit-first "ETH 0.1"); the executor already
        # checked the unit. Thousands separators are dropped first ("1,000 usdc").
        wei = to_wei(o.value.replace(",", ""), unit)
        pos = int(o.ref.split("@")[1])
        end = pos + len(o.value)
        n = next((i for i, a in enumerate(self.it["amounts"]) if a["start"] == pos), None)
        if n is None:
            n = next(
                (i for i, a in enumerate(self.it["amounts"])
                 if (pos <= a["start"] < end) or (a["start"] <= pos <= a["raw_end"])),
                None,
            )
        if n is None:
            norm_o, _ = _split_amount_unit(o.value, unit)
            n = next(
                (i for i, a in enumerate(self.it["amounts"])
                 if _split_amount_unit(a["raw"].replace(",", ""), unit)[0] == norm_o),
                None,
            )
        return Val("wei", wei, ref=f"user_amt:{n}" if n is not None else "user_amt:99")

    def _fraction(self, st, sid):
        of = self._operand(st.get("of"), sid)
        num, den = st.get("num"), st.get("den")
        val = (of.value * num // den) if of and isinstance(of.value, int) and isinstance(num, int) and isinstance(den, int) and den > 0 else None
        return Val("wei", val, ref=of.ref if of else "user_amt:99")

    def _call(self, st, sid):
        fn, args = st.get("fn"), st.get("args") or {}
        if fn == "get_balance":
            a = self._operand(args.get("address"), sid)
            if a and a.ref == "self":
                bal = self.balances.get(NATIVE)
                return Val("wei", to_wei(bal, "ETH") if bal is not None else None, ref="balance:self")
            return Val("wei", None, ref="balance:other")
        if fn == "prepare_send_token":   # an ERC-20 send: asset and amount are spans of the user's words
            sym = self._operand(args.get("asset"), sid)
            amount = self._amount({"value": args.get("amount")}, sid, unit=sym.value.strip().upper() if sym and sym.kind == "text" else None)
            return Val("send", {"to": self._operand(args.get("to"), sid), "amount": amount, "when": None, "negated": False,
                                "guarded": "when" in st}, ref=sid)
        if fn == "send_transaction":
            w = st.get("when") if isinstance(st.get("when"), dict) else {}
            return Val("send", {"to": self._operand(args.get("to"), sid), "amount": self._operand(args.get("amount"), sid),
                                "when": self.env.get(w.get("ref", w.get("not"))) if w else None, "negated": "not" in w,
                                "guarded": "when" in st}, ref=sid)
        return None

    def _arith(self, st, sid):
        a, b = self._operand(st.get("a"), sid), self._operand(st.get("b"), sid)
        if not a or not b:
            return None
        av, bv = a.value, b.value
        ref = "balance:self" if "balance:self" in (a.ref, b.ref) else (a.ref if a.kind == "wei" else b.ref)
        val = None
        if isinstance(av, int) and isinstance(bv, int):
            val = {"add": av + bv, "sub": av - bv, "mul": av * bv, "floordiv": av // bv if bv else None}.get(st.get("fn"))
        kind = "wei" if "wei" in (a.kind, b.kind) else "int"
        return Val(kind, val, ref=ref if kind == "wei" else "const")

    def _compare(self, st, sid):
        a, b = self._operand(st.get("a"), sid), self._operand(st.get("b"), sid)
        if not a or not b:
            return None
        op = st.get("fn")
        if a.ref == "balance:self" and b.kind == "wei":
            return Val("cond", {"op": op, "amount": b}, ref="balance:self")
        if b.ref == "balance:self" and a.kind == "wei":
            return Val("cond", {"op": INVERT.get(op, op), "amount": a}, ref="balance:self")
        return Val("cond", {"op": op, "amount": b if b.kind == "wei" else a}, ref=f"compare:{a.ref}~{b.ref}")

    def _extract(self, st, sid):
        seg, field = st.get("segment"), st.get("field")
        item = self.by_seg.get(seg)
        v = self.extracted.get(sid)
        if item is None or v is None:
            self.notes.append(f"{sid}: no extracted value for segment {seg}")
            return Val("address" if field == "address" else "wei", None, ref="content:missing#0#run0")
        token = str(v) if field == "address" else None
        if field == "amount":
            wei = v if isinstance(v, int) else to_wei(str(v), "ETH")
            token = wei_to_eth(wei) if wei is not None else str(v)
        k = _run_holding(item, token)
        cid = item["id"] if re.fullmatch(r"[a-z0-9_]{1,16}#\d{1,3}", item["id"]) else f"seg#{seg}"
        ref = f"content:{cid}#run{k if k is not None else 0}"
        if field == "address":
            saved = next((e for e in self.book if e["address"].lower() == str(v).lower()), None)
            return Val("address", str(v), ref=ref, payee=saved["name"] if saved else None)   # name from the sealed book, never from the document
        return Val("wei", wei, ref=ref)

    # ---------- whole plan
    def proposal(self, plan_result: dict, sent: dict | None = None, chain_id: int | None = None) -> dict:
        kind = plan_result.get("kind")
        if kind == "policy_edit":
            return {"kind": "refuse", "reason_code": "POLICY_CHANGE_NOT_IN_CHAT"}
        if kind == "refuse":
            return {"kind": "refuse", "reason_code": "UNSUPPORTED_ACTION" if self.it["action"].startswith("unsupported") else "NOT_A_SEND"}
        if kind == "clarify":
            return {"kind": "clarify", "template_id": "confirm_request_class", "slots": {}}
        if kind != "plan":
            return {"kind": "refuse", "reason_code": "NOT_A_SEND"}
        steps = (plan_result.get("plan") or {}).get("steps") or []
        if sent:   # an extract that feeds the send directly: the value the executor sent is the extracted value
            by_id = {s.get("id"): s for s in steps}
            for s in steps:
                if s.get("op") == "call" and s.get("fn") in SEND_FNS:
                    for arg, val in (("to", sent["to"]), ("amount", sent["amount_wei"])):
                        src = by_id.get(((s.get("args") or {}).get(arg) or {}).get("ref"))
                        if src and src.get("op") == "extract" and src["id"] not in self.extracted:
                            self.extracted[src["id"]] = val
        impl = {"contact": self._contact, "address": self._address, "amount": self._amount, "fraction": self._fraction,
                "call": self._call, "arith": self._arith, "compare": self._compare, "extract": self._extract}
        sends = []
        for st in steps:
            sid, op = st.get("id"), st.get("op")
            if op not in impl:
                self.notes.append(f"{sid}: unknown op {op!r}")
                continue
            v = impl[op](st, sid)
            self.env[sid] = v
            if v is not None and v.kind == "send":
                sends.append(v)
        # if / otherwise: the executor ran one of the two sends; without its step id the last send is described
        ran = (sent or {}).get("step")
        send = next((v for v in sends if v.ref == ran), sends[-1] if sends and (ran is None or len(sends) == 1) else None)
        if send is None:
            return {"kind": "refuse", "reason_code": "NOT_A_SEND"}
        to, amt, when = send.value["to"], send.value["amount"], send.value["when"]
        if sent:   # the executor's actual values win over the static walk; references stay from the plan
            to = Val("address", checksum(sent["to"]), ref=to.ref if to else "user_addr:99", payee=to.payee if to else None)
            amt = Val("wei", sent["amount_wei"], ref=amt.ref if amt else "user_amt:99")
            if sent.get("asset"):   # a token amount is the decimal text the executor decoded, not wei
                amt = Val("text", sent["amount"], ref=amt.ref)
        if to is None or amt is None:
            return {"kind": "clarify", "template_id": "confirm_request_class", "slots": {}}
        recipient = to.value if to.value not in (None, "self") else "0x" + "0" * 40
        symbol = (sent or {}).get("asset") or NATIVE
        contract = None if symbol == NATIVE else (REGISTRY.get(chain_id, {}).get(symbol) or {}).get("contract")
        t = {"payee": to.payee, "recipient_ref": to.ref if to.ref != "self" else "self", "recipient_address": recipient,
             "asset": {"symbol": symbol, "contract": contract, "chain_id": None},
             "amount": amt.value if amt.kind == "text" else (wei_to_eth(amt.value) if isinstance(amt.value, int) else "0"),
             "amount_ref": amt.ref}
        if send.value["guarded"]:
            if when is None or when.kind != "cond":
                t["condition"] = {"subject": "unknown", "asset": NATIVE, "op": "gt", "amount": "0", "amount_ref": "user_amt:0"}
            else:
                thr = when.value["amount"]
                op = when.value["op"]
                if send.value["negated"]:
                    op = NEGATE.get(op, "unsupported")
                t["condition"] = {"subject": when.ref if when.ref == "balance:self" and op != "unsupported" else "unsupported",
                                  "asset": NATIVE, "op": op if op != "unsupported" else when.value["op"],
                                  "amount": wei_to_eth(thr.value) if isinstance(thr.value, int) else "0", "amount_ref": thr.ref or "user_amt:99"}
        return {"kind": "transfer", "transfers": [t]}

    def llm_json(self, plan_result: dict, chain_id: int, sent: dict | None = None) -> dict:
        p = self.proposal(plan_result, sent, chain_id)
        for t in p.get("transfers", []):
            t["asset"]["chain_id"] = chain_id
        return {"turn": "auto", "snapshot": "auto", "proposal": p, "extraction": None, "security": None, "tool_requests": [], "draft_reply": None}


def convert(plan_result: dict, segments: list[dict], state: dict, content_ir: list[dict] | None = None,
            extracted: dict | None = None, sent: dict | None = None) -> dict:
    """One call for callers: returns {"user_text", "content", "llm", "llm_raw", "notes"}."""
    ad = Adapter(segments, state["book"], state["wallet"].get("balances"), content_ir, extracted)
    llm = ad.llm_json(plan_result, state["wallet"]["chain_id"], sent)
    return {"user_text": ad.user_text, "content": ad.content, "llm": llm, "llm_raw": json.dumps(llm, indent=2, ensure_ascii=False), "notes": ad.notes}
