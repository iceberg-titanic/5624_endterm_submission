"""T4: walk a plan symbolically and list its effects, in order, without running anything.

    send 1 ETH to bob if my balance is above 2 ETH
      -> [Effect(read_balance, self), Effect(send, to=contact bob, amount=token "1 ETH",
                                             conditions=[balance(self) gt token "2 ETH"])]

Plans have no loops and at most MAX_STEPS steps, so one pass in step order covers every path: each
step's value is a small expression tree, and each step's condition is the set of `when` compares on
it and on every step it depends on (if any of those is skipped, the executor stops with ref_skipped).

No tool is called, no Q-LLM is asked, and untrusted segments are never read: the walker gets the
user_view() of the segments, where untrusted text is blank. A span into an untrusted segment becomes
an `Untrusted` value without its text being compared.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from core.amount_tokens import amount_tokens, is_whole, token_at
from executor.engine import MAX_STEPS
from executor.operands import MAX_CONST
from executor.ops import EXTRACT_FIELDS, MAX_FRACTION_DEN, OPS, OPTIONAL_FIELDS
from executor.tools import TOOLS
from core import TypeErrorInPlan, Wei, parse_address, parse_amount
from core import Segment, Source

_COMMON = frozenset({"id", "op", "when"})
_NEGATE = {"gt": "le", "ge": "lt", "lt": "ge", "le": "gt", "eq": "ne", "ne": "eq"}


# ---- symbolic values ------------------------------------------------------------------------------

@dataclass(frozen=True)
class TokenAmt:
    segment: int
    start: int
    end: int
    text: str
    wei: Wei


@dataclass(frozen=True)
class FeeQuote:
    step_id: str


@dataclass(frozen=True)
class Balance:
    of: Any            # address value


@dataclass(frozen=True)
class Frac:
    of: Any
    num: int
    den: int


@dataclass(frozen=True)
class Arith:
    fn: str            # add | sub | mul | floordiv (an amount scaled by an int is allowed but warned about)
    a: Any
    b: Any


@dataclass(frozen=True)
class Contact:
    key: str           # lowercase contact name
    segment: int
    start: int
    end: int
    text: str


@dataclass(frozen=True)
class AddrLit:
    hex: str
    segment: int
    start: int
    end: int


@dataclass(frozen=True)
class SelfAddr:
    pass


@dataclass(frozen=True)
class Untrusted:
    """A value read from a hidden segment (extract, or a span into one)."""
    segment: int
    field: str


@dataclass(frozen=True)
class IntVal:
    value: int | None = None


@dataclass(frozen=True)
class Cmp:
    step_id: str
    fn: str
    a: Any
    b: Any
    negated: bool = False   # from `when: {"not": ...}`: fn is already the negation ("lt" -> "ge"), the else branch


@dataclass(frozen=True)
class Effect:
    index: int                      # order among effects
    step_id: str
    kind: str                       # "send" | "read_balance"
    args: Mapping[str, Any]
    conditions: tuple[Cmp, ...] = ()


@dataclass(frozen=True)
class WalkIssue:
    step_id: str | None
    code: str
    detail: str


@dataclass
class Walk:
    effects: list[Effect] = field(default_factory=list)
    values: dict[str, Any] = field(default_factory=dict)
    issues: list[WalkIssue] = field(default_factory=list)
    warnings: list[WalkIssue] = field(default_factory=list)   # T1/T2 oddities: recorded, never blocking
    used_tokens: set[tuple[int, int, int]] = field(default_factory=set)   # amount tokens referenced by any step
    fractions: list[Frac] = field(default_factory=list)


class _Stop(Exception):
    pass


def walk(plan: Any, view: Sequence[Segment], contacts: Mapping[str, object] | Sequence[str]) -> Walk:
    """Symbolic pass over `plan`. Structural problems become WalkIssues (the first one stops the walk)."""
    return _Walker(view, contacts).run(plan)


def _merge(*groups: tuple[Cmp, ...]) -> tuple[Cmp, ...]:
    out: list[Cmp] = []
    for g in groups:
        for c in g:
            if c not in out:
                out.append(c)
    return tuple(out)


def _token_leaves(v: Any) -> frozenset[tuple[int, int]] | None:
    """Positions of the USER amount tokens an amount is built from, or None if it uses anything else."""
    if isinstance(v, TokenAmt):
        return frozenset({(v.segment, v.start)})
    if isinstance(v, Arith):
        a, b = _token_leaves(v.a), _token_leaves(v.b)
        return None if a is None or b is None else a | b
    return None


def is_amount(v: Any) -> bool:
    return isinstance(v, (TokenAmt, Balance, Frac, Arith)) or (isinstance(v, Untrusted) and v.field == "amount")


def is_address(v: Any) -> bool:
    return isinstance(v, (Contact, AddrLit, SelfAddr)) or (isinstance(v, Untrusted) and v.field in ("address", "contact"))


class _Walker:
    def __init__(self, view: Sequence[Segment], contacts):
        self.view = view
        self.keys = {c.strip().lower() for c in contacts}
        self.w = Walk()
        self.guards: dict[str, tuple[Cmp, ...]] = {}

    def fail(self, sid, code, detail):
        self.w.issues.append(WalkIssue(sid, code, detail))
        raise _Stop

    def warn(self, sid, code, detail):
        self.w.warnings.append(WalkIssue(sid, code, detail))

    def run(self, plan: Any) -> Walk:
        try:
            self._run(plan)
        except _Stop:
            pass
        return self.w

    def _run(self, plan: Any) -> None:
        if isinstance(plan, Mapping) and plan.get("kind") in ("swap", "aave"):
            kind = plan["kind"]
            args = {k: v for k, v in plan.items() if k != "kind"}
            self.w.effects.append(Effect(0, kind, kind, args, ()))
            return
        if not isinstance(plan, Mapping) or plan.get("kind") != "plan" or set(plan) != {"kind", "steps"}:
            self.fail(None, "not_a_plan", "expected exactly {'kind': 'plan', 'steps': [...]}")
        steps = plan["steps"]
        if not isinstance(steps, list) or not steps or len(steps) > MAX_STEPS:
            self.fail(None, "bad_steps", f"steps must be a list of 1..{MAX_STEPS}")
        for step in steps:
            if not isinstance(step, Mapping):
                self.fail(None, "bad_step", "each step must be an object")
            sid, op = step.get("id"), step.get("op")
            if not isinstance(sid, str) or not sid or sid in self.w.values:
                self.fail(sid if isinstance(sid, str) else None, "bad_id", "step ids must be unique non-empty strings")
            if not isinstance(op, str) or op not in OPS:
                self.fail(sid, "unknown_op", f"{op!r}")
            fields = OPS[op][0]
            if set(step) - _COMMON - fields or fields - set(step) - OPTIONAL_FIELDS.get(op, frozenset()):
                self.fail(sid, "bad_fields", f"{op} takes exactly {sorted(fields)}")
            g: tuple[Cmp, ...] = ()
            if "when" in step:
                w = step["when"]
                negate = isinstance(w, Mapping) and set(w) == {"not"}
                cond, cg = self.operand({"ref": w["not"]} if negate else w, sid)
                if not isinstance(cond, Cmp):
                    self.fail(sid, "bad_when", "when must reference a compare step")
                if negate:
                    fee_comparison = isinstance(cond.a, FeeQuote) or isinstance(cond.b, FeeQuote)
                    if cond.fn not in _NEGATE or (cond.fn in ("eq", "ne") and not fee_comparison):
                        self.fail(sid, "bad_when", f"an otherwise branch of '{cond.fn}' is not supported")
                    cond = Cmp(cond.step_id, _NEGATE[cond.fn], cond.a, cond.b, negated=True)
                g = cg + (cond,)
            value, dep = getattr(self, f"op_{op}")(step, sid)
            self.guards[sid] = _merge(g, dep)
            self.w.values[sid] = value
            if op == "call":
                kind = {"send_transaction": "send", "estimate_transfer_fee": "read_fee"}.get(step["fn"], "read_balance")
                args = {k: self.operand(v, sid)[0] for k, v in step["args"].items()}
                self.w.effects.append(Effect(len(self.w.effects), sid, kind, args, self.guards[sid]))

    # ---- operands ----

    def operand(self, o: Any, sid: str) -> tuple[Any, tuple[Cmp, ...]]:
        if not isinstance(o, Mapping) or len(o) != 1:
            self.fail(sid, "bad_operand", "operand must have exactly one key")
        (kind, v), = o.items()
        if kind == "ref":
            if not isinstance(v, str) or v not in self.w.values:
                self.fail(sid, "unknown_ref", f"{v!r} is not an earlier step")
            return self.w.values[v], self.guards[v]
        if kind == "self" and v is True:
            return SelfAddr(), ()
        if kind == "const" and type(v) is int:
            if abs(v) > MAX_CONST:
                self.fail(sid, "bad_const", f"const must be an int with |v| <= {MAX_CONST}")
            return IntVal(v), ()
        if kind == "span":
            return ("span", v), ()
        self.fail(sid, "bad_operand", f"unknown operand {kind!r}")

    def span(self, o: Any, sid: str, what: str) -> tuple[int, int, int, str, bool]:
        """(segment, start, end, text, trusted). Text is checked only against USER segments."""
        v, _ = self.operand(o, sid)
        if not (isinstance(v, tuple) and v and v[0] == "span"):
            self.fail(sid, "not_a_span", f"{what} must be a span of your text")
        v = v[1]
        if isinstance(v, Mapping) and set(v) == {"segment", "text"}:   # fix_spans found no single whole match
            text = v["text"]
            self.fail(sid, "span_mismatch", f"the quote {text!r} could not be placed in your text: copy one whole word, name, address or amount exactly as written, and add \"nth\" for a repeated one")
        if not isinstance(v, Mapping) or set(v) != {"segment", "start", "end", "text"}:
            self.fail(sid, "bad_span", "span needs exactly segment, start, end, text")
        seg, start, end, text = v["segment"], v["start"], v["end"], v["text"]
        if not all(type(x) is int for x in (seg, start, end)) or not isinstance(text, str):
            self.fail(sid, "bad_span", "segment/start/end must be ints, text a string")
        if not 0 <= seg < len(self.view):
            self.fail(sid, "bad_span", f"segment {seg} does not exist")
        if self.view[seg].source is not Source.USER:
            return seg, start, end, text, False
        hay = self.view[seg].text
        if not (0 <= start < end <= len(hay)) or hay[start:end] != text:
            self.fail(sid, "span_mismatch", f"the quote {text!r} is not at that position in your text")
        if not is_whole(hay, start, end):
            self.warn(sid, "span_not_whole", f"the quote {text!r} is part of a longer word or number")
        return seg, start, end, text, True

    # ---- ops: each returns (value, guards of its inputs) ----

    def op_contact(self, step, sid):
        seg, start, end, text, trusted = self.span(step["name"], sid, "contact.name")
        if not trusted:
            return Untrusted(seg, "contact"), ()
        key = text.strip().lower()
        if key not in self.keys:
            self.fail(sid, "unknown_contact", f"{text!r} is not in the address book")
        return Contact(key, seg, start, end, text), ()

    def op_address(self, step, sid):
        seg, start, end, text, trusted = self.span(step["value"], sid, "address.value")
        if not trusted:
            return Untrusted(seg, "address"), ()
        try:
            addr = parse_address(text)
        except TypeErrorInPlan:
            self.fail(sid, "bad_address", f"{text!r} is not a 0x address")
        return AddrLit(str(addr), seg, start, end), ()

    def op_amount(self, step, sid):
        seg, start, end, text, trusted = self.span(step["value"], sid, "amount.value")
        unit = step.get("unit")
        if unit is not None and not isinstance(unit, str):
            self.fail(sid, "bad_amount", "unit must be a string")
        if not trusted:
            return Untrusted(seg, "amount"), ()
        hay = self.view[seg].text
        tok = token_at(hay, start, end)
        if tok is None:   # a number-only quote with its unit right after it in the user's text
            tok = next((t for t in amount_tokens(hay) if t.start == start and t.end > end and t.number == text), None)
        if tok is not None:
            self.w.used_tokens.add((seg, tok.start, tok.end))
            return TokenAmt(seg, tok.start, tok.end, tok.text, tok.wei), ()
        try:
            wei = parse_amount(text, unit if isinstance(unit, str) else "")
        except TypeErrorInPlan:
            self.fail(sid, "bad_amount", f"{text!r} with unit {unit!r} is not an amount")
        self.warn(sid, "amount_not_token", f"{text!r} is not written with a unit in the request; the planner chose {unit}")
        self.w.used_tokens.add((seg, start, end))
        return TokenAmt(seg, start, end, text, wei), ()

    def op_fraction(self, step, sid):
        of, g = self.operand(step["of"], sid)
        num, den = step["num"], step["den"]
        if type(num) is not int or type(den) is not int or not 1 <= num <= den <= MAX_FRACTION_DEN:
            self.fail(sid, "bad_fraction", f"need 1 <= num <= den <= {MAX_FRACTION_DEN}, got {num!r}/{den!r}")
        if not is_amount(of):
            self.fail(sid, "type_mismatch", "fraction.of must be an amount")
        f = Frac(of, num, den)
        self.w.fractions.append(f)
        return f, g

    def op_arith(self, step, sid):
        a, ga = self.operand(step["a"], sid)
        b, gb = self.operand(step["b"], sid)
        fn = step["fn"]
        if fn not in ("add", "sub", "mul", "floordiv"):
            self.fail(sid, "unknown_fn", f"arith fn {fn!r}")
        if isinstance(a, IntVal) and isinstance(b, IntVal):
            return IntVal(), _merge(ga, gb)
        if fn in ("mul", "floordiv") and (is_amount(a) or is_amount(b)):
            by = b if is_amount(a) else a
            if not isinstance(by, IntVal) or (fn == "floordiv" and not is_amount(a)):
                self.fail(sid, "type_mismatch", f"{fn} needs an amount and a whole number")
            self.warn(sid, "amount_scaled", f"an amount is {'multiplied' if fn == 'mul' else 'divided'} by {by.value}")
            return Arith(fn, a, b), _merge(ga, gb)
        if not (is_amount(a) and is_amount(b)):
            self.fail(sid, "type_mismatch", f"{fn} needs two amounts or two integers")
        ta, tb = _token_leaves(a), _token_leaves(b)
        if ta is None or tb is None:
            self.warn(sid, "amount_arith_source", f"{fn} combines amounts that are not both written in the request")
        elif not ta or not tb or ta & tb:
            self.warn(sid, "amount_reused", f"{fn} does not combine two different amounts the user wrote")
        return Arith(fn, a, b), _merge(ga, gb)

    def op_compare(self, step, sid):
        a, ga = self.operand(step["a"], sid)
        b, gb = self.operand(step["b"], sid)
        if step["fn"] not in ("gt", "ge", "lt", "le", "eq", "ne"):
            self.fail(sid, "unknown_fn", f"compare fn {step['fn']!r}")
        return Cmp(sid, step["fn"], a, b), _merge(ga, gb)

    def op_extract(self, step, sid):
        seg, field_ = step.get("segment"), step["field"]
        if seg is not None and (type(seg) is not int or not 0 <= seg < len(self.view) or self.view[seg].source is Source.USER):
            self.fail(sid, "bad_segment", "extract reads one hidden segment")
        if field_ not in EXTRACT_FIELDS:
            self.fail(sid, "bad_field", f"field {field_!r}")
        return Untrusted(seg if seg is not None else -1, field_), ()

    def op_call(self, step, sid):
        fn, args = step["fn"], step["args"]
        if not isinstance(fn, str) or fn not in TOOLS:
            self.fail(sid, "unknown_tool", f"{fn!r}")
        if not isinstance(args, Mapping) or set(args) != TOOLS[fn][0]:
            self.fail(sid, "bad_args", f"{fn} takes exactly {sorted(TOOLS[fn][0])}")
        vals = {k: self.operand(v, sid) for k, v in args.items()}
        dep = _merge(*(g for _, g in vals.values()))
        # The executor's argument types, checked here so a wrong type gets the repair round, not a runtime error.
        for k in ("address", "to"):
            if k in vals and not is_address(vals[k][0]):
                self.fail(sid, "type_mismatch", f"{fn}.{k} must be a contact, an address or {{\"self\": true}}")
        if fn in ("send_transaction", "estimate_transfer_fee") and not is_amount(vals["amount"][0]):
            self.fail(sid, "type_mismatch", f"{fn}.amount must be an amount")
        if fn == "get_balance":
            return Balance(vals["address"][0]), dep
        if fn == "estimate_transfer_fee":
            return FeeQuote(sid), dep
        return ("sent",), dep
