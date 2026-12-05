# TUNABLE PARAMETERS
MAX_CONST = 1000   # largest |int| the planner may write, and largest |int| any arith step may produce
MAX_TEXT_CHARS = 128

"""Operand resolution: turns {"ref"|"span"|"self"|"const"|"text": ...} into a Labeled value."""

from typing import TYPE_CHECKING, Any

from collections.abc import Mapping

from core.amount_tokens import is_whole
from core.labels import Label, Labeled, label_for_source
from .models import plan_bug

if TYPE_CHECKING:
    from .engine import Executor


def resolve(ex: "Executor", o: Any, sid: str) -> Labeled:
    if not isinstance(o, Mapping) or len(o) != 1:
        raise plan_bug(sid, "bad_operand", f"operand must have exactly one key, got {o!r}")
    (kind, v), = o.items()
    if kind == "ref":
        return _ref(ex, v, sid)
    if kind == "span":
        return _span(ex, v, sid)
    if kind == "self":
        if v is not True:
            raise plan_bug(sid, "bad_operand", "self must be true")
        return Labeled(ex.ctx.own_address, frozenset({Label.SYSTEM}))
    if kind == "const":
        if type(v) is not int or abs(v) > MAX_CONST:
            raise plan_bug(sid, "bad_const", f"const must be an int with |v| <= {MAX_CONST}")
        return Labeled(v, frozenset({Label.PLLM}))
    if kind == "text":
        if not isinstance(v, str) or not (1 <= len(v.strip()) <= MAX_TEXT_CHARS):
            raise plan_bug(sid, "bad_text", f"text operand must be a string with 1 <= len <= {MAX_TEXT_CHARS}")
        return Labeled(v.strip(), frozenset({Label.PLLM}))
    raise plan_bug(sid, "bad_operand", f"unknown operand kind {kind!r}")


def when_guard(ex: "Executor", w: Any, sid: str) -> tuple[Labeled, bool]:
    """A step's `when`: {"ref": c} runs the step if compare c is true, {"not": c} if it is false (the
    "otherwise" branch). Returns (the compare result, whether the step runs)."""
    if not isinstance(w, Mapping) or len(w) != 1 or next(iter(w)) not in ("ref", "not"):
        raise plan_bug(sid, "bad_when", 'when must be {"ref": <compare id>} or {"not": <compare id>}')
    (kind, ref), = w.items()
    cond = _ref(ex, ref, sid)
    if type(cond.value) is not bool:
        raise plan_bug(sid, "bad_when", "when must reference a compare result")
    return cond, cond.value if kind == "ref" else not cond.value


def resolve_typed(ex: "Executor", o: Any, sid: str, want: type, what: str) -> Labeled:
    return expect_type(resolve(ex, o, sid), want, sid, what)


def expect_type(t: Labeled, want: type, sid: str, what: str) -> Labeled:
    if type(t.value) is not want:
        raise plan_bug(sid, "type_mismatch", f"{what} expects {want.__name__}, got {type(t.value).__name__}")
    return t


def _ref(ex: "Executor", v: Any, sid: str) -> Labeled:
    if not isinstance(v, str) or v not in ex.env:
        raise plan_bug(sid, "unknown_ref", f"{v!r} is not an earlier step")
    t = ex.env[v]
    if t is None:
        raise plan_bug(sid, "ref_skipped", f"{v!r} was skipped by its when-guard")
    return t


def _span(ex: "Executor", s: Any, sid: str) -> Labeled:
    """Text copied from the input. Checked against the segment; labeled with the segment's source."""
    if isinstance(s, Mapping) and set(s) == {"segment", "text"}:   # llm.fix_spans found no single whole match
        text = s["text"]
        raise plan_bug(sid, "span_mismatch", f"the quote {text!r} could not be placed in your text: copy one whole word, name, address or amount exactly as written, and add \"nth\" for a repeated one")
    if not isinstance(s, Mapping) or set(s) != {"segment", "start", "end", "text"}:
        raise plan_bug(sid, "bad_span", "span needs exactly segment, start, end, text")
    seg, start, end, text = s["segment"], s["start"], s["end"], s["text"]
    if not all(type(x) is int for x in (seg, start, end)) or not isinstance(text, str):
        raise plan_bug(sid, "bad_span", "segment/start/end must be ints, text a string")
    segments = ex.ctx.segments
    if not 0 <= seg < len(segments):
        raise plan_bug(sid, "bad_span", f"segment {seg} does not exist")
    actual = segments[seg].text[start:end] if 0 <= start < end else ""
    if not text or actual != text:
        raise plan_bug(sid, "span_mismatch", f"segment {seg}[{start}:{end}] is {actual!r}, not {text!r}")
    if not is_whole(segments[seg].text, start, end):
        # warning, not an error: the quote is part of a longer word or number ("5" inside "0.5")
        ex.flag(sid, "span_not_whole", f"The planner quoted {text!r}, which is only part of a longer word or number in the request.")
    return Labeled(text, frozenset({label_for_source(segments[seg].source)}))


def span_position(o: Any) -> tuple[int, int, int] | None:
    """(segment, start, end) if operand `o` is a span, else None. Call after resolve() validated it."""
    if isinstance(o, Mapping) and set(o) == {"span"} and isinstance(o["span"], Mapping):
        s = o["span"]
        return s.get("segment"), s.get("start"), s.get("end")
    return None
