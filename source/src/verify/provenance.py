"""Layer 1a span provenance, run before the structural walk.

  fix_spans:     a span whose text is in the USER segment but at other offsets is re-pointed when the text
                 occurs there exactly once as a whole token (the planner counted characters wrong). Several
                 occurrences -> left alone, so the walk reports span_mismatch (repair, then clarify).
  hidden_spans:  a span into a non-USER segment. The planner never sees those texts, so such a span means a
                 leak or tampering -> repair once, then REJECT. Values from hidden content must use `extract`.
"""

import copy
import re
from collections.abc import Sequence
from typing import Any

from core import Segment, Source
from core.amount_tokens import is_whole

from .issues import Issue


def _spans(node: Any):
    """Every span dict inside a step, wherever it sits (fields, args, nested operands)."""
    if isinstance(node, dict):
        if set(node) == {"span"} and isinstance(node["span"], dict):
            yield node["span"]
        for v in node.values():
            yield from _spans(v)
    elif isinstance(node, list):
        for v in node:
            yield from _spans(v)


def _steps(plan: Any) -> list:
    steps = plan.get("steps") if isinstance(plan, dict) else None
    return steps if isinstance(steps, list) else []


def _occurrences(hay: str, text: str) -> list[int]:
    out, i = [], hay.find(text)
    while i != -1 and text:
        if is_whole(hay, i, i + len(text)):
            out.append(i)
        i = hay.find(text, i + 1)
    return out


def fix_spans(plan: Any, segments: Sequence[Segment]) -> tuple[Any, list[Issue]]:
    """(plan, warnings). Returns the input object when nothing changed, else a corrected deep copy."""
    work = copy.deepcopy(plan)
    notes: list[Issue] = []
    for step in _steps(work):
        for sp in _spans(step):
            seg, start, end, text = sp.get("segment"), sp.get("start"), sp.get("end"), sp.get("text")
            if type(seg) is not int or not 0 <= seg < len(segments) or not isinstance(text, str) or not text:
                continue
            if segments[seg].source is not Source.USER:
                continue
            hay = segments[seg].text
            if type(start) is int and type(end) is int and 0 <= start < end and hay[start:end] == text:
                continue
            hits = _occurrences(hay, text)
            case_insensitive = False
            if not hits:
                hits = [m.start() for m in re.finditer(re.escape(text), hay, re.IGNORECASE)
                        if is_whole(hay, m.start(), m.end())]
                case_insensitive = True
            if not hits:
                # A follow-up (request + answers, each its own USER segment): the quote sits in another turn. Re-point
                # it only when exactly one whole, exact occurrence exists across the other USER segments.
                others = [(i, h) for i, s in enumerate(segments) if i != seg and s.source is Source.USER
                          for h in _occurrences(s.text, text)]
                if len(others) == 1:
                    seg, hits, hay, case_insensitive = others[0][0], [others[0][1]], segments[others[0][0]].text, False
                    sp["segment"] = seg
            if len(hits) != 1:
                continue
            sid = step.get("id") if isinstance(step, dict) else None
            notes.append(Issue("span_offsets_fixed", sid, f"Re-pointed the quote {text!r}.",
                               f"step '{sid}': {text!r} moved from {start}:{end} to segment {seg} "
                               f"{hits[0]}:{hits[0] + len(text)}", False, False, blocking=False))
            sp["start"], sp["end"] = hits[0], hits[0] + len(text)
            if case_insensitive:
                sp["text"] = hay[hits[0]:hits[0] + len(text)]
    return (work, notes) if notes else (plan, [])


def hidden_spans(plan: Any, segments: Sequence[Segment]) -> list[Issue]:
    out = []
    for step in _steps(plan):
        for sp in _spans(step):
            seg = sp.get("segment")
            if type(seg) is int and 0 <= seg < len(segments) and segments[seg].source is not Source.USER:
                sid = step.get("id") if isinstance(step, dict) else None
                out.append(Issue("span_into_hidden", sid,
                                 "I stopped this request and didn't do anything: it would have used words from content you "
                                 "pasted or opened as if you had typed them. Type the details yourself.",
                                 f"step '{sid}' quotes segment {seg}, which is not a user segment; values from hidden "
                                 "segments must come from an `extract` step", True, True))
    return out
