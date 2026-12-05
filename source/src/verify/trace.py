# TUNABLE PARAMETERS
PREFIX_WINDOW_CHARS = 64      # how far before an amount the approximate / range / inline-arithmetic cues are looked for
# (none)

"""Grounding trace: for each field of what the plan will do, the exact words of the user's message it came from.

    build(walk, sketch, view, user_text) -> tuple[Group, ...]     one Group per send / swap / aave in the plan

A field is grounded when its value is a span the planner copied out of the user's text (the walker checked the
offsets) or a cue word the user wrote ("half", "all", "twice"). It is flagged when no such words exist or when the
words say something different from the value (a recipient other than the one after "to", "above" compared as "less
than", a number the plan never uses). Nothing here decides what the user *meant*: a flag shows both sides and the user
ticks it at approval.

Row.issues carry the verifier's Issue objects (same codes as before), so the repair loop and the tick-boxes work
unchanged. Blocking is kept for: a repairable mismatch with the user's own words (condition direction, amount taken from
the condition) while a repair round is still available, and plans that cannot become a transaction.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass, replace
from fractions import Fraction
from typing import Any

from core import Segment, Source
from core.amount_tokens import fraction_cues

from .effects import AddrLit, Arith, Balance, Cmp, Contact, Effect, Frac, IntVal, SelfAddr, TokenAmt, Untrusted, Walk
from .issues import Issue
from .readback import condition_words, normalize
from . import cues
from .sketch import _ADD, _DIV, _MUL, _SELF, _SUB, _WHOLE, IntentSketch, _phrase, sentences

_AMOUNT_CONTEXT = re.compile(r"\b(?:i\s+have|balance|left|remaining|limit|cap|already|yesterday|owes)\b", re.I)
_APPROX_PREFIX = re.compile(r"(?:~|≈|\b(?:around|about|approx\.?|approximately|roughly|circa)\s*)$", re.I)
_RANGE_PREFIX = re.compile(r"(?:\bbetween\s+\d[\d.,]*\s+and|\b\d[\d.,]*\s*(?:to|-))\s*$", re.I)
_INLINE_ARITH_PREFIX = re.compile(r"\d[\d.,]*\s*[*×/÷+]\s*$")
_INLINE_ARITH_SUFFIX = re.compile(r"\s*[*×/÷+-]\s*\d")
_INLINE_ARITH_EXPR = re.compile(r"(?:\s*[*×/÷+-]\s*\d[\d.,]*)+")
_INDIRECT_POSSESSIVE = re.compile(r"\s*['’]s\s+(?!(?:own\s+)?(?:wallet|address|account)\b)[A-Za-z]+", re.I)
_SELF_CORRECTION = _phrase(cues.SELF_CORRECTION_CUES)
_MODIFIER_BEFORE = re.compile(r"(?<![A-Za-z0-9'])(?:" + "|".join(re.escape(c) for c in sorted(cues.AMOUNT_MODIFIER_CUES, key=len, reverse=True))
                              + r")\s*$", re.I)
_DANGLING = _phrase(cues.DANGLING_TARGET_CUES)
_CONTRASTIVE = _phrase(cues.CONTRASTIVE_NEGATION_CUES)
_POLITE_QUESTION = _phrase(cues.POLITE_QUESTION_CUES)
_COMPLEMENT = {"gt": "le", "ge": "lt", "lt": "ge", "le": "gt", "eq": "ne", "ne": "eq"}
_OP_WORDS = {"gt": "more than", "ge": "at least", "lt": "less than", "le": "at most", "eq": "exactly", "ne": "not exactly"}
_DIRECTION = {"gt": "greater", "ge": "greater", "lt": "less", "le": "less", "eq": "equal"}

# Codes whose finding is a mismatch with the user's own words that one planner retry can fix.
REPAIR_CODES = frozenset({"amount_from_condition", "condition_threshold", "inverted_condition", "degenerate_condition",
                          "condition_subject"})


@dataclass(frozen=True)
class Row:
    field: str                     # Action | Recipient | Amount | Condition | Your message
    value: str                     # what the plan does with this field
    source: str | None             # the user's exact words it came from, None if there are none
    issues: tuple[Issue, ...] = ()
    matched: bool = False          # source was found by a word list (send verb, "all", "if ..."), not copied by offset

    @property
    def status(self) -> str:
        """ok: words the planner quoted at checked offsets. matched: words a list found, shown but not vouched for.
        flag: no words, or words that say something else. block: cannot become a transaction."""
        if not self.issues:
            return "flag" if not self.source else ("matched" if self.matched else "ok")
        return "block" if any(i.blocking for i in self.issues) else "flag"


@dataclass(frozen=True)
class Group:
    kind: str                      # send | swap | aave | read_balance | message
    step_id: str | None
    summary: str                   # "This sends 1 ETH to bob."
    rows: tuple[Row, ...] = ()


def issues_of(groups: Sequence[Group]) -> list[Issue]:
    """Every finding once (the recipient and the amount can both be an extracted value: one warning)."""
    return list(dict.fromkeys(i for g in groups for r in g.rows for i in r.issues))


def as_dicts(groups: Sequence[Group]) -> list[dict]:
    """Plain data for the approval card and the run log."""
    return [{"kind": g.kind, "step": g.step_id, "summary": g.summary,
             "rows": [{"field": r.field, "value": r.value, "source": r.source, "status": r.status, "matched": r.matched,
                       "notes": list(dict.fromkeys(i.user_message for i in r.issues))} for r in g.rows]}
            for g in groups]


# ---- value helpers ---------------------------------------------------------------------------------

def leaves(v: Any) -> list[Any]:
    if isinstance(v, Frac):
        return leaves(v.of)
    if isinstance(v, Arith):
        return leaves(v.a) + leaves(v.b)
    return [v]


def arith_fns(v: Any) -> list[str]:
    if isinstance(v, Arith):
        return [v.fn] + arith_fns(v.a) + arith_fns(v.b)
    if isinstance(v, Frac):
        return arith_fns(v.of)
    return []


def fracs(v: Any) -> list[Frac]:
    if isinstance(v, Frac):
        return [v] + fracs(v.of)
    if isinstance(v, Arith):
        return fracs(v.a) + fracs(v.b)
    return []


def recipient_key(v: Any) -> tuple[str, str] | None:
    if isinstance(v, Contact):
        return "contact", v.key
    if isinstance(v, AddrLit):
        return "address", v.hex
    return None


def plain_amount(v: Any) -> str:
    if isinstance(v, TokenAmt):
        return v.text
    if isinstance(v, Balance):
        return "your whole balance" if isinstance(v.of, SelfAddr) else "another address's balance"
    if isinstance(v, Frac):
        return f"{v.num}/{v.den} of {plain_amount(v.of)}"
    if isinstance(v, Arith):
        word = {"add": "plus", "sub": "minus", "mul": "times", "floordiv": "divided by"}[v.fn]
        return f"{plain_amount(v.a)} {word} {plain_amount(v.b)}"
    if isinstance(v, IntVal):
        return str(v.value)
    if isinstance(v, Untrusted):
        return "an amount from the pasted text"
    return "an amount"


def plain_to(v: Any) -> str:
    if isinstance(v, Contact):
        return v.key
    if isinstance(v, AddrLit):
        return f"{v.hex[:6]}…{v.hex[-4:]}"
    if isinstance(v, SelfAddr):
        return "your own wallet"
    if isinstance(v, Untrusted):
        return "an address from the pasted text"
    return "someone"


def this_sentence(e: Effect) -> str:
    """One sentence on what an effect does, for a note the user reads: "This sends 1 ETH to bob."."""
    cond = (" only if " + " and ".join(condition_words(c) for c in e.conditions)) if e.conditions else ""
    if e.kind == "send":
        return f"This sends {plain_amount(e.args.get('amount'))} to {plain_to(e.args.get('to'))}{cond}."
    if e.kind == "swap":
        return f"This swaps {e.args.get('amount', '?')} {e.args.get('sell', '?')} for {e.args.get('buy', '?')}{cond}."
    if e.kind == "aave":
        return f"This makes an Aave {e.args.get('action', '?')} of {e.args.get('amount', '?')} {e.args.get('asset', '?')}{cond}."
    return "This looks up a balance."


def _flag(code: str, sid: str | None, message: str, feedback: str) -> Issue:
    """The plan differs from, or has no source in, the user's words: shown at approval for the user to tick."""
    return Issue(code, sid, message, feedback, False, False, blocking=False)


def _repair(code: str, sid: str | None, message: str, feedback: str, last_chance: bool) -> Issue:
    """A mismatch with the user's own words. One planner retry may fix it; on the last chance it becomes a tick-box."""
    return Issue(code, sid, message, feedback, not last_chance, False, blocking=not last_chance)


def _first(pattern: re.Pattern[str], text: str) -> str | None:
    m = pattern.search(text)
    return m.group().strip() if m else None


# ---- build -----------------------------------------------------------------------------------------

def build(w: Walk, sk: IntentSketch, view: Sequence[Segment], user_text: str = "",
          last_chance: bool = False) -> tuple[Group, ...]:
    groups: list[Group] = []
    sends = [e for e in w.effects if e.kind == "send"]
    for e in w.effects:
        if e.kind == "send":
            groups.append(_send_group(e, sk, view, user_text, last_chance))
        elif e.kind in ("swap", "aave"):
            rows = _condition_rows(e, sk, last_chance) if not sends else ()
            groups.append(Group(e.kind, e.step_id, this_sentence(e), tuple(rows)))
    if sends and not any(i.blocking for i in issues_of(groups)):
        rows = _number_rows(w, sk, this_sentence_all(w)) + _hedge_rows(w, sk, view, this_sentence_all(w))
        if rows:
            groups.append(Group("message", None, "", tuple(rows)))
    return tuple(groups)


def this_sentence_all(w: Walk) -> str:
    return " ".join(this_sentence(e) for e in w.effects if e.kind in ("send", "swap", "aave"))


def _send_group(e: Effect, sk: IntentSketch, view: Sequence[Segment], user_text: str, last_chance: bool) -> Group:
    sid, this = e.step_id, this_sentence(e)
    to, amount = e.args.get("to"), e.args.get("amount")
    arg_rows = [_recipient_row(e, sk, view, this), _amount_row(e, sk, view, this, last_chance)]
    rows: list[Row] = []
    if not any(i.blocking for r in arg_rows for i in r.issues):
        rows.append(_action_row(sid, sk, view, this))
        rows += arg_rows
        rows += _condition_rows(e, sk, last_chance)
    else:
        rows += arg_rows
    return Group("send", sid, this, tuple(rows))


def _text(view: Sequence[Segment], seg: int, start: int, end: int) -> str:
    return view[seg].text[start:end] if 0 <= seg < len(view) else ""


def _action_row(sid: str, sk: IntentSketch, view: Sequence[Segment], this: str) -> Row:
    ok = next((v for v in sk.send_verbs if not v.negated and not v.question and not v.reported), None)
    if not sk.send_verbs:
        return Row("Action", "send", None, (_flag("send_not_requested", sid, f"Your message doesn't ask to send or pay. {this}",
                                                  "the plan sends, but the request has no send/pay verb"),))
    if any(v.negated for v in sk.send_verbs):
        v = next(v for v in sk.send_verbs if v.negated)
        return Row("Action", "send", _text(view, v.segment, v.start, v.end) or v.word,
                   matched=True, issues=(_flag("negated_send", sid, f"Your message says not to {v.word}. {this}", f"the request negates '{v.word}'"),))
    if ok is None and all(v.reported or v.question for v in sk.send_verbs) and any(v.reported for v in sk.send_verbs):
        v = next(v for v in sk.send_verbs if v.reported)
        return Row("Action", "send", _text(view, v.segment, v.start, v.end) or v.word,
                   matched=True, issues=(_flag("reported_action", sid, f"Your message describes something that already happened, not a request. {this}",
                          "the request reports a past or failed action instead of asking for a new one"),))
    if ok is None:
        v = sk.send_verbs[0]
        return Row("Action", "send", _text(view, v.segment, v.start, v.end) or v.word,
                   matched=True, issues=(_flag("question_not_command", sid, f"Your message reads like a question. {this}",
                          "the request is a question about sending, not an instruction"),))
    return Row("Action", "send", _text(view, ok.segment, ok.start, ok.end) or ok.word, matched=True)


def _recipient_row(e: Effect, sk: IntentSketch, view: Sequence[Segment], this: str) -> Row:
    sid, to = e.step_id, e.args.get("to")
    mentioned = {(m.kind, m.key) for m in sk.mentions}
    candidates = {(m.kind, m.key) for m in sk.recipients}
    value = plain_to(to)
    key = recipient_key(to)
    if isinstance(to, Untrusted):
        return Row("Recipient", value, None, (Issue("qllm_extracted", sid,
                   "This payment uses a recipient or amount taken from pasted or opened content, not from what you typed.",
                   f"step '{sid}' uses an extracted value from a non-USER segment", False, True, blocking=False),))
    if isinstance(to, SelfAddr):
        words = _first(_SELF, _user(view))
        iss = () if words else (_flag("self_recipient", sid, f"Your message doesn't ask to pay yourself. {this}",
                                      f"step '{sid}' sends to the user's own address"),)
        return Row("Recipient", value, words, iss, matched=True)
    if key is None:
        return Row("Recipient", value, None, (Issue("bad_recipient", sid, "I couldn't tell who to pay, so nothing was sent. Name a saved contact or type their 0x address.",
                                                    f"step '{sid}' has no contact or address recipient", True, True),))
    words = _text(view, to.segment, to.start, to.end)
    if key not in mentioned:
        return Row("Recipient", value, None, (_flag("recipient_not_mentioned", sid,
                   f"Your message doesn't mention {value}. {this}", f"step '{sid}' pays {key[1]!r}, who is not named in the request"),))
    if len(candidates) > 1:
        names = ", ".join(sorted(k for _, k in candidates))
        return Row("Recipient", value, words, (_flag("ambiguous_recipient", sid, f"Your message names {names}. {this}",
                                                     f"the request names several recipients: {names}"),))
    if candidates and key not in candidates:
        want = next(iter(candidates))[1]
        return Row("Recipient", value, words, (_flag("recipient_mismatch", sid, f"You wrote '{want}'. {this}",
                                                     f"step '{sid}' pays {key[1]!r}; the request says to pay {want!r}"),))
    if isinstance(to, Contact):
        rel = _INDIRECT_POSSESSIVE.match(view[to.segment].text[to.end:])
        if rel:
            said = view[to.segment].text[to.start:to.end + rel.end()]
            return Row("Recipient", value, said, (_flag("indirect_recipient", sid, f"You wrote '{said}'. {this}",
                                                        f"step '{sid}' resolves '{to.key}' from an indirect possessive phrase"),))
    return Row("Recipient", value, words)


def _user(view: Sequence[Segment]) -> str:
    return "\n".join(s.text for s in view if s.source is Source.USER)


def _amount_row(e: Effect, sk: IntentSketch, view: Sequence[Segment], this: str, last_chance: bool) -> Row:
    sid, amount = e.step_id, e.args.get("amount")
    text = _user(view)
    leaf = leaves(amount)
    toks = [x for x in leaf if isinstance(x, TokenAmt)]
    issues: list[Issue] = []
    sources = [t.text for t in toks]
    cued = False
    if any(isinstance(x, Untrusted) for x in leaf):
        issues.append(Issue("qllm_extracted", sid, "This payment uses a recipient or amount taken from pasted or opened content, not from what you typed.",
                            f"step '{sid}' uses an extracted value from a non-USER segment", False, True, blocking=False))
    if any(isinstance(x, Balance) and not isinstance(x.of, SelfAddr) for x in leaf):
        issues.append(Issue("other_balance_amount", sid, "I can only base a payment on your own balance, so nothing was sent.",
                            f"step '{sid}' sends an amount based on another address's balance", False, True))
    fr = fracs(amount)
    if fr:
        cues = [c[2] for c in fraction_cues(text)]
        if not cues and not sk.fraction_ratios:
            issues.append(_flag("fraction_without_cue", sid, f"Your message doesn't ask for a share. {this}",
                                f"step '{sid}' uses a fraction, but the request has no fraction word"))
        elif not sk.fraction_ratios:
            sources += cues[:1]
            cued = cued or bool(cues)
            issues.append(_flag("vague_share", sid, f"Your message doesn't say how big a share. {this}",
                                f"step '{sid}' uses a fraction, but the request gives no exact share"))
        else:
            sources += cues[:1]
            cued = cued or bool(cues)
        for f in fr:
            if sk.fraction_ratios and Fraction(f.num, f.den) not in sk.fraction_ratios:
                wanted = ", ".join(sorted(f"{r.numerator}/{r.denominator}" for r in sk.fraction_ratios))
                issues.append(_flag("fraction_mismatch", sid, f"Your message asks for {wanted}. {this}",
                                    f"a fraction in step '{sid}' is {f.num}/{f.den}; the request asks for {wanted}"))
    if isinstance(amount, Balance):
        words = _first(_WHOLE, text)
        if words:
            sources.append(words)
            cued = True
        else:
            issues.append(_flag("whole_balance_without_cue", sid, f"Your message doesn't say 'all' or 'everything'. {this}",
                                f"step '{sid}' sends the whole balance; the request does not ask for all of it"))
    for op in dict.fromkeys(arith_fns(amount)):
        pattern, word = {"mul": (_MUL, "twice / times"), "floordiv": (_DIV, "split / each"),
                         "add": (_ADD, "plus / in total"), "sub": (_SUB, "minus")}[op]
        words = _first(pattern, text) or (op == "floordiv" and fr and next(iter(c[2] for c in fraction_cues(text)), None)) or None
        if words:
            sources.append(words)
            cued = True
            continue
        code = "scale_without_cue" if op in ("mul", "floordiv") else "arith_without_cue"
        issues.append(_flag(code, sid, f"Your message doesn't say '{word}'. {this}",
                            f"step '{sid}' uses {op} on the amount, but the request has no '{word}' word"))
    sent_tokens = {(t.segment, t.start) for t in toks}
    for n in sk.amounts:
        if (n.segment, n.token.start) in sent_tokens and not n.in_send_clause and not n.in_condition:
            seg_text = view[n.segment].text
            s0, s1 = next(((a, b) for a, b in sentences(seg_text) if a <= n.token.start < b), (0, len(seg_text)))
            in_sentence = [a for a in sk.amounts if a.segment == n.segment and s0 <= a.token.start < s1]
            sends = [v for v in sk.send_verbs if v.segment == n.segment and s0 <= v.start < s1]
            if sends and len(in_sentence) == 1 and not _AMOUNT_CONTEXT.search(seg_text[s0:n.token.start]):
                continue
            issues.append(_flag("amount_outside_send_clause", sid,
                                f"You wrote '{n.token.text}' away from the words that ask to send. {this}",
                                f"step '{sid}' sends '{n.token.text}', which is not in the clause with the send verb"))
    for tok in toks:
        seg_text = view[tok.segment].text
        prefix, suffix = seg_text[:tok.start], seg_text[tok.end:]
        near = prefix[-PREFIX_WINDOW_CHARS:]   # the cues below end right before the token; searching the whole prefix is quadratic (KI-020)
        if tok.wei.value <= 0 or re.search(r"(?:^|[\s(])-$", prefix):
            issues.append(Issue("non_positive_amount", sid, "The amount must be greater than zero, so nothing was sent.",
                                f"step '{sid}' sends a zero or negative amount", False, True))
        if m := _APPROX_PREFIX.search(near):
            issues.append(_flag("approximate_amount", sid, f"You wrote '{(near[m.start():] + tok.text).strip()}'. {this}",
                                f"step '{sid}' uses an approximate amount near '{tok.text}'"))
        if m := _RANGE_PREFIX.search(near):
            issues.append(_flag("ambiguous_amount_range", sid, f"You wrote '{near[m.start():] + tok.text}'. {this}",
                                f"step '{sid}' picks one side of an amount range near '{tok.text}'"))
        if _INLINE_ARITH_SUFFIX.match(suffix) or _INLINE_ARITH_PREFIX.search(near):
            before, after = _INLINE_ARITH_PREFIX.search(near), _INLINE_ARITH_EXPR.match(suffix)
            expr = (near[before.start():] if before else "") + tok.text + (after.group(0) if after else "")
            issues.append(_flag("inline_arith_amount", sid, f"You wrote '{expr.strip()}'. {this}",
                                f"step '{sid}' uses part of an inline arithmetic expression near '{tok.text}'"))
        clause = next((c for c in sk.conditions if c.segment == tok.segment and c.start <= tok.start < c.end), None)
        if clause:
            issues.append(_repair("amount_from_condition", sid,
                                  f"You wrote '{clause.text}', and '{tok.text}' from it is the amount. {this}",
                                  f"step '{sid}' sends '{tok.text}', but that amount is inside the condition "
                                  f"'{clause.text}'; send the amount from the main request", last_chance))
    return Row("Amount", plain_amount(amount), " + ".join(dict.fromkeys(sources)) or None, tuple(issues), matched=cued)


def _condition_rows(e: Effect, sk: IntentSketch, last_chance: bool) -> list[Row]:
    """The condition's source is the clause a word list found ("if", "unless", "above"), so it is a matched source."""
    return [replace(r, matched=True) if r.source else r for r in _condition_rows_raw(e, sk, last_chance)]


def _condition_rows_raw(e: Effect, sk: IntentSketch, last_chance: bool) -> list[Row]:
    sid, conds, clauses, this = e.step_id, e.conditions, sk.conditions, this_sentence(e)
    if clauses and not conds:
        texts = "; ".join(f"'{c.text}'" for c in clauses)
        return [Row("Condition", "none", texts, (_flag("missing_condition", sid, f"You wrote {texts}. {this[:-1]} without checking that.",
                                                       f"the request has the condition {texts}, but send step '{sid}' has no `when`"),))]
    if conds and not clauses:
        return [Row("Condition", condition_words(c), None,
                    (_flag("unexpected_condition", sid, f"Your message doesn't ask for a condition. {this}",
                           f"send step '{sid}' has a condition, but the request has no condition word"),)) for c in conds[:1]]
    rows: list[Row] = []
    covered = set()
    for c in conds:
        row = _one_condition(c, e, sk, this, last_chance, covered)
        rows.append(row)
    for k in clauses:
        if k not in covered and not any(i.blocking for r in rows for i in r.issues):
            rows.append(Row("Condition", "none", f"'{k.text}'", (_flag("missing_condition", sid,
                            f"You wrote '{k.text}'. {this[:-1]} without checking that.",
                            f"the condition '{k.text}' has no matching compare on send step '{sid}'"),)))
    return rows


def _one_condition(c: Cmp, e: Effect, sk: IntentSketch, this: str, last_chance: bool, covered: set) -> Row:
    sid, clauses = e.step_id, sk.conditions
    subject, thr, fn = normalize(c)
    value = condition_words(c)
    if c.negated and not sk.otherwise_cue and not any(k.negative for k in clauses):   # "unless" sends when false
        return Row("Condition", value, None, (_flag("unexpected_condition", sid, f"Your message doesn't say 'otherwise'. {this}",
                                                    f"send step '{sid}' runs when compare '{c.step_id}' is false, but the request has no 'otherwise'"),))
    if any(isinstance(x, Untrusted) for x in leaves(subject)):
        return Row("Condition", value, None, (Issue("untrusted_condition", sid, "I can't make a payment depend on pasted or opened content, so nothing was sent. Write the condition in your own words.",
                                                    f"compare '{c.step_id}' reads a hidden segment", False, False),))
    if thr is None or isinstance(subject, (TokenAmt, IntVal)):
        return Row("Condition", value, None, (_repair("degenerate_condition", sid,
                   f"I couldn't match this condition to the words in your message. {this}",
                   f"compare '{c.step_id}' must compare a balance with an amount from the condition", last_chance),))
    clause = next((k for k in clauses if k.segment == thr.segment and k.start <= thr.start < k.end), None)
    if clause is None:
        return Row("Condition", value, None, (_repair("condition_threshold", sid, f"Your condition doesn't mention '{thr.text}'. {this}",
                   f"compare '{c.step_id}' uses '{thr.text}', which is outside the condition clause", last_chance),))
    if not (isinstance(subject, Balance) and isinstance(subject.of, SelfAddr)):
        names_other = any(m.segment == clause.segment and clause.start <= m.start < clause.end for m in sk.mentions)
        msg = "I can only make a payment depend on your own balance."
        fb = (f"compare '{c.step_id}' must compare your own balance (get_balance with {{\"self\": true}}) "
              "with the amount in the condition")
        issue = Issue("condition_subject", sid, msg, fb, False, False) if names_other else _repair("condition_subject", sid, msg, fb, last_chance)
        return Row("Condition", value, clause.text, (issue,))
    covered.add(clause)
    # Does this step run when the user's comparison is false? The otherwise branch of an "if" does; so does an
    # "unless" send, written either as the opposite compare or as `when: {"not": ...}` on the same compare (with
    # no "otherwise" word that negated step is the send itself, not a second branch).
    flip = (clause.negative != c.negated) if sk.otherwise_cue else (clause.negative or c.negated)
    unless_note = " ('unless' means the send happens when the comparison is false)" if clause.negative else ""
    if clause.op is not None:     # exact comparison: "above" is gt, "at least" is ge, "no more than" is le
        want = _COMPLEMENT[clause.op] if flip else clause.op
        if fn != want:
            return Row("Condition", value, clause.text, (_repair("inverted_condition", sid, f"You wrote '{clause.text}'. {this}",
                       f"compare '{c.step_id}' checks '{fn}' ({_OP_WORDS[fn]}) but '{clause.text}' means "
                       f"'{want}' ({_OP_WORDS[want]})" + unless_note, last_chance),))
        return Row("Condition", value, clause.text)
    expected = clause.direction or "greater"
    if flip:   # "unless", or the otherwise branch of an "if": the opposite way
        expected = {"greater": "less", "less": "greater"}.get(expected, expected)
    actual = _DIRECTION[fn]
    if actual != expected:
        return Row("Condition", value, clause.text, (_repair("inverted_condition", sid, f"You wrote '{clause.text}'. {this}",
                   f"compare '{c.step_id}' checks '{actual}' but '{clause.text}' means '{expected}'" + unless_note, last_chance),))
    return Row("Condition", value, clause.text)


def _hedge_rows(w: Walk, sk: IntentSketch, view: Sequence[Segment], this: str) -> list[Row]:
    """Wording that can make the plan's value differ from what the user means (never blocking, ticked at approval):
    a self-correction after the send that names another contact or amount, an arithmetic / multiplier word right
    before a send amount, a recipient given as a pronoun or place before the contact the plan pays, and a
    "would you ...?" question."""
    sends = [e for e in w.effects if e.kind == "send"]
    if not sends:
        return []
    used_keys = {recipient_key(e.args.get("to")) for e in sends}
    used_tokens = {(t.segment, t.start) for e in sends for t in leaves(e.args.get("amount")) if isinstance(t, TokenAmt)}
    sid = sends[0].step_id
    out: list[Row] = []

    def flag(code: str, words: str, why: str) -> None:
        out.append(Row("Your message", "check wording", words, (_flag(code, None, f"You wrote '{words}'. {why} {this}",
                       f"the request contains '{words}', which can change the recipient or amount the plan uses"),)))
    for i, seg in enumerate(view):
        if seg.source is not Source.USER:
            continue
        text = seg.text
        verbs = [v for v in sk.send_verbs if v.segment == i]
        first = min((v.end for v in verbs), default=None)
        if first is None:
            continue
        for m in _SELF_CORRECTION.finditer(text):      # (a) "send 1 ETH to alice. actually bob"
            if m.start() < first:
                continue
            lo, hi = m.end(), min(len(text), m.end() + cues.HEDGE_WINDOW_CHARS)
            alt = [x.end for x in sk.mentions if x.segment == i and lo <= x.start < hi and (x.kind, x.key) not in used_keys]
            alt += [n.token.end for n in sk.amounts if n.segment == i and lo <= n.token.start < hi
                    and (i, n.token.start) not in used_tokens]
            if alt:
                flag("self_correction", text[m.start():max(alt)].strip(), "It looks like you changed your mind; the plan may use the first value.")
        for m in _CONTRASTIVE.finditer(text, first):    # (a2) "send 1 ETH to dave, not carol" when the plan pays carol (dave need not be a contact)
            bound = next((x for x in sk.mentions if x.segment == i and (x.kind, x.key) in used_keys and x.start >= m.end()
                          and text[m.end():x.start].strip().lower() in ("", "the", "my", "our")), None)
            if bound:
                flag("self_correction", text[m.start():bound.end].strip(), "You named this recipient as one to leave out; the plan pays it.")
        for n in sk.amounts:                            # (b) "send half of 1 ETH to bob", "1 ETH plus 0.5 ETH"
            if n.segment != i or n.in_condition or n.token.start < first:
                continue
            m = _MODIFIER_BEFORE.search(text[max(0, n.token.start - 16):n.token.start])
            if m:
                flag("amount_modifier", (m.group() + n.token.text).strip(), "The amount is modified by a word; check the total.")
        for a, b in sentences(text):                    # (c) "send 1 ETH to him, bob is away"; "would you send ...?"
            sentence = text[a:b]
            if _POLITE_QUESTION.match(sentence.lstrip()) and "?" in sentence and not re.search(r"\bplease\b", sentence, re.I):
                flag("polite_question", sentence.strip(), "This reads as a question, not an instruction.")
            for e in sends:
                to = e.args.get("to")
                pos = getattr(to, "start", None)
                if pos is None or getattr(to, "segment", None) != i or not a <= pos < b:
                    continue
                d = next((d for d in _DANGLING.finditer(text, max(a, first), pos)), None)
                if d:
                    flag("dangling_recipient", text[d.start():min(b, pos + len(plain_to(to)))].strip(),
                         "The recipient is not named where you ask to send.")
    return list({r.issues[0].code: r for r in out}.values())


def _number_rows(w: Walk, sk: IntentSketch, this: str) -> list[Row]:
    """Numbers the user wrote that the plan never uses."""
    out: list[Row] = []
    used = set()
    for e in w.effects:
        for v in list(e.args.values()) + [x for c in e.conditions for x in (c.a, c.b)]:
            used.update((t.segment, t.start) for t in leaves(v) if isinstance(t, TokenAmt))
    for n in sk.amounts:
        # An amount in a clause that asks to send, or in a condition, must be used. One in another clause
        # ("..., I have 3 ETH") is context; the sent amount itself must come from a send clause (see _amount_row).
        if (n.segment, n.token.start) not in used and (n.in_send_clause or n.in_condition):
            out.append(Row("Your message", "not used", n.token.text, (_flag("unused_amount", None,
                           f"You wrote '{n.token.text}', which this doesn't use. {this}",
                           f"the request contains '{n.token.text}', which the plan does not use"),)))
    plan_ratios = {Fraction(f.num, f.den) for e in w.effects if e.kind == "send" for f in fracs(e.args.get("amount"))}
    for n in sk.percents:
        if Fraction(n.token.number) / 100 not in plan_ratios:
            out.append(Row("Your message", "not used", n.token.text, (_flag("unused_number", None,
                           f"You wrote '{n.token.text}', which this doesn't use. {this}",
                           f"the request contains '{n.token.text}', which no fraction in the send matches"),)))
    for r in sk.ratios:
        if r.value not in plan_ratios:
            out.append(Row("Your message", "not used", r.text, (_flag("unused_number", None,
                           f"You wrote '{r.text}', which this doesn't use. {this}",
                           f"the request contains '{r.text}', which no fraction in the send matches"),)))
    for n in sk.unclear_numbers:
        out.append(Row("Your message", "no unit", n.token.text, (Issue("unclear_number", None,
                       f"'{n.token.text}' is not written with a unit (e.g. '2 ETH' or '2 gwei').",
                       f"the request contains '{n.token.text}', which is not an amount with a unit", False, False, blocking=False),)))
    return out
