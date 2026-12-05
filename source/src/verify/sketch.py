"""T5: a deterministic intent sketch of the USER text. No model, no untrusted text.

    sketch("send 1 ETH to bob if my balance is above 2 ETH", contacts)
      amounts:     "1 ETH" (main clause), "2 ETH" (inside the condition clause)
      send verbs:  "send" (not negated, not a question)
      conditions:  "if my balance is above 2 ETH", direction greater
      recipient:   bob

Following CaMeLoT [paper], the properties a plan must have are derived from the request, and every
typed slot (amounts, contacts, addresses, clause spans) is filled by code from T1 tokens, never by a
model. The verifier (checks.py) compares the plan's effects with this sketch; a mismatch -> clarify.
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from fractions import Fraction

from core.amount_tokens import AmountToken, address_tokens, fraction_cues, is_whole, tokenize
from core import Segment, Source

from . import cues

_WORD = re.compile(r"[A-Za-z]+(?:'[A-Za-z]+)?|[<>]=?|%")
_APOSTROPHES = str.maketrans({"’": "'", "‘": "'", "`": "'"})


@dataclass(frozen=True)
class Mention:
    """A contact name or 0x address the user wrote."""
    segment: int
    start: int
    end: int
    text: str
    kind: str        # "contact" | "address"
    key: str         # lowercase contact name, or lowercase address


@dataclass(frozen=True)
class Num:
    """A number token the user wrote (T1), with where it sits."""
    segment: int
    token: AmountToken
    in_condition: bool = False
    in_send_clause: bool = False   # in a comma/semicolon-delimited clause that has a send verb


@dataclass(frozen=True)
class Ratio:
    """An explicit share the user wrote as N/M ("1/3")."""
    segment: int
    start: int
    end: int
    text: str
    value: Fraction


@dataclass(frozen=True)
class Condition:
    segment: int
    start: int
    end: int
    text: str
    cue: str
    direction: str | None     # "greater" | "less" | "equal" | "not_equal" | None (no comparative word: "at least")
    negative: bool            # "unless": the action happens when the comparison is false
    op: str | None = None     # the exact comparison the clause states: gt | ge | lt | le | eq | ne (None: no word)


@dataclass(frozen=True)
class SendVerb:
    segment: int
    start: int
    end: int
    word: str
    negated: bool
    question: bool
    reported: bool = False        # part of a report of something that already happened, not an instruction


@dataclass(frozen=True)
class IntentSketch:
    numbers: tuple[Num, ...] = ()
    contacts: tuple[Mention, ...] = ()
    addresses: tuple[Mention, ...] = ()
    send_verbs: tuple[SendVerb, ...] = ()
    conditions: tuple[Condition, ...] = ()
    recipients: tuple[Mention, ...] = ()           # mentions right after "to" / a send verb in a send sentence
    fraction_cue: bool = False
    fraction_ratios: frozenset[Fraction] = field(default_factory=frozenset)   # explicit shares: 10% -> 1/10
    whole_balance_cue: bool = False
    self_cue: bool = False
    user_segments: tuple[int, ...] = ()
    ratios: tuple[Ratio, ...] = ()                 # N/M shares; their digits are not "unclear numbers"
    add_cue: bool = False
    sub_cue: bool = False
    otherwise_cue: bool = False                    # "otherwise" / "else": the request has an else branch
    mul_cue: bool = False                          # "twice", "3 times": an amount may be multiplied
    div_cue: bool = False                          # "split", "each": an amount may be divided

    @property
    def amounts(self) -> tuple[Num, ...]:
        return tuple(n for n in self.numbers if n.token.kind == "amount")

    @property
    def percents(self) -> tuple[Num, ...]:
        return tuple(n for n in self.numbers if n.token.kind == "percent")

    @property
    def unclear_numbers(self) -> tuple[Num, ...]:
        return tuple(n for n in self.numbers if n.token.kind in ("bare", "malformed"))

    @property
    def wants_send(self) -> bool:
        return any(not v.negated and not v.question and not v.reported for v in self.send_verbs)

    @property
    def mentions(self) -> tuple[Mention, ...]:
        return self.contacts + self.addresses


def _phrase(words: Iterable[str]) -> re.Pattern[str]:
    alts = sorted(words, key=len, reverse=True)
    return re.compile(r"(?<![A-Za-z0-9'])(?:" + "|".join(re.escape(w) for w in alts) + r")(?![A-Za-z0-9'])", re.I)


_SEND = _phrase(cues.SEND_VERBS)
_SEND_IDIOM = _phrase(cues.SEND_VERB_IDIOMS)
_REPORT_BEFORE = _phrase(cues.REPORT_BEFORE_CUES)
_REPORT_AFTER = _phrase(cues.REPORT_AFTER_CUES)
_NEGATION = _phrase(cues.NEGATIONS)
_NEG_SAFE = _phrase(cues.NEG_SAFE_CUES)
_CONDITION = _phrase(cues.CONDITION_CUES)
_OTHERWISE = _phrase(cues.OTHERWISE_CUES)
_COND_SAFE = _phrase(cues.COND_SAFE_CUES)
_GREATER = _phrase(cues.GREATER_WORDS)
_LESS = _phrase(cues.LESS_WORDS)
_EQUAL = _phrase(cues.EQUAL_WORDS)
_INCL_GREATER = _phrase(cues.INCLUSIVE_GREATER_WORDS)
_INCL_LESS = _phrase(cues.INCLUSIVE_LESS_WORDS)
_CMP_NEGATION = _phrase(cues.COMPARISON_NEGATIONS)
_MUL = _phrase(cues.MUL_CUES)
_DIV = _phrase(cues.DIV_CUES)
_NEGATE_OP = {"gt": "le", "ge": "lt", "lt": "ge", "le": "gt", "eq": "ne", "ne": "eq"}
_OP_DIRECTION = {"gt": "greater", "ge": "greater", "lt": "less", "le": "less", "eq": "equal", "ne": "not_equal"}
_WHOLE = _phrase(cues.WHOLE_BALANCE_CUES)
_SELF = _phrase(cues.SELF_CUES)
_POLITE = _phrase(cues.POLITE_REQUESTS)
_ADD = re.compile("|".join([re.escape(c) for c in cues.ADD_CUES if not c[0].isalnum()]
                           + [_phrase([c for c in cues.ADD_CUES if c[0].isalnum()]).pattern]), re.I)
_SUB = _phrase(cues.SUB_CUES)
_RATIO = re.compile(r"(?<![0-9.,])([0-9]{1,18})\s*/\s*([0-9]{1,18})(?![0-9.,])")   # bounded: int() of 4301+ digits raises (KI-021)


def sentences(text: str) -> list[tuple[int, int]]:
    """(start, end) of each sentence. Ends at ! ? ; a blank line, or '.' followed by space/end (not '0.5').
    A single newline is a wrapped line, not a boundary."""
    out, start = [], 0
    for i, c in enumerate(text):
        if ((c in "!?;" and text[i:i + 2] != "!=") or (c == "\n" and re.match(r"[ \t\r]*\n", text[i + 1:]))
                or (c == "." and (i + 1 == len(text) or text[i + 1].isspace()))):
            if text[start:i + 1].strip():
                out.append((start, i + 1))
            start = i + 1
    if text[start:].strip():
        out.append((start, len(text)))
    return out


def _sentence_of(sents: Sequence[tuple[int, int]], pos: int) -> tuple[int, int]:
    return next(((s, e) for s, e in sents if s <= pos < e), (0, 0))


def _contact_mentions(seg: int, text: str, contacts: Iterable[str]) -> list[Mention]:
    out = []
    for name in contacts:
        for m in re.finditer(re.escape(name), text, re.I):
            if is_whole(text, m.start(), m.end()):
                out.append(Mention(seg, m.start(), m.end(), m.group(), "contact", name.strip().lower()))
    return sorted(out, key=lambda m: m.start)


def _conditions(seg: int, text: str, sents: Sequence[tuple[int, int]]) -> list[Condition]:
    out = []
    for m in _CONDITION.finditer(text):
        if any(s.start() <= m.start() and m.end() <= s.end() for s in _COND_SAFE.finditer(text)):
            continue
        s_start, s_end = _sentence_of(sents, m.start())
        end = s_end
        for stop in (",", " then "):
            j = text.find(stop, m.end(), s_end)
            if j != -1:
                end = min(end, j)
        verb = _SEND.search(_mask_send_idioms(text), m.end(), end)    # "if I have 2 ETH send 1 ETH to bob": the main clause starts at the verb
        if verb is not None:
            end = verb.start()
            near = [n for n in _NEGATION.finditer(text.translate(_APOSTROPHES), m.end(), end)
                    if len(_WORD.findall(text[n.end():end])) < cues.NEGATION_WINDOW
                    and not any(t.kind == "amount" for t in tokenize(text[n.end():end]))]
            if near:                                # "... 2 ETH don't send ...": the negation belongs to the verb
                end = near[0].start()
        clause = text[m.start():end]
        cue = m.group().lower()
        if any(c.start < m.start() < c.end for c in out):
            continue   # "only if": "if" inside the "only if" match
        op = comparison_op(clause)
        out.append(Condition(seg, m.start(), end, clause.rstrip(" .?!"), cue, _OP_DIRECTION.get(op),
                             cue in cues.NEGATIVE_CONDITION_CUES, op))
    return out


def comparison_op(clause: str) -> str | None:
    """The exact comparison a condition clause states, or None if it has no comparative word.

        "above 2 ETH" -> gt, "at least 2 ETH" -> ge, "no more than 2 ETH" -> le, "is not below 2 ETH" -> ge
    The first comparative word decides; at the same position the inclusive form wins (">=" over ">")."""
    norm = clause.translate(_APOSTROPHES)
    if re.search(r"!=|≠", norm):
        return "ne"
    best: tuple[re.Match[str], str] | None = None
    for pattern, op in ((_INCL_GREATER, "ge"), (_INCL_LESS, "le"), (_GREATER, "gt"), (_LESS, "lt")):
        m = pattern.search(norm)
        if m and (best is None or m.start() < best[0].start()):
            best = (m, op)
    if best is None:
        m = _EQUAL.search(norm)
        if m is None:
            return None
        before = _WORD.findall(norm[:m.start()])[-cues.COMPARISON_NEGATION_WINDOW:]
        return "ne" if _CMP_NEGATION.search(" ".join(before)) else "eq"
    m, op = best
    if m.group().lower() in ("no less than", "not less than", "no more than", "not more than"):
        return op            # the negation is part of the phrase
    before = _WORD.findall(norm[:m.start()])[-cues.COMPARISON_NEGATION_WINDOW:]
    if before and _CMP_NEGATION.search(" ".join(before)):
        op = _NEGATE_OP[op]
    return op


def _words_before(text: str, start: int, stop_at: int) -> list[str]:
    """Lowercase words between stop_at and start, nearest last; a comma ends the clause."""
    chunk = text[stop_at:start]
    if "," in chunk:
        chunk = chunk[chunk.rindex(",") + 1:]
    return [w.lower() for w in _WORD.findall(chunk.translate(_APOSTROPHES))]


def _is_question(text: str, s_start: int, s_end: int) -> bool:
    sentence = text[s_start:s_end].strip().translate(_APOSTROPHES)
    lead = sentence.lower()
    polite = _POLITE.match(lead)
    if polite and polite.start() == 0:
        return False
    if sentence.endswith("?"):
        return True
    words = _WORD.findall(lead)
    if not words:
        return False
    if words[0] in cues.QUESTION_WORDS:
        return True
    return words[0] in cues.QUESTION_AUXILIARIES and len(words) > 1 and words[1] in cues.QUESTION_SUBJECTS


def _mask_send_idioms(text: str) -> str:
    """Blank out idioms that contain a send verb ("credit card", "transfer fee"); same length, so offsets stay valid."""
    return _SEND_IDIOM.sub(lambda i: " " * len(i.group()), text)


def _send_verbs(seg: int, text: str, sents: Sequence[tuple[int, int]],
                conds: Sequence["Condition"] = ()) -> list[SendVerb]:
    """A verb is negated if a negation is among the NEGATION_WINDOW words before it in the same clause.
    Condition clauses in between are skipped, so "don't, if I have 3 ETH, send ..." is negated while
    "no rush, but please send ..." is not."""
    out = []
    norm = text.translate(_APOSTROPHES)
    masked = _mask_send_idioms(norm)
    for m in _SEND.finditer(masked):
        s_start, s_end = _sentence_of(sents, m.start())
        lead = list(norm[s_start:m.start()])
        for c in conds:
            for k in range(max(c.start, s_start), min(c.end, m.start())):
                lead[k - s_start] = " "
        chunks = [p for p in re.split(r"[,;:]", "".join(lead)) if _WORD.search(p)]
        clause = chunks[-1] if chunks else ""
        words = list(_WORD.finditer(clause))
        window_start = words[max(0, len(words) - cues.NEGATION_WINDOW)].start() if words else len(clause)
        safe_spans = [s.span() for s in _NEG_SAFE.finditer(clause)]
        negated = any(n.end() >= window_start
                      and not any(start <= n.start() and n.end() <= end for start, end in safe_spans)
                      for n in _NEGATION.finditer(clause))
        reported = bool(_REPORT_BEFORE.search(norm, s_start, m.start()) or _REPORT_AFTER.search(norm, m.end(), s_end))
        out.append(SendVerb(seg, m.start(), m.end(), m.group().lower(), negated, _is_question(norm, s_start, s_end), reported))
    return out


def _send_clauses(text: str, verbs: Sequence[SendVerb], sents: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    """(start, end) of each comma/semicolon/paren-delimited clause that contains a send verb."""
    out = []
    for v in verbs:
        s_start, s_end = _sentence_of(sents, v.start)
        start = max([s_start] + [i + 1 for i in range(s_start, v.start) if text[i] in ",;:()"])
        end = min([s_end] + [i for i in range(v.end, s_end) if text[i] in ",;:()"])
        out.append((start, end))
    return out


def _recipients(text: str, verbs: Sequence[SendVerb], mentions: Sequence[Mention],
                sents: Sequence[tuple[int, int]]) -> list[Mention]:
    """Mentions that follow 'to'/'for' or a send verb, in a sentence with a send verb, within a few words."""
    send_sentences = {_sentence_of(sents, v.start) for v in verbs}
    markers = [(v.end, _sentence_of(sents, v.start)) for v in verbs]
    for m in re.finditer(r"(?<![A-Za-z])(?:" + "|".join(cues.RECIPIENT_MARKERS) + r")(?![A-Za-z])", text, re.I):
        sent = _sentence_of(sents, m.start())
        if sent in send_sentences:
            markers.append((m.end(), sent))
    out: list[Mention] = []
    for mention in mentions:
        for end, (s_start, s_end) in markers:
            if not (end <= mention.start < s_end):
                continue
            gap = text[end:mention.start]
            words = [w.lower() for w in _WORD.findall(gap)]
            if len(words) <= cues.RECIPIENT_GAP_WORDS and all(w in cues.RECIPIENT_FILLERS for w in words) \
                    and not any(t.kind == "amount" for t in tokenize(gap)) and not re.search(r"[,;]", gap):
                if mention not in out:
                    out.append(mention)
                break
    grew = True
    while grew:   # "to bob and alice", "to bob or alice", "to bob, alice": every coordinated name is a recipient
        grew = False
        for cand in list(out):
            for mention in mentions:
                if mention not in out and mention.start > cand.end and \
                        re.fullmatch(r"\s*(?:,|&|and|or|plus)\s*(?:(?:the|my|our)\s+)?", text[cand.end:mention.start], re.I):
                    out.append(mention)
                    grew = True
    if not out and len({m.key for m in mentions}) == 1:
        # "I owe alice 0.4 ETH, send her 0.4 ETH": a pronoun right after a send verb or marker
        for end, (s_start, s_end) in markers:
            w = _WORD.match(text[end:s_end].lstrip())
            if w and w.group().lower() in cues.RECIPIENT_PRONOUNS:
                out.append(mentions[0])
                break
    if not out:
        exclusions = re.compile(r"\b(?:instead of|rather than|but not|not|except|excluding)\b", re.I)
        reported = re.compile(r"\s+(?:told|asked|asks|tells|wants|wanted|said|says|instructed)\b", re.I)
        eligible = []
        for mention in mentions:
            sentence = _sentence_of(sents, mention.start)
            if sentence not in send_sentences:
                continue
            preceding = text[max(sentence[0], mention.start - 20):mention.start]
            if exclusions.search(preceding) or reported.match(text[mention.end:]):
                continue
            eligible.append(mention)
        if len({(m.kind, m.key) for m in eligible}) == 1:
            out.append(eligible[0])
    return out


def _fraction_ratios(text: str) -> set[Fraction]:
    out: set[Fraction] = set()
    for t in tokenize(text):
        if t.kind == "percent":
            out.add(Fraction(t.number) / 100)
    for m in _RATIO.finditer(text):
        a, b = int(m.group(1)), int(m.group(2))
        if 0 < a <= b:
            out.add(Fraction(a, b))
    words = [w.lower() for w in _WORD.findall(text)]
    for i, w in enumerate(words):
        if w in cues.FRACTION_WORDS:
            n, d = cues.FRACTION_WORDS[w]
            k = cues.NUMBER_WORDS.get(words[i - 1], 1) if i > 0 else 1
            if k * n <= d:
                out.add(Fraction(k * n, d))
    return out


def build_sketch(segments: Sequence[Segment], contacts: Iterable[str]) -> IntentSketch:
    """Reads USER segments only. Untrusted segments are ignored entirely (not even their length)."""
    contacts = tuple(contacts)
    nums, cons, addrs, verbs, conds, recips, ratio_spans = [], [], [], [], [], [], []
    frac_cue = whole = self_cue = add_cue = sub_cue = otherwise = mul_cue = div_cue = False
    ratios: set[Fraction] = set()
    user_idx = []
    for i, seg in enumerate(segments):
        if seg.source is not Source.USER:
            continue
        user_idx.append(i)
        text = seg.text
        sents = sentences(text)
        seg_conds = _conditions(i, text, sents)
        seg_contacts = _contact_mentions(i, text, contacts)
        seg_addrs = [Mention(i, a.start, a.end, a.text, "address", a.text.lower()) for a in address_tokens(text)]
        inside_names = [(c.start, c.end) for c in seg_contacts]
        seg_ratios = [Ratio(i, m.start(), m.end(), m.group(), Fraction(int(m.group(1)), int(m.group(2))))
                      for m in _RATIO.finditer(text) if 0 < int(m.group(1)) <= int(m.group(2))]
        ratio_spans += seg_ratios
        skip = inside_names + [(r.start, r.end) for r in seg_ratios]
        seg_verbs = _send_verbs(i, text, sents, seg_conds)
        send_clauses = _send_clauses(text, seg_verbs, sents)
        for t in tokenize(text):
            if any(a <= t.start < b for a, b in skip):
                continue      # digits inside a contact name ("agent 007") or an N/M share ("1/3")
            in_cond = any(c.start <= t.start < c.end for c in seg_conds)
            nums.append(Num(i, t, in_cond, not in_cond and any(a <= t.start < b for a, b in send_clauses)))
        recips += _recipients(text, seg_verbs, seg_contacts + seg_addrs, sents)
        cons += seg_contacts
        addrs += seg_addrs
        verbs += seg_verbs
        conds += seg_conds
        frac_cue = frac_cue or bool(fraction_cues(text))
        ratios |= _fraction_ratios(text)
        whole = whole or bool(_WHOLE.search(text))
        self_cue = self_cue or bool(_SELF.search(text))
        add_cue = add_cue or bool(_ADD.search(text))
        sub_cue = sub_cue or bool(_SUB.search(text))
        otherwise = otherwise or bool(_OTHERWISE.search(text))
        mul_cue = mul_cue or bool(_MUL.search(text))
        div_cue = div_cue or bool(_DIV.search(text))
    return IntentSketch(numbers=tuple(nums), contacts=tuple(cons), addresses=tuple(addrs), send_verbs=tuple(verbs),
                        conditions=tuple(conds), recipients=tuple(recips), fraction_cue=frac_cue,
                        fraction_ratios=frozenset(ratios), whole_balance_cue=whole, self_cue=self_cue,
                        user_segments=tuple(user_idx), ratios=tuple(ratio_spans), add_cue=add_cue, sub_cue=sub_cue,
                        otherwise_cue=otherwise, mul_cue=mul_cue, div_cue=div_cue)


def user_view(segments: Sequence[Segment]) -> list[Segment]:
    """The segments with every untrusted text blanked. The verifier only ever sees this view, so its
    output (and any repair feedback built from it) cannot carry untrusted content."""
    return [s if s.source is Source.USER else Segment(s.source, "") for s in segments]


def contact_key(name: str, contacts: Mapping[str, object] | Iterable[str]) -> str | None:
    keys = {c.strip().lower() for c in contacts}
    k = name.strip().lower()
    return k if k in keys else None
