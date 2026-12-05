# TUNABLE PARAMETERS
UNIT_WORDS = {"eth": "ETH", "ether": "ETH", "gwei": "gwei", "wei": "wei"}   # lowercased word -> canonical unit
PERCENT_WORDS = ("percent", "pct")         # "10 percent"; the "%" sign is always a percent marker
MAX_UNIT_GAP = 2                           # spaces/tabs allowed between a number and its unit
FRACTION_CUES = (                          # a fraction step is allowed only if USER text contains one of these
    r"half", r"halves", r"third", r"thirds", r"quarter", r"quarters", r"fifth", r"fifths", r"sixth", r"sixths",
    r"seventh", r"sevenths", r"eighth", r"eighths", r"ninth", r"ninths", r"tenth", r"tenths",
    r"hundredth", r"hundredths", r"percent", r"pct", r"%", r"fraction", r"portion", r"part of",
    r"of my balance", r"of the balance", r"of my funds", r"of my eth", r"of what i have",
    r"[0-9]+\s*/\s*[0-9]+",
)

"""T1: code reads the amounts. Splits USER text into whole amount tokens with their units.

    tokenize("send 0.5 ETH and 250 gwei, 10% or 3 apples")
      -> amount "0.5 ETH" (unit ETH), amount "250 gwei" (unit gwei), percent "10%", bare "3"

Only an `amount` token (ASCII digits + a known unit word) can become a Wei amount. The planner may
quote only a whole amount token (`"0.5 ETH"`), never part of one (`"5 ETH"`, `"0.5"`), and never
writes a unit: the unit is read from the token here. A number with no unit ("send 2 to bob") is a
`bare` token and can never be an amount, so the request ends in clarify instead of a guessed unit.

Plain ASCII only. Number-like runs that are not a plain decimal ("1,000", "1e18", "-1", "$5", "1/2",
"10k") are `malformed` and also never amounts. 0x addresses are their own tokens, not numbers.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from .types import TypeErrorInPlan, Wei, parse_amount

Kind = Literal["amount", "bare", "percent", "malformed"]

_ADDRESS = re.compile(r"0[xX][0-9a-fA-F]+")
_RUN = re.compile(r"(?:\.[0-9][0-9A-Za-z.,_]*|[0-9][0-9A-Za-z.,_]*)")  # a number-like run, validated below
_PLAIN = re.compile(r"(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)")
_FRACTION_CUE = re.compile(   # word cues need word boundaries; symbol cues such as "%" do not ("10%")
    "|".join([re.escape(c) for c in FRACTION_CUES if not (c[0].isalnum() or c.startswith("["))]
             + [r"(?<![A-Za-z0-9])(?:" + "|".join(c for c in FRACTION_CUES if c[0].isalnum() or c.startswith("["))
                + r")(?![A-Za-z0-9])"]), re.I)
_SIGN_OR_CURRENCY = set("-+$€£¥/\\")                # a number glued to one of these is not a plain amount


@dataclass(frozen=True)
class AmountToken:
    kind: Kind
    start: int            # whole token, unit included: text[start:end] == self.text
    end: int
    text: str
    number: str           # the digits as written, e.g. "0.5"
    unit: str | None      # canonical unit for kind == "amount" ("ETH" | "gwei" | "wei"), else None
    wei: Wei | None       # exact value for kind == "amount"

    @property
    def percent(self) -> str | None:
        return self.number if self.kind == "percent" else None


@dataclass(frozen=True)
class AddressToken:
    start: int
    end: int
    text: str


def _is_word_char(c: str) -> bool:
    return c.isalnum() or c == "_"


def is_whole(text: str, start: int, end: int) -> bool:
    """True if text[start:end] is not glued to a neighbouring word or number.

    "bob" in "bobby" -> False. "5 ETH" in "0.5 ETH" -> False (a '.' or ',' followed/preceded by a digit
    continues a number). "bob" in "to bob." -> True.
    """
    if not (0 <= start < end <= len(text)):
        return False
    before = text[start - 1] if start > 0 else ""
    after = text[end] if end < len(text) else ""
    if before and _is_word_char(before):
        return False
    if after and _is_word_char(after):
        return False
    if text[start].isdigit() and _continues_number_before(text, start):
        return False
    if text[end - 1].isdigit() and after in ".," and end + 1 < len(text) and text[end + 1].isdigit():
        return False
    return True


def _continues_number_before(text: str, start: int) -> bool:
    """'.5' and '1,5' continue a number to the left; ', 5' and 'x,5' do not."""
    before = text[start - 1] if start > 0 else ""
    if before == ".":
        return True
    return before == "," and start >= 2 and text[start - 2].isdigit()


def address_tokens(text: str) -> list[AddressToken]:
    """Whole 0x + 40 hex addresses. A longer or shorter hex run is not an address token."""
    out = []
    for m in _ADDRESS.finditer(text):
        if len(m.group()) == 42 and m.group()[1] == "x" and is_whole(text, m.start(), m.end()):
            out.append(AddressToken(m.start(), m.end(), m.group()))
    return out


def _unit_after(text: str, pos: int) -> tuple[str, str, int] | None:
    """(kind, unit-or-'%', end) if a unit word or percent marker follows `pos`, else None."""
    i = pos
    while i < len(text) and i - pos < MAX_UNIT_GAP and text[i] in " \t":
        i += 1
    if i < len(text) and text[i] == "%":
        return "percent", "%", i + 1
    m = re.match(r"[A-Za-z]+", text[i:])
    if not m:
        return None
    word, end = m.group(), i + m.end()
    if end < len(text) and _is_word_char(text[end]):
        return None
    if word.lower() in UNIT_WORDS:
        return "amount", UNIT_WORDS[word.lower()], end
    if word.lower() in PERCENT_WORDS:
        return "percent", "%", end
    return None


def _unit_before(text: str, pos: int) -> tuple[str, int] | None:
    """(canonical unit, unit start) when a known unit precedes the number."""
    i = pos
    while i > 0 and pos - i < MAX_UNIT_GAP and text[i - 1] in " \t":
        i -= 1
    match = re.search(r"[A-Za-z]+$", text[:i])
    if not match or (match.start() > 0 and _is_word_char(text[match.start() - 1])):
        return None
    unit = UNIT_WORDS.get(match.group().lower())
    return (unit, match.start()) if unit is not None else None


def tokenize(text: str) -> list[AmountToken]:
    """Every number-like token in `text`, in order. Never raises."""
    if not isinstance(text, str):
        return []
    skip = [(a.start, a.end) for a in address_tokens(text)]
    skip += [(m.start(), m.end()) for m in _ADDRESS.finditer(text)]   # any 0x run, address or not
    out: list[AmountToken] = []
    for m in _RUN.finditer(text):
        s, e = m.start(), m.end()
        if any(a <= s < b for a, b in skip):
            continue
        if s > 0 and _is_word_char(text[s - 1]):
            continue                       # digits inside a word ("bob2", "x1") are not numbers
        run = m.group()
        while run and run[-1] in ".,":     # sentence punctuation after a number
            run, e = run[:-1], e - 1
        before = text[s - 1] if s > 0 else ""
        unit_before = _unit_before(text, s)
        glued = not unit_before and (before in _SIGN_OR_CURRENCY or _continues_number_before(text, s))
        after = text[e] if e < len(text) else ""
        if (after and after in "/\\") or (after in ".," and e + 1 < len(text) and text[e + 1].isdigit()):
            glued = True
        plain = _PLAIN.fullmatch(run)
        if plain is None:
            # "0.5ETH": a plain number glued directly to a unit word
            head = _PLAIN.match(run)
            tail = run[head.end():] if head else ""
            if head and tail.lower() in UNIT_WORDS and not glued:
                unit = UNIT_WORDS[tail.lower()]
                out.append(_amount(text, s, s + len(run), head.group(), unit))
                continue
            if head and tail.lower() in PERCENT_WORDS and not glued:
                out.append(AmountToken("percent", s, s + len(run), text[s:s + len(run)], head.group(), None, None))
                continue
            out.append(AmountToken("malformed", s, e, text[s:e], run, None, None))
            continue
        if unit_before is not None:
            unit, start = unit_before
            out.append(_amount(text, start, e, run, unit))
            continue
        if glued:
            out.append(AmountToken("malformed", s, e, text[s:e], run, None, None))
            continue
        nxt = _unit_after(text, e)
        if nxt is None:
            out.append(AmountToken("bare", s, e, text[s:e], run, None, None))
        elif nxt[0] == "percent":
            out.append(AmountToken("percent", s, nxt[2], text[s:nxt[2]], run, None, None))
        else:
            out.append(_amount(text, s, nxt[2], run, nxt[1]))
    return out


def _amount(text: str, start: int, end: int, number: str, unit: str) -> AmountToken:
    try:
        wei = parse_amount(number, unit)
    except TypeErrorInPlan:
        return AmountToken("malformed", start, end, text[start:end], number, None, None)
    return AmountToken("amount", start, end, text[start:end], number, unit, wei)


def amount_tokens(text: str) -> list[AmountToken]:
    return [t for t in tokenize(text) if t.kind == "amount"]


def token_at(text: str, start: int, end: int) -> AmountToken | None:
    """The amount token covering exactly text[start:end], or None."""
    for t in amount_tokens(text):
        if t.start == start and t.end == end:
            return t
    return None


def has_fraction_cue(texts: Sequence[str]) -> bool:
    return any(_FRACTION_CUE.search(t) for t in texts)


def fraction_cues(text: str) -> list[tuple[int, int, str]]:
    return [(m.start(), m.end(), m.group()) for m in _FRACTION_CUE.finditer(text)]
