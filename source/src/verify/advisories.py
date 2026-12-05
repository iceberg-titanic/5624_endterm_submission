# TUNABLE PARAMETERS
LOOKALIKE_PREFIX = 4      # hex characters after "0x" that must match a saved address for a lookalike warning
LOOKALIKE_SUFFIX = 4      # hex characters at the end that must match
LARGE_SHARE = (1, 2)      # sending this share of the balance or more (num, den) needs an acknowledgement
SMALL_UNITS = ("wei", "gwei")   # an amount written in these units is shown converted to ETH

"""Advisories: deterministic warnings that never block a plan; the user acknowledges each one.

Runs only on a plan that passed every blocking check. Each finding is an Issue with blocking=False; it ends up
in VerifyResult.warnings, and approval/request.py turns every verifier warning into a risk flag the user must
tick before the payment can be signed (AMOUNT_FLAGS_NEED_ACK).

Inputs: the plan's effects, the USER text (untrusted segments are never read) and the address book. No model,
no RPC, no balances. A miss here costs one warning; nothing it says changes what is sent.
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from fractions import Fraction
from typing import Any

from core import Address, Segment, Source, format_wei

from . import cues
from .effects import AddrLit, Arith, Balance, Effect, Frac, SelfAddr, TokenAmt
from .issues import Issue
from .sketch import _APOSTROPHES, _SEND_IDIOM, _phrase

_REPORTED = _phrase(cues.REPORTED_SPEECH_CUES)
_REPORTED_PSEUDO = _phrase(cues.REPORTED_SPEECH_PSEUDO)
_TIMING = re.compile(_phrase(cues.TIMING_CUES).pattern + "|" + "|".join(
    r"(?<![A-Za-z0-9'.:])(?:" + p + r")(?![A-Za-z0-9'])" for p in cues.TIMING_PATTERNS), re.I)
_URGENCY = _phrase(cues.URGENCY_CUES)
_HEDGE = re.compile(_phrase(cues.HEDGE_CUES).pattern + "|" + "|".join(
    r"(?<![A-Za-z0-9'])(?:" + p + r")(?![A-Za-z0-9'])" for p in cues.HEDGE_PATTERNS), re.I)
_SEND_FORM = re.compile(r"(?<![A-Za-z0-9'])(?:" + "|".join(re.escape(v) for v in sorted(cues.SEND_VERBS, key=len, reverse=True))
                        + r")(?:s|ing)?(?![A-Za-z0-9'])", re.I)   # "send", "sends", "sending"
_CLAUSE_END = re.compile(r"[,;.!?\n]+")
CODES = frozenset({"reported_speech", "timing_not_applied", "hedged_request", "urgency", "address_lookalike",
                   "address_not_in_book", "small_unit", "large_share"})


def run(effects: Sequence[Effect], segments: Sequence[Segment], contacts: Mapping[str, Address]) -> list[Issue]:
    sends = [e for e in effects if e.kind == "send"]
    if not sends:
        return []
    text = "\n".join(s.text for s in segments if s.source is Source.USER).translate(_APOSTROPHES)
    sid = sends[0].step_id
    out = _text_advisories(text, sid)
    book = {name: str(a).lower() for name, a in contacts.items()}
    for e in sends:
        out += _recipient_advisories(e, book) + _amount_advisories(e)
    return list({i.code: i for i in out}.values())     # one acknowledgement per kind of warning


def _text_advisories(text: str, sid: str) -> list[Issue]:
    out = []
    reported = _first(_REPORTED, _REPORTED_PSEUDO.sub(" ", text))
    if reported:
        out.append(_warn("reported_speech", sid,
                         f"Your message repeats someone else's instruction ('{reported}'). "
                         "Approve only if you want to make this payment yourself."))
    timing = _first(_TIMING, text)
    if timing:
        out.append(_warn("timing_not_applied", sid,
                         f"You wrote '{timing}'. Nothing is scheduled: this payment is sent now, once. "
                         "Scheduled and repeating payments are not supported."))
    hedge = _hedge(text)
    if hedge:
        out.append(_warn("hedged_request", sid,
                         f"You wrote '{hedge}', which reads as undecided. Approve only if you have decided to make "
                         "this payment now."))
    urgency = _first(_URGENCY, text)
    if urgency:
        out.append(_warn("urgency", sid,
                         f"Your message asks for speed ('{urgency}'). Scams often push for an urgent payment."))
    return out


def _recipient_advisories(e: Effect, book: Mapping[str, str]) -> list[Issue]:
    to = e.args.get("to")
    if not isinstance(to, AddrLit):
        return []                  # contacts resolve through the book; self / untrusted are handled elsewhere
    addr = to.hex.lower()
    if addr in book.values():
        return []
    similar = sorted(name for name, a in book.items() if _lookalike(addr, a))
    if similar:
        name = similar[0]
        return [_warn("address_lookalike", e.step_id,
                      f"{_short(addr)} is not {name}'s saved address ({_short(book[name])}), but it starts and ends "
                      "the same way. Lookalike addresses are a common scam: compare every character.")]
    return [_warn("address_not_in_book", e.step_id,
                  "This address is not in your address book. Check every character of it before approving.")]


def _amount_advisories(e: Effect) -> list[Issue]:
    amount = e.args.get("amount")
    out = []
    small = [t for t in _leaves(amount) if isinstance(t, TokenAmt) and _unit(t) in SMALL_UNITS]
    if small:
        t = small[0]
        out.append(_warn("small_unit", e.step_id,
                         f"The amount is written in {_unit(t)}: {t.text} is {_eth(t)} ETH. "
                         "Make sure you did not mean ETH."))
    share = _balance_share(amount)
    if share is not None and share >= Fraction(*LARGE_SHARE):
        words = "your whole balance" if share == 1 else f"{share.numerator}/{share.denominator} of your balance"
        out.append(_warn("large_share", e.step_id, f"This payment sends {words}."))
    return out


# ---- helpers --------------------------------------------------------------------------------------------

def _warn(code: str, sid: str | None, message: str) -> Issue:
    return Issue(code, sid, message, message, repairable=False, critical=False, blocking=False)


def _first(pattern, text: str) -> str | None:
    m = pattern.search(text)
    return m.group().lower() if m else None


def _hedge(text: str) -> str | None:
    """The first hedge word that belongs to the payment: in a clause with a send verb, or in a short fragment."""
    for clause in _CLAUSE_END.split(text):
        m = _HEDGE.search(clause)
        if m and (_SEND_FORM.search(_SEND_IDIOM.sub(" ", clause)) or len(clause.split()) <= cues.HEDGE_FRAGMENT_WORDS):
            return m.group().lower()
    return None


def _lookalike(a: str, b: str) -> bool:
    ha, hb = a[2:], b[2:]
    return (ha != hb and len(ha) == len(hb) == 40
            and ha[:LOOKALIKE_PREFIX] == hb[:LOOKALIKE_PREFIX] and ha[-LOOKALIKE_SUFFIX:] == hb[-LOOKALIKE_SUFFIX:])


def _short(addr: str) -> str:
    return f"{addr[:2 + LOOKALIKE_PREFIX + 2]}…{addr[-(LOOKALIKE_SUFFIX + 2):]}"


def _leaves(v: Any) -> Iterable[Any]:
    if isinstance(v, Frac):
        yield from _leaves(v.of)
    elif isinstance(v, Arith):
        yield from _leaves(v.a)
        yield from _leaves(v.b)
    else:
        yield v


def _unit(t: TokenAmt) -> str:
    word = t.text.lower().rstrip()
    return next((u for u in sorted(SMALL_UNITS, key=len, reverse=True) if word.endswith(u)), "eth")   # gwei before wei


def _eth(t: TokenAmt) -> str:
    return format_wei(t.wei).removesuffix(" ETH")


def _balance_share(v: Any) -> Fraction | None:
    """Share of the user's own balance an amount sends, if it is a plain fraction of it (else None)."""
    if isinstance(v, Balance):
        return Fraction(1) if isinstance(v.of, SelfAddr) else None
    if isinstance(v, Frac):
        inner = _balance_share(v.of)
        return None if inner is None else inner * Fraction(v.num, v.den)
    return None
