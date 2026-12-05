# TUNABLE PARAMETERS
NAME_SIMILARITY = 0.65      # a typed word this close to the answered contact (difflib ratio) is that name, misspelt
MAX_REQUEST_CHARS = 1000    # longest rewritten request (same cap as one typed request)

"""Answering a clarification by rewriting the request, in code.

The planner's question says which values it needs (`asks_for`: amount, asset, recipient or other) and which it
suggests (`suggests`, for "did you mean ...?"). The user's answer is applied to the original request text: an
answered value replaces that value in the request, or is inserted where the request has none, and every other
word the user typed stays. The result is one ordinary request that runs through the whole pipeline again, so
the planner, the checker and the interpreter each read a single message, never two messages glued together
(which made them see two amounts, or a corrected typo, and refuse a correct plan).

Every character of the new request was typed by the user: the original words and the answer's values. A
suggested value is used only for a plain "yes" to a question that shows exactly that one value, and an amount
only when it has the same digits as the amount typed ("0..001" -> "0.001"). What cannot be placed with
certainty is not guessed: `merge` raises NotMerged with the reason, and the caller asks for the whole request.

Which answered values apply: those the question asked for. A value the question did not ask for applies only
when the answer restates the request ("0.001 eth to alice"): "0.001, like I paid bob" answers the amount and
must not make bob the recipient. A question that names no fields (a checker question) takes the one value the
answer gives; an answer with values for several fields then has to restate the request.
"""
import re
from dataclasses import dataclass, field, replace
from difflib import SequenceMatcher
from typing import Iterable, Mapping

FIELDS = ("amount", "asset", "recipient")
ASK_FIELDS = (*FIELDS, "other")
EXTRA_UNITS = ("gwei", "wei")    # ETH units the planner accepts besides the network's asset names
SYMBOLS = "$₹€£"
VERB = re.compile(r"\b(?:send|pay|transfer|give|tip|wire|forward|swap|exchange|convert|trade|sell|buy|quote)\b", re.I)
YES = re.compile(r"^\W*(?:yes|yeah|yep|yup|ya|sure|ok(?:ay)?|correct|right|exactly|confirm(?:ed)?|that'?s (?:right|correct|it)"
                 r"|go ahead|do it)\b", re.I)
RETRACTION = re.compile(r"\b(?:don'?t|do not|never ?mind|cancel|stop|abort|hold (?:off|on)|wait a second|forget (?:it|that|this))\b", re.I)
NOT_YES = re.compile(r"\b(?:not|no|don'?t|never|wrong|isn'?t)\b", re.I)
# "not bob" / "instead of bob" leaves bob out; "no alice" is "no, alice" and keeps her
NEGATED = re.compile(r"\b(?:not|isn'?t|wasn'?t|instead of|rather than)\s*$", re.I)
# Picking one of the contacts the question lists, by position: "2", "the second one"
ORDINAL = re.compile(r"\W*(?:the\s+)?(1|2|3|4|first|second|third|fourth|1st|2nd|3rd|4th)(?:\s+one)?\W*", re.I)
ORDINALS = {"1": 0, "first": 0, "1st": 0, "2": 1, "second": 1, "2nd": 1,
            "3": 2, "third": 2, "3rd": 2, "4": 3, "fourth": 3, "4th": 3}
ADDRESS = re.compile(r"(?<![\w])0x[0-9a-fA-F]{40}(?![\w])")
ADDRESSISH = re.compile(r"(?<![\w])0x\w*")
WORD = r"[A-Za-z][\w'-]*"
DETERMINER = re.compile(r"(?:my|our|the)\s+" + WORD, re.I)       # "to my friend": the recipient is two words
# Words after "to" (or right after the verb) that are not a recipient: "to buy", "want to send", "to me".
NOT_RECIPIENT = frozenset("""
me my mine the a an this that these those it its buy get pay cover help book settle thank be do make send have see use
you your our us and or please pls now asap today tomorrow account wallet address some money funds crypto cash coins
tokens something back again
""".split())
# An amount in words or relative to a balance: present, but not something this module can replace.
AMOUNT_WORDS = re.compile(r"\b(?:half|quarter|third|all|everything|rest|remaining|percent|one|two|three|four|five|six|seven|"
                          r"eight|nine|ten|eleven|twelve|fifteen|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|"
                          r"hundred|thousand|million)\b|%", re.I)
# A word standing in for the missing amount: "send money to bob", "send bob some eth"
PLACEHOLDER = re.compile(r"\b(?:some\s+)?(?:money|funds|crypto|cash|coins|tokens)\b|\bsome(?:thing)?\b", re.I)
# A currency word after a number that is not an asset: "5 dollars" + "usdc" -> "5 usdc"
CURRENCY_WORD = re.compile(r"\s*\b(?:dollars?|bucks|usd|rupees?|rs|inr|euros?)\b\.?", re.I)
# A number written properly ("0.001", "1,000"); "0..001" is a typo, not a second number
WELL_FORMED = re.compile(r"(?<![\w.,])\d+(?:[.,]\d+)*(?![\w])(?![.,][.,\d])")


class NotMerged(ValueError):
    """The answer could not be applied to the request with certainty; the message says why, for the user."""


@dataclass(frozen=True)
class Ask:
    """What a clarification asked. asks_for empty (or only "other"): any one value the answer gives."""
    question: str
    asks_for: tuple[str, ...] = ()
    suggests: Mapping[str, str] = field(default_factory=dict)

    @classmethod
    def of(cls, question: str, ask: Mapping | None) -> "Ask":
        ask = ask if isinstance(ask, Mapping) else {}
        wanted = tuple(dict.fromkeys(f for f in ask.get("asks_for") or () if f in ASK_FIELDS))
        suggests = {k: v.strip() for k, v in (ask.get("suggests") or {}).items()
                    if k in FIELDS and isinstance(v, str) and v.strip()}
        return cls(question or "", wanted, suggests)


@dataclass(frozen=True)
class Merged:
    text: str
    changed: tuple[str, ...]     # the fields replaced or added, in FIELDS order


@dataclass(frozen=True)
class _Amount:
    start: int         # whole amount: currency sign, number and unit
    end: int
    num_start: int
    num_end: int
    unit_start: int | None
    num: str
    unit: str | None   # as typed
    raw: str


@dataclass(frozen=True)
class _Words:
    unit: re.Pattern    # one unit or asset word
    amount: re.Pattern  # a number with optional sign and unit


def units_for(scope) -> tuple[str, ...]:
    """Asset and unit words for a conversation scope: the network's assets and aliases, plus gwei and wei."""
    from .clarification import network_for
    network = network_for(scope)
    names = [n for a in network.assets for n in (a.symbol, *a.aliases)] if network else ["ETH"]
    return (*names, *EXTRA_UNITS)


def merge(original: str, answer: str, ask: Ask, contacts: Iterable[str], units: Iterable[str]) -> Merged:
    """The original request with the answer applied. Raises NotMerged when that is not certain."""
    contacts = sorted({c for c in contacts if c}, key=len, reverse=True)
    words = _words(units)
    amounts = _amounts(original, words)
    if RETRACTION.search(answer) and (_amounts(answer, words) or words.unit.search(answer) or _named_recipients(answer, contacts)):
        # "0.01, actually don't send it": the value must not be applied while the retraction is dropped
        raise NotMerged("Your answer takes the request back as well as giving a value, so I won't apply it.")
    values = _answer_values(original, answer, ask, contacts, words, amounts)
    if not values:
        raise NotMerged("I couldn't find a value in your answer to put into the request.")
    verb = VERB.search(original)
    standalone = _standalone_units(original, words, amounts)
    edits: dict[tuple[int, int], str] = {}
    placed = None    # where an amount the request lacked was put; a missing recipient follows it

    def put(s: int, e: int, t: str) -> None:
        # two insertions at one spot keep the order they were added in ("send" + amount + recipient)
        edits[(s, e)] = edits[(s, e)] + t if s == e and (s, e) in edits else t

    if "amount" in values:
        new = values["amount"]
        if len(amounts) == 1:
            a = amounts[0]
            put(a.start, a.end, new.raw) if new.unit else put(a.num_start, a.num_end, new.num)
        elif amounts:
            raise NotMerged("Your request has more than one amount, so I can't tell which one your answer replaces.")
        elif AMOUNT_WORDS.search(original):
            raise NotMerged("Your request gives the amount in words, so I can't tell which part your answer replaces.")
        elif len(standalone) == 1:
            u_start, u_end = standalone[0]
            some = re.search(r"\bsome\s+$", original[:u_start], re.I)     # "send bob some eth" -> "send bob 0.1 eth"
            start = some.start() if some else u_start
            put(start, u_start, new.num + " ") if not new.unit else put(start, u_end, new.raw)
        elif not standalone and verb:
            filler = PLACEHOLDER.search(original, verb.end())
            if filler and len(original[verb.end():filler.start()].split()) <= 1:
                put(*filler.span(), new.raw)                                 # "send money to bob"
                placed = filler.end()
            else:
                at = _verb_object_end(original, verb, contacts)              # "send bob" -> "send bob 0.1 eth"
                put(at, at, " " + new.raw)
                placed = at
        else:
            raise NotMerged("I can't tell where the amount goes in your request.")
    if "asset" in values and not ("amount" in values and values["amount"].unit):
        asset = values["asset"]
        if len(amounts) == 1 and amounts[0].unit:
            put(amounts[0].unit_start, amounts[0].end, asset)
        elif len(amounts) == 1:
            a = amounts[0]
            word = CURRENCY_WORD.match(original, a.num_end)
            end = word.end() if word else a.num_end
            if a.start < a.num_start and "amount" not in values:
                put(a.start, end, a.num + " " + asset)                      # "$5" -> "5 usdc"
            else:
                put(a.num_end, end, " " + asset)
        elif not amounts and len(standalone) == 1:
            put(*standalone[0], asset)
        elif not amounts and not standalone and "amount" in values and verb:
            put(verb.end(), verb.end(), " " + asset)
        else:
            raise NotMerged("I can't tell which asset in your request your answer replaces.")
    if "recipient" in values:
        name = values["recipient"]
        spots = _recipient_spots(original, contacts, words, amounts, verb, name)
        if len(spots) == 1:
            put(*spots[0], name)
        elif spots:
            raise NotMerged("Your request names more than one possible recipient, so I can't tell which one your answer replaces.")
        else:
            after = (placed if placed is not None else amounts[0].end if len(amounts) == 1 else standalone[0][1] if len(standalone) == 1
                     else verb.end() if verb else None)
            if after is None:
                raise NotMerged("I can't tell where the recipient goes in your request.")
            put(after, after, " to " + name)

    spans = sorted(edits)
    if any(s2 < e1 for (_, e1), (s2, _) in zip(spans, spans[1:])):
        raise NotMerged("Your answer changes overlapping parts of the request.")
    text = original
    for s, e in reversed(spans):
        text = text[:s] + edits[(s, e)] + text[e:]
    text = re.sub(r"[ \t]{2,}", " ", text).strip()
    if text.casefold() == re.sub(r"[ \t]{2,}", " ", original).strip().casefold():
        raise NotMerged("Your answer doesn't change the request.")
    if len(text) > MAX_REQUEST_CHARS:
        raise NotMerged("The request would be too long.")
    return Merged(text, tuple(f for f in FIELDS if f in values))


# ------------------------------------------------------------------ reading the answer
def _answer_values(original: str, answer: str, ask: Ask, contacts: list[str], words: _Words, original_amounts: list[_Amount]) -> dict:
    found: dict = {}
    amounts = _amounts(answer, words)
    if amounts:
        found["amount"] = amounts[0] if len(amounts) == 1 else None    # None: several, not usable
    units_here = list(dict.fromkeys(m.group() for m in words.unit.finditer(answer)))
    if units_here:
        found["asset"] = units_here[0] if len({u.casefold() for u in units_here}) == 1 else None
    names = _named_recipients(answer, contacts)
    if names:
        found["recipient"] = names[0] if len(names) == 1 else None

    asked = set(ask.asks_for) - {"other"}
    pick = ORDINAL.fullmatch(answer)
    if pick and "recipient" in asked | set(ask.suggests):
        listed = _named_recipients(ask.question, contacts)
        index = ORDINALS[pick.group(1).casefold()]
        if len(listed) < 2 or index >= len(listed):
            raise NotMerged("Please type the contact's name.")
        return {"recipient": listed[index]}
    for f in ("amount", "recipient"):
        if f in asked and f in found and found[f] is None:
            raise NotMerged(f"Your answer has more than one {'amount' if f == 'amount' else 'contact'}.")
    usable = {k: v for k, v in found.items() if v is not None}
    restated = ("amount" in usable and "recipient" in usable
                and bool(VERB.search(answer) or re.search(rf"\bto\s+{re.escape(usable['recipient'])}(?![\w])", answer, re.I)))
    if restated:
        picked = usable
    elif asked:
        picked = {k: v for k, v in usable.items() if k in asked}
    else:
        given = set(usable) - ({"asset"} if "amount" in usable and usable["amount"].unit else set())
        if len(given) > 1:
            raise NotMerged("Your answer has values for more than one thing; please type the whole request in one message.")
        picked = usable
    if picked.get("amount") is not None and picked["amount"].unit:
        picked["asset"] = picked["amount"].unit
    yes = YES.match(answer)
    if yes and not NOT_YES.search(answer[yes.end():]):
        for f in sorted((asked | set(ask.suggests)) - set(picked)):
            value = _suggested(f, ask, contacts, words, original_amounts)
            if value is not None:
                picked[f] = value
                if f == "amount" and value.unit:
                    picked.setdefault("asset", value.unit)
        # The model's field labels are not relied on for a "yes": the question itself shows what it proposes.
        if "amount" not in picked and (fixed := _typo_fixed(ask.question, words, original_amounts)):
            picked["amount"] = fixed
        if "recipient" not in picked and (name := _proposed_contact(ask.question, contacts, words, original)):
            picked["recipient"] = name
        if not picked:
            raise NotMerged("A yes alone doesn't tell me which value you mean; please type it.")
    return picked


def _named_recipients(text: str, contacts: list[str]) -> list[str]:
    """Contacts and full addresses the text names, in order, leaving out negated ones ("not bob")."""
    found, taken = [], []     # (position, name); longest contacts first so "acc12" is not read as "acc1"
    for name in contacts:
        for m in re.finditer(rf"(?<![\w]){re.escape(name)}(?![\w])", text, re.I):
            if any(s < m.end() and m.start() < e for s, e in taken):
                continue
            taken.append(m.span())
            if not NEGATED.search(text[max(0, m.start() - 16):m.start()]):
                found.append((m.start(), name))
    found += [(m.start(), m.group()) for m in ADDRESS.finditer(text)
              if not NEGATED.search(text[max(0, m.start() - 16):m.start()])]
    return list(dict.fromkeys(name for _, name in sorted(found)))


def _suggested(f: str, ask: Ask, contacts: list[str], words: _Words, original_amounts: list[_Amount]):
    """A value the question suggested, for a plain "yes": only if the question shows exactly that one value
    (and an amount has the digits the user typed)."""
    value, question = ask.suggests.get(f), ask.question
    if not value:
        return None
    if f == "recipient":
        name = (next((c for c in contacts if c.casefold() == value.casefold()), None)
                or (value if ADDRESS.fullmatch(value) else None))
        return name if name and _named_recipients(question, contacts) == [name] else None
    if f == "amount":
        parsed = _amounts(value, words)
        if len(parsed) != 1 or len(original_amounts) != 1 or _digits(original_amounts[0].num) != _digits(parsed[0].num):
            return None
        shown = {_digits(m.group()) for m in WELL_FORMED.finditer(question)}
        return parsed[0] if shown == {_digits(parsed[0].num)} else None
    shown = {m.group().casefold() for m in words.unit.finditer(question)}
    return value if words.unit.fullmatch(value) and shown == {value.casefold()} else None


def _typo_fixed(question: str, words: _Words, original_amounts: list[_Amount]) -> _Amount | None:
    """For "yes" to "Did you mean 0.001 ETH?" after "0..001": the request's one amount is mistyped and the question
    shows exactly one properly written number with the same digits. Only the number is replaced (unit kept)."""
    if len(original_amounts) != 1 or WELL_FORMED.fullmatch(original_amounts[0].num):
        return None
    want = _digits(original_amounts[0].num)
    shown = [a for a in _amounts(question, words) if WELL_FORMED.fullmatch(a.num)]
    if len({a.num for a in shown}) != 1 or _digits(shown[0].num) != want:
        return None
    return replace(shown[0], unit=None, raw=shown[0].num)


def _proposed_contact(question: str, contacts: list[str], words: _Words, original: str) -> str | None:
    """For "yes" to "Did you mean alice?": the question names exactly one contact, the request names none, and a
    word in the request is spelt like that contact ("alce")."""
    names = _named_recipients(question, contacts)
    if len(names) != 1 or ADDRESS.fullmatch(names[0]) or _named_recipients(original, contacts):
        return None
    name = names[0]
    similar = any(len(m.group()) >= 3 and _could_be_name(m.group(), words)
                  and SequenceMatcher(None, m.group().casefold(), name.casefold()).ratio() >= NAME_SIMILARITY
                  for m in re.finditer(r"(?<![\w])" + WORD, original))
    return name if similar else None


# ------------------------------------------------------------------ finding values in a text
def _words(units: Iterable[str]) -> _Words:
    alts = "|".join(map(re.escape, sorted({u.strip() for u in units if u and u.strip()}, key=len, reverse=True)))
    unit = re.compile(rf"(?<![\w])(?:{alts})(?![\w])", re.I)
    # digits inside a word ("acc1") or an address ("0x12...") are not amounts; "5eth" and "$5" are
    amount = re.compile(rf"(?<![\w.,])(?:([{SYMBOLS}])\s?)?(\d(?:[\d.,]*\d)?)(?:(\s*)({alts}))?(?![\w])", re.I)
    return _Words(unit, amount)


def _amounts(text: str, words: _Words) -> list[_Amount]:
    out = []
    for m in words.amount.finditer(text):
        unit_start = m.start(4) if m.group(4) else None
        out.append(_Amount(m.start(), m.end(), m.start(2), m.end(2), unit_start, m.group(2), m.group(4), m.group()))
    return out


def _standalone_units(text: str, words: _Words, amounts: list[_Amount]) -> list[tuple[int, int]]:
    return [m.span() for m in words.unit.finditer(text) if not any(a.start <= m.start() < a.end for a in amounts)]


def _recipient_spots(text: str, contacts: list[str], words: _Words, amounts: list[_Amount], verb, name: str) -> list[tuple[int, int]]:
    """Where the request names (or misnames) its recipient: a contact, an address, the word after "to" or right
    after the verb, or a word spelt like the answered name ("alce", "ac1")."""
    spots = [m.span() for c in contacts for m in re.finditer(rf"(?<![\w]){re.escape(c)}(?![\w])", text, re.I)]
    spots += [m.span() for m in ADDRESSISH.finditer(text)]
    start = verb.end() if verb else 0
    for m in re.finditer(r"\bto\s+(" + WORD + ")", text[start:], re.I):
        s = start + m.start(1)
        det = DETERMINER.match(text, s)
        if det and det.group().split()[-1].casefold() not in NOT_RECIPIENT:
            spots.append(det.span())
            break
        if _could_be_name(m.group(1), words):
            spots.append((s, start + m.end(1)))
            break
    if verb:
        m = re.match(r"\s+(" + WORD + ")", text[verb.end():])
        if m and _could_be_name(m.group(1), words) and m.group(1).casefold() != "to":
            spots.append((verb.end() + m.start(1), verb.end() + m.end(1)))
    for m in re.finditer(r"(?<![\w])[A-Za-z][\w'-]*", text):
        token = m.group()
        if (len(token) >= 3 and _could_be_name(token, words)
                and SequenceMatcher(None, token.casefold(), name.casefold()).ratio() >= NAME_SIMILARITY):
            spots.append(m.span())
    spots = [sp for sp in spots if not any(a.start < sp[1] and sp[0] < a.end for a in amounts)]
    merged: list[tuple[int, int]] = []
    for s, e in sorted(set(spots)):
        if merged and s < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(e, merged[-1][1]))
        else:
            merged.append((s, e))
    return merged


def _verb_object_end(text: str, verb, contacts: list[str]) -> int:
    """End of a contact or address right after the verb ("pay alice"), else the verb's end."""
    m = re.match(r"\s+(0x\w+|" + WORD + ")", text[verb.end():])
    if m and (ADDRESSISH.fullmatch(m.group(1)) or m.group(1).casefold() in {c.casefold() for c in contacts}):
        return verb.end() + m.end()
    return verb.end()


def _could_be_name(token: str, words: _Words) -> bool:
    return (token.casefold() not in NOT_RECIPIENT and not words.unit.fullmatch(token) and not VERB.fullmatch(token)
            and not AMOUNT_WORDS.fullmatch(token))


def _digits(text: str) -> str:
    """Digits only, so a typo's separators do not matter: "0..001" and "0.001" -> "0001"."""
    return re.sub(r"\D", "", text)
