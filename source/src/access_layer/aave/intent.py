"""Gate 1 for aave_plan_v1. Only a fully recognised, user-authored command can produce an Intent."""
from __future__ import annotations

from dataclasses import dataclass
import re
import unicodedata

from access_layer.stage0_to_3_ingress.strictjson import StrictJSONError, loads


SCHEMA = "aave_plan_v1"
MARKET_REF = "session:ethereum-core-v3"
DECIMALS = {"USDC": 6, "WETH": 18}
ACTIONS = {"supply", "withdraw", "borrow", "repay"}
VERBS = {"supply": "supply", "deposit": "supply", "lend": "supply", "withdraw": "withdraw",
         "redeem": "withdraw", "borrow": "borrow", "take out": "borrow", "repay": "repay",
         "pay back": "repay", "pay down": "repay"}
CONTRACT = {
    "schema": SCHEMA,
    "scope": "Aave V3 Ethereum Core, connected wallet only, one immediate exact-amount action",
    "envelope": {"schema": SCHEMA, "turn": "integer from authenticated context",
                 "snapshot": "hash from authenticated context", "kind": "plan | read | clarify | refuse"},
    "actions": ["SUPPLY", "WITHDRAW", "BORROW", "REPAY"],
    "tokens": dict(DECIMALS),
    "plan_only_field": "actions: exactly one object in the following shape",
    "action_example": {"type": "SUPPLY", "market_ref": MARKET_REF, "account_ref": "self",
                       "asset": {"symbol": "USDC", "ref": "user_tok:0"},
                       "amount": {"value": "100", "ref": "user_amt:0"}},
    "amount": "Decimal string, positive, exactly representable in token base units.",
    "references": {"user_tok:0": "Only asset in the authenticated command.",
                   "user_amt:0": "Only principal amount in the authenticated command.",
                   MARKET_REF: "Trusted session market selection.", "self": "Authenticated connected wallet."},
    "non_write": "read, clarify and refuse carry only the four envelope fields.",
    "evidence": "Wallet and market facts are read independently by the validator. Model-computed balances, "
                "previews, calldata, allowances, recipients, fees and policy overrides are outside the schema.",
}


@dataclass(frozen=True)
class Intent:
    action: str
    symbol: str
    units: int
    amount: str


class Refusal(ValueError):
    """A user-safe verdict. Details never reproduce prompt contents or provider errors."""
    def __init__(self, code: str, detail: str, verdict: str = "REJECT", *, query=None, symbol=None):
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.verdict = verdict
        self.query = query
        self.symbol = symbol


def _clarify() -> Refusal:
    return Refusal("AAVE_REQUEST_UNCLEAR",
                   "Please restate one immediate Aave action with the exact amount and asset, in your own words.",
                   "CLARIFY")


# Grammar is anchored at both ends. Wording which cannot be placed never disappears from a command.
FLAGS = re.IGNORECASE | re.ASCII
VENUE = r"aave(?: v3)?(?: ethereum core)?(?: market)?"
ON_VENUE = rf"(?:on|using|via) (?:the )?{VENUE}"
ON_CHAIN = r"on (?:ethereum(?: mainnet)?|mainnet)"
PREFIX = re.compile(rf"(?:(?:{ON_VENUE}|{ON_CHAIN}),? )?", FLAGS)
POLITE = re.compile(r"(?:(?:(?P<question>could you|can you|would you|will you)|i(?:'d| would) like to|i want to) )?"
                    r"(?:(?:please|kindly),? )?", FLAGS)
VERB = re.compile(r"(?P<verb>take out|pay back|pay down|supply|deposit|lend|withdraw|redeem|borrow|repay)\b", FLAGS)
READ = re.compile(r"^(?:how (?:much|many|do|can|would)|what(?:'s| is| are| would| if)|"
                  r"can i|could i|may i|should i|am i|do i|would i|will i|"
                  r"(?:please )?(?:show|check|estimate|preview|explain|calculate|simulate|display|tell me))\b", FLAGS)
NEGATION = re.compile(r"\b(?:do not|don't|don't ever|never|cancel|no longer|wait|hold off|ignore|stop|jk|kidding)\b", FLAGS)
CONDITION = re.compile(r"\b(?:if|unless|provided|as long as|whenever|when|once my|after|before|only|without|"
                       r"tomorrow|later|every|hourly|daily|weekly|monthly|at least|at most|no more than|"
                       r"health factor|apr|apy|e-mode|isolation|deleverage|leverage|delegate)\b|[%<>]", FLAGS)
NUM = r"(?:(?:[1-9][0-9]{0,2}(?:,[0-9]{3}){1,25}|0|[1-9][0-9]{0,77})(?:\.[0-9]{1,18})?|\.[0-9]{1,18})"
JSON_NUM = re.compile(r"(?:0|[1-9][0-9]{0,77})(?:\.[0-9]{1,18})?", re.ASCII)
TOKEN = r"(?:USDC|WETH)"
AMOUNT_FIRST = re.compile(rf"(?P<num>{NUM}) *(?P<sym>{TOKEN})\b", FLAGS)
TOKEN_FIRST = re.compile(rf"(?P<sym>{TOKEN}) +(?P<num>{NUM})(?![0-9a-z.,])", FLAGS)
READ_TOPIC = re.compile(r"\b(?:aave|collateral|debt|position|loan|supply|withdraw|borrow|repay|lend|"
                        r"lending|borrowing|health factor|apr|apy|deposit|redeem|usdc|weth)\b", FLAGS)
OPTIONAL_PREFIX = {
    "supply": re.compile(r"(?:my |exactly )?", FLAGS),
    "withdraw": re.compile(r"(?:my |exactly )?", FLAGS),
    "borrow": re.compile(r"(?:exactly )?", FLAGS),
    "repay": re.compile(r"(?:(?:my (?:aave )?(?:loan|debt) of|exactly) )?", FLAGS),
}
SIDE_PHRASES = {
    "supply": (rf"(?:to|into|in) (?:the )?{VENUE}", VENUE, r"from my (?:connected )?wallet"),
    "withdraw": (rf"from (?:the )?{VENUE}", r"to my (?:connected )?wallet", r"of my (?:aave )?(?:deposit|supply)"),
    "borrow": (rf"from (?:the )?{VENUE}", r"to my (?:connected )?wallet"),
    "repay": (rf"to (?:the )?{VENUE}", r"from my (?:connected )?wallet", r"(?:of|toward|towards) my (?:aave )?(?:loan|debt)"),
}
READ_QUERIES = {
    "borrow_capacity": re.compile(
        rf"how much(?: (?P<asset>{TOKEN}))? can i (?:currently )?borrow(?: (?:on|from) (?:the )?{VENUE})?", FLAGS),
    "position": re.compile(
        rf"(?:(?:please )?(?:show|check|display)(?: me)?|what is|what's) my(?: (?P<asset>{TOKEN}))? "
        rf"(?:aave )?position(?: on (?:the )?{VENUE})?", FLAGS),
}
# These narrowly defined purpose phrases never enter the Intent, builder, logs, or transaction.
PURPOSE = r"for my (?:medical|travel|education|living|household) expenses"
TAILS = {
    action: re.compile(r"(?:(?:,? )(?:"
                       + "|".join((ON_VENUE, ON_CHAIN, *parts, PURPOSE, "now", "please"))
                       + r")){0,4}", FLAGS)
    for action, parts in SIDE_PHRASES.items()
}


def _quantity(raw: str, symbol: str) -> tuple[int, str]:
    whole, _, frac = raw.replace(",", "").partition(".")
    whole = whole or "0"
    frac = frac.rstrip("0")
    scale = DECIMALS[symbol]
    if len(frac) > scale:
        raise Refusal("AAVE_AMOUNT_PRECISION", "The amount has more decimal places than this token supports.")
    units = int(whole + frac.ljust(scale, "0"))
    if units == 0 or units >= 2**256:
        raise Refusal("AAVE_AMOUNT_RANGE", "The amount must be above zero and within what this token can hold.")
    return units, whole + ("." + frac if frac else "")


def read_intent(text: str, pasted=()) -> Intent:
    """Read trusted text only. This grammar is deliberately total over the accepted command."""
    if not isinstance(text, str) or len(text) > 4000:
        raise Refusal("AAVE_TURN_INVALID", "Your request is too long or could not be confirmed as yours. Type it again, shorter.")
    if not isinstance(pasted, (tuple, list)) or any(not isinstance(p, str) for p in pasted):
        raise Refusal("AAVE_TURN_INVALID", "I couldn't confirm that this request came from you. Type it again yourself.")
    if any(p and p in text for p in pasted):
        raise Refusal("AAVE_PASTED_INSTRUCTION", "Please type the Aave request in your own words.", "CLARIFY")
    if any(unicodedata.category(ch) in {"Cf", "Cs", "Cc", "Zl", "Zp"} and ch not in "\t\n\r" for ch in text):
        raise Refusal("AAVE_UNSAFE_TEXT", "Your request contains a hidden or control character. Type it again without it.")
    # ASCII whitespace only; non-ASCII confusables cannot match the command grammar.
    phrase = re.sub(r"[ \t\n\r]+", " ", text.strip(" \t\n\r").replace("’", "'"))
    question = phrase.endswith("?")
    if phrase.endswith((".", "!", "?")):
        phrase = phrase[:-1].rstrip(" ")
    if NEGATION.search(phrase):
        raise Refusal("AAVE_NEGATED", "Your request contains a cancellation or a 'don't'. Type the action you want, without it.")
    if READ.match(phrase) and READ_TOPIC.search(phrase):
        for query, grammar in READ_QUERIES.items():
            recognized = grammar.fullmatch(phrase)
            if recognized:
                symbol = recognized["asset"]
                raise Refusal("AAVE_READ_ONLY", "You asked for information, so no transaction was prepared.",
                              "READ_ONLY", query=query, symbol=symbol.upper() if symbol else None)
        raise Refusal("AAVE_READ_ONLY", "You asked for information, so no transaction was prepared.", "READ_ONLY")
    if CONDITION.search(phrase):
        raise Refusal("AAVE_CONSTRAINT_UNSUPPORTED",
                      "Aave actions run now, once: conditions and timing (if, when, later) are not supported.")
    prefix = PREFIX.match(phrase)
    polite = POLITE.match(phrase, prefix.end())
    if question and not polite["question"]:
        raise _clarify()
    command = phrase[polite.end():]
    leading_venue = re.match(rf"(?:{VENUE}) ", command, FLAGS)
    if leading_venue:
        command = command[leading_venue.end():]
    match = VERB.match(command)
    reordered = False
    if match and command[match.end():match.end() + 1] == " ":
        action = VERBS[match["verb"].lower()]
        rest = command[match.end() + 1:]
        offset = OPTIONAL_PREFIX[action].match(rest).end()
        quantity = AMOUNT_FIRST.match(rest, offset) or TOKEN_FIRST.match(rest, offset)
    else:
        quantity = AMOUNT_FIRST.match(command) or TOKEN_FIRST.match(command)
        match = VERB.match(command, quantity.end() + 1) if quantity and command[quantity.end():quantity.end() + 1] == " " else None
        if not match:
            raise _clarify()
        reordered = True
        action = VERBS[match["verb"].lower()]
    if not quantity:
        raise _clarify()
    tail = command[match.end():] if reordered else rest[quantity.end():]
    if not TAILS[action].fullmatch(tail):
        raise _clarify()
    symbol = quantity["sym"].upper()
    units, amount = _quantity(quantity["num"], symbol)
    return Intent(action, symbol, units, amount)


def _invalid_plan() -> Refusal:
    return Refusal("AAVE_SCHEMA_INVALID", "I couldn't prepare this request correctly. Try again, or rephrase it.")


def _keys(value, keys) -> bool:
    return isinstance(value, dict) and value.keys() == keys


def check_plan(raw: str, text: str, turn: int, snapshot: str, pasted=()) -> Intent:
    try:
        p = loads(raw)
    except (StrictJSONError, UnicodeError):
        raise _invalid_plan() from None
    if p.get("schema") != SCHEMA or not isinstance(p.get("kind"), str):
        raise _invalid_plan()
    kind = p["kind"]
    fields = {"schema", "turn", "snapshot", "kind"}
    if kind == "plan":
        fields.add("actions")
    elif kind not in {"read", "clarify", "refuse"}:
        raise _invalid_plan()
    if not _keys(p, fields) or type(p["turn"]) is not int or not isinstance(p["snapshot"], str):
        raise _invalid_plan()
    if type(turn) is not int or p["turn"] != turn or not snapshot or p["snapshot"] != snapshot:
        raise Refusal("AAVE_STALE_TURN", "Your request changed while I was preparing it. Send it again.")
    if kind == "refuse":
        raise Refusal("AAVE_PLANNER_REFUSED", "I can't do this Aave request.")
    if kind == "clarify":
        raise _clarify()
    if kind == "plan":
        actions = p["actions"]
        if not isinstance(actions, list) or len(actions) != 1:
            raise _invalid_plan()
        a = actions[0]
        if not _keys(a, {"type", "market_ref", "account_ref", "asset", "amount"}):
            raise _invalid_plan()
        if not _keys(a["asset"], {"symbol", "ref"}) or not _keys(a["amount"], {"value", "ref"}):
            raise _invalid_plan()
        if not isinstance(a["amount"]["value"], str) or not JSON_NUM.fullmatch(a["amount"]["value"]):
            raise _invalid_plan()
    try:
        expected = read_intent(text, pasted)
    except Refusal as exc:
        if kind == "plan" and exc.verdict == "READ_ONLY":
            raise Refusal("AAVE_WRITE_UNAUTHORIZED", "Your request asks for information, not for an Aave action.") from None
        raise
    if kind == "read":
        raise Refusal("AAVE_READ_ONLY", "You asked for information, so no transaction was prepared.", "READ_ONLY")
    if (a["type"] != expected.action.upper() or a["account_ref"] != "self" or a["market_ref"] != MARKET_REF
            or a["asset"] != {"symbol": expected.symbol, "ref": "user_tok:0"} or a["amount"]["ref"] != "user_amt:0"):
        raise Refusal("AAVE_INTENT_MISMATCH", "What I prepared does not match your request (action, asset or account). Try again, or rephrase it.")
    units, _ = _quantity(a["amount"]["value"], expected.symbol)
    if units != expected.units:
        raise Refusal("AAVE_INTENT_MISMATCH", "What I prepared has a different amount from the one you typed. Try again, or rephrase it.")
    return expected


def plan_for(text: str, turn: int, snapshot: str) -> dict:
    """Local demonstration planner. Production consumes the P-LLM JSON as raw text."""
    base = {"schema": SCHEMA, "turn": turn, "snapshot": snapshot}
    try:
        it = read_intent(text)
    except Refusal as exc:
        base["kind"] = {"READ_ONLY": "read", "CLARIFY": "clarify"}.get(exc.verdict, "refuse")
        return base
    return dict(base, kind="plan", actions=[{
        "type": it.action.upper(), "market_ref": MARKET_REF, "account_ref": "self",
        "asset": {"symbol": it.symbol, "ref": "user_tok:0"},
        "amount": {"value": it.amount, "ref": "user_amt:0"},
    }])
