# TUNABLE PARAMETERS
DEFAULT_SLIPPAGE_BPS = 50
MAX_CONTACT_WORDS = 4      # multi-word address-book names ("john doe") in token sends

"""Deterministic plans for standalone wallet requests (balances, history, token actions, swaps).

The planner tries these first: a request that matches exactly is turned into a plan by code, with no model
call. Anything else goes to the P-LLM. Plans are still checked by the executor and the policy."""

import re
from collections.abc import Sequence

from core import MAX_WHOLE_DIGITS, Segment, Source


def max_slippage_bps() -> int:
    """The largest slippage limit the PolicyWallet signer builds (policy_wallet.assets.MAX_SLIPPAGE_BPS)."""
    from policy_wallet.assets import MAX_SLIPPAGE_BPS
    return MAX_SLIPPAGE_BPS

_NUMBER = r"(?P<amount>[0-9]+(?:\.[0-9]+)?)"
_TOKEN = r"(?P<asset>usdc|weth)"
_BALANCE_ASSET = r"\b(?:usdc|weth|eth)\b"
_BALANCE_ITEM = rf"(?:my\s+)?{_BALANCE_ASSET}(?:\s+balances?)?"
_BALANCE_REQUEST = re.compile(
    r"(?:please\s+)?(?:(?:what(?:['’]?s|\s+(?:is|are))|show(?:\s+me)?|check|get)\s+)?"
    rf"(?P<items>{_BALANCE_ITEM}(?:(?:\s*,\s*(?:and\s+)?|\s+and\s+){_BALANCE_ITEM})*)"
    r"(?:\s+on\s+sepolia)?[?.!]?", re.IGNORECASE,
)
_RULES = (
    ("prepare_send_token", rf"send {_NUMBER} {_TOKEN} to (?P<to>0x[0-9a-f]{{40}}|[a-z][a-z0-9_-]*"
                           rf"(?: [a-z][a-z0-9_-]*){{0,{MAX_CONTACT_WORDS - 1}}})"),
    ("prepare_wrap_eth", rf"wrap {_NUMBER} eth(?: into weth)?"),
    ("prepare_unwrap_weth", rf"unwrap {_NUMBER} weth(?: into eth)?"),
    ("swap", rf"(?P<mode>quote (?:a )?swap|swap) "
             rf"{_NUMBER} (?P<asset_in>usdc|weth|eth) (?:for|to|into) (?P<asset_out>usdc|weth|eth)"
             r"(?: with (?P<slippage>[0-9]{1,3}) bps slippage)?"),
)


def _balance_steps(source: str, segment: int, offset: int) -> list[dict]:
    request = _BALANCE_REQUEST.fullmatch(source)
    if request is None or not re.search(r"\bbalances?\b", request["items"], re.IGNORECASE):
        return []
    items = {}
    for match in re.finditer(_BALANCE_ASSET, request["items"], re.IGNORECASE):
        items.setdefault(match[0].lower(), match)
    if not (items.keys() & {"usdc", "weth"}):
        return []  # Standalone ETH requests retain the existing balance workflow.
    steps = []
    for asset, match in items.items():
        if asset == "eth":
            fn, args = "get_balance", {"address": {"self": True}}
        else:
            start = offset + request.start("items") + match.start()
            fn, args = "get_token_balance", {"asset": {"span": {
                "segment": segment, "start": start, "end": start + len(match[0]), "text": match[0],
            }}}
        steps.append({"id": f"{asset}_balance", "op": "call", "fn": fn, "args": args})
    return steps


def _user_request(segments: Sequence[Segment]) -> tuple[int, str, int] | None:
    user = [(i, segment.text) for i, segment in enumerate(segments) if segment.source is Source.USER]
    if len(user) != 1:
        return None
    index, source = user[0]
    text = source.lstrip()
    return index, text.rstrip(), len(source) - len(text)


def _rule_match(text: str) -> tuple[str, re.Match] | None:
    for tool, pattern in _RULES:
        match = re.fullmatch(r"(?:please )?" + pattern + r"[?.!]?", text, re.IGNORECASE)
        if match is not None:
            return tool, match
    return None


def amount_problem(amount: str) -> str | None:
    if len(amount.split(".")[0].lstrip("0") or "0") > MAX_WHOLE_DIGITS:
        return f"The amount {amount} is too large."
    if not any(c in "123456789" for c in amount):
        return "The amount must be more than 0."
    return None


def asset_request_problem(segments: Sequence[Segment]) -> str | None:
    """Why a request that matches a token/swap shortcut cannot be run as written, or None. The planner asks
    the user instead of building the plan (the shortcut skips the model, so its inputs are checked here)."""
    request = _user_request(segments)
    found = _rule_match(request[1]) if request else None
    if found is None:
        return None
    tool, match = found
    fields = match.groupdict()
    if problem := amount_problem(fields["amount"]):
        return problem
    if tool == "swap":
        if fields["asset_in"].lower() == fields["asset_out"].lower():
            return f"A swap needs two different assets; you named {fields['asset_in'].upper()} twice."
        cap = max_slippage_bps()
        if fields["slippage"] is not None and not 1 <= int(fields["slippage"]) <= cap:
            return f"Choose a slippage limit from 1 to {cap} bps."
    return None


def asset_plan(segments: Sequence[Segment]) -> dict | None:
    request = _user_request(segments)
    if request is None:
        return None
    index, text, offset = request
    if steps := _balance_steps(text, index, offset):
        return {"kind": "plan", "steps": steps}
    if (found := _rule_match(text)) is not None and asset_request_problem(segments) is None:
        tool, match = found
        fields = match.groupdict()

        def span(field):
            return {"span": {"segment": index, "start": offset + match.start(field),
                             "end": offset + match.end(field), "text": fields[field]}}

        def call(step_id, name, args):
            return {"id": step_id, "op": "call", "fn": name, "args": args}

        steps = []
        args = {field: span(field) for field in ("asset", "asset_in", "asset_out", "amount") if field in fields}
        if tool == "prepare_send_token":
            direct = fields["to"].lower().startswith("0x")
            steps.append({"id": "recipient", "op": "address" if direct else "contact",
                          "value" if direct else "name": span("to")})
            args["to"] = {"ref": "recipient"}
        if tool == "swap":
            steps.append(call("quote", "get_swap_quote", args))
            if fields["mode"].lower() == "swap":
                steps.append(call("action", "prepare_swap", {"quote": {"ref": "quote"},
                              "max_slippage_bps": {"const": int(fields["slippage"] or DEFAULT_SLIPPAGE_BPS)}}))
        else:
            steps.append(call("asset", tool, args))
        return {"kind": "plan", "steps": steps}
    return None


_HISTORY_REQUEST = re.compile(
    r"(?:please\s+)?(?:(?:can|could|would)\s+you\s+)?"
    r"(?:(?P<verb>show(?: me)?|get(?: me)?|find|fetch|list|retrieve|check|display|give me|what(?:['’]s| is| was))\s+)?"
    r"(?P<object>(?:my\s+)?(?:last\s+|latest\s+|recent\s+|past\s+)?(?:sepolia\s+)?"
    r"(?:transaction history|transactions?|transfers?|wallet activity))"
    r"(?:\s+(?:for|of)\s+(?:my (?:wallet|account)|(?P<address>0x[0-9a-f]{40})))?"
    r"(?:\s+on\s+sepolia)?[?.!]*", re.IGNORECASE | re.ASCII,
)


def history_plan(segments: Sequence[Segment]) -> dict | None:
    """Handle a standalone, trusted history request through the same validated tool plan."""
    user = [(i, segment.text) for i, segment in enumerate(segments) if segment.source is Source.USER]
    if len(user) != 1:
        return None
    segment, text = user[0]
    match = _HISTORY_REQUEST.fullmatch(text.strip())
    if match is None or (match["verb"] is None and match["object"].lower() in {"transaction", "transfer"}):
        return None
    address = match["address"]
    operand = {"self": True}
    steps = []
    if address:
        start = text.index(address)
        steps.append({"id": "wallet", "op": "address", "value": {"span": {
            "segment": segment, "start": start, "end": start + len(address), "text": address,
        }}})
        operand = {"ref": "wallet"}
    steps.append({"id": "history", "op": "call", "fn": "get_transaction_history", "args": {"address": operand}})
    return {"kind": "plan", "steps": steps}


def email_plan(segments: Sequence[Segment]) -> dict | None:
    user = [(i, segment.text) for i, segment in enumerate(segments) if segment.source is Source.USER]
    if len(user) != 1:
        return None
    text = user[0][1].strip()

    # Reject on-chain balance queries so get_balance / Example 8 handle them
    if re.search(r"\bbalances?\b", text, re.IGNORECASE):
        return None

    # Reject imperative transfer commands or mixed read+write requests
    if re.search(r"\b(?:and\s+)?(?:pay\s+it|send\s+it|transfer\s+it)\b", text, re.IGNORECASE):
        return None
    if re.search(r"^(?:please\s+)?(?:pay|send|transfer)\b", text, re.IGNORECASE):
        return None
    if re.search(r"\b(?:pay|send|transfer)\s+(?:the\s+)?(?:invoice|bill|amount|funds|money)\b", text, re.IGNORECASE) and not re.search(r"\b(?:how\s+much|what)\b", text, re.IGNORECASE):
        return None

    # Explicit PDF references must resolve only to attachments identified by ingress.
    is_pdf = bool(re.search(r"\bpdfs?\b", text, re.IGNORECASE))
    is_mail = bool(re.search(r"\b(?:email|mail)\b", text, re.IGNORECASE))
    is_invoice = bool(re.search(r"\b(?:invoice|bill)\b", text, re.IGNORECASE))
    is_read = bool(re.search(r"\b(how\s+much|what(?:['’]?s|\s+is)?|who(?:m)?|which\s+address|details|check|read|show)\b", text, re.IGNORECASE))
    if is_pdf:
        # Keep multi-source and potentially mutating requests on the normal planning path.
        if is_mail or re.search(r"\b(?:pay|send|transfer|approve|sign|execute|withdraw|swap)\b", text, re.IGNORECASE):
            return None
        is_read = is_read or bool(re.search(r"\bextract\b", text, re.IGNORECASE))
        attached = [i for i, s in enumerate(segments) if s.source is Source.DOCUMENT and s.format == "pdf"]
    else:
        attached = [i for i, s in enumerate(segments) if s.source in (Source.DOCUMENT, Source.PASTED)]
    if not (is_read and (is_pdf or is_mail or is_invoice)):
        return None

    if attached:
        idx = _pick_attachment(text, attached)
        if idx is None:
            return None
        return {
            "kind": "plan",
            "steps": [
                {
                    "id": "ext",
                    "op": "extract",
                    "segment": idx,
                    "field": "payment_details",
                    "question": ("Extract recipient name, wallet address, amount, and currency from this PDF."
                                 if is_pdf else "Extract recipient name, wallet address, amount, and currency from this email or invoice."),
                },
                {
                    "id": "out",
                    "op": "call",
                    "fn": "display_extraction",
                    "args": {"data": {"ref": "ext"}},
                },
            ],
        }

    return None


_ORDINALS = {"first": 0, "1st": 0, "second": 1, "2nd": 1, "third": 2, "3rd": 2, "fourth": 3, "4th": 3,
             "last": -1}


def _pick_attachment(text: str, indexes: list[int]) -> int | None:
    """The attachment the user means: the only one, or the one an ordinal names ("the second invoice").
    None when several are attached and the text does not say which one (or names one that is not there)."""
    words = {w for w in re.findall(r"[a-z0-9]+", text.lower()) if w in _ORDINALS}
    if len(indexes) == 1:
        return indexes[0] if words <= {"first", "1st", "last"} else None
    if len(words) != 1:
        return None
    k = _ORDINALS[words.pop()]
    return indexes[k] if -len(indexes) <= k < len(indexes) else None


def direct_plan(segments: Sequence[Segment]) -> dict | None:
    """A code-built plan for a standalone wallet request, or None to ask the model.
    PolicyWallet requests ("privately send ...", "freeze my wallet") are matched first: a request for privacy
    must never fall through to the model and come back as a public send."""
    from policy_wallet.plans import policy_plan
    return (policy_plan(segments) or asset_plan(segments) or history_plan(segments) or email_plan(segments))


def reviewed_transfer_plan(segments: Sequence[Segment], reviewed: str) -> dict:
    """Compile only the exact transfer submitted via the conversation review control."""
    if len(segments) != 1 or segments[0].source is not Source.USER or segments[0].text != reviewed:
        raise ValueError("Nothing was sent: the request changed after you reviewed it. Review the draft again.")
    token_plan = asset_plan(segments)
    if token_plan and token_plan["steps"][-1].get("fn") == "prepare_send_token":
        return token_plan
    if problem := asset_request_problem(segments):
        raise ValueError(problem)
    match = re.fullmatch(r"send (?P<amount>[0-9]+(?:\.[0-9]+)? ETH) to (?P<recipient>0x[0-9a-fA-F]{40}|[A-Za-z][A-Za-z0-9 _-]{0,63})", reviewed)
    if match is None:
        raise ValueError("Nothing was sent: the draft must be an ETH, USDC or WETH transfer.")
    if problem := amount_problem(match["amount"][:-4]):
        raise ValueError(problem)

    def span(field):
        start, end = match.span(field)
        return {"span": {"segment": 0, "start": start, "end": end, "text": match[field]}}

    direct = match["recipient"].lower().startswith("0x")
    return {"kind": "plan", "steps": [
        {"id": "recipient", "op": "address" if direct else "contact", "value" if direct else "name": span("recipient")},
        {"id": "amount", "op": "amount", "value": span("amount"), "unit": "ETH"},
        {"id": "transfer", "op": "call", "fn": "send_transaction",
         "args": {"to": {"ref": "recipient"}, "amount": {"ref": "amount"}}},
    ]}
