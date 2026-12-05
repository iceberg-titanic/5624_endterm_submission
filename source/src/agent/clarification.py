# TUNABLE PARAMETERS
CLOSE_MATCH = .65   # difflib ratio for "Did you mean the saved contact X?" / "Did you mean ETH?" (one close value only)

"""Resolve model interpretations into reviewable, revision-scoped action drafts.

A draft keeps the request's values (`fields`), the typed words that could not be used yet (`unresolved`), a value
some stage suggested for one of those (`suggested`) and the suggestions the user turned down (`declined`). The pending
question is derived from that state (question_for), whichever path the conversation took: a typed "send ... to ..."
request (explicit_transfer) or a planner / checker / Stage 6 question about a request in the user's own words
(draft_from_request). Every answer is read by the model against that state (interpret_turn); code accepts only values
quoted from the reply, an offered option, or the one suggested value the question showed."""
import copy
from dataclasses import dataclass
from difflib import get_close_matches
import json
import re

from core import MAX_WHOLE_DIGITS, parse_address
from signing.contract_actions import CHAIN_ID, TOKENS, ZERO_ADDRESS

NUMBER = r"(?:0|[1-9][0-9]*)(?:\.[0-9]+)?"
ADDRESS = r"0x[0-9a-fA-F]{40}"
MAX_REPLY = 1000
# A reply that is one typed address, with at most these words around it ("0x…", "to 0x…", "send it to 0x…."):
# it answers the draft's recipient question as typed, without the model.
ADDRESS_REPLY = rf"\s*(?:(?:send|pay|transfer)\s+(?:it\s+)?)?(?:to\s+)?(?P<address>{ADDRESS})[\s.!]*"
# A longer reply that holds exactly one address and none of these words: if the model names something that is not in
# the reply as the recipient (often the unknown name still in the draft), the typed address is the recipient.
ADDRESS_NEGATIONS = r"\b(?:not|no|never|don'?t|isn'?t|wasn'?t|instead of|rather than|except)\b"


@dataclass(frozen=True)
class Asset:
    symbol: str
    decimals: int
    address: str | None
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class Network:
    label: str
    assets: tuple[Asset, ...]
    actions: frozenset[str]

    def resolve(self, value):
        value = value.casefold()
        matches = [asset for asset in self.assets if
                   value in {asset.symbol.casefold(), *(alias.casefold() for alias in asset.aliases)}
                   or (asset.address and value == asset.address.casefold())]
        return matches[0] if len(matches) == 1 else None


NETWORKS = {
    CHAIN_ID: Network("Sepolia", (
        Asset("ETH", 18, None, ("ether", "ethereum")),
        *(Asset(symbol, spec["decimals"], spec["address"]) for symbol, spec in TOKENS.items()),
    ), frozenset({"transfer", "swap_quote"})),
}


@dataclass(frozen=True)
class Field:
    name: str
    kind: str
    label: str
    prompt: str


@dataclass(frozen=True)
class Action:
    label: str
    fields: tuple[Field, ...]
    command_template: str
    amount_asset: str
    tokens_only: bool = False
    distinct_assets: tuple[str, str] | None = None

    def command(self, values):
        if all(field.name in values for field in self.fields):
            return self.command_template.format(**values)
        return None


ACTIONS = {
    "transfer": Action("Transfer", (
        Field("amount", "amount", "Amount", "How much would you like to send?"),
        Field("asset", "asset", "Asset", "Which asset would you like to send?"),
        Field("recipient", "contact", "Recipient", "Who should receive the transfer?"),
    ), "send {amount} {asset} to {recipient}", "asset"),
    "swap_quote": Action("Swap quote", (
        Field("asset_in", "asset", "From", "Which asset would you like a quote for selling?"),
        Field("asset_out", "asset", "To", "Which asset would you like to receive?"),
        Field("amount", "amount", "Amount", "How much of the source asset should I quote?"),
    ), "quote swap {amount} {asset_in} for {asset_out}", "asset_in", tokens_only=True, distinct_assets=("asset_in", "asset_out")),
}


@dataclass(frozen=True)
class Question:
    revision: int
    field: str | None
    text: str
    options: tuple[str, ...] = ()
    confirmation: str | None = None


def network_for(scope):
    return NETWORKS.get(CHAIN_ID if scope[0] is None else scope[0])


def action_for(conversation):
    return ACTIONS.get(conversation.action)


def _digits(value):
    """Every digit, in order ("0..01" and "0,01" -> "001"): a suggested amount may change only the separators."""
    return re.sub(r"\D", "", str(value))


def suggestion_for(conversation, field, network, book):
    """The one value a question about `field` suggests, or None. A stage's suggestion (`suggested`) counts only when it
    is a saved contact, a supported asset, or an amount with the digits the user typed ("0..01" -> "0.01"); otherwise
    the one saved contact / asset spelling close to what was typed. Values the user turned down are never offered."""
    unknown = conversation.unresolved.get(field.name)
    offered = conversation.suggested.get(field.name)
    declined = {str(v).casefold() for v in conversation.declined.get(field.name, ())}
    candidates: tuple = ()
    if field.kind == "contact":
        by_name = {name.casefold(): name for name in book}
        if isinstance(offered, str) and offered.strip().casefold() in by_name:
            candidates = (by_name[offered.strip().casefold()],)
        elif unknown:
            candidates = tuple(by_name[m] for m in get_close_matches(unknown.casefold(), sorted(by_name), n=2, cutoff=CLOSE_MATCH))
    elif field.kind == "asset":
        action = action_for(conversation)
        usable = [a for a in network.assets if not action.tokens_only or a.address]
        spelled = {alias.casefold(): a.symbol for a in usable for alias in (a.symbol, *a.aliases)}
        known = network.resolve(offered) if isinstance(offered, str) else None
        if known is not None and known.symbol in spelled.values():
            candidates = (known.symbol,)
        elif unknown:
            close = get_close_matches(unknown.casefold(), sorted(spelled), n=3, cutoff=CLOSE_MATCH)
            candidates = tuple(dict.fromkeys(spelled[m] for m in close))
    elif (isinstance(offered, str) and unknown and re.fullmatch(NUMBER, offered.strip())
          and _digits(offered) == _digits(unknown)):
        candidates = (offered.strip(),)
    candidates = tuple(c for c in candidates if c.casefold() not in declined)
    return candidates[0] if len(candidates) == 1 else None


def question_for(conversation, book):
    action = action_for(conversation)
    if not conversation.transfer or action is None:
        return None
    network = network_for(conversation.scope)
    if not network or conversation.action not in network.actions:
        return Question(conversation.revision, None, "This action is unavailable on the current network.")
    # a value the user typed that could not be used is asked about before a value that was never given
    for field in sorted(action.fields, key=lambda f: f.name not in conversation.unresolved):
        if field.name in conversation.fields:
            continue
        unknown = conversation.unresolved.get(field.name)
        candidate = suggestion_for(conversation, field, network, book)
        asked = conversation.prompts.get(field.name)   # the question the stage that asked put about this value
        offered = tuple(conversation.choices.get(field.name) or ())
        if field.kind == "contact":
            if candidate:
                return Question(conversation.revision, field.name, f"Did you mean the saved contact {candidate}?",
                                tuple(book), candidate)
            prompt = f"Who should receive the transfer? ‘{unknown}’ is not a saved contact." if unknown else field.prompt
            return Question(conversation.revision, field.name, asked or prompt, offered or tuple(book))
        if field.kind == "asset":
            options = tuple(asset.symbol for asset in network.assets if not action.tokens_only or asset.address)
            if candidate:
                return Question(conversation.revision, field.name,
                                f"‘{unknown}’ is not a supported asset. Did you mean {candidate}?", options, candidate)
            prompt = f"Choose a supported asset for {field.label.lower()}." if unknown else field.prompt
            return Question(conversation.revision, field.name, asked or prompt, options)
        if candidate:
            return Question(conversation.revision, field.name,
                            f"‘{unknown}’ is not an amount I can read. Did you mean {candidate}?", (), candidate)
        prompt = f"‘{unknown}’ is not an amount I can read. {field.prompt}" if unknown else field.prompt
        return Question(conversation.revision, field.name, asked or prompt, offered)
    return None


def evaluate_fields(conversation, action_id, changes, book, *, fresh=False):
    """Resolve all changes on a copy before committing a revision."""
    action = ACTIONS[action_id]
    network = network_for(conversation.scope)
    if network is None or action_id not in network.actions:
        raise ValueError("That action is unavailable on the current network.")
    fields = {} if fresh else dict(conversation.fields)
    unresolved = {} if fresh else dict(conversation.unresolved)
    by_name = {field.name: field for field in action.fields}
    for name, (value, evidence) in changes.items():
        field = by_name[name]
        if field.kind == "asset":
            asset = network.resolve(value)
            if asset is None or (action.tokens_only and asset.address is None):
                fields.pop(name, None)
                unresolved[name] = value
                continue
            value = asset.symbol
            evidence = {**evidence, "asset_id": asset.address or "native", "chain_id": conversation.scope[0] or CHAIN_ID}
        elif field.kind == "contact":
            contact = next((item for item in book if item.casefold() == value.casefold()), None)
            if contact is None and not re.fullmatch(ADDRESS, value, re.I):
                fields.pop(name, None)
                unresolved[name] = value
                continue
            value = contact or value
            address = str(parse_address(book.get(value, value)))
            if address == ZERO_ADDRESS:
                raise ValueError("Choose a nonzero recipient.")
            evidence = {**evidence, "address": address}
        elif not re.fullmatch(NUMBER, value):
            fields.pop(name, None)
            unresolved[name] = value
            continue
        elif len(value.split(".")[0]) > MAX_WHOLE_DIGITS:
            raise ValueError("Enter one exact decimal amount.")
        elif not value.replace(".", "").strip("0"):
            raise ValueError("Enter an amount greater than zero.")
        fields[name] = {"value": value, **evidence, "turn": len(conversation.turns) + 1}
        unresolved.pop(name, None)
    if "amount" in fields and action.amount_asset in fields:
        entry = fields[action.amount_asset]
        asset_id = entry.get("asset_id")
        asset = next((candidate for candidate in network.assets if
                      (candidate.address or "native") == asset_id), None) if asset_id else network.resolve(entry["value"])
        if asset is None:
            raise ValueError("Select the asset again for this network.")
        fraction = fields["amount"]["value"].partition(".")[2].rstrip("0")
        if len(fraction) > asset.decimals:
            raise ValueError(f"{asset.symbol} supports up to {asset.decimals} decimal places.")
    if action.distinct_assets and all(name in fields for name in action.distinct_assets):
        first, second = action.distinct_assets
        if fields[first]["asset_id"] == fields[second]["asset_id"]:
            raise ValueError("Choose two different assets for the quote.")
    return fields, unresolved


def commit(conversation, action_id, text, changes, book, *, fresh=False, paused=False):
    fields, unresolved = evaluate_fields(conversation, action_id, changes, book, fresh=fresh)
    conversation.log(text, f"{ACTIONS[action_id].label} draft " + ("paused" if paused else "updated"))
    conversation.action = action_id
    conversation.transfer = True  # an active reviewable draft, including read-only quotes
    conversation.paused = paused
    conversation.fields = fields
    conversation.unresolved = unresolved
    if fresh:
        conversation.suggested, conversation.declined, conversation.prompts, conversation.choices = {}, {}, {}, {}
    for name in changes:   # the stage's question was about the old value
        conversation.prompts.pop(name, None)
        conversation.choices.pop(name, None)
    conversation.question = ""
    conversation.prepared_command = None


def explicit_transfer(text, scope):
    """Fast path for the existing simple transfer form."""
    network = network_for(scope)
    assets = [alias for asset in network.assets for alias in (asset.symbol, *asset.aliases)] if network else []
    if not assets:
        return None
    pattern = "|".join(map(re.escape, assets))
    match = re.fullmatch(
        rf"\s*(?:(?:can|could|would)\s+you\s+)?(?:please\s+)?(?:send|pay)(?:\s+(?P<amount>{NUMBER}))?(?:\s+(?P<asset>{pattern}))?"
        r"(?:\s+to\s+(?P<recipient>[\w-]+))?[.!?]?\s*", text, re.I | re.ASCII
    )
    if match is None:
        return None
    return {field: (value, {"span": list(match.span(field))})
            for field, value in match.groupdict().items() if value}


def _model_turn(conversation, text, book, question, selected, chat):
    names = sorted({field.name for action in ACTIONS.values() for field in action.fields})
    schema = {"type": "object", "additionalProperties": False,
              "required": ["intent", "action", "changes"],
              "properties": {
                  "intent": {"enum": ["update", "pause", "read", "cancel", "new_request", "resume", "other", "unclear"]},
                  "action": {"enum": ["", *ACTIONS]},
                  "changes": {"type": "array", "items": {"type": "object", "additionalProperties": False,
                      "required": ["field", "value", "quote"],
                      "properties": {"field": {"enum": names}, "value": {"type": "string"},
                                     "quote": {"type": "string"}}}},
              }}
    prompt = (
        "Interpret one turn of a wallet conversation. Return only the structured result. "
        "A transfer sends to a recipient; swap_quote asks only for a price, never to execute a swap. "
        "A request to quote an exchange between assets is a new_request with action swap_quote, "
        "even if one side or the amount is missing. Use read only when asking about an existing draft "
        "without changing it, for example asking what recipient is already saved. "
        "Use other for unrelated first turns. A polite question phrasing can be a transfer request. "
        "Use unclear for conditional, hypothetical, scheduled, negated or multiple transactions, or a requested network change. "
        "Use pause if explicitly asked to hold off; include any edits explicitly requested alongside that instruction. "
        "Use new_request for a clear new supported action. Use update for corrections or answers. "
        "Whether the reply accepts or turns down a value the question suggests is decided separately: never put the "
        "suggested value or a value already in the draft in changes unless the reply itself types it. "
        "Use cancel only when the user drops the whole request, not when they turn down a suggestion or replace a value. "
        "Changes must quote exact words from this reply. Copy exact decimals and recipient names. "
        "Map clear asset wording to a supported symbol, leave unfamiliar assets as written, and never invent defaults. "
        "Include every explicit change, even if it answers more than the field being asked. "
        "For example, an amount with an asset should update both fields when answering the amount "
        "or source asset question. For a swap quote, the unit on an amount identifies the source asset. "
        "For a new draft include all explicit fields. For an update include only changed or confirmed fields. "
        "A selected option is supplied separately, so do not add it as a change. "
        "If a choice conflicts with the written answer or reference is ambiguous, use unclear. "
        "Examples with abbreviated context: "
        "'Could you pass 2 of the native currency to Lee?' on Sepolia -> "
        '{"intent":"new_request","action":"transfer","changes":'
        '[{"field":"amount","value":"2","quote":"2"},{"field":"asset","value":"ETH","quote":"native currency"},'
        '{"field":"recipient","value":"Lee","quote":"Lee"}]}. '
        "'Estimate what I can get by exchanging 3 WETH' -> "
        '{"intent":"new_request","action":"swap_quote","changes":'
        '[{"field":"amount","value":"3","quote":"3"},{"field":"asset_in","value":"WETH","quote":"WETH"}]}. '
        "With a pending contact confirmation, 'yes, change it to 4 and wait' -> "
        '{"intent":"pause","action":"transfer","changes":[{"field":"amount","value":"4","quote":"4"}]}. '
        "Asked 'Did you mean the saved contact Kim?', 'no, Lee' -> "
        '{"intent":"update","action":"transfer","changes":[{"field":"recipient","value":"Lee","quote":"Lee"}]}. '
        "Asked 'Did you mean the saved contact Kim?', 'Kim 3' -> "
        '{"intent":"update","action":"transfer","changes":[{"field":"recipient","value":"Kim","quote":"Kim"},'
        '{"field":"amount","value":"3","quote":"3"}]}. '
        "Asked 'Did you mean the saved contact Kim?', 'sure' -> "
        '{"intent":"update","action":"transfer","changes":[]}.'
    )
    network = network_for(conversation.scope)
    payload = {"reply": text, "action": conversation.action if conversation.transfer else "",
               "draft": conversation.summary(), "question": question.text if question else "",
               "confirmation_candidate": question.confirmation if question else None,
               "offered_options": question.options if question else (), "selected_option": selected,
               "network": network.label if network else "unsupported",
               "assets": [asset.symbol for asset in network.assets] if network else [], "contacts": list(book)}
    result = json.loads(chat(prompt, json.dumps(payload), schema))
    if not isinstance(result, dict) or not isinstance(result.get("changes"), list):
        raise ValueError("I couldn’t interpret that reply. Please try again.")
    return result


SUGGESTION_PROMPT = (
    "A wallet assistant asked the user one question that suggests a value. Decide what the user's reply does with "
    "that suggested value, whatever words it uses. accept: the reply agrees to use the suggested value. decline: the "
    "reply says it is not that value, whether or not it gives another value instead. neither: the reply does not "
    "answer the question (it asks something else, is unrelated or is unclear). "
    'Return {"answer": "accept"}, {"answer": "decline"} or {"answer": "neither"}.'
)
_SUGGESTION_SCHEMA = {"type": "object", "additionalProperties": False, "required": ["answer"],
                      "properties": {"answer": {"enum": ["accept", "decline", "neither"]}}}


def _suggestion_answer(question, text, chat):
    """What the reply does with the value the question suggests: accept, decline or neither, read by the model on its
    own (one narrow question; the full turn reading mixed these up with the values). No word list decides it."""
    out = json.loads(chat(SUGGESTION_PROMPT, json.dumps({"question": question.text,
                                                         "suggested_value": question.confirmation, "reply": text}),
                          _SUGGESTION_SCHEMA))
    answer = out.get("answer") if isinstance(out, dict) else None
    return answer if answer in {"accept", "decline"} else "neither"


def _typed_for(result, field, text):
    """The value the turn reading gives for `field` with a quote that is in the reply, or None."""
    for item in result.get("changes") or ():
        if (isinstance(item, dict) and item.get("field") == field and isinstance(item.get("value"), str)
                and item["value"].strip() and isinstance(item.get("quote"), str) and item["quote"].strip()
                and re.search(re.escape(item["quote"]), text, re.I)):
            return item["value"].strip()
    return None


def _evidence(text, quote):
    if not isinstance(quote, str) or not quote.strip():
        raise ValueError("Please state the intended value explicitly.")
    matches = list(re.finditer(rf"(?<![\w.+-]){re.escape(quote)}(?![\w]|\.[\w.])", text, re.I))
    if len(matches) != 1:
        raise ValueError("Please give one clear value for each field you want to change.")
    return {"span": list(matches[0].span())}


def _address_reply(conversation, question, text):
    """{field: (address, evidence)} when the draft asks who receives the transfer and the reply is one typed 0x
    address. The address is taken exactly as typed; evaluate_fields still refuses the zero address."""
    action = action_for(conversation)
    if not conversation.transfer or not action or not question or not question.field:
        return None
    field = next((f for f in action.fields if f.name == question.field), None)
    match = re.fullmatch(ADDRESS_REPLY, text, re.I)
    if field is None or field.kind != "contact" or not match:
        return None
    return {field.name: (match["address"], {"span": list(match.span("address"))})}


def _only_address(text):
    """The one 0x address a reply holds, unless the reply negates something ("not 0x…"). None otherwise."""
    found = list(re.finditer(rf"(?<![\w]){ADDRESS}(?![\w])", text))
    if len(found) != 1 or re.search(ADDRESS_NEGATIONS, text, re.I):
        return None
    return found[0].group()


def _quantity_reply(conversation, question, text, selected):
    """Resolve an exact quantity pair only when the draft asks about that pair."""
    action = action_for(conversation)
    if not conversation.transfer or not action or not question or question.field not in {"amount", action.amount_asset}:
        return None
    network = network_for(conversation.scope)
    if not network:
        return None
    match = re.fullmatch(
        rf"(?P<amount>{NUMBER})\s*(?P<asset>[\w]+(?:[ -][\w]+)*)[.!]?", text, re.ASCII
    )
    if not match:
        return None
    asset = network.resolve(match["asset"])
    if asset is None:
        return None
    if selected and (question.field != action.amount_asset or network.resolve(selected) != asset):
        raise ValueError("The selected asset and the asset you typed differ. Choose one asset.")
    offset = len(selected) + 2 if selected else 0
    return {
        field: (match[group], {"span": [index + offset for index in match.span(group)]})
        for field, group in (("amount", "amount"), (action.amount_asset, "asset"))
    }


def _value_reply(conversation, question, text):
    """{field: (value, evidence)} when the reply is just the value the question asks for: one number for an amount,
    one asset name for an asset. Anything else (yes / no in any words, several values, a sentence) is read by the
    model with the question and the draft."""
    action = action_for(conversation)
    field = next((f for f in action.fields if f.name == question.field), None) if action and question else None
    value = text.strip().rstrip(".!").strip()
    if field is None or not value:
        return None
    if field.kind == "amount" and re.fullmatch(NUMBER, value):
        pass
    elif field.kind == "asset" and network_for(conversation.scope) and network_for(conversation.scope).resolve(value):
        pass
    else:
        return None
    start = text.index(value)
    return {field.name: (value, {"span": [start, start + len(value)]})}


def asked_value(ask, action_id):
    """What a stage's question is about, as (field name or None, the options it offered, whether the stage found a
    problem with that value). `ask` is Stage 6's {"slot": ..., params} or the checker's {"blocked": field}: a check
    that failed on the value, so it stays open even if it reads as valid. The planner's {"asks_for": [...]} only
    names what it asks for; a value the draft reads as valid is kept (the planner also asks about values it misread)."""
    action = ACTIONS[action_id]
    names = {field.name for field in action.fields}
    ask = ask or {}
    slot = ask.get("slot")
    if slot == "contact":
        names_offered = tuple(c["name"] for c in ask.get("candidates") or () if isinstance(c, dict) and isinstance(c.get("name"), str))
        return ("recipient" if "recipient" in names else None), names_offered, True
    by_slot = {"exact_amount": "amount", "unit": action.amount_asset, "recipient": "recipient"}
    if slot in by_slot:
        return (by_slot[slot] if by_slot[slot] in names else None), (), True
    blocked = {"asset": action.amount_asset}.get(ask.get("blocked"), ask.get("blocked"))
    if blocked in names:
        return blocked, (), True
    for name in ask.get("asks_for") or ():
        name = {"to": "recipient", "token": "asset"}.get(name, name)
        if name in names:
            return name, (), False
    return None, (), False


def draft_turn_problem(text):
    """Why a turn must not move a transfer draft forward, decided on the user's own words (the model's reading
    of the turn can drop these): someone else's instruction, a negated or questioned send ("should I send
    ...?"), an example, or a wait for an event. Other networks are handled by the network check. None if fine."""
    from core import Segment, Source
    from verify import cues
    from verify.checks import request_restrictions
    from verify.sketch import _phrase, build_sketch
    if not text:
        return None
    if m := _phrase(cues.REPORTED_SPEECH_CUES).search(_phrase(cues.REPORTED_SPEECH_PSEUDO).sub(" ", text)):
        return "reported_speech"
    verbs = build_sketch([Segment(Source.USER, text)], ()).send_verbs
    if verbs and not any(not v.negated and not v.question and not v.reported for v in verbs):
        return "negated_or_question"
    codes = [code for code, _ in request_restrictions(text) if code != "other_network"]
    return codes[0] if codes else None


def _affirmative_clause(text):
    """Whether one clause of the reply (split at , ; ) holds a send that is neither negated nor questioned."""
    from core import Segment, Source
    from verify.sketch import build_sketch
    for part in re.split(r"[,;]", text):
        verbs = build_sketch([Segment(Source.USER, part)], ()).send_verbs if part.strip() else ()
        if any(not v.negated and not v.question and not v.reported for v in verbs):
            return True
    return False


def _typed_value(text, kind, value, quote):
    """(the user's words for a value the model read from `text`, their evidence) or None. The model's quote is not
    always character-exact ("0.01" for the typed "0..01", value and quote swapped for "0,02"): the value or the quote
    found once in the text counts, and for an amount the one number in the text with the same digits."""
    for words in (value, quote):
        try:
            evidence = _evidence(text, words)
        except ValueError:
            continue
        return text[evidence["span"][0]:evidence["span"][1]], evidence
    if kind == "amount" and isinstance(value, str) and _digits(value):
        found = [m for m in re.finditer(r"(?<![\w.,])\d[\d.,]*\d(?![\w])|(?<![\w.,])\d(?![\w.,])", text)
                 if _digits(m.group()) == _digits(value)]
        if len(found) == 1:
            return found[0].group(), {"span": list(found[0].span())}
    return None


def interpret_turn(conversation, text, book, chat, *, question=None, selected=None):
    """Apply validated turn data and return its disposition to the UI."""
    if question and question.revision != conversation.revision:
        raise ValueError("That clarification has changed. Use the current question.")
    if question and question.field and not selected:
        # typing one of the offered options is picking it: no model needed
        typed = text.strip().rstrip(".!").casefold()
        picked = next((o for o in question.options if o.casefold() == typed), None)
        if picked is not None:
            selected, text = picked, ""
    changes = {}
    explanation = f"{selected}, {text}" if selected and text else selected or text
    if len(explanation) > MAX_REPLY:
        raise ValueError("Keep the combined answer within 1,000 characters.")
    if selected:
        if not question or not question.field or selected not in question.options:
            raise ValueError("Select one of the options for the current question.")
        changes[question.field] = (selected, {"option": selected, "question_revision": question.revision})
    if changes and not text:
        commit(conversation, conversation.action, explanation, changes, book, paused=conversation.paused)
        return "updated"

    typed_address = None if selected else _address_reply(conversation, question, text)
    if typed_address:
        commit(conversation, conversation.action, explanation, typed_address, book, paused=conversation.paused)
        return "updated"

    quantity = _quantity_reply(conversation, question, text, selected)
    if quantity:
        # Keep evidence of the selected option when the text repeats it.
        commit(conversation, conversation.action, explanation, quantity | changes, book,
               paused=conversation.paused)
        return "updated"

    value = None if selected else _value_reply(conversation, question, text)
    if value:
        commit(conversation, conversation.action, explanation, value, book, paused=conversation.paused)
        return "updated"

    result = _model_turn(conversation, text, book, question, selected, chat)
    suggested = question.confirmation if question and question.confirmation and text else None
    typed = _typed_for(result, question.field, text) if suggested else None
    if typed is not None:
        # the reply types a value for the asked field: it replaces the old one ("acc1 actually"), or is the suggested
        # value itself; no accept / decline reading is needed (qwen3.5:4b called "acc1 actually" an accept of acc2)
        answer = "accept" if typed.casefold() == suggested.casefold() else "decline"
    else:
        answer = _suggestion_answer(question, text, chat) if suggested else "neither"
    if re.search(r"\b(?:if|unless|provided that|tomorrow|next week)\b", text, re.I):
        return "unclear"
    intent = result.get("intent")
    if answer != "neither" and intent in {"other", "unclear"} and not result["changes"]:
        intent = "update"   # a bare yes / no to the suggestion answers it, whatever the full reading called the turn
    if intent == "cancel" and result["changes"]:
        intent = "update"   # "cancel the 0.03, make it 0.05": a cancel that gives new values changes the draft
    if intent in {"other", "unclear", "read", "cancel"}:
        if intent == "read" and conversation.transfer:
            conversation.log(text, "Use the read-only request form for that query. Your draft is available below.")
        return intent
    current = conversation.action if conversation.transfer else ""
    action_id = result.get("action") or current
    if intent == "new_request" and current and question and action_id == current:
        # Answering the pending question of the draft in progress: the model often labels the answer a
        # new request, which would start a fresh draft and drop the fields already collected.
        intent = "update"
    if action_id not in ACTIONS or intent not in {"update", "pause", "new_request", "resume"}:
        return "unclear"
    if current and intent != "new_request" and action_id != current:
        return "unclear"
    if re.search(r"\b(?:mainnet|sepolia)\b", text, re.I):
        network = network_for(conversation.scope)
        named = set(re.findall(r"\b(?:mainnet|sepolia)\b", text.casefold()))
        if not network or named != {network.label.casefold()}:
            raise ValueError("Select the intended network in your wallet before preparing this action.")
    if intent == "new_request" and selected:
        return "unclear"
    declined = answer == "decline"
    problem = draft_turn_problem(text) if intent in {"update", "new_request", "resume"} else None
    # a reply that turns the suggestion down carries a "no" ("oh sorry no i meant pay 0.1 eth"), and a correction
    # negates the old value in one clause and gives the new one in another ("don't send to bob, send 0.2 eth to alice
    # instead"): the negation is about what is replaced, and every new value is still quoted from the reply. A reply
    # whose only send is negated or questioned, reported speech or a condition still stops the turn.
    if problem and not (problem == "negated_or_question" and (declined or _affirmative_clause(text))):
        return "unclear"
    if answer == "accept":
        # the value is the one the question showed the user, never one the model produced
        if question.field in changes and changes[question.field][0] != question.confirmation:
            return "unclear"
        changes[question.field] = (question.confirmation, {"confirmation": text, "question_revision": question.revision})
    fields = {field.name: field for field in ACTIONS[action_id].fields}
    for item in result["changes"]:
        if not isinstance(item, dict) or not isinstance(item.get("value"), str) or not isinstance(item.get("field"), str):
            return "unclear"
        name, value, quote = item["field"], item["value"], item.get("quote")
        if name not in fields or not value.strip():
            return "unclear"
        draft = conversation.summary().get(name)
        if (isinstance(draft, str) and draft.casefold() == value.strip().casefold()
                and not (isinstance(quote, str) and quote.strip() and re.search(re.escape(quote), text, re.I))):
            continue  # restates a value the draft already holds; nothing changes, so no evidence is needed
        if (suggested and name == question.field
                and not (isinstance(quote, str) and quote.strip() and re.search(re.escape(quote), text, re.I))):
            continue  # the suggestion or the old typed value restated, not typed in the reply: `answer` decides it
        if name in changes:
            known, source = changes[name]
            if ("option" in source or "confirmation" in source) and known.casefold() == value.casefold():
                continue  # redundant proposal; the confirmed value already has independent evidence
            return "unclear"
        if fields[name].kind == "contact" and not (isinstance(quote, str) and quote.strip() and re.search(re.escape(quote), text, re.I)):
            typed = _only_address(text)
            if typed:   # the model's recipient is not in the reply, and the reply holds one typed address
                value = quote = typed
        evidence = _evidence(text, quote)
        if selected:
            evidence = {"span": [index + len(selected) + 2 for index in evidence["span"]]}
        if fields[name].kind != "asset" and quote.casefold() != value.casefold():
            return "unclear"
        if fields[name].kind == "asset" and quote.casefold() != value.casefold():
            network = network_for(conversation.scope)
            explicit = network.resolve(quote) if network else None
            if explicit and explicit.symbol != value:
                return "unclear"
        changes[name] = (value, evidence)
    if current and intent == "new_request" and action_id == current and not changes:
        return "unclear"   # a "new request" that names nothing new would only wipe the draft
    if declined:
        # the suggestion is never offered again; the typed value stays unresolved, so the question falls back to
        # asking for the value unless the reply gave one
        conversation.declined.setdefault(question.field, []).append(question.confirmation)
        if not changes and intent == "update":
            conversation.log(text, f"Suggestion declined: {question.confirmation}")
            return "updated"
    if not changes and current and intent not in {"pause", "resume", "new_request"}:
        return "unclear"
    commit(conversation, action_id, explanation, changes, book,
           fresh=not current or intent == "new_request",
           paused=intent == "pause" or (conversation.paused and intent not in {"resume", "new_request"}))
    return "updated"


def draft_from_request(conversation, text, book, chat, ask=None, question=""):
    """Make the conversation a draft when a stage (planner, checker, Stage 6) asked `question` about `text`, a
    request that is one transfer or swap quote in the user's own words. The model reads the request once; every
    value is the user's own words (quoted from `text`), a value that cannot be used stays unresolved, and the value
    the model or the asking stage (`ask`: the planner's suggests) read for it becomes the suggestion the question may
    offer (suggestion_for checks it). The value the stage asked about (asked_value) stays open even when it reads as
    valid ("1.000 USDC": one or a thousand?), with the stage's own question and options. From here each answer
    updates that state (interpret_turn) instead of being planned again with the whole conversation. True when the
    draft now has a question; otherwise nothing changes (False)."""
    suggests = (ask or {}).get("suggests") if isinstance((ask or {}).get("suggests"), dict) else {}
    if not text or len(text) > MAX_REPLY or draft_turn_problem(text):
        return False
    if re.search(r"\b(?:if|unless|provided that|tomorrow|next week)\b", text, re.I):
        return False
    result = _model_turn(conversation, text, book, None, None, chat)
    action_id = result.get("action")
    if result.get("intent") != "new_request" or action_id not in ACTIONS:
        return False
    kind = {field.name: field.kind for field in ACTIONS[action_id].fields}
    fields = set(kind)
    changes, offered = {}, {}
    for item in result["changes"]:
        if not isinstance(item, dict) or item.get("field") not in fields or item["field"] in changes:
            return False
        value, quote = item.get("value"), item.get("quote")
        if not isinstance(value, str) or not value.strip():
            return False
        found = _typed_value(text, kind[item["field"]], value.strip(), quote)
        if found is None:   # the model corrected the user's words: offer its value, ask for the field
            offered[item["field"]] = value.strip()
            continue
        typed, evidence = found
        changes[item["field"]] = (typed, evidence)
        # what the model read that differs from the typed words: the suggestion the question may offer
        other = next((w.strip() for w in (value, quote) if isinstance(w, str) and w.strip()
                      and w.strip().casefold() != typed.casefold()), None)
        if other:
            offered[item["field"]] = other
    for name, value in suggests.items():
        if name in fields and isinstance(value, str) and value.strip():
            offered.setdefault(name, value.strip())
    try:
        values, unresolved = evaluate_fields(conversation, action_id, changes, book, fresh=True)
    except ValueError:
        return False
    target, options, found_problem = asked_value(ask, action_id)
    prompts, choices = {}, {}
    if target and ((found_problem and target in values) or target in unresolved):
        if target in values:   # the stage found a problem with a value that reads as valid: keep it open
            unresolved[target] = values.pop(target)["value"]
        if question and found_problem and target not in offered:
            prompts[target] = question   # the check's own question says what is wrong ("1 USDC or 1000 USDC?")
        if options:
            choices[target] = options
    trial = copy.copy(conversation)
    trial.transfer, trial.action, trial.paused, trial.fields, trial.unresolved = True, action_id, False, values, unresolved
    trial.suggested, trial.declined = {k: v for k, v in offered.items() if k not in values}, {}
    trial.prompts, trial.choices = prompts, choices
    pending = question_for(trial, book)
    if pending is None or pending.field is None:
        return False   # the draft has nothing to ask: what the stage asked is not about these values
    conversation.transfer, conversation.action, conversation.paused = True, action_id, False
    conversation.fields, conversation.unresolved = values, unresolved
    conversation.suggested, conversation.declined = trial.suggested, {}
    conversation.prompts, conversation.choices = prompts, choices
    conversation.question, conversation.ask, conversation.prepared_command = "", None, None
    return True
