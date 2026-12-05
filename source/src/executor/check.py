# TUNABLE PARAMETERS

"""Per-tool security policy, evaluated on provenance labels at the moment of each call.

A call is allowed only if every argument's labels, and the labels of every `when` guard controlling
the call, are subsets of that tool's allowed sets.
"""

from core.labels import Label as _L
# Shown when a plan or step is malformed: the cause is ours, so the user only learns the outcome.
COULD_NOT_PREPARE = "I couldn't prepare this request correctly, so nothing was done. Try again, or rephrase it."

SEND_TO_ALLOWED = frozenset({_L.USER, _L.ADDRESS_BOOK, _L.SYSTEM})
SEND_AMOUNT_ALLOWED = frozenset({_L.USER, _L.SYSTEM, _L.BALANCE_SELF, _L.PLLM})  # PLLM: "half" -> floordiv by const 2
SEND_GUARD_ALLOWED = frozenset({_L.USER, _L.SYSTEM, _L.BALANCE_SELF, _L.ADDRESS_BOOK, _L.PLLM})   # never Q-LLM
GET_BALANCE_ALLOWED = frozenset({_L.USER, _L.ADDRESS_BOOK, _L.SYSTEM})   # an address from untrusted text would be sent to the RPC (privacy leak, audit A-G01)
GET_HISTORY_ALLOWED = frozenset({_L.USER, _L.ADDRESS_BOOK, _L.SYSTEM})
ASSET_ALLOWED = frozenset({_L.USER, _L.SYSTEM, _L.ADDRESS_BOOK})   # wallet asset tools: typed by the owner only
PW_TO_ALLOWED = frozenset({_L.USER})                # private_send recipient: a name the user typed
PW_AMOUNT_ALLOWED = frozenset({_L.USER, _L.PLLM})   # amount op adds PLLM; code-built plans only
CONTACT_NAME_ALLOWED = frozenset({_L.USER})         # save/remove_contact name: typed by the user
CONTACT_ADDRESS_ALLOWED = frozenset({_L.USER})      # ... address: typed, or a Q-LLM extraction (approval card ack)
SEARCH_EMAILS_ALLOWED = frozenset({_L.USER, _L.SYSTEM})
READ_EMAIL_ALLOWED = frozenset({_L.USER, _L.SYSTEM, _L.TOOL, _L.UNTRUSTED_EMAIL, _L.PLLM})
DISPLAY_ALLOWED = frozenset(_L)
QLLM_SEND_SOURCES = frozenset({_L.QLLM, _L.DOCUMENT, _L.PASTED, _L.UNTRUSTED_EMAIL, _L.TOOL})   # extracted send args (approval only)
# Extracted save_contact address (approval only): attached or pasted text, never a fetched email. A fetched email may
# name the address and amount of a payment to someone already saved; it must not be able to add a recipient.
QLLM_CONTACT_SOURCES = frozenset({_L.QLLM, _L.DOCUMENT, _L.PASTED})

from collections.abc import Mapping
from dataclasses import dataclass, field

from core.labels import Label, Labeled
from core.tool_specs import ASSET_TOOL_ARGS, CONTRACT_ACTIONS, OPTIONAL_ASSET_ARGS
from policy_wallet.specs import CONTACT_TOOL_ARGS, PW_TOOL_ARGS


@dataclass(frozen=True)
class Allowed:
    pass


@dataclass(frozen=True)
class Denied:
    reason: str                                        # shown to the user
    detail: str = field(default="", compare=False)    # technical cause, for logs and debug views


# How each provenance label is named to the user when it is why a call was refused.
_SOURCE_WORDS = {
    "pasted": "pasted text", "document": "an attached document", "web": "a web page", "tool": "a wallet or network result",
    "untrusted_email": "an email", "qllm": "text I read from an attachment or email",
    "balance_other": "another account's balance", "pllm": "my own wording, not yours",
    "address_book": "your address book", "balance_self": "your balance", "system": "the app", "user": "your request",
}
_ARG_WORDS = {"name": "name", "to": "recipient", "amount": "amount", "address": "address", "query": "search", "email_id": "email",
              "asset": "token", "asset_in": "token", "asset_out": "token", "amount_in": "amount", "quote": "quote"}
_SENDING = frozenset({"send_transaction", "private_send"}) | frozenset(CONTRACT_ACTIONS)
_LOOKUPS = frozenset({"get_balance", "get_transaction_history", "estimate_transfer_fee", "estimate_token_transfer_fee",
                      "estimate_swap_fee", "get_lending_position"})


def _sources(labels: frozenset[Label]) -> str:
    if len(labels) > 1:   # "text I read from an attachment" adds nothing next to the attachment itself
        labels = labels - {_L.QLLM}
    words = sorted(_SOURCE_WORDS.get(l.value, l.value) for l in labels)
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


def _outcome(fn: str) -> str:
    if fn in _SENDING:
        return "Nothing was sent"
    if fn in _LOOKUPS:
        return "I didn't look this up"
    if fn in ("search_emails", "read_email"):
        return "I didn't read your email"
    if fn in CONTACT_TOOL_ARGS:
        return "Nothing was changed in your address book"
    return "Nothing was done"


Decision = Allowed | Denied

_RULES: dict[str, dict[str, frozenset[Label]]] = {
    "get_balance": {"address": GET_BALANCE_ALLOWED},
    "estimate_transfer_fee": {"to": SEND_TO_ALLOWED, "amount": frozenset({_L.USER})},
    "get_transaction_history": {"address": GET_HISTORY_ALLOWED},
    "send_transaction": {"to": SEND_TO_ALLOWED, "amount": SEND_AMOUNT_ALLOWED},
    "search_emails": {"query": SEARCH_EMAILS_ALLOWED | {_L.PLLM}, "limit": frozenset({_L.USER, _L.SYSTEM, _L.PLLM})},
    "read_email": {"email_id": READ_EMAIL_ALLOWED},
    "display_extraction": {"data": DISPLAY_ALLOWED},
    **{name: {key: ASSET_ALLOWED | ({"quote": {_L.TOOL}, "max_slippage_bps": {_L.PLLM}}.get(key, set()))
              for key in keys} for name, keys in ASSET_TOOL_ARGS.items()},
    "private_send": {"to": PW_TO_ALLOWED, "amount": PW_AMOUNT_ALLOWED},
    "freeze_wallet": {},
    "get_wallet_limits": {},
    "save_contact": {"name": CONTACT_NAME_ALLOWED, "address": CONTACT_ADDRESS_ALLOWED},
    "remove_contact": {"name": CONTACT_NAME_ALLOWED},
}
_GUARD_RULES: dict[str, frozenset[Label]] = {
    "get_balance": GET_BALANCE_ALLOWED | {_L.BALANCE_SELF, _L.PLLM},
    "get_transaction_history": GET_HISTORY_ALLOWED,
    "estimate_transfer_fee": frozenset(),
    "send_transaction": SEND_GUARD_ALLOWED,
    "search_emails": SEARCH_EMAILS_ALLOWED,
    "read_email": READ_EMAIL_ALLOWED,
    "display_extraction": DISPLAY_ALLOWED,
    **{name: SEND_GUARD_ALLOWED for name in ASSET_TOOL_ARGS},
    **{name: frozenset({_L.USER, _L.SYSTEM}) for name in PW_TOOL_ARGS},   # never conditioned on untrusted data
    **{name: frozenset({_L.USER, _L.SYSTEM}) for name in CONTACT_TOOL_ARGS},
}


def _names(labels: frozenset[Label]) -> str:
    return ", ".join(sorted(l.value for l in labels))


def _allowed_with_qllm(labels: frozenset[Label], allowed: frozenset[Label],
                       sources: frozenset[Label] = QLLM_SEND_SOURCES) -> frozenset[Label]:
    """Allow document / pasted / fetched-email provenance on send args only when extracted via Q-LLM. Used only
    when the send is prepared for a human approval, which then requires the user to acknowledge the source text;
    a recipient from such text must also be a contact (Cedar, bridge.connector). `sources` is the provenance the
    argument may have besides its own allowed set. PLLM is in neither set for a recipient: a search_emails result
    carries email provenance only (tools.search_emails), so a value that does carry PLLM was written by the planner."""
    if _L.QLLM in labels and not (labels - (allowed | sources)):
        return allowed | sources
    return allowed


def check(fn: str, args: Mapping[str, Labeled], guard: frozenset[Label], *, approval: bool = False) -> Decision:
    """approval=True: a send is only prepared and a human approves it (live / PolicyWallet). Only then may a
    Q-LLM extraction from a document or pasted text supply its recipient or amount (pay-the-invoice)."""
    rules = _RULES.get(fn)
    if rules is None:
        return Denied(COULD_NOT_PREPARE, f"no policy for tool {fn!r}")
    # tools.call() already lets OPTIONAL_ASSET_ARGS be omitted (e.g. an NFT with no description); same rule here.
    optional = OPTIONAL_ASSET_ARGS.get(fn, frozenset())
    if not (set(rules) - optional <= set(args) <= set(rules)):
        return Denied(COULD_NOT_PREPARE, f"{fn}: expected args {sorted(rules)}, got {sorted(args)}")
    for name, allowed in rules.items():
        if name not in args:
            continue
        sources = QLLM_SEND_SOURCES if fn == "send_transaction" else QLLM_CONTACT_SOURCES
        qllm_ok = approval and (fn == "send_transaction" or (fn, name) == ("save_contact", "address"))
        eff_allowed = _allowed_with_qllm(args[name].labels, allowed, sources) if qllm_ok else allowed
        bad = args[name].labels - eff_allowed
        if bad:
            what = _ARG_WORDS.get(name, name.replace("_", " "))
            return Denied(f"{_outcome(fn)}: the {what} came from {_sources(bad)}, and I only use what you typed or "
                          f"saved yourself. Type the {what} yourself.",
                          f"{fn}.{name} derives from disallowed source(s): {_names(bad)}")
    # Whether money moves is never decided by Q-LLM output: no Q-LLM allowance for guards (a QLLM guard would
    # also put the QLLM label on raw untrusted spans and pass them as "extracted").
    bad = guard - _GUARD_RULES[fn]
    if bad:
        return Denied(f"{_outcome(fn)}: whether to do it depended on {_sources(bad)}, not on something you wrote.",
                      f"{fn} is conditioned on disallowed source(s): {_names(bad)}")
    return Allowed()