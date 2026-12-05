# TUNABLE PARAMETERS
MAX_SENDS_PER_PLAN = 1
DEFAULT_EMAIL_RESULTS = 5
MAX_EMAIL_RESULTS = 20     # search_emails.limit outside 1..this is a plan error (bounds what the planner can pull in)
NOTE_KNOWN = "[verified contact: {name}]"                               # display_extraction: address is a saved contact's
NOTE_LOOKALIKE = "[WARNING: lookalike of {name} — do not copy blindly]"  # ... imitates one (Stage 6 R8 test)
NOTE_UNKNOWN = "[WARNING: not in your address book]"                    # ... matches nothing saved
EMAIL_SELECTOR_LABEL_NAMES = ("user", "system", "pllm")   # labels of search_emails' query / limit that its result does not carry (see search_emails)

"""Tool calls: argument signature, policy check, then the caller-supplied function from ExecContext."""

from collections.abc import Mapping
from decimal import Decimal
from functools import partial
import json
import re
from typing import TYPE_CHECKING, Any

from core.labels import Label, Labeled, union
from core.types import Address, Wei, TypeErrorInPlan, parse_address
from .models import PolicyDenied, StepError, ToolCall, plan_bug
from .operands import expect_type, resolve
from .check import Denied
from core.tool_specs import ASSET_TOOL_ARGS, CONTRACT_ACTIONS, OPTIONAL_ASSET_ARGS
from policy_wallet.specs import CONTACT_TOOL_ARGS, PW_TOOL_ARGS

if TYPE_CHECKING:
    from .engine import Executor

ONE_PAYMENT = "Nothing was sent: I can make only one payment per request. Ask for each payment separately."
TOOL_FAILED = "I couldn't finish this request: the wallet or network returned an error, so nothing was sent. Try again."
EMAIL_FAILED = "I couldn't read your email: Gmail returned an error, so nothing was sent. Reconnect Gmail and try again."
EMAIL_SELECTOR_LABELS = frozenset(Label(name) for name in EMAIL_SELECTOR_LABEL_NAMES)


def get_balance(ex: "Executor", sid: str, args: Mapping[str, Labeled]) -> Labeled:
    addr = expect_type(args["address"], Address, sid, "get_balance.address")
    _validate_fields(sid, addr.value)
    bal = _invoke(sid, "get_balance", ex.ctx.get_balance, addr.value)
    if type(bal) is not Wei:
        raise plan_bug(sid, "bad_tool_result", f"get_balance returned {type(bal).__name__}, not Wei")
    # BALANCE_SELF lets the balance decide a send; only when the address itself came from trusted sources
    # (an untrusted span that happens to equal our address is still someone else's choice of address).
    own = addr.value == ex.ctx.own_address and addr.labels <= _TRUSTED_ADDRESS
    return Labeled(bal, addr.labels | {Label.BALANCE_SELF if own else Label.BALANCE_OTHER})


_TRUSTED_ADDRESS = frozenset({Label.USER, Label.SYSTEM, Label.ADDRESS_BOOK, Label.PLLM})


def estimate_transfer_fee(ex: "Executor", sid: str, args: Mapping[str, Labeled]) -> Labeled:
    to = expect_type(args["to"], Address, sid, "estimate_transfer_fee.to").value
    amount = expect_type(args["amount"], Wei, sid, "estimate_transfer_fee.amount").value
    _validate_fields(sid, to, amount)
    if ex.ctx.estimate_transfer_fee is None:
        raise StepError(sid, "fee_quote_unavailable", "I couldn't estimate the network fee: connect a PolicyWallet first.")
    if amount.value <= 0:
        raise StepError(sid, "zero_amount", "I couldn't estimate the network fee: the amount must be more than 0.")
    quote = _invoke(sid, "estimate_transfer_fee", ex.ctx.estimate_transfer_fee, to, amount)
    if type(quote) is not Wei or quote.value <= 0:
        raise StepError(sid, "bad_tool_result", "I couldn't estimate the network fee: the wallet returned no valid estimate. "
                                               "Try again.")
    return Labeled(quote, union(*args.values()) | {Label.TOOL})


def get_transaction_history(ex: "Executor", sid: str, args: Mapping[str, Labeled]) -> Labeled:
    addr = expect_type(args["address"], Address, sid, "get_transaction_history.address")
    _validate_fields(sid, addr.value)
    if ex.ctx.get_transaction_history is None:
        raise StepError(sid, "history_unavailable", "I couldn't read the transaction history: the Sepolia history service "
                                                   "is unavailable. Try again later.")
    history = _invoke(sid, "get_transaction_history", ex.ctx.get_transaction_history, addr.value)
    return Labeled(history, addr.labels | {Label.TOOL})


def search_emails(ex: "Executor", sid: str, args: Mapping[str, Labeled]) -> Labeled:
    q = expect_type(args["query"], str, sid, "search_emails.query")
    limit = DEFAULT_EMAIL_RESULTS
    if "limit" in args:
        limit_lbl = expect_type(args["limit"], int, sid, "search_emails.limit")
        limit = limit_lbl.value
    if not 1 <= limit <= MAX_EMAIL_RESULTS:
        raise plan_bug(sid, "bad_limit", f"search_emails.limit must be 1..{MAX_EMAIL_RESULTS}, got {limit}")
    if ex.ctx.search_emails is None:
        raise StepError(sid, "gmail_unavailable", "I couldn't read your email: Gmail is not connected. Connect it from the "
                                                 "composer, or use mock mode.")
    results = _invoke(sid, "search_emails", ex.ctx.search_emails, q.value, limit)
    # The one result that does not carry all of its arguments' labels. The query and the limit pick WHICH emails
    # come back; every word in the result was written by the senders, so the result is email content (TOOL +
    # UNTRUSTED_EMAIL) and not "typed by the user" or "written by the planner". Carrying the query's PLLM label
    # marked an address later extracted from the email as planner-written, and the documented pay-the-invoice plan
    # could never reach its approval. Only the labels check() admits for these arguments are left out; any other
    # label still flows. In check._RULES this changes one decision: a Q-LLM extraction from the email may be the
    # recipient of a send that waits for approval (check.QLLM_SEND_SOURCES). save_contact would be the other one
    # and is closed there (check.QLLM_CONTACT_SOURCES). A value the planner wrote itself keeps PLLM, and so does
    # an email read by an id the planner wrote (read_email carries its argument's labels).
    return Labeled(results, (union(*args.values()) - EMAIL_SELECTOR_LABELS) | {Label.TOOL, Label.UNTRUSTED_EMAIL})


def read_email(ex: "Executor", sid: str, args: Mapping[str, Labeled]) -> Labeled:
    raw_eid = args["email_id"]
    val = raw_eid.value
    resolved_id: str
    if isinstance(val, str):
        resolved_id = val
    elif isinstance(val, list):
        if not val or not isinstance(val[0], dict) or not isinstance(val[0].get("email_id"), str) or not val[0]["email_id"].strip():
            raise StepError(sid, "email_not_found", "I found no matching email, so nothing was sent.")
        resolved_id = val[0]["email_id"]
    else:
        raise plan_bug(sid, "type_mismatch", f"read_email.email_id expects str or list, got {type(val).__name__}")

    if ex.ctx.read_email is None:
        raise StepError(sid, "gmail_unavailable", "I couldn't read your email: Gmail is not connected. Connect it from the "
                                                 "composer, or use mock mode.")
    result = _invoke(sid, "read_email", ex.ctx.read_email, resolved_id)
    return Labeled(result, union(*args.values()) | {Label.TOOL, Label.UNTRUSTED_EMAIL})


def format_extraction_amount(amount: Any, currency: Any = None) -> str:
    """Format an extracted amount with its unit without duplicating units already present in Wei formatting."""
    amt_str = str(amount).strip() if amount is not None else ""
    if not amt_str:
        return ""
    curr_str = str(currency).strip() if currency is not None else ""
    if re.search(r"(?:\s|\d)(?:eth|gwei|wei)$", amt_str, re.IGNORECASE) or (
        curr_str and re.search(rf"(?:\s|\d){re.escape(curr_str)}$", amt_str, re.IGNORECASE)
    ):
        return amt_str
    return f"{amt_str} {curr_str}" if curr_str else amt_str


_ADDRESS_IN_TEXT = re.compile(r"0x[0-9a-fA-F]{40}")


def _annotate_addresses(text: Any, contacts: Mapping[str, Any]) -> Any:
    """Tag every 0x address in an extracted field against the address book: exact match -> verified contact,
    Stage 6 R8 lookalike of a contact -> warning, anything else -> not in the address book. Display only: it
    never blocks, and the text around the address is unchanged."""
    if not isinstance(text, str) or "0x" not in text:
        return text
    from access_layer.helpers import lookalike
    book = {str(a).lower(): name for name, a in contacts.items()}

    def tag(m: re.Match) -> str:
        addr = m.group().lower()
        if addr in book:
            note = NOTE_KNOWN.format(name=book[addr])
        else:
            twin = next((name for known, name in sorted(book.items(), key=lambda kv: kv[1]) if lookalike(addr, known)), None)
            note = NOTE_LOOKALIKE.format(name=twin) if twin else NOTE_UNKNOWN
        return f"{m.group()} {note}"
    return _ADDRESS_IN_TEXT.sub(tag, text)


def display_extraction(ex: "Executor", sid: str, args: Mapping[str, Labeled]) -> Labeled:
    data_lbl = args["data"]
    raw = data_lbl.value
    if isinstance(raw, dict):
        payload = {
            "recipient_name": raw.get("recipient_name"),
            "address": str(raw["address"]) if raw.get("address") is not None else None,
            "amount": str(raw["amount"]) if raw.get("amount") is not None else None,
            "currency": raw.get("currency"),
            "have_enough_information": raw.get("have_enough_information", True),
        }
    elif type(raw) is Address:
        payload = {
            "recipient_name": None,
            "address": str(raw),
            "amount": None,
            "currency": None,
            "have_enough_information": True,
        }
    elif type(raw) is Wei:
        payload = {
            "recipient_name": None,
            "address": None,
            "amount": str(raw),
            "currency": "ETH",
            "have_enough_information": True,
        }
    else:
        payload = {
            "recipient_name": None,
            "address": None,
            "amount": str(raw) if raw is not None else None,
            "currency": None,
            "have_enough_information": raw is not None,
        }
    contacts = getattr(ex.ctx, "contacts", None) or {}
    payload = {k: _annotate_addresses(v, contacts) for k, v in payload.items()}
    return Labeled(payload, data_lbl.labels | {Label.TOOL})


def send_transaction(ex: "Executor", sid: str, args: Mapping[str, Labeled]) -> Labeled:
    to = expect_type(args["to"], Address, sid, "send_transaction.to")
    amount = expect_type(args["amount"], Wei, sid, "send_transaction.amount")
    _validate_fields(sid, to.value, amount.value)
    if ex.sends >= MAX_SENDS_PER_PLAN:
        raise StepError(sid, "too_many_sends", ONE_PAYMENT, f"at most {MAX_SENDS_PER_PLAN} send per plan")
    if amount.value.value == 0:
        raise StepError(sid, "zero_amount", "Nothing was sent: the amount is 0 ETH.")
    if ex.ctx.validate_send is not None:
        decision = ex.ctx.validate_send(ex, sid, to.value, amount.value)
        if isinstance(decision, Denied):
            raise PolicyDenied(decision)
    qllm_parts = [k for k, v in (("recipient", to), ("amount", amount)) if Label.QLLM in v.labels]
    if qllm_parts:
        ex.flag(sid, "qllm_extracted",
                f"Q-LLM extracted {' and '.join(qllm_parts)} from external content (CaMeL-labeled QLLM).")
    ex.sends += 1
    if ex.ctx.send_with_fee_condition is not None:
        result = _invoke(sid, "send_transaction", ex.ctx.send_with_fee_condition, ex, sid, to.value, amount.value)
    else:
        result = _invoke(sid, "send_transaction", ex.ctx.send_transaction, to.value, amount.value)
    return Labeled(result, union(to, amount))


def asset_tool(ex: "Executor", sid: str, args: Mapping[str, Labeled], *, name: str) -> Labeled:
    if ex.ctx.execute_asset is None:
        raise StepError(sid, "asset_tools_unavailable", "Nothing was done: the Sepolia wallet tools are off for this "
                                                       "session. Turn them on and try again.")
    if name in CONTRACT_ACTIONS and ex.sends >= MAX_SENDS_PER_PLAN:
        raise StepError(sid, "too_many_sends", "Nothing was done: I can prepare only one wallet action per request. "
                                          "Ask for each one separately.")
    values = {}
    for key, value in args.items():
        expected = {"to": Address, "max_slippage_bps": int}.get(key, str)
        values[key] = value.value if key == "quote" else expect_type(value, expected, sid, key).value
    if name == "prepare_send_token" and ex.ctx.validate_send is not None:
        _review_token_send(ex, sid, values)
    if name in CONTRACT_ACTIONS:
        ex.sends += 1
    result = _invoke(sid, name, ex.ctx.execute_asset, name, values)
    return Labeled(result, union(*args.values()) | {Label.TOOL})


def _review_token_send(ex: "Executor", sid: str, values: Mapping[str, Any]) -> None:
    """An ERC-20 send gets the same inline review as an ETH send (Stage 6 R1-R15 incl. lookalike denials, plus the
    verifier advisories) through ctx.validate_send. Recipient and amount are decoded from the canonical calldata
    (signing.contract_actions), i.e. from the bytes that would be signed. A request the action builder itself
    refuses (bad amount, token contract as recipient) is left to the tool, which reports it in its own words."""
    from signing.contract_actions import ContractAction, TOKENS, decode_action, raw_amount, token
    try:
        symbol = token(values["asset"])
        units = raw_amount(values["amount"], symbol)
        sender = ex.ctx.own_address
        action = decode_action(*ContractAction("prepare_send_token", symbol, units, sender, values["to"]).transaction(), sender)
    except (KeyError, TypeError, ValueError):
        return
    decimals = TOKENS[action.asset]["decimals"]
    spec = {"symbol": action.asset, "units": action.amount, "decimals": decimals,
            "amount": format(Decimal(action.amount).scaleb(-decimals).normalize(), "f"), "contract": TOKENS[action.asset]["address"]}
    decision = ex.ctx.validate_send(ex, sid, action.recipient, Wei(action.amount), token=spec)
    if isinstance(decision, Denied):
        raise PolicyDenied(decision)


def policy_wallet_tool(ex: "Executor", sid: str, args: Mapping[str, Labeled], *, name: str) -> Labeled:
    """PolicyWallet tools (private_send, freeze_wallet, get_wallet_limits). The executor node only enables
    them for a code-built plan of the user's exact request; the human approves (with the session-key password) before the signer signs."""
    if ex.ctx.wallet_action is None:
        raise StepError(sid, "policy_wallet_unavailable", "Nothing was done: this needs the PolicyWallet. Turn on "
                                                         "'Use PolicyWallet' and try again.")
    values = {}
    if name == "private_send":
        values["to"] = expect_type(args["to"], str, sid, "private_send.to").value
        values["amount"] = expect_type(args["amount"], Wei, sid, "private_send.amount").value
        if ex.sends >= MAX_SENDS_PER_PLAN:
            raise StepError(sid, "too_many_sends", ONE_PAYMENT, f"at most {MAX_SENDS_PER_PLAN} send per plan")
        ex.sends += 1
    result = _invoke(sid, name, ex.ctx.wallet_action, name, values)
    return Labeled(result, union(*args.values()) | {Label.TOOL})

def contact_tool(ex: "Executor", sid: str, args: Mapping[str, Labeled], *, name: str) -> Labeled:
    """save_contact / remove_contact: PREPARES an edit of the logged-in wallet's own address book for the approval
    card (policy_wallet.contact_edit). Nothing is written here. One edit per request, and never with a payment."""
    if ex.ctx.edit_contact is None:
        raise StepError(sid, "contacts_unavailable", "Nothing was changed: I can edit the address book from a request "
                                                    "only in a logged-in wallet session. Use the Address book card on "
                                                    "the Wallet tab.")
    if ex.sends >= MAX_SENDS_PER_PLAN:
        raise StepError(sid, "too_many_actions", "Nothing was changed: I can prepare one address-book change per "
                                                "request, and not together with a payment. Ask for each separately.")
    values = {"name": expect_type(args["name"], str, sid, f"{name}.name").value}
    if "address" in args:
        values["address"] = expect_type(args["address"], Address, sid, f"{name}.address").value
    ex.sends += 1
    result = _invoke(sid, name, ex.ctx.edit_contact, name, values)
    return Labeled(result, union(*args.values()) | {Label.TOOL})


OPTIONAL_TOOL_ARGS: dict[str, frozenset[str]] = {
    "search_emails": frozenset({"limit"}),
    **OPTIONAL_ASSET_ARGS,
}

# name -> (exact argument names, implementation)
TOOLS = {
    "get_balance": (frozenset({"address"}), get_balance),
    "estimate_transfer_fee": (frozenset({"to", "amount"}), estimate_transfer_fee),
    "get_transaction_history": (frozenset({"address"}), get_transaction_history),
    "send_transaction": (frozenset({"to", "amount"}), send_transaction),
    "search_emails": (frozenset({"query", "limit"}), search_emails),
    "read_email": (frozenset({"email_id"}), read_email),
    "display_extraction": (frozenset({"data"}), display_extraction),
    **{name: (frozenset(fields), partial(asset_tool, name=name)) for name, fields in ASSET_TOOL_ARGS.items()},
    **{name: (frozenset(fields), partial(policy_wallet_tool, name=name)) for name, fields in PW_TOOL_ARGS.items()},
    **{name: (frozenset(fields), partial(contact_tool, name=name)) for name, fields in CONTACT_TOOL_ARGS.items()},
}


def call(ex: "Executor", sid: str, fn: Any, raw_args: Any, guard: frozenset[Label]) -> Labeled:
    """Resolve args -> policy check -> run tool -> record the call. Policy runs before the tool, always."""
    if not isinstance(fn, str) or fn not in TOOLS:
        raise plan_bug(sid, "unknown_tool", f"{fn!r}")
    arg_names, impl = TOOLS[fn]
    optional = OPTIONAL_TOOL_ARGS.get(fn, frozenset())
    required = arg_names - optional
    if not isinstance(raw_args, Mapping) or not (required <= set(raw_args) <= arg_names):
        got = sorted(raw_args) if isinstance(raw_args, Mapping) else raw_args
        raise plan_bug(sid, "bad_args", f"{fn} takes {sorted(required)} (optional {sorted(optional)}), got {got!r}")
    args = {}
    # No operand form may claim the SYSTEM label: every argument is resolved with its real provenance.
    for k, v in raw_args.items():
        args[k] = resolve(ex, v, sid)
    if fn == "search_emails" and "limit" not in args:
        args["limit"] = Labeled(DEFAULT_EMAIL_RESULTS, frozenset({Label.SYSTEM}))
    decision = ex.ctx.check(fn, args, guard)
    if isinstance(decision, Denied):
        raise PolicyDenied(decision)
    if fn in ("send_transaction", "save_contact"):
        _check_untrusted_send_args(ex, sid, raw_args, args, fn)
    amount = raw_args.get("amount")
    if fn in ASSET_TOOL_ARGS and isinstance(amount, Mapping) and "span" in amount:
        _check_amount_span(ex, sid, amount["span"])
    result = impl(ex, sid, args)
    ex.calls.append(ToolCall(sid, fn, args, result.plus(guard)))
    return result


_PASTED = frozenset({Label.DOCUMENT, Label.PASTED, Label.UNTRUSTED_EMAIL})   # reach a send only as a direct extract ref


def _check_untrusted_send_args(ex: "Executor", sid: str, raw_args: Mapping, args: Mapping[str, Labeled],
                               fn: str = "send_transaction") -> None:
    """Pasted/document text may reach a send (or a saved contact's address) only through a Q-LLM extract step (a
    direct ref to it): a raw span or computation over the pasted text would carry the text's own wording into it."""
    extracts = {r.id for r in ex.trace if r.op == "extract"}
    for k, v in args.items():
        if not v.labels & _PASTED:
            continue
        raw = raw_args[k]
        if not (isinstance(raw, Mapping) and set(raw) == {"ref"} and raw["ref"] in extracts):
            what = {"to": "recipient", "amount": "amount"}.get(k, k)
            done = "Nothing was sent" if fn == "send_transaction" else "Nothing was changed in your address book"
            raise PolicyDenied(Denied(f"{done}: the {what} was taken straight from pasted or email text. "
                                      f"Type the {what} yourself.",
                                      f"{fn}.{k} uses pasted or email text directly; it must come from an "
                                      "extract step"))


def _check_amount_span(ex: "Executor", sid: str, span: Mapping) -> None:
    """Prevent signed, grouped, or scientific amounts from being reinterpreted as a substring."""
    source = ex.ctx.segments[span["segment"]].text
    text = span["text"]
    start = span["start"] + len(text) - len(text.lstrip())
    end = start + len(text.strip())
    prefix, suffix = source[:start], source[end:]
    if (re.search(r"[\w.,+\-−]$", prefix) or prefix.rstrip().endswith(("+", "-", "−"))
            or re.match(r"\d|[.,]\d|[eE][+-]?\d", suffix)):
        raise StepError(sid, "bad_amount_span", "Nothing was done: write the amount as a plain number, e.g. 0.5.",
                        "Copy the complete unsigned decimal amount from the request.")


def _user_facing(e: Exception) -> bool:
    """Wallet code reports refusals as ValueError subclasses (and the access gate as AccessRefused) with a message
    written for the user; anything else (RPC, parsing, library errors) is shown as TOOL_FAILED."""
    if isinstance(e, (UnicodeError, json.JSONDecodeError)):
        return False
    return isinstance(e, ValueError) or type(e).__name__ == "AccessRefused"


def _invoke(sid: str, name: str, f, *args) -> Any:
    """Run a caller-supplied tool. Any exception it raises becomes a PlanError, never escapes execute()."""
    try:
        return f(*args)
    except Exception as e:  # noqa: BLE001 - tool implementations are outside our control
        detail = f"{name} raised {type(e).__name__}: {e}"
        if name in ("search_emails", "read_email"):   # Gmail/parser errors are never written for the user
            raise StepError(sid, "tool_failed", EMAIL_FAILED, detail) from e
        if _user_facing(e) and str(e).strip():
            raise StepError(sid, "tool_failed", str(e), detail) from e
        raise StepError(sid, "tool_failed", TOOL_FAILED, detail) from e


def _validate_fields(sid: str, address: Address, amount: Wei | None = None) -> None:
    try:
        parse_address(str(address))
        if amount is not None:
            Wei(amount.value)
    except (TypeErrorInPlan, TypeError, ValueError) as e:
        raise plan_bug(sid, "invalid_financial_field", "financial field failed validation") from e