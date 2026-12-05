# TUNABLE PARAMETERS
EXTRACT_FIELDS = ("address", "amount", "payment_details")   # values the Q-LLM may be asked for
MAX_QUESTION_CHARS = 200
MAX_FRACTION_DEN = 100                   # fraction(of, num, den) needs 1 <= num <= den <= this
AMOUNT_ARITH_ALLOWED = frozenset({"user"})   # add/sub on amounts only between values with these labels, else flagged
EXTRACT_BUDGET_S = 180.0   # total wall-clock the Q-LLM may use in one plan; later extract steps fail once spent
# A number the user wrote right before one of these is a token amount, never ETH ("4 USDC" cannot become 4 ETH).
TOKEN_WORDS = frozenset({"usdc", "weth", "usdt", "dai", "wbtc", "btc", "sol", "matic", "pol"})

"""Step operations. Each op_* takes (executor, step_id, step, guard) and returns a Labeled result.

The guard labels are added to the result by Executor.step, not here.
"""

import json
import time
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from core.segments import Source
from core.amount_tokens import has_fraction_cue, token_at
from core.labels import Label, Labeled, label_for_source, union
from core.types import Address, TypeErrorInPlan, Wei, parse_address, parse_amount, source_amounts
from . import tools
from core.segments import ExtractionRecord
from .models import StepError, plan_bug
from .operands import MAX_CONST, resolve, resolve_typed, span_position

if TYPE_CHECKING:
    from .engine import Executor


def op_contact(ex: "Executor", sid: str, step: Mapping, guard: frozenset[Label]) -> Labeled:
    name = resolve_typed(ex, step["name"], sid, str, "contact.name")
    key = name.value.strip().lower()
    if key in getattr(ex, "ambiguous_contacts", ()):
        raise StepError(sid, "ambiguous_contact", f"I stopped: {name.value!r} matches two contacts in your address book. "
                                                 "Rename one of them, or use the address instead.")
    addr = ex.contacts.get(key)
    if addr is None:
        raise StepError(sid, "unknown_contact", f"I stopped: {name.value!r} is not in your address book. "
                                               "Add the contact, or use the address instead.")
    return Labeled(addr, name.labels | {Label.ADDRESS_BOOK})


def op_address(ex: "Executor", sid: str, step: Mapping, guard: frozenset[Label]) -> Labeled:
    text = resolve_typed(ex, step["value"], sid, str, "address.value")
    try:
        return Labeled(parse_address(text.value), text.labels)
    except TypeErrorInPlan as e:
        raise StepError(sid, "bad_address", f"I stopped: {text.value!r} is not a valid Ethereum address. Check it and try "
                                           "again.", str(e)) from None


def op_amount(ex: "Executor", sid: str, step: Mapping, guard: frozenset[Label]) -> Labeled:
    """Amount from a quote of the user's text.

    Preferred: the quote is one whole amount token, unit included ("0.5 ETH"); code reads value and unit
    from the token (T1) and the planner's `unit` is ignored (a different one is flagged).
    Otherwise (v1 path): the quote is the number and the unit is an adjacent source unit or the planner's.
    That path is flagged when the user's text gives no unit for it: the amount still works, the user sees
    the warning at approval."""
    operand = step["value"]
    text = resolve_typed(ex, operand, sid, str, "amount.value")
    unit = step.get("unit")
    if unit is not None and not isinstance(unit, str):
        raise plan_bug(sid, "bad_amount", "unit must be a string")
    pos = span_position(operand)
    if pos is not None:
        seg, start, end = pos
        segment = ex.ctx.segments[seg].text
        token = token_at(segment, start, end)
        if token is not None:
            if unit is not None and token.unit != unit:
                ex.flag(sid, "unit_differs", f"The planner wrote unit {unit!r} but your text says {token.text!r}; "
                                             f"{token.unit} is used.")
            return Labeled(token.wei, text.labels, (pos,))
        for (s0, e0), _, source_unit in source_amounts(segment):
            if s0 <= start < e0:
                if (s0, e0) != (start, end):
                    raise plan_bug(sid, "bad_amount", "copy the entire number from the amount")
                unit = source_unit
                break
        else:
            follower = segment[end:].lstrip(" \t").split(maxsplit=1)
            word = follower[0].strip(".,!?;:").lower() if follower else ""
            if word in TOKEN_WORDS:
                raise StepError(sid, "token_amount", f"Nothing was sent: {text.value} is a {word.upper()} amount in your "
                                                     f"request, not ETH. Ask for it as a {word.upper()} payment or swap.")
            if unit is None:
                raise StepError(sid, "bad_amount", "Nothing was sent: the amount has no unit. Write it with one, e.g. '0.5 ETH'.")
            ex.flag(sid, "amount_not_token",
                    f"{text.value!r} is not written with a unit in your request; the planner chose {unit}.")
    else:
        if text.labels <= {Label.PLLM}:   # planner-written {"text": ...} (or a ref to one): a number nobody typed
            raise plan_bug(sid, "amount_not_quoted", "an amount must quote the request (a span), not planner text")
        if unit is None:
            raise plan_bug(sid, "bad_amount", "a computed amount needs a unit")
        ex.flag(sid, "amount_not_quoted", "This amount does not quote a number from your request.")
    try:
        return Labeled(parse_amount(text.value, unit), text.labels | {Label.PLLM})
    except TypeErrorInPlan as e:
        raise StepError(sid, "bad_amount", f"Nothing was sent: I couldn't read {text.value!r} as an amount. Write it as a "
                                           "plain number with a unit, e.g. '0.5 ETH'.", str(e)) from None


_ARITH_FNS = ("add", "sub", "mul", "floordiv")


def op_arith(ex: "Executor", sid: str, step: Mapping, guard: frozenset[Label]) -> Labeled:
    """Integers: add/sub/mul/floordiv. Amounts (Wei): add/sub of two amounts, mul/floordiv by an int. Any
    amount arithmetic is allowed but flagged (T2) so the user sees how the sent amount was computed."""
    fn = step["fn"]
    if not isinstance(fn, str) or fn not in _ARITH_FNS:
        raise plan_bug(sid, "unknown_fn", f"arith fn {fn!r}")
    a, b = resolve(ex, step["a"], sid), resolve(ex, step["b"], sid)
    ta, tb = type(a.value), type(b.value)

    if ta is Wei and tb is Wei and fn in ("add", "sub"):
        raw, is_wei = _int_op(fn, a.value.value, b.value.value, sid), True
        extra = union(a, b) - {Label(v) for v in AMOUNT_ARITH_ALLOWED}
        if extra:
            ex.flag(sid, "amount_arith_source", f"{fn} combines amounts that are not both written in your request "
                                                f"({sorted(l.value for l in extra)}).")
        if a.token_set() & b.token_set() or (not extra and (not a.tokens or not b.tokens)):
            ex.flag(sid, "amount_reused", f"{fn} does not combine two different amounts you wrote.")
    elif ta is Wei and tb is int and fn in ("mul", "floordiv"):
        raw, is_wei = _int_op(fn, a.value.value, b.value, sid), True
        ex.flag(sid, "amount_scaled", f"An amount is {'multiplied' if fn == 'mul' else 'divided'} by {b.value}.")
    elif ta is int and tb is Wei and fn == "mul":
        raw, is_wei = _int_op(fn, a.value, b.value.value, sid), True
        ex.flag(sid, "amount_scaled", f"An amount is multiplied by {a.value}.")
    elif ta is int and tb is int:
        raw, is_wei = _int_op(fn, a.value, b.value, sid), False
    else:
        raise plan_bug(sid, "type_mismatch", f"{fn} not defined for {ta.__name__}, {tb.__name__}")

    # Checked immediately, before the result is stored under this step's id.
    if is_wei and raw < 0:
        raise StepError(sid, "negative_amount", "Nothing was sent: the amount works out below zero.", f"{fn} result is negative")
    if not is_wei and abs(raw) > MAX_CONST:
        raise plan_bug(sid, "int_overflow", f"{fn} result {raw} exceeds |{MAX_CONST}|")
    tokens = a.tokens + b.tokens if is_wei else ()
    try:
        value = Wei(raw) if is_wei else raw
    except TypeErrorInPlan as e:   # above MAX_WEI
        raise StepError(sid, "amount_overflow", "Nothing was sent: the amount is too large.", str(e)) from None
    return Labeled(value, union(a, b), tokens)


def op_fraction(ex: "Executor", sid: str, step: Mapping, guard: frozenset[Label]) -> Labeled:
    """of * num // den with 1 <= num <= den <= MAX_FRACTION_DEN, so the result never exceeds `of`.
    Flagged (not blocked) when the request has no fraction word (half, %, quarter, ...)."""
    of = resolve(ex, step["of"], sid)
    num, den = step["num"], step["den"]
    if type(of.value) is not Wei:
        raise plan_bug(sid, "type_mismatch", f"fraction.of expects Wei, got {type(of.value).__name__}")
    if type(num) is not int or type(den) is not int or not 1 <= num <= den <= MAX_FRACTION_DEN:
        raise plan_bug(sid, "bad_fraction", f"need integers 1 <= num <= den <= {MAX_FRACTION_DEN}, got {num!r}/{den!r}")
    user_texts = [seg.text for seg in ex.ctx.segments if seg.source is Source.USER]
    if not has_fraction_cue(user_texts):
        ex.flag(sid, "fraction_without_cue", f"A fraction ({num}/{den}) is used but your request has no fraction word "
                                             "(half, %, quarter, ...).")
    return Labeled(Wei(of.value.value * num // den), of.labels | {Label.PLLM}, of.tokens)


_COMPARE_FNS = ("gt", "ge", "lt", "le", "eq", "ne")


def op_compare(ex: "Executor", sid: str, step: Mapping, guard: frozenset[Label]) -> Labeled:
    fn = step["fn"]
    if not isinstance(fn, str) or fn not in _COMPARE_FNS:
        raise plan_bug(sid, "unknown_fn", f"compare fn {fn!r}")
    a, b = resolve(ex, step["a"], sid), resolve(ex, step["b"], sid)
    if type(a.value) is not type(b.value) or type(a.value) not in (Wei, int):
        raise plan_bug(sid, "type_mismatch", "compare needs two Wei or two ints")
    x, y = (a.value.value, b.value.value) if type(a.value) is Wei else (a.value, b.value)
    result = {"gt": x > y, "ge": x >= y, "lt": x < y, "le": x <= y, "eq": x == y, "ne": x != y}[fn]
    symbol = {"gt": ">", "ge": "≥", "lt": "<", "le": "≤", "eq": "=", "ne": "≠"}[fn]
    ex.comparisons[sid] = f"{a.value} {symbol} {b.value} was {str(result).lower()}"
    return Labeled(result, union(a, b))


def op_call(ex: "Executor", sid: str, step: Mapping, guard: frozenset[Label]) -> Labeled:
    return tools.call(ex, sid, step["fn"], step["args"], guard)


def op_extract(ex: "Executor", sid: str, step: Mapping, guard: frozenset[Label]) -> Labeled:
    """Ask the Q-LLM for one value from an untrusted segment or email tool result. The result is labeled
    QLLM + the source labels, so policy treats it as untrusted wherever it flows."""
    field = step.get("field")
    question = step.get("question")
    if not isinstance(field, str) or field not in EXTRACT_FIELDS:
        raise plan_bug(sid, "bad_field", f"field must be one of {sorted(EXTRACT_FIELDS)}")
    if not isinstance(question, str) or not question.strip() or len(question) > MAX_QUESTION_CHARS:
        raise plan_bug(sid, "bad_question", f"question must be 1..{MAX_QUESTION_CHARS} chars")

    if "ref" not in step and "segment" not in step:
        email_refs = [
            k for k, v in ex.env.items()
            if isinstance(v, Labeled) and isinstance(v.value, dict) and "body" in v.value
        ]
        if len(email_refs) == 1:
            step = dict(step, ref=email_refs[0])
        else:
            untrusted = [i for i, s in enumerate(ex.ctx.segments) if s.source is not Source.USER]
            if len(untrusted) == 1:
                step = dict(step, segment=untrusted[0])
            else:
                raise plan_bug(sid, "bad_fields", "extract step requires either 'segment' or 'ref'")

    if "ref" in step:
        ref_val = resolve(ex, {"ref": step["ref"]}, sid)
        if not isinstance(ref_val.value, dict) or "body" not in ref_val.value:
            raise plan_bug(sid, "bad_ref", f"extract ref must point to an email object, got {type(ref_val.value).__name__}")
        email_data = ref_val.value
        body = email_data.get("body", "")
        sender = email_data.get("sender")
        subject = email_data.get("subject")
        headers = []
        if sender:
            headers.append(f"From: {sender}")
        if subject:
            headers.append(f"Subject: {subject}")
        if headers:
            header_str = "\n".join(headers) + "\n\n"
            if not body.startswith(header_str):
                body = header_str + body
        candidates = email_data.get("candidate_addresses", ())
        if ex.ctx.extract_email_payment is None:
            raise StepError(sid, "extract_unavailable", READER_UNAVAILABLE, "no Q-LLM email extractor configured")
        if ex.ctx.screen_tool_text is not None:   # audit V-02: a fetched email gets the request-segment gates
            reason = ex.ctx.screen_tool_text(body)
            if reason is not None:   # the Q-LLM never sees this email
                raise StepError(sid, "prompt_guard", _screened(reason, "the email"), reason)
        try:
            res = ex.ctx.extract_email_payment(body, candidates, question)
        except Exception as e:
            raise StepError(sid, "extract_failed", _unreadable(field, "the email"), f"Q-LLM raised {type(e).__name__}") from e

        if field == "payment_details":
            payload = {
                "recipient_name": res.recipient_name,
                "address": res.address,
                "amount": res.amount,
                "currency": res.currency,
                "have_enough_information": res.have_enough_information,
            }
            ok = res.status == "found" and res.have_enough_information
            ex.extractions.append(ExtractionRecord(
                sid, -1, field, question, res.status, json.dumps({k: str(v) if v is not None else None for k, v in payload.items()}) if ok else None,
                tuple(getattr(res, "raw_outputs", ())), res.error,
                tuple(getattr(res, "inputs", ())), getattr(res, "system", ""),
            ))
            if res.status == "failed":
                raise StepError(sid, "extract_failed", _email_failed(field, res.error), f"Q-LLM gave no valid {field}: {res.error}")
            return Labeled(payload, ref_val.labels | {Label.QLLM, Label.UNTRUSTED_EMAIL})

        want_val = res.address if field == "address" else res.amount
        want_type = Address if field == "address" else Wei
        ok = res.status == "found" and type(want_val) is want_type
        # The reader's status covers the whole email (an amount alone makes it "found"); the record shows this step's field.
        status = "not_found" if res.status == "found" and want_val is None else res.status
        ex.extractions.append(ExtractionRecord(
            sid, -1, field, question, status, str(want_val) if ok else None,
            tuple(getattr(res, "raw_outputs", ())), res.error,
            tuple(getattr(res, "inputs", ())), getattr(res, "system", ""),
        ))
        if res.status == "not_found" or (res.status == "found" and want_val is None):
            raise StepError(sid, "not_found", _not_found(field, "the email"), f"no {field} found in email")
        if not ok:
            raise StepError(sid, "extract_failed", _email_failed(field, res.error), f"Q-LLM gave no valid {field}: {res.error}")
        return Labeled(want_val, ref_val.labels | {Label.QLLM, Label.UNTRUSTED_EMAIL})

    if "segment" not in step:
        raise plan_bug(sid, "bad_fields", "extract step requires either 'segment' or 'ref'")

    seg = step.get("segment")
    if type(seg) is not int or not 0 <= seg < len(ex.ctx.segments):
        raise plan_bug(sid, "bad_segment", f"segment {seg!r} does not exist")
    segment = ex.ctx.segments[seg]
    if segment.source is Source.USER:
        raise plan_bug(sid, "bad_segment", "extract reads untrusted segments only; use a span for USER text")

    if ex.ctx.screen is not None:
        reason = ex.ctx.screen(seg, segment.text)
        if reason is not None:   # the Q-LLM never sees this segment
            raise StepError(sid, "prompt_guard", _screened(reason, "the attached text"), reason)

    if ex.extract_spent >= EXTRACT_BUDGET_S:
        raise StepError(sid, "extract_budget", "I stopped: reading the attached text took too long, so nothing was sent. "
                                              "Try again with shorter text.", f"Q-LLM time budget ({EXTRACT_BUDGET_S:g}s per plan) is used up")

    if field == "payment_details":
        from integrations.gmail import extract_candidate_addresses
        if ex.ctx.extract_email_payment is None:
            raise StepError(sid, "extract_unavailable", READER_UNAVAILABLE, "no Q-LLM email extractor configured")
        started = time.monotonic()
        try:
            candidates = extract_candidate_addresses(segment.text, decode_mime=segment.format != "pdf")
            res = ex.ctx.extract_email_payment(segment.text, candidates, question)
        except Exception as e:
            raise StepError(sid, "extract_failed", _unreadable(field), f"Q-LLM raised {type(e).__name__}") from e
        finally:
            elapsed = time.monotonic() - started
            ex.extract_spent += elapsed

        payload = {
            "recipient_name": res.recipient_name,
            "address": res.address,
            "amount": res.amount,
            "currency": res.currency,
            "have_enough_information": res.have_enough_information,
        }
        ok = res.status == "found" and res.have_enough_information
        ex.extractions.append(ExtractionRecord(
            sid, seg, field, question, res.status, json.dumps({k: str(v) if v is not None else None for k, v in payload.items()}) if ok else None,
            tuple(getattr(res, "raw_outputs", ())), res.error,
            tuple(getattr(res, "inputs", ())), getattr(res, "system", ""), round(elapsed, 3),
        ))
        if res.status == "failed":
            raise StepError(sid, "extract_failed", _unreadable(field), f"Q-LLM gave no valid {field}: {res.error}")
        labels = {Label.QLLM, label_for_source(segment.source)}
        if segment.format != "pdf":
            labels.add(Label.UNTRUSTED_EMAIL)
        return Labeled(payload, frozenset(labels))

    if ex.ctx.extract is None:
        raise StepError(sid, "extract_unavailable", READER_UNAVAILABLE, "no Q-LLM configured")

    started = time.monotonic()
    try:
        res = ex.ctx.extract(segment.text, field, question)
    except Exception as e:  # noqa: BLE001 - the Q-LLM is outside our control
        raise StepError(sid, "extract_failed", _unreadable(field), f"Q-LLM raised {type(e).__name__}") from e
    finally:
        elapsed = time.monotonic() - started
        ex.extract_spent += elapsed
    want = Address if field == "address" else Wei
    ok_value = res.status == "found" and type(res.value) is want
    ex.extractions.append(ExtractionRecord(
        sid, seg, field, question, res.status, str(res.value) if ok_value else None,
        tuple(res.raw_outputs), res.error,
        tuple(getattr(res, "inputs", ())), getattr(res, "system", ""), round(elapsed, 3),
    ))
    if res.status == "not_found":
        raise StepError(sid, "not_found", _not_found(field, "the attached text"), f"no {field} found in segment {seg}")
    if not ok_value:
        raise StepError(sid, "extract_failed", _unreadable(field), f"Q-LLM gave no valid {field}: {res.error}")
    return Labeled(res.value, frozenset({Label.QLLM, label_for_source(segment.source)}))


READER_UNAVAILABLE = "I couldn't read the attached text: the local reading model is not available. Nothing was sent."
_FIELD_WORDS = {"address": "recipient address", "amount": "amount", "payment_details": "payment details"}


def _unreadable(field: str, where: str = "the attached text") -> str:
    what = _FIELD_WORDS.get(field, field)
    return f"I couldn't read the {what} from {where}, so nothing was sent. Type the {what} yourself."


def _email_failed(field: str, error: str | None) -> str:
    from llm.extractor import AMBIGUOUS_EMAIL_ERROR   # lazy: the executor does not load the Q-LLM module otherwise
    if isinstance(error, str) and error.startswith(AMBIGUOUS_EMAIL_ERROR):
        return ("The email has more than one address in it, so I didn't pick one and nothing was sent. "
                "Type the recipient address yourself.")
    return _unreadable(field, "the email")


def _screened(reason: str, where: str) -> str:
    """User message for a text the safety screen kept from the reading model; `reason` stays in the detail."""
    if "injection" in reason:
        why = "it looks like it contains instructions aimed at me"
    elif "input screening" in reason:
        why = "it contains hidden or unusual characters"
    else:
        why = "I couldn't safety-check it"
    return f"I didn't read {where}: {why}, so nothing was sent."


def _not_found(field: str, where: str) -> str:
    what = _FIELD_WORDS.get(field, field)
    return f"I found no {what} in {where}, so nothing was sent. Type the {what} yourself."


def _int_op(fn: str, a: int, b: int, sid: str) -> int:
    if fn == "floordiv":
        if b == 0:
            raise plan_bug(sid, "div_by_zero", "floordiv by 0")
        return a // b
    return {"add": a + b, "sub": a - b, "mul": a * b}[fn]


# fields a step may leave out (the amount unit is read from the user's own token)
OPTIONAL_FIELDS: dict[str, frozenset[str]] = {
    "amount": frozenset({"unit"}),
    "extract": frozenset({"segment", "ref"}),
}

# op name -> (required fields besides id/op/when, implementation)
OPS: dict[str, tuple[frozenset[str], Any]] = {
    "contact": (frozenset({"name"}), op_contact),
    "address": (frozenset({"value"}), op_address),
    "amount": (frozenset({"value", "unit"}), op_amount),
    "call": (frozenset({"fn", "args"}), op_call),
    "arith": (frozenset({"fn", "a", "b"}), op_arith),
    "fraction": (frozenset({"of", "num", "den"}), op_fraction),
    "compare": (frozenset({"fn", "a", "b"}), op_compare),
    "extract": (frozenset({"segment", "ref", "field", "question"}), op_extract),
}
