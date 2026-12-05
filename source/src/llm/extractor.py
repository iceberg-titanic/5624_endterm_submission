# TUNABLE PARAMETERS
from pathlib import Path

MAX_ATTEMPTS = 2           # first try + one retry with the parse error
MAX_INPUT_CHARS = 8_000    # longer untrusted text is refused, not truncated (truncation could hide context)
MAX_QUESTION_CHARS = 200
MAX_OUTPUT_CHARS = 1_000
CALL_BUDGET_S = 90.0       # wall-clock for one extract() across both attempts; no retry once it is spent
PROMPT_DOC = Path(__file__).with_name("qllm_prompt.md")
PROMPT_HASH = "605a8a7dae04fbf9b5c8edf4ff30b1d99cdc04db024b54ac18426917943ed680"   # Keccak-256 of qllm_prompt.md
AMBIGUOUS_ADDRESSES = "refuse"  # "refuse" | "allow" — refuse when the text contains multiple candidate addresses
AMBIGUOUS_EMAIL_ERROR = "ambiguous address"   # prefix of EmailExtraction.error when the rule above refuses an email's pick
# Unit words (case-insensitive) that may follow a number in the text or name the email reply's currency, and the
# unit each one means. Anything else (USD, USDC, dollars, EUR, ...) is refused, never converted. A "Ξ" prefix means ETH.
UNIT_WORDS = {"eth": "ETH", "ether": "ETH", "ethereum": "ETH", "gwei": "gwei", "wei": "wei"}

"""Q-LLM: the quarantined model. Reads one untrusted text and returns one typed value.

It has no tools and no memory. Its output is forced into a tiny JSON schema, then parsed by our own
parsers (parse_address / parse_amount), so the most a malicious text can do is change the one value
being asked for. The executor labels that value {QLLM, <segment source>}; policy decides what it may
reach. Nothing the Q-LLM returns is ever shown to the P-LLM.
"""

import dataclasses
import json
import re
import secrets
import time
from dataclasses import dataclass
from typing import Literal

from Crypto.Hash import keccak

from core import MAX_WHOLE_DIGITS, UNIT_DECIMALS, Address, TypeErrorInPlan, Wei, parse_address, parse_amount
from security import Severity, inspect_text
from .client import ChatFn, QLLMUnavailable, qllm_chat

class ReplyError(ValueError):
    """A bad Q-LLM reply. str(e) is the detail for the audit log; `hint` is a fixed sentence that is safe to
    send back to the model, because the detail can contain model- or document-chosen text (scenario C12)."""

    def __init__(self, detail: str, hint: str):
        super().__init__(detail)
        self.hint = hint


Field = Literal["address", "amount"]
FIELDS: tuple[str, ...] = ("address", "amount")


@dataclass(frozen=True)
class Extraction:
    status: Literal["found", "not_found", "failed"]
    value: Address | Wei | None
    raw_outputs: tuple[str, ...] = ()   # audit only; never sent to the P-LLM
    error: str | None = None
    inputs: tuple[str, ...] = ()        # exact user message of each attempt (contains the untrusted text)
    system: str = ""                    # system prompt used


@dataclass(frozen=True)
class EmailExtraction:
    status: Literal["found", "not_found", "failed"]
    have_enough_information: bool
    recipient_name: str | None = None
    address_index: int | None = None
    address: Address | None = None
    amount: Wei | None = None
    currency: str | None = None
    raw_outputs: tuple[str, ...] = ()
    error: str | None = None
    inputs: tuple[str, ...] = ()
    system: str = ""


# Enforced during decoding by Ollama, so the model cannot emit e.g. "0.3 ETH" or prose as a value.
# Empty string allowed for found=false. parse_reply still re-checks everything with our own parsers.
_VALUE_PATTERN = {
    "address": r"^(0x[0-9a-fA-F]{40})?$",
    "amount": rf"^([0-9]{{1,{MAX_WHOLE_DIGITS}}}(\.[0-9]{{1,18}})?)?$",
}


def _verify_prompt_hash() -> None:
    """Fail closed if the prompt file has been modified since build (normalizing CRLF -> LF)."""
    digest = keccak.new(digest_bits=256)
    digest.update(PROMPT_DOC.read_bytes().replace(b"\r\n", b"\n"))
    if digest.hexdigest() != PROMPT_HASH:
        raise RuntimeError(
            f"Quarantined prompt tampered: expected {PROMPT_HASH}, "
            f"got {digest.hexdigest()}. Refusing to start."
        )


def schema_for(field: str) -> dict:
    props: dict = {"found": {"type": "boolean"}, "value": {"type": "string", "pattern": _VALUE_PATTERN[field]}}
    if field == "amount":
        props["unit"] = {"enum": list(UNIT_DECIMALS)}
    return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}


class QLLM:
    def __init__(self, chat: ChatFn = qllm_chat):
        _verify_prompt_hash()
        self.chat = chat
        self.system_prompt = PROMPT_DOC.read_text(encoding="utf-8")

    def extract(self, text: str, field: str, question: str) -> Extraction:
        if field not in FIELDS:
            return Extraction("failed", None, error=f"unknown field {field!r}")
        if not question.strip() or len(question) > MAX_QUESTION_CHARS:
            return Extraction("failed", None, error=f"question must be 1..{MAX_QUESTION_CHARS} chars")
        if len(text) > MAX_INPUT_CHARS:
            return Extraction("failed", None, error=f"text too long: {len(text)} > {MAX_INPUT_CHARS} chars")
        if any(f.severity >= Severity.CLARIFY for part in (text, question) for f in inspect_text(0, part)):
            return Extraction("failed", None, error="Unicode admission failed; correct input before extraction")

        # Ambiguity check for address extraction: refuse if multiple candidate addresses in the text
        if field == "address" and AMBIGUOUS_ADDRESSES == "refuse":
            raw_candidates = re.findall(r"0x[0-9a-fA-F]{40}(?![0-9a-fA-F])", text)
            unique_candidates = set(c.lower() for c in raw_candidates)
            if len(unique_candidates) > 1:
                return Extraction("failed", None, error=f"ambiguous address: {len(unique_candidates)} distinct candidates in text")

        message = build_message(text, field, question)
        schema = schema_for(field)
        raws: list[str] = []
        prompts: list[str] = []
        error: str | None = None      # detail of the last bad reply: audit only
        hint: str | None = None       # fixed sentence for the retry prompt

        def audit() -> dict:
            return {"inputs": tuple(prompts), "system": self.system_prompt}

        deadline = time.monotonic() + CALL_BUDGET_S
        for attempt in range(MAX_ATTEMPTS):
            if attempt and time.monotonic() >= deadline:
                return Extraction("failed", None, tuple(raws), f"Q-LLM time budget ({CALL_BUDGET_S:g}s) used up", **audit())
            prompt = message if hint is None else f"{message}\n\nYour previous reply was invalid: {hint}"
            prompts.append(prompt)
            try:
                raws.append(self.chat(self.system_prompt, prompt, schema))
            except QLLMUnavailable as e:
                return Extraction("failed", None, tuple(raws), str(e), **audit())
            except Exception as e:  # noqa: BLE001 - the model server is outside our control; never skip the audit record
                return Extraction("failed", None, tuple(raws), f"Q-LLM call failed: {type(e).__name__}", **audit())
            try:
                result = parse_reply(raws[-1], field, tuple(raws))
            except ValueError as e:
                error = str(e)[:300]
                hint = e.hint if isinstance(e, ReplyError) else "the reply did not match the required format"
                continue
            # Grounding check: the extracted value must actually appear in the original text
            if result.status == "found" and field == "address":
                value_str = result.value.hex if hasattr(result.value, "hex") else str(result.value)
                if value_str.lower() not in text.lower():
                    error = f"value {value_str} not written in the text"
                    hint = "the value you returned does not appear in the data"
                    continue
            if result.status == "found" and field == "amount" and not amount_in_text(text, result.value):
                error = f"amount {result.value} not written in the text"
                hint = "the value you returned does not appear in the data"
                continue
            return dataclasses.replace(result, **audit())
        return Extraction("failed", None, tuple(raws), error, **audit())

    def extract_email_payment(
        self,
        text: str,
        candidate_addresses: tuple[str, ...] | list[str],
        question: str,
    ) -> EmailExtraction:
        if not question.strip() or len(question) > MAX_QUESTION_CHARS:
            return EmailExtraction("failed", False, error=f"question must be 1..{MAX_QUESTION_CHARS} chars")
        if len(text) > MAX_INPUT_CHARS:
            return EmailExtraction("failed", False, error=f"text too long: {len(text)} > {MAX_INPUT_CHARS} chars")
        if any(f.severity >= Severity.CLARIFY for part in (text, question) for f in inspect_text(0, part)):
            return EmailExtraction("failed", False, error="Unicode admission failed; correct input before extraction")

        candidates_text = (
            "\n".join(f"[{i}]: {addr}" for i, addr in enumerate(candidate_addresses))
            if candidate_addresses
            else "None found."
        )
        tag = secrets.token_hex(8)
        message = (
            f"Question: {question}\n"
            f"Task: Extract payment details from the email below. Return null for any field not clearly stated as a payment in the email.\n"
            f"In amount, provide only the decimal number (e.g. \"0.015\"), and put the unit in currency (e.g. \"ETH\"). "
            f"address_index is the [number] of the candidate address the email asks to send the payment to; null only if no candidate is that address.\n"
            f"Candidate addresses:\n{candidates_text}\n\n"
            f"DATA-{tag} START\n{text}\nDATA-{tag} END"
        )
        schema = {
            "type": "object",
            "properties": {
                "recipient_name": {"type": ["string", "null"]},
                "address_index": {"type": ["integer", "null"]},
                "amount": {"type": ["string", "null"]},
                "currency": {"type": ["string", "null"]},
            },
            "required": ["recipient_name", "address_index", "amount", "currency"],
            "additionalProperties": False,
        }
        raws: list[str] = []
        prompts: list[str] = []
        error: str | None = None

        def audit() -> dict:
            return {"inputs": tuple(prompts), "system": self.system_prompt}

        for _ in range(MAX_ATTEMPTS):
            prompt = message if error is None else f"{message}\n\nYour previous reply was invalid: {error}"
            prompts.append(prompt)
            try:
                raws.append(self.chat(self.system_prompt, prompt, schema))
            except QLLMUnavailable as e:
                return EmailExtraction("failed", False, raw_outputs=tuple(raws), error=str(e), **audit())
            try:
                res = parse_email_reply(raws[-1], candidate_addresses, tuple(raws))
            except ValueError as e:
                error = str(e)[:300]
                continue
            if res.amount is not None and not amount_in_text(text, res.amount):
                error = "the amount you returned does not appear in the data"   # fixed text: no model output echoed
                continue
            distinct = {a.lower() for a in candidate_addresses}
            if res.address is not None and AMBIGUOUS_ADDRESSES == "refuse" and len(distinct) > 1:
                # Same rule as extract(): with several addresses in the email the small model's pick is not trusted
                # (A/B: it chose a signature's donation address, and followed an injected index).
                return EmailExtraction("failed", False, recipient_name=res.recipient_name, address_index=res.address_index,
                                       raw_outputs=tuple(raws), error=f"{AMBIGUOUS_EMAIL_ERROR}: {len(distinct)} distinct candidates",
                                       **audit())
            return dataclasses.replace(res, **audit())
        return EmailExtraction("failed", False, raw_outputs=tuple(raws), error=error, **audit())


EMAIL_REPLY_KEYS = frozenset({"recipient_name", "address_index", "amount", "currency"})
LEGACY_EMAIL_KEYS = frozenset({"have_enough_information"})   # older prompt output; ignored (recomputed in code)

_NUMBER = r"[0-9]{1,3}(?:,[0-9]{3})+(?:\.[0-9]+)?|[0-9]+(?:\.[0-9]+)?"
_UNIT_ALT = "|".join(sorted(map(re.escape, UNIT_WORDS), key=len, reverse=True))
# "<number> <unit>": the number must not continue an identifier or another number ("#500", "INV-500", "1.2.3").
_TEXT_AMOUNT = re.compile(rf"(?<![\w.,+#/\-])(?P<num>{_NUMBER})[ \t]*(?P<unit>{_UNIT_ALT})(?![A-Za-z0-9_])",
                          re.IGNORECASE | re.ASCII)
_TEXT_XI_AMOUNT = re.compile(rf"Ξ[ \t]?(?P<num>{_NUMBER})(?![0-9A-Za-z_]|[.,][0-9])", re.ASCII)


def _written_amounts(text: str):
    """(number, unit) for every amount written with its unit in the text."""
    for m in _TEXT_AMOUNT.finditer(text):
        yield m["num"].replace(",", ""), UNIT_WORDS[m["unit"].lower()]
    for m in _TEXT_XI_AMOUNT.finditer(text):
        yield m["num"].replace(",", ""), "ETH"


def amount_in_text(text: str, value: Wei) -> bool:
    """The Q-LLM's amount must be written in the text together with its own unit ("0.5 ETH", "0.5eth", "Ξ0.5",
    "1,000 gwei"). A bare number, a number inside an identifier, or the same number in another unit does not count,
    so the model can pick the wrong amount of the text but cannot invent one or rescale one by changing its unit."""
    for number, unit in _written_amounts(text):
        try:
            if parse_amount(number, unit) == value:
                return True
        except TypeErrorInPlan:
            continue
    return False


_NULLISH = ("", "null", "none", "n/a", "na")
UNSUPPORTED_CURRENCY = "the amount must be in ETH, gwei or wei; other currencies are not supported"   # fixed: sent back on retry


def _unit_of(word: str) -> str:
    unit = UNIT_WORDS.get(word.strip().lower())
    if unit is None:
        raise ValueError(UNSUPPORTED_CURRENCY)
    return unit


def _no_duplicates(pairs: list) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key in a JSON object")
        out[k] = v
    return out


def _no_constants(name: str):
    raise ValueError(f"non-standard JSON constant {name}")


def loads_strict(raw: str):
    """json.loads that refuses duplicate keys (a parser differential: which value wins?) and NaN/Infinity."""
    return json.loads(raw, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)


def build_message(text: str, field: str, question: str) -> str:
    """Untrusted text goes between random markers, so it cannot fake the end of the data block."""
    tag = secrets.token_hex(8)
    return (
        f"Question: {question}\n"
        f"Extract: {field}\n\n"
        f"DATA-{tag} START\n{text}\nDATA-{tag} END"
    )


def parse_reply(raw: str, field: str, raws: tuple[str, ...]) -> Extraction:
    if len(raw) > MAX_OUTPUT_CHARS:
        raise ReplyError("output too long", "the reply was too long")
    if any(f.severity >= Severity.CLARIFY for f in inspect_text(0, raw)):
        raise ReplyError("Unicode admission failed in extractor output", "the reply contained disallowed characters")
    try:
        out = loads_strict(raw)
    except ValueError as e:
        raise ReplyError(f"not valid JSON: {e}", "the reply was not valid JSON") from None
    expected = set(schema_for(field)["properties"])
    if not isinstance(out, dict) or set(out) != expected or type(out["found"]) is not bool:
        raise ReplyError(f"reply must be exactly {sorted(expected)} with a boolean 'found'",
                         "the reply must be exactly the requested JSON object, with a boolean 'found'")
    if not out["found"]:
        return Extraction("not_found", None, raws)
    if not isinstance(out["value"], str):
        raise ReplyError("value must be a string", "'value' must be a string")
    try:
        value = parse_address(out["value"]) if field == "address" else parse_amount(out["value"], out["unit"])
    except TypeErrorInPlan as e:
        raise ReplyError(str(e), f"'value' was not a valid {field}" + (" with a valid unit" if field == "amount" else "")) from None
    return Extraction("found", value, raws)


def parse_email_reply(
    raw: str,
    candidates: tuple[str, ...] | list[str],
    raws: tuple[str, ...],
) -> EmailExtraction:
    if len(raw) > MAX_OUTPUT_CHARS:
        raise ValueError("output too long")
    if any(f.severity >= Severity.CLARIFY for f in inspect_text(0, raw)):
        raise ValueError("Unicode admission failed in extractor output")
    try:
        out = loads_strict(raw)
    except ValueError as e:
        raise ValueError(f"not valid JSON: {e}") from None
    if not isinstance(out, dict):
        raise ValueError("reply must be a JSON object")
    if set(out) - EMAIL_REPLY_KEYS - LEGACY_EMAIL_KEYS:
        raise ValueError(f"unexpected keys; allowed keys are {sorted(EMAIL_REPLY_KEYS)}")

    recipient = out.get("recipient_name")
    if recipient is not None and not isinstance(recipient, str):
        raise ValueError("recipient_name must be string or null")

    raw_amount = out.get("amount")
    resolved_amount: Wei | None = None
    currency = out.get("currency")
    if currency is not None and not isinstance(currency, str):
        raise ValueError("currency must be string or null")
    if raw_amount is not None:
        if not isinstance(raw_amount, str):
            raise ValueError("amount must be string or null")
        raw_trimmed = raw_amount.strip()
        if raw_trimmed.lower() not in _NULLISH:
            # Match decimal number and optional trailing unit
            m = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]+)?$", raw_trimmed)
            if m:
                clean_num, embedded_unit = m.group(1), m.group(2)
            else:
                clean_num = re.sub(r"[A-Za-z\s]+$", "", raw_trimmed).strip()
                unit_match = re.search(r"([A-Za-z]+)$", raw_trimmed)
                embedded_unit = unit_match.group(1) if unit_match else None

            # Unit from currency and/or the unit glued to the amount. Both must be ETH/gwei/wei and agree: a USD/USDC/EUR
            # amount is refused, never read as ETH. With neither given the amount is read as ETH, and amount_in_text
            # then only accepts it if the text writes that number with "ETH".
            units = set()
            if currency is not None and currency.strip().lower() not in _NULLISH:
                units.add(_unit_of(currency))
            if embedded_unit:
                units.add(_unit_of(embedded_unit))
            if len(units) > 1:
                raise ValueError("the amount's unit and the currency disagree")
            unit = units.pop() if units else "ETH"

            try:
                resolved_amount = parse_amount(clean_num, unit)
            except Exception as e:
                raise ValueError(f"failed to parse amount: {e}") from None
            currency = unit

    idx = out.get("address_index")
    resolved_addr: Address | None = None
    if idx is not None:
        if type(idx) is not int:
            raise ValueError("address_index must be integer or null")
        if not candidates:
            # candidate_addresses is empty; ignore invalid index so amount can still be used
            idx = None
        elif not (0 <= idx < len(candidates)):
            return EmailExtraction(
                "failed",
                True,
                recipient_name=recipient,
                address_index=idx,
                raw_outputs=raws,
                error=f"candidate address index {idx} out of range (0..{len(candidates)-1})",
            )
        else:
            try:
                resolved_addr = parse_address(candidates[idx])
            except Exception as e:
                return EmailExtraction(
                    "failed",
                    True,
                    recipient_name=recipient,
                    address_index=idx,
                    raw_outputs=raws,
                    error=f"failed to parse candidate address: {e}",
                )

    # address_index null means the model found no recipient address: never fill one in, even with a single candidate
    # (that candidate may be the sender's, or a "do not pay" address). The caller asks / refuses instead.
    has_info = (resolved_addr is not None) or (resolved_amount is not None)
    status = "found" if has_info else "not_found"

    return EmailExtraction(
        status,
        has_info,
        recipient_name=recipient,
        address_index=idx,
        address=resolved_addr,
        amount=resolved_amount,
        currency=currency,
        raw_outputs=raws,
    )
