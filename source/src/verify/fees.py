"""Bind a model-proposed fee guard to the user's fee clause and payment branches."""

import re
from dataclasses import dataclass

from core import Segment, Source, TypeErrorInPlan, parse_address

from . import cues
from .effects import AddrLit, Contact, FeeQuote, TokenAmt
from .readback import normalize
from .sketch import _phrase, build_sketch

FEE_REFERENCE = _phrase(("fee", "fees", "gas", "gas cost", "network cost", "transaction cost"))
_ELSE = _phrase(cues.OTHERWISE_CUES)
_UNSUPPORTED = re.compile(r"\b(?:per|price|rate|and|or|until|wait|usd|dollars?)\b|[%$]", re.I)


FALLBACK_RECIPIENT_QUESTION = "Who should receive the fallback payment?"
FALLBACK_RECIPIENT_SLOT = "fee_fallback_recipient"


def _otherwise_markers(sketch, view):
    return [(i, m.start()) for i in sketch.user_segments for m in _ELSE.finditer(view[i].text)]


def fallback_amount_end(request, contacts):
    """Find the insertion point only for an unambiguous, unnamed fallback payment."""
    view = [Segment(Source.USER, request)]
    sketch = build_sketch(view, contacts)
    markers = _otherwise_markers(sketch, view)
    if len(markers) != 1 or len(sketch.conditions) != 1 or not FEE_REFERENCE.search(sketch.conditions[0].text):
        return None
    _, offset = markers[0]
    verbs = [v for v in sketch.send_verbs if v.start >= offset]
    amounts = [n.token for n in sketch.amounts if n.token.start >= offset and n.in_send_clause]
    if len(verbs) != 1 or verbs[0].negated or verbs[0].question or verbs[0].reported or len(amounts) != 1:
        return None
    if not any(m.start < offset for m in sketch.recipients) or any(m.start >= offset for m in sketch.recipients):
        return None
    end = amounts[0].end
    # An existing unknown recipient needs an edit rather than a second "to" in the branch.
    if request[end:].strip() not in ("", ".", "!"):
        return None
    return end


def fill_fallback_recipient(request, answer, contacts, end):
    """Insert one user-selected address or saved contact into the verified missing slot."""
    from agent.answer_merge import MAX_REQUEST_CHARS, NotMerged

    recipient = re.sub(r"^to\s+", "", answer.strip(), flags=re.I).rstrip(".").strip()
    name = next((name for name in contacts if recipient.casefold() == name.casefold()), None)
    if name is None:
        try:
            name = str(parse_address(recipient))
            if int(name, 16) == 0:
                raise ValueError("zero address")
        except (ValueError, TypeErrorInPlan):
            raise NotMerged("Enter one saved contact or a valid nonzero Ethereum address.") from None
    updated = request[:end] + " to " + name + request[end:]
    if len(updated) > MAX_REQUEST_CHARS:
        raise NotMerged("That recipient could not be placed safely. Edit the fallback payment and try again.")
    return updated


class FeeInputRequired(ValueError):
    """The request needs a user edit before replanning."""


@dataclass(frozen=True)
class FeeGuard:
    quote: str
    when_true: str | None
    to: str
    amount: str
    threshold: str
    operator: str


def validate_fee_guard(plan, walk, sketch, view):
    effects = walk.effects
    clauses = sketch.conditions
    if len(clauses) != 1 or not FEE_REFERENCE.search(clauses[0].text) or not sketch.wants_send:
        raise ValueError("Identify one total network fee condition for the payment.")
    clause = clauses[0]
    qualifiers = re.sub(r"\bor (?:less|more)\b", "", clause.text, flags=re.I)
    if _UNSUPPORTED.search(qualifiers):
        raise ValueError("Use one comparison against the total network fee in ETH, gwei or wei.")
    else_markers = _otherwise_markers(sketch, view)
    if len(else_markers) > 1:
        raise ValueError("Use at most one fallback branch.")
    boundary = else_markers[0] if else_markers else None

    def fallback(segment, offset):
        return boundary is not None and (segment, offset) >= boundary

    if boundary and any(fallback(v.segment, v.start) and not v.negated for v in sketch.send_verbs):
        if not any(fallback(m.segment, m.start) for m in sketch.recipients):
            raise FeeInputRequired(FALLBACK_RECIPIENT_QUESTION)

    if len(effects) not in (2, 3) or effects[0].kind != "read_fee" or any(e.kind != "send" for e in effects[1:]):
        raise ValueError("Use one network fee quote followed only by the conditional payment branches.")
    if any(s["op"] not in ("address", "contact", "amount", "call", "compare")
           or ("when" in s and s["op"] != "call") for s in plan["steps"]):
        raise ValueError("Use explicit amounts and recipients for each fee-conditioned payment.")

    quote, *sends = effects
    steps = {step["id"]: step for step in plan["steps"]}
    if quote.conditions or any(len(e.conditions) != 1 for e in sends):
        raise ValueError("Every payment branch must depend on the same single network fee comparison.")
    guard = sends[0].conditions[0]
    cmp = walk.values[guard.step_id]
    fee, threshold, normalized_operator = normalize(cmp)
    if not isinstance(fee, FeeQuote) or fee.step_id != quote.step_id or not isinstance(threshold, TokenAmt):
        raise ValueError("Compare the transfer's network fee with the stated threshold. A balance cannot measure fees.")

    numbers = {(n.segment, n.token.start, n.token.end): n for n in sketch.amounts}
    limits = [n for n in sketch.amounts if n.segment == clause.segment
              and clause.start <= n.token.start < n.token.end <= clause.end]
    if len(limits) != 1 or (threshold.segment, threshold.start, threshold.end) != (
        limits[0].segment, limits[0].token.start, limits[0].token.end
    ):
        raise ValueError("Use the fee threshold and unit written in the condition.")
    before = view[clause.segment].text[clause.start:threshold.start]
    op = clause.op or ("eq" if re.search(r"\bis\s*$", before, re.I) else None)
    if op is None:
        raise ValueError("State the exact fee comparison, such as below, at most, or equal to.")
    if normalized_operator != op:
        raise ValueError(f"The fee condition uses '{op}' with the quote on the left and the threshold on the right.")

    verbs = sketch.send_verbs
    if len(verbs) != len(sends) or any(v.negated or v.reported or v.question for v in verbs):
        raise ValueError("Each branch needs one affirmative payment instruction.")
    amounts = [n for n in sketch.numbers if not n.in_condition]
    if len(amounts) != len(sends) or len(sends) != 1 + bool(boundary):
        raise ValueError("Give one explicit transfer amount per branch.")

    primary_args = None
    true_step = None
    seen = set()
    for send in sends:
        condition, = send.conditions
        to, amount = send.args["to"], send.args["amount"]
        if not isinstance(to, (AddrLit, Contact)) or not isinstance(amount, TokenAmt) or amount.wei.value <= 0:
            raise ValueError("Each branch needs an explicit ETH amount and a saved recipient or address.")
        token = numbers.get((amount.segment, amount.start, amount.end))
        if token is None or token.in_condition or not token.in_send_clause:
            raise ValueError("The payment amount must come from its branch and include an ETH, gwei or wei unit.")
        is_else = fallback(amount.segment, amount.start)
        branch_recips = [m for m in sketch.recipients if fallback(m.segment, m.start) == is_else]
        recipient_kind, recipient_key = ("contact", to.key) if isinstance(to, Contact) else ("address", to.hex.lower())
        if len(branch_recips) != 1 or (branch_recips[0].kind, branch_recips[0].key, branch_recips[0].segment) != (
            recipient_kind, recipient_key, amount.segment
        ):
            raise ValueError("Specify which recipient should receive each branch's payment.")
        if is_else in seen or sum(fallback(v.segment, v.start) == is_else for v in verbs) != 1:
            raise ValueError("Match each payment to its own branch.")
        seen.add(is_else)
        if condition.step_id != cmp.step_id or condition.negated != (is_else != clause.negative):
            raise ValueError("Match each payment to the correct outcome of the fee comparison.")
        if not is_else:
            primary_args = send.args
        if not condition.negated:
            true_step = send.step_id

    if quote.args != primary_args:
        raise ValueError("Quote the exact recipient and amount of the primary payment.")
    args = steps[quote.step_id]["args"]
    threshold_side = "a" if isinstance(cmp.a, TokenAmt) else "b"
    return FeeGuard(quote.step_id, true_step, args["to"]["ref"], args["amount"]["ref"],
                    steps[cmp.step_id][threshold_side]["ref"], normalized_operator)
