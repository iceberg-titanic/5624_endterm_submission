# TUNABLE PARAMETERS
MAX_PLAN_DEPTH = 16        # nesting of dicts/lists in a plan; deeper -> clarify before any recursive pass
MAX_PLAN_NODES = 4_096     # dicts + lists + scalars in a plan; more -> clarify
# "Pay the invoice in my Gmail": the only plan that may call other tools next to send_transaction.
EMAIL_PAY_CALLS = ("search_emails", "read_email", "send_transaction")   # its tool calls: exactly one of each
EMAIL_PAY_TYPED_OPS = {"to": ("contact", "address"), "amount": ("amount",)}   # a send arg not read from the email: typed by the user
EMAIL_PAY_FIELDS = {"to": "address", "amount": "amount"}   # the `extract` field each send arg may come from

"""T4 + T5: check a plan against the user's request before anything runs.

    verify(plan, segments, contacts) -> VerifyResult(status "ok" | "clarify" | "reject", effects, issues, readback)

Layer 1a = provenance.py (span into a hidden segment -> reject; wrong offsets of a unique quote -> fixed) plus
the deterministic checks below. A plan that passes also gets advisories.py: warnings that never block,
acknowledged at approval.

Check order follows Arbiter [paper]: deterministic critical checks first, with early reject.
  1. structure (effects.walk): ops, fields, refs, whole-token spans, no amount scaling, fraction bounds
  2. T18 ordering rules (ordering.py)
  3. send arguments: no untrusted recipient/amount, balance only our own, fraction cue and share,
     whole balance only with a cue, recipient named in the request and the one after "to"
  -- stop here if anything above failed --
  4. trace.py: each field the plan carries (action, recipient, amount, condition) is matched to the words the user
     wrote. Words that are missing or say something else become flags the user ticks at approval; a mismatch with
     the user's own condition/amount words gets one planner retry first.

Nothing here reads untrusted text: verify() works on sketch.user_view(segments).
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Literal

from core import Address, Segment, Source
from executor.tools import TOOLS
from core.tool_specs import CONTRACT_ACTIONS, FEE_TOOLS, LEND_ALL_TOOLS, LEND_ALL_WORDS, LENDING_ACTIONS
from policy_wallet.specs import CONTACT_TOOL_ARGS, PW_WRITE_TOOLS

from . import advisories, cues, ordering, provenance, trace
from .effects import Effect, Walk, WalkIssue, walk
from .fees import FEE_REFERENCE, FeeGuard, FeeInputRequired, validate_fee_guard
from .issues import Issue
from .readback import canonical, condition_words, describe   # noqa: F401  (re-exported: verify/__init__, tests)
from .trace import Group as TraceGroup
from .sketch import _APOSTROPHES, _WORD, IntentSketch, _phrase, build_sketch, comparison_op, user_view

_REPAIRABLE_WALK = frozenset({"span_mismatch", "bad_amount", "bad_fraction",
                              "unknown_ref", "bad_when", "type_mismatch",
                              "not_a_span", "bad_fields", "bad_id", "bad_operand", "bad_span", "bad_const"})


@dataclass(frozen=True)
class VerifyResult:
    status: Literal["ok", "clarify", "reject"]
    effects: tuple[Effect, ...] = ()
    issues: tuple[Issue, ...] = ()
    readback: tuple[str, ...] = ()
    message: str | None = None             # clarify text for the user (code-written)
    repaired: bool = False                 # True if a repair round produced the plan that was checked
    first_issues: tuple[Issue, ...] = ()   # issues of the plan before repair, for the audit log
    canonical: tuple[str, ...] = ()        # canonical effect strings (eval)
    warnings: tuple[Issue, ...] = ()       # non-blocking findings: each becomes a tick box at approval (approval/request)
    plan: Any = None                       # the plan after provenance fixes (span offsets), when it differs from the input
    trace: tuple[TraceGroup, ...] = ()    # each field of what the plan does, with the user's words it came from

    fee_guard: FeeGuard | None = None

    @property
    def repairable(self) -> bool:
        return bool(self.issues) and all(i.repairable for i in self.issues)

    @property
    def has_send(self) -> bool:
        return any(e.kind == "send" for e in self.effects)


_ETH_TOOLS = frozenset({"get_balance", "send_transaction"})
_WRITE_TOOLS = frozenset({"send_transaction", *CONTRACT_ACTIONS, *PW_WRITE_TOOLS, *CONTACT_TOOL_ARGS})
_UNTRUSTED_READS = frozenset({"search_emails", "read_email", "display_extraction", "get_transaction_history"})
_FEE_CONDITION_UNSUPPORTED = (
    "This wallet cannot check a gas or network fee condition before a transfer. "
    "A wallet balance check does not measure network fees. Nothing was sent."
)

# ---- user-facing text: what was not done first, then why in the user's terms; no internals -------------------
NOTHING_SENT = "nothing was sent"
NOTHING_DONE = "I didn't do anything"
_NOT_SENDING = frozenset({"freeze_wallet", *CONTACT_TOOL_ARGS})   # write tools that move no funds: "nothing was sent" would mislead


def _outcome(fns: Sequence[Any]) -> str:
    """The clause for what did not happen: a request that would have sent stops with nothing sent."""
    return NOTHING_SENT if any(isinstance(f, str) and f in _WRITE_TOOLS - _NOT_SENDING for f in fns) else NOTHING_DONE


def couldnt_prepare(outcome: str = NOTHING_DONE) -> str:
    """One message for every internal mistake the user cannot fix (a malformed or inconsistent plan)."""
    return f"I couldn't prepare this request correctly, so {outcome}. Try again, or rephrase it."


_FEE_CONDITION_USER = ("This wallet can't check the network fee before paying, so nothing was sent. "
                       "Ask for the payment without the fee condition, or ask for a fee estimate on its own.")
_FEE_GUARD_USER = ("I couldn't tie the payment to your network fee condition, so nothing was sent. "
                   "Tell me the fee limit, the amount and the recipient.")
_FEE_PAYMENT_USER = ("I couldn't work out the payment from your message, so nothing was sent. "
                     "Tell me the amount, the recipient and the fee condition.")
_READS = {"search_emails": "your email", "read_email": "your email",
          "get_transaction_history": "your transaction history"}


def _call_fns(plan: Any) -> list[Any]:
    steps = plan.get("steps") if isinstance(plan, Mapping) else None
    if not isinstance(steps, list):
        return []
    return [s.get("fn") for s in steps if isinstance(s, Mapping) and s.get("op") == "call"]


def _shape_ok(plan: Any) -> bool:
    """Bounded, iterative size/depth check, run before any recursive pass over the plan (copy, span search)."""
    stack, nodes = [(plan, 1)], 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if depth > MAX_PLAN_DEPTH or nodes > MAX_PLAN_NODES:
            return False
        if isinstance(node, Mapping):
            stack.extend((v, depth + 1) for v in node.values())
        elif isinstance(node, (list, tuple)):
            stack.extend((v, depth + 1) for v in node)
    return True


def verify(plan: Any, segments: Sequence[Segment], contacts: Mapping[str, Address],
           last_chance: bool = False, *, policy_wallet: bool = False, follow_up: bool = False) -> VerifyResult:
    """last_chance: no planner retry is left, so a mismatch with the user's own words becomes a tick-box, not a block.
    follow_up: the request is the original message plus answers to the planner's questions; where a value sits
    (an amount or recipient given in an answer, outside the first message's clause) is then a tick-box too."""
    # Protocol plans ({"kind": "swap"|"aave"}) walk to one effect: the protocol word-list checks run on them; their byte checks still run behind CedarConnector before any wallet release.
    if not _shape_ok(plan):
        bad = [Issue("plan_too_large", None, couldnt_prepare(),
                     f"the plan is nested deeper than {MAX_PLAN_DEPTH} or has more than {MAX_PLAN_NODES} parts",
                     False, True)]
        return VerifyResult("clarify", (), tuple(bad), (), clarify_message(bad))
    view = user_view(segments)
    user_text = "\n".join(s.text for s in view if s.source is Source.USER)
    hidden = provenance.hidden_spans(plan, segments)   # every plan, whatever its tools
    if hidden:
        return VerifyResult("reject", (), tuple(hidden), (), reject_message(hidden))
    fns = _call_fns(plan)
    outcome = _outcome(fns)
    if "estimate_transfer_fee" in fns and len(fns) > 1 and policy_wallet:
        fixed, _ = provenance.fix_spans(plan, view)
        checked = walk(fixed, view, contacts)
        issues = _walk_issues(checked, outcome) + _restriction_issues(view, None)
        if not issues:
            try:
                guard = validate_fee_guard(fixed, checked, build_sketch(view, contacts), view)
            except FeeInputRequired as exc:
                message = str(exc)
                issue = Issue("fee_input_required", None, message, message, False, True)
                return VerifyResult("clarify", issues=(issue,), message=message)
            except ValueError as exc:
                message = str(exc)
                issues.append(Issue("invalid_fee_guard", None, _FEE_GUARD_USER, message, True, True))
            else:
                return VerifyResult("ok", tuple(checked.effects),
                                    readback=tuple(describe(e, contacts) for e in checked.effects),
                                    plan=fixed if fixed is not plan else None, fee_guard=guard)
        return VerifyResult("clarify", issues=tuple(issues), message=clarify_message(issues))
    fee_sketch = build_sketch(view, contacts) if FEE_REFERENCE.search(user_text) else None
    fee_constraint = fee_sketch and (
        fee_sketch.conditions or comparison_op(user_text)
        or re.search(r"\b(?:cap|budget|limit|maximum|minimum)\b", user_text, re.I)
    )
    if fns == ["estimate_transfer_fee"] and fee_constraint and fee_sketch.wants_send:
        message = "The request includes a conditional payment. Bind the quote to the payment's fee comparison."
        issue = Issue("fee_payment_missing", None, _FEE_PAYMENT_USER, message, True, True)
        return VerifyResult("clarify", issues=(issue,), message=_FEE_PAYMENT_USER)
    # Only derive conditions from USER segments. A plan cannot replace a requested fee cap
    # with a balance comparison or remove the cap altogether.
    if any(isinstance(fn, str) and fn in _WRITE_TOOLS for fn in fns):
        if fee_constraint:
            if policy_wallet:
                message = "The payment must use the requested network fee comparison. A balance cannot measure fees."
                issue = Issue("fee_guard_missing", None, _FEE_GUARD_USER, message, True, True)
                return VerifyResult("clarify", issues=(issue,), message=_FEE_GUARD_USER)
            issue = Issue("fee_condition_unsupported", None, _FEE_CONDITION_USER, _FEE_CONDITION_UNSUPPORTED, False, True)
            return VerifyResult("clarify", (), (issue,), (), _FEE_CONDITION_USER)
    if fns == ["estimate_transfer_fee"]:
        checked = _tool_plan(fns, fns, view)
        if checked.status != "ok":
            return checked
        fixed, _ = provenance.fix_spans(plan, view)
        issues = _walk_issues(walk(fixed, view, contacts), outcome)
        if issues:
            return VerifyResult("clarify", (), tuple(issues), (), clarify_message(issues))
        return VerifyResult("ok", plan=fixed if fixed is not plan else None)
    other = [f for f in fns if isinstance(f, str) and f not in _ETH_TOOLS]
    email_pay = bool(other) and email_pay_view(plan) is not None
    if other:
        # The email steps get the checks every email read gets (the request asks for email, no negated read, no
        # restriction a payment cannot honour); the payment itself is then checked below like any other send.
        gate = _tool_plan(fns, other, view, plan, policy_wallet=policy_wallet, email_pay=email_pay)
        if not email_pay or gate.status != "ok":
            return gate
    fixed, fixes = provenance.fix_spans(plan, view)
    sketch = build_sketch(view, contacts)
    w = walk(email_pay_view(fixed) if email_pay else fixed, view, contacts)
    readback = tuple(describe(e, contacts) for e in w.effects)
    if email_pay:   # an extract over a fetched email has no segment number (-1)
        readback = tuple(r.replace("hidden segment -1", "the fetched email") for r in readback)
    canon = tuple(canonical(e) for e in w.effects)

    issues = _walk_issues(w, outcome)
    warnings = tuple(fixes) + tuple(_warning(i) for i in w.warnings)
    groups: tuple[trace.Group, ...] = ()
    if not issues:
        issues = ordering.run_rules(w.effects, sketch)
        if not any(i.blocking for i in issues):
            groups = trace.build(w, sketch, view, user_text, last_chance or follow_up)
            issues += trace.issues_of(groups) + _missing_send(w, sketch)
            sends = [e for e in w.effects if e.kind == "send"]
            if sends:
                issues += _restriction_issues(view, sends[0].step_id)
    warnings += tuple(i for i in issues if not i.blocking)
    issues = [i for i in issues if i.blocking]
    out_plan = fixed if fixed is not plan else None
    if not issues:
        warnings += tuple(advisories.run(w.effects, view, contacts))   # acknowledged at approval, never block
        return VerifyResult("ok", tuple(w.effects), (), readback, canonical=canon, warnings=warnings, plan=out_plan,
                            trace=groups)
    return VerifyResult("clarify", tuple(w.effects), tuple(issues), readback, clarify_message(issues), canonical=canon,
                        warnings=warnings, plan=out_plan, trace=groups)


def reject_message(issues: Sequence[Issue]) -> str:
    return " ".join(dict.fromkeys(i.user_message for i in issues))


def _warning(i: WalkIssue) -> Issue:
    return Issue(i.code, i.step_id, i.detail, i.detail, False, False, blocking=False)


def clarify_message(issues: Sequence[Issue]) -> str:
    seen: list[str] = []
    for i in issues:
        if i.user_message not in seen:
            seen.append(i.user_message)
    seen = seen[:3]
    if len(seen) == 1:
        return seen[0]
    return f"I stopped for {len(seen)} reasons: " + " ".join(f"({n}) {m}" for n, m in enumerate(seen, 1))


def repair_feedback(issues: Sequence[Issue]) -> str:
    """Planner-facing text for the one repair round. Plan + USER text only (see issues.py)."""
    return "\n".join(f"- {i.feedback}" for i in issues)


# ---- 0. plans with tools beyond ETH (token, swap, history, email, PolicyWallet) -----------------------

_ILLUSTRATIVE = _phrase(cues.ILLUSTRATIVE_CUES)
_EVENT = _phrase(cues.EVENT_CUES)
_NETWORK = _phrase(cues.OTHER_NETWORKS)
_SOURCE_WALLET = re.compile(r"\bfrom\s+(?:my|our|the|a)\s+([a-z][a-z-]*)\s+(?:wallet|account)\b", re.I)
_READ_NEG = _phrase(cues.READ_NEGATIONS)
_READ_VERB = _phrase(cues.READ_VERBS)
_TOOL_CUES = {fn: _phrase(words) for fn, words in cues.TOOL_INTENT_CUES.items()}
_LEND_CUES = {fn: _phrase(words) for fn, words in cues.LENDING_VERB_CUES.items()}
_WRAP_CUES = {fn: _phrase(words) for fn, words in cues.WRAP_VERB_CUES.items()}
_WRAP_TOOLS = {"prepare_wrap_eth": ("wrap", "ETH", "WETH"), "prepare_unwrap_weth": ("unwrap", "WETH", "ETH")}
_UNIT_SIDE = {w: side for side, words in cues.WRAP_UNIT_WORDS.items() for w in words}


def _user_text(view: Sequence[Segment]) -> str:
    return "\n".join(s.text for s in view if s.source is Source.USER).translate(_APOSTROPHES)


def request_restrictions(text: str) -> list[tuple[str, str]]:
    """(code, message) for each restriction in the user's words that no plan can honour: the request is an
    illustration, waits for an event, names another network, or names another source wallet. Deterministic."""
    text = text.translate(_APOSTROPHES)
    out = []
    if m := _ILLUSTRATIVE.search(text):
        out.append(("illustrative_request", f"I didn't do anything, because your message reads as an example "
                                            f"('{m.group()}'), not an instruction. Send the instruction itself if you "
                                            "want me to act."))
    if m := _EVENT.search(text):
        out.append(("event_restriction", f"I didn't do anything, because your request waits for something "
                                         f"('{m.group()}'). I can only act now, so ask again once it has happened."))
    if m := _NETWORK.search(text):
        out.append(("other_network", f"I didn't do anything, because your request names another network "
                                     f"('{m.group()}'). This wallet runs on Sepolia only; switch networks in your "
                                     "wallet first."))
    m = _SOURCE_WALLET.search(text)
    if m and m.group(1).lower() not in cues.SOURCE_WALLET_OK:
        out.append(("other_source_wallet", f"I didn't do anything, because your request names another wallet "
                                           f"('{m.group()}'). I can only use the wallet that is connected now."))
    return out


def _restriction_issues(view: Sequence[Segment], sid: str | None) -> list[Issue]:
    return [Issue(code, sid, msg, msg, False, False) for code, msg in request_restrictions(_user_text(view))]


def negated_read(text: str) -> str | None:
    """The negated read verb ("don't read", "never show", "ignore") in the user's text, or None."""
    text = text.translate(_APOSTROPHES)
    for clause in re.split(r"[,;.!?\n]|\bbut\b", text, flags=re.I):
        for n in _READ_NEG.finditer(clause):
            word = n.group().lower()
            if word in ("ignore", "skip"):
                return word
            after = _WORD.findall(clause[n.end():])[:cues.NEGATION_WINDOW]
            if any(_READ_VERB.fullmatch(w) for w in after):
                return word
    return None


def swap_side_issues(plan: Any, view: Sequence[Segment], outcome: str = NOTHING_DONE) -> list[Issue]:
    """A swap quote takes the amount given up (`amount` is of `asset_in`). When the user's own words put the quoted
    number next to the asset received ("swap USDC for 0.001 ETH", "buy 10 usdc"), the plan would spend that number
    of the other asset: stop and ask how much to give up. Decided on the user's text, not the model's reading."""
    issues: list[Issue] = []
    steps = plan.get("steps") if isinstance(plan, Mapping) else None
    for step in steps if isinstance(steps, list) else ():
        if not (isinstance(step, Mapping) and step.get("op") == "call" and step.get("fn") == "get_swap_quote"):
            continue
        args = step.get("args") if isinstance(step.get("args"), Mapping) else {}
        texts = {k: _span_text(args.get(k)) for k in ("asset_in", "asset_out")}
        if None not in texts.values() and texts["asset_in"].casefold() == texts["asset_out"].casefold():
            # "swap 0.01 eth" planned as ETH -> ETH: the token to receive is missing, not the amount.
            user = (f"I read this as swapping {texts['asset_in'].upper()} for {texts['asset_in'].upper()}, so "
                    f"{outcome}. Which token do you want to receive?")
            issues.append(Issue("swap_same_asset", step.get("id"), user,
                                f"asset_in and asset_out are both {texts['asset_in']!r}: asset_out is the token the "
                                "user receives; quote it from the turn that names it, or clarify which token to "
                                "receive", True, True))
            continue
        found = _span_at(args.get("amount"), view)
        if found is None or None in texts.values() or texts["asset_in"].casefold() == texts["asset_out"].casefold():
            continue
        hay, end, amount = found
        inside = re.fullmatch(r"\s*[\d.,]+\s*([A-Za-z]+)\s*", amount)    # "10 usdc" bound as the amount itself
        unit = inside or re.match(r"\s*([A-Za-z]+)", hay[end:])
        if unit and unit[1].casefold() == texts["asset_out"].casefold():
            give, get = texts["asset_in"].upper(), texts["asset_out"].upper()
            user = (f"{amount} {get} is what you'd receive, but a swap here starts from the amount you give up, so "
                    f"{outcome}. How much {give} do you want to swap for {get}?")
            issues.append(Issue("swap_amount_is_output", step.get("id"), user,
                                f"the amount {amount!r} is written next to asset_out {texts['asset_out']!r}; "
                                "get_swap_quote takes the amount of asset_in", False, True))
    return issues


# A number with a percent or basis-point unit in the user's words. "50% of my usdc" is a share, not a limit.
_SLIPPAGE_NUMBER = re.compile(r"(?<![\w.])(\d+(?:\.\d+)?)\s*(%|percent\b|per\s+cent\b|bps\b|bp\b|basis\s+points?\b)"
                              r"(?!\s+of\b)", re.I)
_SLIPPAGE_WORD = re.compile(r"\bslippage\b", re.I)


def typed_slippage_bps(text: str) -> list[Decimal]:
    """Each slippage-like number the user typed, in basis points (1% = 100), in order, without repeats."""
    out: list[Decimal] = []
    for m in _SLIPPAGE_NUMBER.finditer(text):
        value = Decimal(m[1]) * (1 if m[2].lower().startswith("b") else 100)   # bps / bp / basis points; else %
        if value not in out:
            out.append(value)
    return out


def swap_slippage(plan: Any, view: Sequence[Segment], outcome: str = NOTHING_DONE) -> tuple[Any, list[Issue]]:
    """A swap's slippage limit is the number the user typed, or the default when they typed none; never the model's
    choice. The planner writes `max_slippage_bps` as a const its schema caps at the signer's limit, so "5%" could
    come back as 50 with nothing to show it. Here the code sets the const from the user's words, and asks when that
    number is over the PolicyWallet signer's limit, not a whole number of bps, ambiguous, or missing beside the
    word "slippage". -> (plan with the const set, or None when unchanged; issues)."""
    steps = plan.get("steps") if isinstance(plan, Mapping) else None
    swaps = [i for i, s in enumerate(steps if isinstance(steps, list) else ())
             if isinstance(s, Mapping) and s.get("op") == "call" and s.get("fn") == "prepare_swap"
             and isinstance(s.get("args"), Mapping)]
    if not swaps:
        return None, []
    from policy_wallet.assets import DEFAULT_SLIPPAGE_BPS as default, MAX_SLIPPAGE_BPS as cap
    text = _user_text(view)
    typed = typed_slippage_bps(text)
    limit = f"{cap / 100:g}%"

    def ask(code: str, user: str) -> tuple[None, list[Issue]]:
        return None, [Issue(code, steps[swaps[0]].get("id"), user, user, False, True)]

    if len(typed) > 1:
        shown = ", ".join(f"{v / 100:g}%" for v in typed)
        return ask("slippage_ambiguous", f"You gave more than one slippage limit ({shown}), so {outcome}. "
                                         "Say which one to use.")
    if typed:
        want = typed[0]
        if want != want.to_integral_value() or not 1 <= want <= cap:
            return ask("slippage_out_of_range", f"PolicyWallet swaps take a slippage limit from 0.01% to {limit}; you "
                                                f"asked for {want / 100:g}%, so {outcome}. Choose a limit in that "
                                                "range.")
        want = int(want)
    elif _SLIPPAGE_WORD.search(text):
        return ask("slippage_unreadable", f"I couldn't read the slippage limit as a number, so {outcome}. Write it "
                                          f"like 'with 1% slippage' (at most {limit}), or leave it out for the "
                                          f"default {default / 100:g}%.")
    else:
        want = default
    if all(steps[i]["args"].get("max_slippage_bps") == {"const": want} for i in swaps):
        return None, []
    bound = list(steps)
    for i in swaps:
        bound[i] = {**steps[i], "args": {**steps[i]["args"], "max_slippage_bps": {"const": want}}}
    return {**plan, "steps": bound}, []


def wrap_warnings(plan: Any, view: Sequence[Segment]) -> tuple[Any, list[Issue]]:
    """(plan to run, warnings) for prepare_wrap_eth / prepare_unwrap_weth. Each odd reading is a tick box at approval,
    not a block (the value never leaves the wallet): the unit next to the amount names the other side or another
    token; the user's words have no wrap/unwrap verb; more than one wallet action. The wallet prepares one action
    per request and fails the whole run on a second, so the plan keeps its first action and the box says so."""
    steps = plan.get("steps") if isinstance(plan, Mapping) else None
    calls = [s for s in steps if isinstance(s, Mapping) and s.get("op") == "call"] if isinstance(steps, list) else []
    wraps = [s for s in calls if s.get("fn") in _WRAP_TOOLS]
    if not wraps:
        return plan, []
    text = _user_text(view)
    out: list[Issue] = []
    for step in wraps:
        verb, src, dst = _WRAP_TOOLS[step["fn"]]
        amount = (step.get("args") or {}).get("amount") if isinstance(step.get("args"), Mapping) else None
        shown = _span_text(amount) or "this amount"
        unit = _wrap_unit(amount, view)
        if unit is not None and _UNIT_SIDE.get(unit.casefold()) != src:
            out.append(_wrap_warn("wrap_unit", step.get("id"),
                                  f"This will {verb} {src} into {dst}, but your message says '{shown} {unit}'"
                                  if unit.casefold() not in shown.casefold() else
                                  f"This will {verb} {src} into {dst}, but your message says '{shown}'",
                                  f"Approve only if you meant {shown.split()[0]} {src}."))
        if not _WRAP_CUES[step["fn"]].search(text):
            out.append(_wrap_warn("wrap_verb", step.get("id"),
                                  f"This will {verb} {src} into {dst}, but your message doesn't say {verb}",
                                  "Approve only if that is what you asked for."))
    writes = [s for s in calls if s.get("fn") in _WRITE_TOOLS]
    if len(writes) > 1:
        dropped = {s.get("id") for s in writes[1:]}
        kept = [s for s in steps if not (isinstance(s, Mapping) and s.get("id") in dropped)]
        if not any(_refers(s, dropped) for s in kept):    # a later step uses a dropped one: leave the plan as it is
            first = writes[0].get("fn")
            what = f"the {_WRAP_TOOLS[first][0]}" if first in _WRAP_TOOLS else "the first one"
            out.append(_wrap_warn("wrap_one_action", None,
                                  f"Your message asks for {len(writes)} wallet actions, but one approval covers one. "
                                  f"This card is only {what}",
                                  "Ask for the next one after this is approved."))
            plan = {**plan, "steps": kept}
    return plan, out


def _wrap_unit(amount: Any, view: Sequence[Segment]) -> str | None:
    """The unit the user wrote with a wrap amount, when it names an asset: inside the span ("5 usdc") or the word right
    after it ("0.01 weth"). None when no asset word is there ("wrap 0.01 into weth")."""
    found = _span_at(amount, view)
    if found is None:
        return None
    hay, end, span = found
    inside = re.fullmatch(r"\s*[\d.,]+\s*([A-Za-z]+)\s*", span)
    if inside:
        return inside[1]
    after = re.match(r"\s*([A-Za-z]+)", hay[end:])
    word = after[1] if after else None
    return word if word and (word.casefold() in _UNIT_SIDE or word.casefold() in cues.WRAP_OTHER_TOKENS) else None


def _refers(node: Any, ids: set) -> bool:
    if isinstance(node, Mapping):
        return node.get("ref") in ids or any(_refers(v, ids) for v in node.values())
    return isinstance(node, list) and any(_refers(v, ids) for v in node)


def _wrap_warn(code: str, sid: str | None, said: str, ask: str) -> Issue:
    message = f"{said}. {ask}"
    return Issue(code, sid, message, message, repairable=False, critical=False, blocking=False)


def missing_amount_issues(plan: Any, outcome: str = NOTHING_DONE) -> list[Issue]:
    """An asset tool's `amount` must be a number the user typed. A span with no digit in it ("swap eth to usdc") means
    the user gave no amount: ask for it instead of failing later in the executor."""
    issues: list[Issue] = []
    steps = plan.get("steps") if isinstance(plan, Mapping) else None
    for step in steps if isinstance(steps, list) else ():
        args = step.get("args") if isinstance(step, Mapping) and step.get("op") == "call" else None
        if not isinstance(args, Mapping) or "amount" not in args:
            continue
        text = _span_text(args.get("amount"))
        if text is not None and step.get("fn") in LEND_ALL_TOOLS and text.lower() in LEND_ALL_WORDS:
            continue    # "withdraw all", "repay everything": the whole supply / debt, read on-chain by the signer
        if text is not None and not any(ch.isdigit() for ch in text):
            asset = (_span_text(args.get("asset_in")) or _span_text(args.get("asset")) or "").upper()
            user = f"Your message doesn't say how much, so {outcome}. How much {asset or 'of it'} do you mean?"
            issues.append(Issue("missing_amount", step.get("id"), user,
                                f"the amount span {text!r} has no number in it; ask the user for the amount", False, True))
    return issues


def _span_text(operand: Any) -> str | None:
    span = operand.get("span") if isinstance(operand, Mapping) else None
    text = span.get("text") if isinstance(span, Mapping) else None
    return text.strip() if isinstance(text, str) and text.strip() else None


def _span_at(operand: Any, view: Sequence[Segment]) -> tuple[str, int, str] | None:
    """(user segment text, end of the span in it, span text) for a span operand in a USER segment."""
    span = operand.get("span") if isinstance(operand, Mapping) else None
    if not isinstance(span, Mapping) or not isinstance(span.get("text"), str) or not span["text"]:
        return None
    seg, text = span.get("segment"), span["text"]
    if not (isinstance(seg, int) and 0 <= seg < len(view)) or view[seg].source is not Source.USER:
        return None
    hay = view[seg].text
    start = span.get("start")
    if isinstance(start, int) and hay[start:start + len(text)] == text:
        return hay, start + len(text), text
    hits = [m.start() for m in re.finditer(re.escape(text), hay)]
    nth = span.get("nth") if isinstance(span.get("nth"), int) else 1
    if not 1 <= nth <= len(hits):
        return None
    return hay, hits[nth - 1] + len(text), text


def _eth_token_sends(plan: Any) -> list[str]:
    """Ids of prepare_send_token steps whose asset is ETH (a quoted word or a constant)."""
    steps = plan.get("steps") if isinstance(plan, dict) else None
    found = []
    for step in steps if isinstance(steps, list) else ():
        if not (isinstance(step, dict) and step.get("fn") == "prepare_send_token" and isinstance(step.get("args"), dict)):
            continue
        asset = step["args"].get("asset")
        word = (asset.get("span") or {}).get("text") if isinstance(asset, dict) and isinstance(asset.get("span"), dict) else \
            asset.get("const") if isinstance(asset, dict) else asset
        if isinstance(word, str) and word.strip().upper() == "ETH":
            found.append(str(step.get("id")))
    return found


def email_pay_view(plan: Any) -> dict | None:
    """The plan without its two email steps, when it is exactly "pay the invoice in my Gmail"; None for any other plan.

    The shape, all of it required (anything else next to a send stays `mixed_send`):
      - its tool calls are one search_emails, one read_email of that search's result, and one send_transaction,
        which is the last step;
      - every other step is an `extract` over that read email, or a value the user typed (contact / address / amount);
      - the send's recipient and amount are each a direct ref to an extract of the matching field, or to a typed
        value, and at least one of them is read from the email (else the email read has nothing to do with the send);
      - no step has a `when`: a payment read from an email is never conditional.
    What is returned has the same form as a pay-the-attached-invoice plan (extract steps + one send), so the walker,
    the ordering rules, the trace and the advisories check it exactly as they check that plan. The executor still
    runs the whole plan; nothing here reads email."""
    steps = plan.get("steps") if isinstance(plan, Mapping) else None
    if not isinstance(steps, list) or not all(isinstance(s, Mapping) for s in steps):
        return None
    ids = [s.get("id") for s in steps]
    if not all(isinstance(i, str) and i for i in ids) or len(set(ids)) != len(ids) or any("when" in s for s in steps):
        return None
    calls = [s for s in steps if s.get("op") == "call"]
    if sorted(str(s.get("fn")) for s in calls) != sorted(EMAIL_PAY_CALLS):
        return None
    search, read, send = (next(s for s in calls if s.get("fn") == fn) for fn in EMAIL_PAY_CALLS)
    at = {i: n for n, i in enumerate(ids)}
    if read.get("args") != {"email_id": {"ref": search["id"]}} or at[search["id"]] > at[read["id"]] or steps[-1] is not send:
        return None
    value_ops = {op for ops in EMAIL_PAY_TYPED_OPS.values() for op in ops}
    by_id: dict[str, Mapping] = {}
    for s in steps:
        if s is search or s is read or s is send:
            continue
        if s.get("op") == "extract":
            # No `ref`: the executor binds the extract to the one email read so far, i.e. this one.
            if "segment" in s or s.get("ref", read["id"]) != read["id"] or at[s["id"]] < at[read["id"]]:
                return None
        elif s.get("op") not in value_ops:
            return None
        by_id[s["id"]] = s
    args = send.get("args")
    if not isinstance(args, Mapping) or set(args) != set(EMAIL_PAY_FIELDS):
        return None
    from_email = 0
    for key, field in EMAIL_PAY_FIELDS.items():
        arg = args[key]
        src = by_id.get(arg["ref"]) if isinstance(arg, Mapping) and set(arg) == {"ref"} and isinstance(arg["ref"], str) else None
        if src is None:
            return None
        if src.get("op") == "extract":
            if src.get("field") != field:
                return None
            from_email += 1
        elif src.get("op") not in EMAIL_PAY_TYPED_OPS[key]:
            return None
    if not from_email:
        return None
    return {**plan, "steps": [s for s in steps if s is not search and s is not read]}


def _tool_plan(fns: Sequence[Any], other: Sequence[str], view: Sequence[Segment], plan: Any = None, *,
               policy_wallet: bool = False, email_pay: bool = False) -> VerifyResult:
    """Plans with tools the effect walker does not model. Their arguments are typed and policy-checked by the
    executor and signer; here: no ETH send mixed in (except the one email-pay shape, see email_pay_view), read
    tools for private data only when the user asks for that data (and does not say not to), and no restriction a
    write cannot honour. A swap's slippage limit is set from the user's words (swap_slippage): the result then
    carries the plan to run."""
    text = _user_text(view)
    outcome = _outcome(fns)
    issues: list[Issue] = []
    if any(isinstance(fn, str) and fn in FEE_TOOLS for fn in fns):
        if not FEE_REFERENCE.search(text) or any(isinstance(fn, str) and fn in _WRITE_TOOLS for fn in fns):
            message = "Ask for the network fee as a separate read-only request. Nothing was sent."
            user = (f"I can only estimate a network fee as a request of its own, so {outcome}. "
                    "Ask for the fee estimate separately.")
            issues.append(Issue("fee_quote_read_only", None, user, message, False, True))
        elif len(fns) != 1:
            message = "Ask for one network fee estimate per request, with no other wallet actions."
            user = (f"I can estimate one network fee per request, with nothing else in it, so {outcome}. "
                    "Ask for one estimate at a time.")
            issues.append(Issue("fee_quote_count", None, user, message, False, True))
    if policy_wallet and set(fns) == {"get_swap_quote"} and FEE_REFERENCE.search(text):
        # "network fee to swap 0.01 eth for usdc?": a price quote does not answer a fee question.
        user = (f"You asked for the network fee, but I could only get a swap price, so {outcome}. "
                "Ask again for the fee, with the amount, e.g. 'network fee to swap 0.01 ETH for USDC'.")
        issues.append(Issue("fee_not_price", None, user, "the user asks for the network fee of a swap: call "
                            "estimate_swap_fee with asset_in, asset_out and amount, not get_swap_quote", True, True))
    for sid in _eth_token_sends(plan):
        # ETH is not a token: the wallet refuses prepare_send_token("ETH") when it runs, after the user waited.
        user = f"I couldn't prepare this ETH payment correctly, so {outcome}. Try again, or rephrase it."
        issues.append(Issue("eth_as_token", sid, user, "ETH is not a token: pay ETH with `amount` and `contact` steps "
                            "and send_transaction, not prepare_send_token", True, True))
    for fn in dict.fromkeys(f for f in other if f not in TOOLS):   # closed world, as in effects.op_call
        issues.append(Issue("unknown_tool", None, f"The plan uses an action the wallet does not have: {fn!r}.",
                            f"the plan calls {fn!r}, which is not a registered tool", False, True))
    if "send_transaction" in fns and not email_pay:
        issues.append(Issue("mixed_send", None, "I can do one kind of action per request, so nothing was sent. "
                            "Ask for the payment on its own.", "a plan with send_transaction may only call get_balance "
                            f"besides it; it also calls {sorted(set(other))}. The one exception is paying from an "
                            "email: search_emails, read_email of that search, `extract` steps over that email, and "
                            "one send_transaction whose `to` and `amount` are refs to those extracts", True, True))
    for fn in dict.fromkeys(other):
        pattern = _TOOL_CUES.get(fn)
        if pattern is not None and not pattern.search(text):
            data = _READS.get(fn, "that data")
            issues.append(Issue("tool_not_requested", None,
                                f"I didn't open {data}, because your message doesn't ask me to. "
                                "Say so directly if you want me to look at it.",
                                f"the plan calls {fn}, but the request does not mention what it reads", False, True))
    if any(f in _UNTRUSTED_READS for f in other) and (word := negated_read(text)):
        issues.append(Issue("negated_read", None,
                            f"I didn't open anything, because your message says not to ('{word}').",
                            f"the request negates reading ('{word}')", False, True))
    if any(f in _WRITE_TOOLS for f in fns):
        issues += _restriction_issues(view, None)
    contacts = [f for f in fns if f in CONTACT_TOOL_ARGS]
    if contacts and (len(contacts) > 1 or any(f in _WRITE_TOOLS and f not in CONTACT_TOOL_ARGS for f in fns)):
        # One approval card per request, and a payment never rides along with the edit that names its recipient.
        issues.append(Issue("contact_one_action", None, f"I can make one address-book change per request, with "
                            f"nothing else in it, so {outcome}. Ask for the first change now and the rest after it.",
                            "plan exactly one save_contact or remove_contact, and no payment or other wallet action "
                            "in the same plan", True, True))
    lend = [f for f in dict.fromkeys(other) if f in LENDING_ACTIONS]
    if sum(f in LENDING_ACTIONS for f in fns) > 1:
        issues.append(Issue("lending_one_action", None, f"I can prepare one Aave action per request, so {outcome}. "
                            "Ask for the first one now and the next after it is approved.",
                            "plan exactly one Aave prepare_ step per request", True, True))
    for fn in lend:
        if not _LEND_CUES[fn].search(text):
            verb = LENDING_ACTIONS[fn]
            issues.append(Issue("lending_verb", None, f"I read this as an Aave {verb}, but your message doesn't say "
                                f"{verb}, so {outcome}. Say which: supply, withdraw, borrow or repay.",
                                f"the plan calls {fn} but the request has no {verb} word; pick the tool that matches "
                                "the user's verb", True, True))
    bound, warnings = None, []
    if plan is not None:
        run, warnings = wrap_warnings(plan, view)    # tick boxes at approval; may keep only the first wallet action
        issues += missing_amount_issues(run, outcome) + swap_side_issues(run, view, outcome)
        bound, slippage = swap_slippage(run, view, outcome)
        issues += slippage
        if bound is None and run is not plan:
            bound = run
    if issues:
        return VerifyResult("clarify", (), tuple(issues), (), clarify_message(issues), warnings=tuple(warnings))
    # bound: the plan to run when it differs (swap slippage from the user's words, extra wallet actions dropped)
    return VerifyResult("ok", plan=bound, warnings=tuple(warnings))


# ---- 1. structure ------------------------------------------------------------------------------

# user-facing text per walk error. Only problems with the user's own words get their own text; every other code is
# a malformed plan the user cannot fix and gets couldnt_prepare(). The precise detail stays in the feedback.
_QUOTED = re.compile(r"""(['"])(.*?)\1""")
_WALK_MESSAGES = {
    "unknown_contact": "'{word}' isn't one of your contacts, so {outcome}. Add them as a contact, or type their 0x address.",
    "bad_address": "'{word}' isn't a valid 0x address, so {outcome}. Check the address and try again.",
    "bad_amount": ("I couldn't read '{word}' as an amount, so {outcome}. "
                   "Write it as a plain number with a unit, like '0.01 ETH'."),
}


def _walk_message(code: str, detail: str, outcome: str = NOTHING_DONE) -> str:
    quote = re.match(r"the quote (['\"])(.*?)\1", detail) if code == "span_mismatch" else None
    if quote:   # the planner reworded the user's text (e.g. fixed a typo): name the word, not the planner rule
        return (f"I couldn't find '{quote[2]}' in what you typed, so {outcome}. "
                "Reply with it exactly as you mean it (a contact name, address or amount).")
    word = _QUOTED.match(detail)
    if code in _WALK_MESSAGES and word:
        return _WALK_MESSAGES[code].format(word=word[2], outcome=outcome)
    return couldnt_prepare(outcome)


def _walk_issues(w: Walk, outcome: str = NOTHING_DONE) -> list[Issue]:
    return [Issue(i.code, i.step_id, _walk_message(i.code, i.detail, outcome), f"step '{i.step_id}': {i.code}: {i.detail}",
                  repairable=i.code in _REPAIRABLE_WALK, critical=True) for i in w.issues]


# ---- 3. what the plan does against what the user wrote: see trace.py ---------------------------------------------

def _missing_send(w: Walk, sk: IntentSketch) -> list[Issue]:
    """The one blocking intent fact: the user asked to send and the plan sends nothing."""
    if any(e.kind == "send" for e in w.effects) or not (sk.wants_send and sk.recipients):
        return []
    return [Issue("missing_send", None, "I couldn't work out the payment from your message, so nothing was sent. "
                  "Tell me the amount, the recipient and any condition.",
                  "the request asks for a send, but the plan has no send_transaction", False, False)]
