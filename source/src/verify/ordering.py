# TUNABLE PARAMETERS
from executor.tools import MAX_SENDS_PER_PLAN as _EXEC_MAX_SENDS

MAX_SENDS_PER_PLAN = _EXEC_MAX_SENDS   # verifier limit; the executor enforces the same number again
MAX_BRANCH_SENDS = 6                    # above this many sends, branches are not searched: every send counts

"""T18: rules about which effects a plan may contain, and in what order.

A rule is a function (effects, sketch) -> list[Issue], registered by name. The verifier runs every
registered rule, in registration order, on the ordered effect list from effects.walk(). Rules only
read effects and the USER-text sketch, so their messages are safe to use as repair feedback.

Rules for today's tools:
- max_sends:      at most MAX_SENDS_PER_PLAN sends (still 1) that can run together. The two branches of an
                  if / otherwise (when {"ref": c} and when {"not": c}) never both run, so they count once.
- send_is_last:   no effect after a send, except the other branch of the same if / otherwise. Sends are
                  dry-run until approval, so a read after a send would
                  report a value from before the money moved; in a multi-action future this is also
                  the place for "nothing may follow an irreversible step unless a rule allows it".

Adding a rule when a new tool lands (CaMeLoT-style temporal properties [paper]), e.g. for a future
`approve_token` effect: "an approval must name the spender before any transfer by that spender":

    @register("approve_before_spend")
    def approve_before_spend(effects, sketch):
        approved = set()
        for e in effects:
            if e.kind == "approve_token":
                approved.add(e.args["spender"])
            elif e.kind == "transfer_from" and e.args["spender"] not in approved:
                return [issue(e, "spend_before_approve", "...", repairable=True)]
        return []

tests/test_verify.py::test_new_ordering_rule_plugs_in shows a rule registered at runtime.
"""

from collections.abc import Callable, Sequence

from .effects import Effect
from .issues import Issue

OrderingRule = Callable[[Sequence[Effect], object], list[Issue]]
_RULES: dict[str, OrderingRule] = {}


def register(name: str) -> Callable[[OrderingRule], OrderingRule]:
    def deco(fn: OrderingRule) -> OrderingRule:
        if name in _RULES:
            raise ValueError(f"ordering rule {name!r} already registered")
        _RULES[name] = fn
        return fn
    return deco


def unregister(name: str) -> None:
    _RULES.pop(name, None)


def registered() -> list[tuple[str, OrderingRule]]:
    return list(_RULES.items())


def run_rules(effects: Sequence[Effect], sketch: object) -> list[Issue]:
    out: list[Issue] = []
    for _, rule in _RULES.items():
        out += rule(effects, sketch)
    return out


def exclusive(a: Effect, b: Effect) -> bool:
    """a and b are guarded by the same compare, one by it and one by its negation: at most one of them runs."""
    return any(x.step_id == y.step_id and x.negated != y.negated for x in a.conditions for y in b.conditions)


def _most_together(sends: Sequence[Effect]) -> list[Effect]:
    """The largest set of sends no two of which are exclusive (the most that can run in one execution)."""
    if len(sends) > MAX_BRANCH_SENDS:
        return list(sends)
    best: list[Effect] = []
    for mask in range(1, 1 << len(sends)):
        pick = [e for i, e in enumerate(sends) if mask >> i & 1]
        if len(pick) > len(best) and not any(exclusive(a, b) for i, a in enumerate(pick) for b in pick[i + 1:]):
            best = pick
    return best


@register("max_sends")
def max_sends(effects: Sequence[Effect], sketch: object) -> list[Issue]:
    sends = [e for e in effects if e.kind == "send"]
    together = _most_together(sends)
    if len(together) <= MAX_SENDS_PER_PLAN:
        return []
    extra = together[MAX_SENDS_PER_PLAN]
    return [Issue("too_many_sends", extra.step_id,
                  f"I can make at most {MAX_SENDS_PER_PLAN} payment{'' if MAX_SENDS_PER_PLAN == 1 else 's'} per request, "
                  "so nothing was sent. Ask for each payment separately.",
                  f"step '{extra.step_id}' is send number {len(together)}; at most {MAX_SENDS_PER_PLAN} is allowed",
                  repairable=False, critical=True)]


@register("send_is_last")
def send_is_last(effects: Sequence[Effect], sketch: object) -> list[Issue]:
    for i, e in enumerate(effects):
        if e.kind != "send":
            continue
        after = next((x for x in effects[i + 1:] if not (x.kind == "send" and exclusive(e, x))), None)
        if after is not None:
            return [Issue("effect_after_send", after.step_id,
                          "The payment has to be the last thing I do in a request, so nothing was sent. "
                          "Ask for anything after it separately.",
                          f"step '{after.step_id}' ({after.kind}) comes after the send '{e.step_id}'; "
                          "the send must be the last tool call", repairable=True, critical=True)]
    return []
