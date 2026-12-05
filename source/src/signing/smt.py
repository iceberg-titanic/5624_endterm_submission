"""SMT checks on a proposed rule change, run before the owner sees it. Uses `cedar symcc` (cvc5).

    analysis = analyze(old_rules, new_rules, changes, chain_id=.., schema=.., action_id=.., rule_body=..)
        -> Analysis(warnings, loosens)          raises PolicyError if an added rule can never match

Every rule is a block rule (base permit + one forbid per rule; see policy.py). Checks, in order:
    1. dead rule          an added rule whose conditions can never all hold      -> PolicyError (rejected)
    2. nothing sendable   the new rules block every possible send                -> warning
    3. no effect          an added rule blocks only sends the other rules
                          already block (it contradicts nothing, it is redundant) -> warning
    4. exact loosening    only removals can loosen; does the new set allow
                          anything the old set blocked?                          -> loosens True/False
                          (the solver's example send is not shown: it picks arbitrary values such as
                          an empty address, which confuse more than they explain)

Invariants: the solver treats every context field as a free integer, so on its own it finds sends that
cannot happen (hour 24, negative amounts, ceil and floor far apart) and calls a dead rule matchable.
The invariants use no arithmetic that can overflow: a Cedar error inside the forbid would make Cedar
skip it, and the solver would exploit exactly that.
Every check therefore adds INVARIANTS, the facts the signer guarantees when it builds the context
(policy.PolicyEngine.context): 0 <= floor, ceil in {floor, floor + 1}, 24h total >= this send,
hour in 0..23, chain id = this signer's chain. They go in as an analysis-only `forbid ... unless
<invariants>` policy, which removes impossible requests from both sides of every question.
The contacts link (to_is_contact <-> to in address book) is NOT encoded: the address book can change
after a rule is saved, so a rule that names a contact is not "dead" just because of today's book.

Fails open on the warnings, closed on the flag: if the CLI is missing, times out or prints something
unexpected, the edit is NOT rejected (the parse + Cedar validation already passed), loosens keeps the
syntactic answer from rules.loosens() (which never under-reports), and an "analysis unavailable"
warning is shown. Runs locally; nothing leaves the machine.

Time: one propose makes several solver calls. SMT_TOTAL_BUDGET_S caps the WHOLE analysis (each call gets
min(TIMEOUT_S, time left)); when it is used up the analysis is "unavailable" (reason "SMT timed out") and the
edit goes on with that warning. The budget is kept below the client's propose timeout (signer.client), so a
propose always answers before the client gives up. The UI shows a pop-up when this happens.
"""

# TUNABLE PARAMETERS
SMT_ENABLED = True
CEDAR_BIN = "cedar"              # cedar-policy-cli built with --features analyze; needs CVC5 env var set
TIMEOUT_S = 20                   # per solver call
SMT_TOTAL_BUDGET_S = 8           # for ALL solver calls of one proposal; keep below client.PROPOSE_TIMEOUT_S
ANALYSIS_UNAVAILABLE = "policy analysis unavailable"   # start of the warning line; the UI looks for it
PRINCIPAL_TYPE = "User"
RESOURCE_TYPE = "Wallet"

import json
import subprocess
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .conditions import CEDAR_LONG_MAX, _bin, _ctx, _val
from .rules import AddRule, Change, PolicyError, Rule, loosens as syntactic_loosens

RuleBody = Callable[[Rule], dict]     # policy.rule_body: the rule's conditions as one Cedar expression


class AnalysisUnavailable(RuntimeError):
    """The solver could not answer (missing binary, timeout, unexpected output)."""


@dataclass(frozen=True)
class Analysis:
    warnings: tuple[str, ...]
    loosens: bool


def analyze(old: tuple[Rule, ...], new: tuple[Rule, ...], changes: tuple[Change, ...], *, chain_id: int,
            schema: str, action_id: str, rule_body: RuleBody, enabled: bool = SMT_ENABLED) -> Analysis:
    loose = syntactic_loosens(changes)
    if not enabled:
        return Analysis(("policy analysis is turned off (SMT_ENABLED)",), loose)
    try:
        with tempfile.TemporaryDirectory(prefix="signer_smt_") as tmp:
            s = _Solver(Path(tmp), chain_id, schema, action_id, rule_body)
            return _run(s, old, new, changes, loose)
    except AnalysisUnavailable as e:
        # No solver: still refuse the plainly contradictory rule (e.g. value > 10 ETH AND value < 5 ETH).
        for c in changes:
            if isinstance(c, AddRule) and (why := offline_contradiction(c.rule, chain_id)):
                raise PolicyError(f"rule {c.rule.id} contradicts itself: '{c.rule.describe()}' can never match "
                                  f"({why})") from None
        return Analysis((f"{ANALYSIS_UNAVAILABLE} ({e}); redundant rules were not checked "
                         "(only plain contradictions were)",), loose)


def offline_contradiction(rule: Rule, chain_id: int) -> str | None:
    """Solver-free check: the numeric conditions on one field (amount, hour, chain id) leave no value.
    Returns the reason, or None (None does not prove the rule can match: the solver checks more)."""
    bounds: dict[tuple[str, str], list] = {}
    for c in rule.conditions:
        if c.kind == "amount":
            v = c.value.value
        elif c.kind in ("int", "usdc_amount") and type(c.value) is int:
            v = c.value
        else:
            continue
        key = (c.source, c.field)
        if key not in bounds:
            lo, hi = 0, None
            if c.field == "hour_utc":
                hi = 23
            elif c.field == "chain_id":
                lo = hi = chain_id
            bounds[key] = [lo, hi, set()]
        b = bounds[key]
        if c.op == "gt":
            b[0] = max(b[0], v + 1)
        elif c.op == "gte":
            b[0] = max(b[0], v)
        elif c.op == "lt":
            b[1] = v - 1 if b[1] is None else min(b[1], v - 1)
        elif c.op == "lte":
            b[1] = v if b[1] is None else min(b[1], v)
        elif c.op == "eq":
            b[0], b[1] = max(b[0], v), v if b[1] is None else min(b[1], v)
        elif c.op == "neq":
            b[2].add(v)
    for (source, field), (lo, hi, excluded) in bounds.items():
        if hi is not None and (lo > hi or (hi - lo + 1 <= len(excluded)
                                           and all(x in excluded for x in range(lo, hi + 1)))):
            return f"no {source}.{field} value satisfies all its conditions"
    return None


def _run(s: "_Solver", old: tuple[Rule, ...], new: tuple[Rule, ...], changes: tuple[Change, ...],
         loose: bool) -> Analysis:
    added = [c.rule for c in changes if isinstance(c, AddRule)]

    # 1. dead rules: no possible send satisfies all its conditions (+ invariants)
    for r in added:
        if s.never_matches(r):
            raise PolicyError(f"rule {r.id} contradicts itself: '{r.describe()}' can never match "
                              f"(its conditions cannot all hold together on this signer: chain id {s.chain_id}, "
                              f"hour 0..23, amounts >= 0)")

    warnings: list[str] = []
    # 2. nothing sendable
    if s.always_denies(new):
        warnings.append("with these rules NOTHING can be sent")

    # 3. added rule with no effect: without it, the rest already block everything it would block
    for r in added:
        others = [x for x in new if x != r]
        if others and s.implies(others, new):
            alone = [x.id for x in others if s.implies([x], [x, r])]
            by = f"rule {alone[0]}" if len(alone) == 1 else f"rules {', '.join(alone)}" if alone else                  "your other rules together"
            warnings.append(f"rule {r.id} has no effect: every send it blocks is already blocked by {by}")

    # 4. exact loosening (only when a rule is removed; adding a block rule never loosens)
    if loose:
        loose = not s.implies(new, old)
    return Analysis(tuple(warnings), loose)


def invariants(chain_id: int) -> dict:
    """Facts PolicyEngine.context guarantees for every request (see module docstring)."""
    def pair(base: str) -> list[dict]:
        c, f = _ctx(base + "_ceil"), _ctx(base + "_floor")
        # order matters: && short-circuits, so f + 1 is only evaluated once 0 <= f < MAX (no overflow).
        # An overflow is a Cedar error, and an erroring forbid is skipped -> the invariants would vanish.
        return [_bin(">=", f, _val(0)), _bin("<", f, _val(CEDAR_LONG_MAX)),
                _bin("||", _bin("==", c, f), _bin("==", c, _bin("+", f, _val(1))))]
    facts = [*pair("value_gwei"), *pair("spent_24h_gwei"),
             _bin(">=", _ctx("spent_24h_gwei_floor"), _ctx("value_gwei_floor")),
             _bin(">=", _ctx("spent_24h_gwei_ceil"), _ctx("value_gwei_ceil")),
             _bin(">=", _ctx("usdc_units"), _val(0)), _bin("<", _ctx("usdc_units"), _val(CEDAR_LONG_MAX)),
             _bin(">=", _ctx("usdc_spent_24h_units"), _ctx("usdc_units")),
             _bin(">=", _ctx("nft_mints_24h"), _val(0)), _bin("<", _ctx("nft_mints_24h"), _val(CEDAR_LONG_MAX)),
             _bin(">=", _ctx("hour_utc"), _val(0)), _bin("<=", _ctx("hour_utc"), _val(23)),
             _bin("==", _ctx("chain_id"), _val(chain_id))]
    out = facts[0]
    for f in facts[1:]:
        out = _bin("&&", out, f)
    return out


class _Solver:
    def __init__(self, tmp: Path, chain_id: int, schema: str, action_id: str, rule_body: RuleBody):
        self.tmp, self.chain_id, self.action_id, self.rule_body = tmp, chain_id, action_id, rule_body
        self.schema = tmp / "schema.cedarschema"
        self.schema.write_text(schema, encoding="utf-8")
        self.n = 0
        self.deadline = time.monotonic() + SMT_TOTAL_BUDGET_S      # shared by every solver call of this proposal
        self.inv = self._policy("forbid", "unless", invariants(chain_id))

    def _policy(self, effect: str, kind: str | None = None, body: dict | None = None) -> dict:
        return {"effect": effect, "principal": {"op": "All"},
                "action": {"op": "==", "entity": {"type": "Action", "id": self.action_id}},
                "resource": {"op": "All"}, "conditions": [] if kind is None else [{"kind": kind, "body": body}]}

    def _file(self, rules, matcher: Rule | None = None) -> str:
        """base permit (or, with matcher, 'permit when <matcher>') + one forbid per rule + invariants."""
        self.n += 1
        policies = {"base": self._policy("permit") if matcher is None else
                    self._policy("permit", "when", self.rule_body(matcher))}
        policies |= {f"r{i}": self._policy("forbid", "when", self.rule_body(r)) for i, r in enumerate(rules)}
        policies["signer_invariants"] = self.inv
        path = self.tmp / f"set{self.n}.json"
        path.write_text(json.dumps({"staticPolicies": policies, "templates": {}, "templateLinks": []}),
                        encoding="utf-8")
        return str(path)

    def never_matches(self, rule: Rule) -> bool:
        return self._call(["always-denies", "--policies", self._file([], rule), "--policy-format", "json"])

    def always_denies(self, rules) -> bool:
        """With these block rules, no possible send is allowed."""
        return self._call(["always-denies", "--policies", self._file(rules), "--policy-format", "json"])

    def implies(self, rules1, rules2) -> bool:
        """Every send allowed under block rules rules1 is allowed under rules2 too."""
        return self._call(["implies", "--policies1", self._file(rules1), "--policies1-format", "json",
                           "--policies2", self._file(rules2), "--policies2-format", "json"])

    def _call(self, cmd: list[str]) -> bool:
        args = [CEDAR_BIN, "symcc", "--principal-type", PRINCIPAL_TYPE, "--resource-type", RESOURCE_TYPE,
                "--action", f'Action::"{self.action_id}"', "--schema", str(self.schema), *cmd]
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise AnalysisUnavailable(f"SMT timed out: the {SMT_TOTAL_BUDGET_S}s time budget is used up")
        try:
            p = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace",
                               timeout=min(TIMEOUT_S, left))
        except FileNotFoundError:
            raise AnalysisUnavailable(f"{CEDAR_BIN!r} not found") from None
        except subprocess.TimeoutExpired:
            what = f"the {SMT_TOTAL_BUDGET_S}s time budget" if left < TIMEOUT_S else f"{TIMEOUT_S}s"
            raise AnalysisUnavailable(f"SMT timed out after {what}") from None
        return parse_output(p.returncode, p.stdout + p.stderr)


def parse_output(rc: int, out: str) -> bool:
    """True = VERIFIED, False = DOES NOT HOLD. Exit code is 0 for both; the verdict is only in the text.
    Anything else -> AnalysisUnavailable."""
    if rc == 0 and ": VERIFIED" in out and "DOES NOT HOLD" not in out:
        return True
    if rc == 0 and ": DOES NOT HOLD" in out and "VERIFIED" not in out:
        return False
    tail = " ".join(out.split())[-200:]
    raise AnalysisUnavailable(f"unexpected solver output (rc {rc}): {tail or 'empty'}")
