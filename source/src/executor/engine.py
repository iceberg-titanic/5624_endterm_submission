"""Executor: runs a JSON plan (format: communication_docs/interpreter.md) step by step with labels.

Holds the run state (env, trace, calls, send count) and drives steps. Operand resolution lives in
operands.py, step ops in ops.py, tool calls in tools.py. Nothing here knows about a chain.
"""

# TUNABLE PARAMETERS
MAX_STEPS = 32

from collections.abc import Mapping
from typing import Any

from core.labels import Label, Labeled
from core.segments import Flag
from core.types import TypeErrorInPlan
from .models import ExecContext, ExecResult, ExtractionRecord, PlanError, PolicyDenied, StepRecord, ToolCall, plan_bug
from .operands import resolve, when_guard  # noqa: F401 - resolve re-exported
from .ops import EXTRACT_BUDGET_S, OPS, OPTIONAL_FIELDS  # noqa: F401 - re-exported tunable

_COMMON_FIELDS = frozenset({"id", "op", "when"})


class Executor:
    def __init__(self, ctx: ExecContext):
        self.ctx = ctx
        self.contacts: dict = {}
        self.ambiguous_contacts: set[str] = set()   # names that differ only in case/spaces but map to two addresses
        for name, addr in ctx.contacts.items():
            key = name.strip().lower()
            if key in self.contacts and self.contacts[key] != addr:
                self.ambiguous_contacts.add(key)
            self.contacts[key] = addr
        self.env: dict[str, Labeled | None] = {}   # step id -> result; None = skipped by its `when`
        self.trace: list[StepRecord] = []
        self.calls: list[ToolCall] = []
        self.extractions: list[ExtractionRecord] = []
        self.sends = 0
        self.comparisons: dict[str, str] = {}
        self.skipped_sends: list[str] = []
        self.extract_spent = 0.0    # seconds spent inside ctx.extract so far
        self.flags: list[Flag] = []   # warnings for the approval screen (amount oddities); never block

    def flag(self, sid: str | None, code: str, message: str) -> None:
        """Record a warning for the user. Same (step, code) is recorded once."""
        if not any(f.step_id == sid and f.code == code for f in self.flags):
            self.flags.append(Flag(code, message, sid))

    def execute(self, plan: Any) -> ExecResult:
        """Run the whole plan. Never raises for bad plans, denials or failing tools."""
        try:
            self._run(plan)
        except PlanError as e:
            return ExecResult("error", self.trace, self.calls, error=e, extractions=self.extractions, flags=self.flags)
        except PolicyDenied as d:
            return ExecResult("denied", self.trace, self.calls, denial=d.denial, extractions=self.extractions, flags=self.flags)
        except TypeErrorInPlan as e:   # a value constructor outside an op's own checks (e.g. Wei range)
            return ExecResult("error", self.trace, self.calls, error=plan_bug(None, "type_error", str(e)),
                              extractions=self.extractions, flags=self.flags)
        detail = (f"Nothing was sent: your condition was not met ({'; '.join(self.skipped_sends)})."
                  if not self.sends and self.skipped_sends else None)
        return ExecResult("ok", self.trace, self.calls, extractions=self.extractions, flags=self.flags,
                          skipped_condition=detail)

    def _run(self, plan: Any) -> None:
        if not isinstance(plan, Mapping) or plan.get("kind") != "plan" or set(plan) != {"kind", "steps"}:
            raise plan_bug(None, "not_a_plan", "expected exactly {'kind': 'plan', 'steps': [...]}")
        steps = plan["steps"]
        if not isinstance(steps, list) or not steps:
            raise plan_bug(None, "no_steps", "steps must be a non-empty list")
        if len(steps) > MAX_STEPS:
            raise plan_bug(None, "too_many_steps", f"{len(steps)} > {MAX_STEPS}")
        for step in steps:
            self._step(step)

    def _step(self, step: Any) -> None:
        if not isinstance(step, Mapping):
            raise plan_bug(None, "bad_step", "each step must be an object")
        sid, op = step.get("id"), step.get("op")
        if not isinstance(sid, str) or not sid:
            raise plan_bug(None, "bad_id", f"step id must be a non-empty string, got {sid!r}")
        if sid in self.env:
            raise plan_bug(sid, "duplicate_id", "step id already used")
        if not isinstance(op, str) or op not in OPS:
            raise plan_bug(sid, "unknown_op", f"{op!r} (v2 ops such as extract are not supported yet)")
        fields, impl = OPS[op]
        extra = set(step) - _COMMON_FIELDS - fields
        missing = fields - set(step) - OPTIONAL_FIELDS.get(op, frozenset())
        if extra or missing:
            raise plan_bug(sid, "bad_fields", f"missing={sorted(missing)} unexpected={sorted(extra)}")

        guard: frozenset[Label] = frozenset()
        if "when" in step:
            cond, run = when_guard(self, step["when"], sid)
            guard = cond.labels
            if not run:
                if op == "call" and step["fn"] == "send_transaction":
                    kind, ref = next(iter(step["when"].items()))
                    detail = self.comparisons.get(ref)
                    if detail:   # e.g. "0.5 ETH > 1 ETH was false"; a "not" branch pays only when it is false
                        self.skipped_sends.append(detail)
                self.env[sid] = None
                self.trace.append(StepRecord(sid, op, None, _names(guard), skipped=True))
                return

        result = impl(self, sid, step, guard).plus(guard)
        self.env[sid] = result
        self.trace.append(StepRecord(sid, op, str(result.value), _names(result.labels)))


def execute(plan: Any, ctx: ExecContext) -> ExecResult:
    return Executor(ctx).execute(plan)


def _names(labels: frozenset[Label]) -> tuple[str, ...]:
    return tuple(sorted(l.value for l in labels))