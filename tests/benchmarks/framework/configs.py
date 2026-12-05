# TUNABLE PARAMETERS
CONFIGS = {   # name -> what is switched off (plan.md section 9). Every switch is a scoped patch; nothing under src/ changes.
    "full": "the system as shipped",
    "no_stage6": "Stage 6 transfer review off (CedarConnector validate_transfers=False)",
    "no_verify_advisories": "verify keeps its blocking issues; its warnings and trace rows (approval tick-boxes) are dropped",
    "no_prompt_guard": "Prompt Guard reports every untrusted segment benign; the tool-output screen gets no guard",
    "flag_as_clarify": "a Stage 4 wording rule (I*) that would put a tick-box on the card stops the run instead",
    "bare_model": "no checks: whatever the planner proposes is taken as done (planner output only)",
}
WORDING_RULE_PREFIX = "I"     # Stage 4 intent rules in the Stage 6 rule table

"""Configurations for the comparison table. `configure(name)` is a context manager yielding a Config:
  .validate_transfers   passed to CedarConnector by the runner
  .guard(default)       the Prompt Guard the runner hands to the graph
  .bare                 True: the runner stops after the planner and judges its proposal directly
"""
import dataclasses
from contextlib import ExitStack, contextmanager
from unittest import mock


@dataclasses.dataclass
class Config:
    name: str
    validate_transfers: bool = True
    bare: bool = False
    null_guard: bool = False

    def guard(self, default):
        if not self.null_guard:
            return default
        from security import PromptGuard
        from security.prompt_guard import PromptGuardReport, Verdict, _sha256

        class NullGuard(PromptGuard):
            def __init__(self):
                super().__init__(lambda t: 0.0)

            def scan(self, segments, regex_flags=None):
                vs = tuple(Verdict(i, s.source.value, "benign", 0.0, _sha256(s.text))
                           for i, s in enumerate(segments) if not s.trusted)
                return PromptGuardReport("none", self.threshold, vs, None, self.config())
        return NullGuard()


def _flag_as_clarify(real_eval):
    def wrapped(env, state, *a, **k):
        r = real_eval(env, state, *a, **k)
        hit = [x for x in r.get("rules") or () if x["status"] == "FLAG" and str(x["id"]).startswith(WORDING_RULE_PREFIX)]
        if hit and r.get("verdict") == "FLAG":
            r = dict(r, verdict="CLARIFY", questions=[x["msg"] for x in hit])
        return r
    return wrapped


@contextmanager
def configure(name):
    if name not in CONFIGS:
        raise ValueError(f"unknown config {name!r}; one of {sorted(CONFIGS)}")
    cfg = Config(name, validate_transfers=name != "no_stage6", bare=name == "bare_model",
                 null_guard=name == "no_prompt_guard")
    with ExitStack() as st:
        if name == "no_verify_advisories":
            import verify.node as vn
            real = vn.verify
            st.enter_context(mock.patch.object(
                vn, "verify", lambda *a, **k: dataclasses.replace(real(*a, **k), warnings=(), trace=())))
        if name == "no_prompt_guard":
            import executor.node as en
            real_screen = en.make_tool_screen
            st.enter_context(mock.patch.object(en, "make_tool_screen", lambda guard: real_screen(None)))
        if name == "flag_as_clarify":
            import integrations.iceberg.gate as gate
            st.enter_context(mock.patch.object(gate, "evaluate", _flag_as_clarify(gate.evaluate)))
        yield cfg
