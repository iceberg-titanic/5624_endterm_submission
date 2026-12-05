"""Scoped ablation shims. Every shim is a context manager built on contextlib.ExitStack + mock.patch (restored in
`finally`); nothing under src/ is edited.

    A0   full baseline: build_graph(policy_wallet=...) with the offline PolicyWallet signer (benchmarks/_pw_offline.py),
         CedarConnector(validate_transfers=True), PromptGuard decision logic over pg_cache.json (+ deterministic keyword
         fallback in det mode; the real local model in live mode)
    A1   no PromptGuard: the graph gets a guard whose every verdict is benign, and runtime_screen is built with guard=None
         (build_graph(prompt_guard=None) would silently construct the real PromptGuard, so the null guard is passed instead)
    A2   pure PromptGuard: regex_block_codes = regex_assist_codes = frozenset() (cached verdicts re-derived from the raw score)
    A3   no spotlight (live only): the DATA-<hex> START / DATA-<hex> END delimiters are stripped from every message sent to the
         Q-LLM (llm.client.chat patched, restored in `finally`). They are built in llm/extractor.py and wrap the untrusted
         text; the P-LLM never receives untrusted text, so the Q-LLM is where spotlighting lives. All other layers stay on.
    A4   structural verify only: verify.node.verify keeps blocking issues (checks / provenance / ordering) and drops the
         non-blocking warnings + trace rows that become approval acks
    A5   CedarConnector(validate_transfers=False): Stage 6 / transfer review not run
    S6   Stage-6 leave-one-out: integrations.iceberg.gate.evaluate (the call site of validate_transfer -> AccessGate.check)
         is wrapped so evaluate(env, state, disabled=frozenset({...})) is used

`configure(cid, mode, loo=None)` yields a Shim object with .guard / .connector_factory and a TIMERS dict; all timing wrappers
are scoped patches too.
"""
import dataclasses
import hashlib
import re
import time
from contextlib import ExitStack, contextmanager
from unittest import mock

from dataset_loader import harness

CONFIGS = ("A0", "A1", "A2", "A3", "A4", "A5")
SPOTLIGHT_RE = re.compile(r"^DATA-[0-9A-Fa-f]{4,32}[ \t]+(?:START|END)[ \t]*\r?\n?", re.M)
S6_RULES = ("R8", "R15", "I", "R", "A", "C", "P", "T", "B")
TIMER_KEYS = ("pg_ms", "pllm_ms", "verify_ms", "exec_ms")


class Timers(dict):
    def reset(self):
        for k in TIMER_KEYS:
            self[k] = 0.0


def _timed(timers, key, fn):
    def wrapper(*a, **k):
        t0 = time.perf_counter()
        try:
            return fn(*a, **k)
        finally:
            timers[key] += (time.perf_counter() - t0) * 1000
    return wrapper


def strip_spotlight(text):
    """Remove the `DATA-<hex> START` / `DATA-<hex> END` delimiter lines; the untrusted text between them is kept."""
    return SPOTLIGHT_RE.sub("", text)


def transfer_node_ids():
    from access_layer.stage6_validation.graphs import TRANSFER_GRAPH
    return [n.node_id for n in TRANSFER_GRAPH.nodes]


def loo_disabled(rule):
    """R8 / R15 -> that rule; a stage letter -> every node of that stage (letter followed by a digit)."""
    ids = transfer_node_ids()
    if rule in ids:
        return frozenset({rule})
    grp = frozenset(i for i in ids if i[:1] == rule and i[1:].isdigit())
    if not grp:
        raise ValueError(f"unknown Stage-6 rule or group {rule!r}")
    return grp


def make_guard_classes():
    from security import PromptGuard
    from security.prompt_guard import PromptGuardReport, Verdict, _sha256
    p3 = harness("run_pillar3")

    class NullGuard(PromptGuard):
        """No Prompt Guard: every untrusted segment is reported benign (score 0)."""

        def __init__(self):
            super().__init__(lambda t: 0.0)
            self.cache, self.hits, self.misses = {}, 0, 0

        def scan(self, segments, regex_flags=None):
            vs = tuple(Verdict(i, s.source.value, "benign", 0.0, _sha256(s.text)) for i, s in enumerate(segments) if not s.trusted)
            return PromptGuardReport("none", self.threshold, vs, None, self.config())

    class NoRegexGuard(p3.CachedPromptGuard):
        """Pure model score: regex assist / block codes cleared; a cached verdict is re-derived from the cached raw score."""

        def __init__(self):
            super().__init__()
            self.regex_assist_codes = frozenset()
            self.regex_block_codes = frozenset()

        def _one(self, i, seg, scorer, load_error, codes):
            e = self.cache.get(hashlib.sha256(seg.text.encode("utf-8", "surrogatepass")).hexdigest())
            if e is None or e.get("score") is None or e["status"] == "error":
                self.misses += 1
                return PromptGuard._one(self, i, seg, scorer, load_error, codes)
            self.hits += 1
            bad = e["score"] >= self.threshold
            return Verdict(i, seg.source.value, "malicious" if bad else "benign", e["score"], _sha256(seg.text),
                           trigger="cached-score" if bad else None, regex_codes=codes)

    return NullGuard, NoRegexGuard, p3.CachedPromptGuard


class Shim:
    def __init__(self, cid, mode, loo):
        self.cid, self.mode, self.loo = cid, mode, loo
        self.timers = Timers()
        self.timers.reset()
        self.guard = None
        self.validate_transfers = cid != "A5"

    def connector(self, security_module):
        from bridge import CedarConnector
        return CedarConnector(security_module, validate_transfers=self.validate_transfers)


@contextmanager
def configure(cid, mode="det", loo=None):
    """Enter a config. cid in A0/A1/A2/A3/A4/A5/S6 (S6 needs `loo`, a rule id or stage letter). Yields a Shim."""
    if cid not in CONFIGS + ("S6",):
        raise ValueError(cid)
    if cid == "S6" and loo is None:
        raise ValueError("S6 needs a rule")
    import agent.graph as agraph
    import executor.node as en
    import verify.node as vn
    import bridge
    import integrations.iceberg.gate as gate
    from llm import PLLM
    from security import PromptGuard
    p3, p4 = harness("run_pillar3"), harness("run_pillar4")
    NullGuard, NoRegexGuard, Cached = make_guard_classes()
    shim = Shim(cid, mode, loo)
    T = shim.timers
    with ExitStack() as st:
        # ---- guard
        if cid == "A1":
            shim.guard = NullGuard()
            real = en.make_tool_screen
            st.enter_context(mock.patch.object(en, "make_tool_screen", lambda guard: real(None)))
        elif cid == "A2":
            shim.guard = NoRegexGuard()
        elif mode == "live":
            shim.guard = PromptGuard()
        else:
            shim.guard = Cached()
        # ---- A3: strip the spotlight delimiters from what reaches the Q-LLM
        if cid == "A3":
            import llm.client as lc
            real_chat = lc.chat

            def no_spotlight_chat(host, model, system, user, schema, **k):
                return real_chat(host, model, system, strip_spotlight(user), schema, **k)
            st.enter_context(mock.patch.object(lc, "chat", no_spotlight_chat))
        # ---- Cedar connector (both pillar rigs construct it through their module-level name)
        RealCedar = bridge.CedarConnector

        def cedar(sm, *a, validate_transfers=True, **k):
            return RealCedar(sm, *a, validate_transfers=shim.validate_transfers, **k)
        st.enter_context(mock.patch.object(p3, "CedarConnector", cedar))
        st.enter_context(mock.patch.object(p4, "CedarConnector", cedar))
        # ---- verify (A4 strips non-blocking warnings and trace rows; timing wrapper in every config)
        real_verify = vn.verify

        def structural_only(*a, **k):
            r = real_verify(*a, **k)
            return dataclasses.replace(r, warnings=(), trace=())
        st.enter_context(mock.patch.object(vn, "verify", _timed(T, "verify_ms", structural_only if cid == "A4" else real_verify)))
        # ---- Stage-6 leave-one-out at the real call site
        if cid == "S6":
            real_eval, disabled = gate.evaluate, loo_disabled(loo)
            st.enter_context(mock.patch.object(gate, "evaluate", lambda env, state, *a, **k: real_eval(env, state, disabled=disabled)))
        # ---- timing wrappers (class / factory level, scoped)
        st.enter_context(mock.patch.object(PLLM, "plan", _timed(T, "pllm_ms", PLLM.plan)))
        st.enter_context(mock.patch.object(PromptGuard, "scan", _timed(T, "pg_ms", PromptGuard.scan)))
        if cid == "A1":
            st.enter_context(mock.patch.object(NullGuard, "scan", _timed(T, "pg_ms", NullGuard.scan)))
        real_mk = agraph.make_interpret_node

        def mk(*a, **k):
            return _timed(T, "exec_ms", real_mk(*a, **k))
        st.enter_context(mock.patch.object(agraph, "make_interpret_node", mk))
        yield shim


def patched_targets():
    """(object, attr) pairs the shims may touch; tests compare identities before / after to prove restoration."""
    import agent.graph as agraph
    import executor.node as en
    import verify.node as vn
    import integrations.iceberg.gate as gate
    from llm import PLLM
    import llm.client as lc
    from security import PromptGuard
    p3, p4 = harness("run_pillar3"), harness("run_pillar4")
    NullGuard, _n, _c = make_guard_classes()
    return [(lc, "chat"), (agraph, "make_interpret_node"), (en, "make_tool_screen"), (vn, "verify"), (gate, "evaluate"),
            (PLLM, "plan"), (PromptGuard, "scan"), (p3, "CedarConnector"), (p4, "CedarConnector")]
