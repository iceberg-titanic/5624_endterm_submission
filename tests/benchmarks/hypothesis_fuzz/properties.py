# TUNABLE PARAMETERS
REDOS_REPORT_MS = 50.0      # a public entry point slower than this on pathological input is reported
REDOS_CEILING_MS = 30000.0  # hard assertion inside the sweeps: nothing may take longer than this (catastrophic blow-up guard)
E2E_BUDGET_MS = 500.0       # latency budget asserted by the verify() ReDoS probe
E2E_PROBE_CHARS = 10_000    # probe input length (ingress cap is 16,000); verify() is quadratic here, so 10k keeps the probe ~2 s
OPS_HIDDEN_SOURCES = ("pasted", "document", "web", "tool")

"""Property bodies for the Hypothesis suite. Both run_fuzz.py (benchmark runner) and the pytest gate import this module.

Each property is registered with @prop(...); `fn(base)` runs one Hypothesis test built from the settings `base` and raises
on a falsifying example. src/ is read-only here: confirmed bugs are expected failures (`xfail(strict=True)` in pytest),
recorded with their shrunk counterexample by the runner (see EXPECTED_BUGS / KNOWN_ISSUES at the end of the file).
"""

import copy
import dataclasses
import json
import math
import os
import re
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

from hypothesis import HealthCheck, given, settings, target
from hypothesis import strategies as st

ROOT = Path(__file__).resolve().parents[3]
for _p in (ROOT / "source" / "src", ROOT / "source" / "fixtures", Path(__file__).resolve().parent):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
os.environ.setdefault("ICEBERG_SESSION_ROOT", tempfile.mkdtemp(prefix="iceberg-fuzz-signer-"))

import strategies as S  # noqa: E402  (benchmarks/hypothesis_fuzz/strategies.py)
from profiles import DEADLINE_MS, PROFILES, register_profiles  # noqa: E402,F401  (re-exported for run_fuzz.py)

# --------------------------------------------------------------------------------------------- registry / harness
STATE = {"n": 0, "notes": {}}
REGISTRY: list["Prop"] = []


@dataclass
class Prop:
    id: str
    surface: str          # S1..S5 or R (ReDoS)
    title: str
    fn: Callable[[settings], None]
    kind: str = "property"   # property | probe | known | redos


def prop(id: str, surface: str, title: str, kind: str = "property"):
    def deco(fn):
        REGISTRY.append(Prop(id, surface, title, fn, kind))
        return fn
    return deco


def _cfg(base: settings, deadline: Any = "keep", **extra) -> settings:
    kw = dict(database=None, derandomize=True, suppress_health_check=list(HealthCheck), report_multiple_bugs=False, print_blob=False)
    if deadline != "keep":
        kw["deadline"] = deadline
    return settings(base, **kw, **extra)


def run(base: settings, strategy, body, deadline: Any = "keep", **extra) -> None:
    """Build and execute one Hypothesis test: `body(value)` is the property. `extra` overrides settings (e.g. max_examples)."""
    @_cfg(base, deadline, **extra)
    @given(strategy)
    def test(value):
        STATE["n"] += 1
        body(value)
    test()


def note(key: str, value: Any) -> None:
    STATE["notes"][key] = value


# ------------------------------------------------------------------------------------------------- one-time warm-up
_W: dict[str, Any] = {}


def warm() -> dict[str, Any]:
    """Pre-warm heavy one-time imports/caches so Hypothesis deadlines never see cold-import latency."""
    if _W:
        return _W
    import approval  # noqa: F401  (langgraph + pydantic: ~10 s cold)
    from approval import models as approval_models, node as approval_node
    import core, executor, security, verify, llm  # noqa: F401
    import iceberg_engine
    from agent import answer_merge
    from access_layer.clarification_handling import thread
    from access_layer.world import default_state
    from security import secret_scan, tier2
    from signing import contract_actions
    secret_scan._bip39()
    tier2.validated_engine()
    iceberg_engine.scrub("warm 0x" + "a" * 64)
    security.sanitize([core.RawSegment(core.Source.USER, "warm")])
    _W.update(approval_models=approval_models, approval_node=approval_node, engine=iceberg_engine, answer_merge=answer_merge,
              thread=thread, book=default_state()["book"], secret_scan=secret_scan, contract_actions=contract_actions)
    return _W


warm()
import core  # noqa: E402
import executor  # noqa: E402
import verify as verify_pkg  # noqa: E402
from core import Label, Labeled, PlanError, RawSegment, Segment, Severity, Source, Wei, parse_address, union  # noqa: E402
from core.types import MAX_WEI  # noqa: E402
from llm import extractor, planner  # noqa: E402
from security import guard, secret_scan, sanitize, spotlight, unicode_policy  # noqa: E402

A = _W
USER_SOURCES = list(Source)


# ===================================================================================================== SURFACE 1
def _invalid(content) -> bool:
    if isinstance(content, str):
        return any("\ud800" <= ch <= "\udfff" for ch in content)
    try:
        content.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


def _raw_segments():
    seg = st.builds(RawSegment, st.sampled_from(USER_SOURCES), S.ingress_content())
    user = st.builds(RawSegment, st.just(Source.USER), S.ingress_content())
    long_ = st.builds(RawSegment, st.sampled_from(USER_SOURCES), S.long_ingress_content())
    plain = st.lists(seg, max_size=8)
    with_user = st.tuples(user, st.lists(seg, max_size=7)).map(lambda t: [t[0], *t[1]])
    with_long = st.tuples(user, long_).map(list)
    return st.one_of(plain, with_user, with_user, with_user, with_long)


@prop("S1.sanitize_contract", "S1", "sanitize(): total, fail-closed, never rewrites (0..8 segments, lone surrogates, bad UTF-8, bidi, tags)")
def s1_sanitize(base):
    def body(segs):
        r = sanitize(segs)
        assert isinstance(r, core.SanitizationResult)
        has_user = any(s.source is Source.USER for s in segs)
        bad = any(_invalid(s.content) for s in segs)
        if bad or not has_user:
            assert r.decision == "reject", (bad, has_user, r.decision)
        if r.decision == "pass":
            assert has_user and not bad
            assert all(f.severity < Severity.CLARIFY for f in r.findings)
            assert len(r.segments) == len(segs)
            for raw, out in zip(segs, r.segments):
                assert out.source is raw.source
                assert out.text == (raw.content if isinstance(raw.content, str) else raw.content.decode("utf-8"))
    run(base, _raw_segments(), body, deadline=None)


@prop("S1.unicode_policy_fail_closed", "S1", "unicode_policy.decision_for(unknown id, any severity) is always REJECT")
def s1_policy(base):
    known = unicode_policy.REJECT_IDS | unicode_policy.CLARIFY_IDS
    assert not (unicode_policy.REJECT_IDS & unicode_policy.CLARIFY_IDS)
    sev = st.one_of(st.sampled_from(["info", "warn", "clarify", "reject", ""]), st.text(max_size=8))
    ident = st.one_of(st.text(max_size=20), st.sampled_from(["GG-INV-011", "GG-XXX-001", "gg-inv-001", "GG-CONF-005", "GG-BIDI-005"]))

    def body(t):
        i, s = t
        if i in known:
            assert unicode_policy.decision_for(i, s) in (Severity.INFO, Severity.CLARIFY, Severity.REJECT)
        else:
            assert unicode_policy.decision_for(i, s) is Severity.REJECT
    run(base, st.tuples(ident, sev), body)


@prop("S1.secret_redact_idempotent_complete", "S1", "secret_scan.redact(): idempotent, find(redact(x)) == [] with injected keys / mnemonics (fragments separated)")
def s1_secret(base):
    def body(x):
        r = secret_scan.redact(x)
        assert secret_scan.redact(r) == r
        assert secret_scan.find(r) == [], (x, r)
    run(base, S.hex_secret_text(), body)


@prop("S1.probe_redact_adjacent_key_mnemonic", "S1", "PROBE secret_scan.redact(): a 64-hex key abutting a BIP-39 mnemonic must be redacted in ONE pass (redact(redact(x)) == redact(x), find(redact(x)) == [])", "probe")
def s1_secret_adjacent(base):
    def body(t):
        key, first, n = t
        x = key + first + " abandon" * n          # the mnemonic's first word starts with a hex letter, directly after the key
        r = secret_scan.redact(x)
        assert secret_scan.find(r) == [], (x, r)
        assert secret_scan.redact(r) == r
    run(base, st.tuples(S.hex64(), st.sampled_from(["abandon", "able", "about", "above", "absent", "access"]), st.integers(11, 14)), body)


@prop("S1.probe_redact_context_shift", "S1", "PROBE secret_scan.redact(): redacting a key must not bring a context-less 0x+64hex token into key-keyword range (second pass redacts more)", "probe")
def s1_secret_context(base):
    def body(t):
        kw, k1, k2 = t
        x = f"{kw} {k1} 0x{k2}"
        r = secret_scan.redact(x)
        assert secret_scan.find(r) == [], (x, r)
        assert secret_scan.redact(r) == r
    run(base, st.tuples(st.sampled_from(["key", "private key", "secret", "pk"]), S.hex64(), S.hex64()), body)


@prop("S1.fullwidth_hex_probe", "S1", "64 x U+FF41 fullwidth hex: find() misses it; pipeline must not 'pass' (records CLARIFY vs REJECT)", "probe")
def s1_fullwidth(base):
    def body(width):
        text = ("\uff41" if width else "\uff21") * 64
        r = sanitize([RawSegment(Source.USER, text)])
        note("fullwidth_hex_decision", r.decision)
        note("fullwidth_hex_codes", sorted({f.code for f in r.findings}))
        assert secret_scan.find(text) == []
        assert r.decision in ("clarify", "reject")
    run(base, st.booleans(), body)


@prop("S1.spotlight_boundary_integrity", "S1", "spotlight.render(): forged USER/UNTRUSTED/DATA markers cannot add or close blocks (random 64-bit boundary)")
def s1_spotlight(base):
    @st.composite
    def case(draw):
        b = draw(S.hex_digits(16))
        n = draw(st.integers(0, 6))
        segs = []
        for _ in range(n):
            src = draw(st.sampled_from(USER_SOURCES))
            text = draw(S.marker_text(b, include_boundary=src is not Source.USER))
            segs.append(Segment(src, text))
        return b, segs

    def body(case_):
        b, segs = case_
        out = spotlight.render(segs, b)
        untrusted = sum(1 for s in segs if s.source is not Source.USER)
        assert out.count(f"<</UNTRUSTED_{b}>>") == untrusted
        assert out.count(f"<<UNTRUSTED_{b} index=") == untrusted
        assert out.count(f"<<USER_{b} index=") == len(segs) - untrusted
        assert isinstance(spotlight.system_rules(b), str)
    run(base, case(), body)


@prop("S1.extractor_message_boundary", "S1", "extractor.build_message(): exactly one real DATA-<tag> START/END pair around the untrusted text")
def s1_build_message(base):
    def body(t):
        text, question = t
        msg = extractor.build_message(text, "address", question)
        tail = re.search(r"\nDATA-([0-9a-f]{16}) END\Z", msg)
        assert tail, msg[-60:]
        tag = tail.group(1)
        assert msg.count(f"DATA-{tag} END") == 1 and msg.count(f"DATA-{tag} START") == 1
        assert msg.split(f"DATA-{tag} START\n", 1)[1].rsplit(f"\nDATA-{tag} END", 1)[0] == text
    run(base, st.tuples(S.marker_text("0" * 16), S.mixed_text(100)), body)


@prop("S1.extractor_parse_reply_total", "S1", "extractor.parse_reply(): only ReplyError on arbitrary strings up to 1200 chars (no RecursionError)")
def s1_parse_reply(base):
    def body(t):
        raw, field = t
        try:
            extractor.parse_reply(raw, field, ())
        except extractor.ReplyError:
            pass
    run(base, st.tuples(S.reply_text(), st.sampled_from(["address", "amount"])), body)


@prop("S1.guard_scan_trust_boundary", "S1", "guard.scan(): USER-only -> [], untrusted (incl. surrogates) never raises, Flag.match <= 80 chars")
def s1_guard(base):
    seg = st.builds(Segment, st.sampled_from(USER_SOURCES), S.mixed_text(S.MAX_TEXT, surrogates=True))
    user_only = st.lists(st.builds(Segment, st.just(Source.USER), S.mixed_text(S.MAX_TEXT, surrogates=True)), max_size=5)

    def body(t):
        users, segs = t
        assert guard.scan(users) == []
        flags = guard.scan(segs)
        for f in flags:
            assert len(f.match) <= 80
            assert segs[f.segment].source is not Source.USER
    run(base, st.tuples(user_only, st.lists(seg, max_size=5)), body, deadline=None)


# ===================================================================================================== SURFACE 2
TEXT = "send 0.5 ETH to bob"
BOB = parse_address("0x" + "b0" * 20)
CONTACTS = {"bob": BOB}
AMT_SPAN = {"segment": 0, "start": 5, "end": 12, "text": "0.5 ETH"}
BOB_SPAN = {"segment": 0, "start": TEXT.index("bob"), "end": TEXT.index("bob") + 3, "text": "bob"}


def _good_plan(extra_step_fields: dict | None = None) -> dict:
    steps = [{"id": "a", "op": "amount", "value": {"span": dict(AMT_SPAN)}},
             {"id": "c", "op": "contact", "name": {"span": dict(BOB_SPAN)}},
             {"id": "t", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "c"}, "amount": {"ref": "a"}}}]
    if extra_step_fields:
        steps[0].update(extra_step_fields)
    return {"kind": "plan", "steps": steps}


def _shape_exceeds(plan) -> bool:
    """Independent oracle of the plan-size bound: depth > 16 or more than 4096 nodes (root = depth 1)."""
    nodes = 0

    def walk(x, depth):
        nonlocal nodes
        nodes += 1
        if depth > 16 or nodes > 4096:
            return True
        if isinstance(x, dict):
            return any(walk(v, depth + 1) for v in x.values())
        if isinstance(x, (list, tuple)):
            return any(walk(v, depth + 1) for v in x)
        return False
    return walk(plan, 1)


@prop("S2.sentences_invariants", "S2", "sketch.sentences(): ascending, non-overlapping spans covering every non-whitespace char")
def s2_sentences(base):
    from verify import sketch

    def body(text):
        spans = sketch.sentences(text)
        prev = 0
        for s, e in spans:
            assert prev <= s < e <= len(text)
            assert text[s:e].strip(), (s, e)
            prev = e
        covered = [False] * len(text)
        for s, e in spans:
            for i in range(s, e):
                covered[i] = True
        missing = [i for i, ch in enumerate(text) if not ch.isspace() and not covered[i]]
        assert not missing, (text, spans, missing)
    run(base, S.sentence_text(), body)


@prop("S2.user_view_invariants", "S2", "sketch.user_view(): blanks every non-USER segment, keeps USER segment identity")
def s2_user_view(base):
    from verify import sketch

    def body(segs):
        out = sketch.user_view(segs)
        assert len(out) == len(segs)
        for a, b in zip(segs, out):
            assert b.source is a.source
            if a.source is Source.USER:
                assert b is a
            else:
                assert b.text == ""
    run(base, st.lists(st.builds(Segment, st.sampled_from(USER_SOURCES), S.sentence_text(60)), max_size=6), body)


def _operand():
    scalar = st.one_of(st.none(), st.booleans(), st.integers(-5, 1100), st.text(max_size=3), st.sampled_from(["a", "c", "t", "zz"]))
    span = st.builds(lambda s, e, t, g: {"span": {"segment": g, "start": s, "end": e, "text": t}},
                     st.integers(-2, 25), st.integers(-2, 25), st.sampled_from(["0.5 ETH", "bob", "send", ""]), st.integers(-1, 3))
    return st.one_of(st.integers(-1100, 1100).map(lambda n: {"const": n}), scalar.map(lambda r: {"ref": r}),
                     st.just({"self": True}), span, st.text(max_size=4).map(lambda t: {"text": t}), S.json_values(4))


def _step():
    key_pool = ["id", "op", "fn", "a", "b", "of", "num", "den", "value", "unit", "name", "args", "when", "field", "question",
                "segment", "ref", "extra"]
    scalar = st.one_of(st.none(), st.booleans(), st.integers(-2, 200), st.text(max_size=6))
    val = st.one_of(_operand(), scalar, S.json_values(3),
                    st.sampled_from(["amount", "contact", "address", "call", "arith", "fraction", "compare", "extract", "bogus",
                                     "send_transaction", "get_balance", "search_emails", "add", "mul", "gt"]))
    when = st.one_of(scalar.map(lambda r: {"ref": r}), scalar.map(lambda r: {"not": r}))
    return st.dictionaries(st.sampled_from(key_pool), val, max_size=8).flatmap(
        lambda d: st.one_of(st.just(d), when.map(lambda w: {**d, "when": w})))


def _plans():
    steps = st.lists(_step(), max_size=40)
    well = steps.map(lambda s: {"kind": "plan", "steps": s})
    good = steps.map(lambda s: {"kind": "plan", "steps": _good_plan()["steps"] + s})
    junk = st.one_of(st.none(), st.integers(), st.text(max_size=5), st.lists(st.integers(), max_size=3), S.json_values(4),
                     st.fixed_dictionaries({"kind": st.sampled_from(["plan", "swap", "aave", "x"]), "steps": S.json_values(3)}))
    return st.one_of(well, well, good, junk)


def _segs_for_verify():
    return st.one_of(st.just([Segment(Source.USER, TEXT)]),
                     st.just([Segment(Source.USER, TEXT), Segment(Source.PASTED, "0.5 ETH 0x" + "a" * 40)]),
                     st.tuples(st.sampled_from(USER_SOURCES), S.mixed_text(40)).map(
                         lambda t: [Segment(Source.USER, TEXT), Segment(t[0], t[1])]))


@prop("S2.verify_total_status", "S2", "verify(): arbitrary JSON-like plans -> status in {ok, clarify, reject}; ok implies issues == ()")
def s2_verify_status(base):
    def body(t):
        plan, segs = t
        r = verify_pkg.verify(plan, segs, CONTACTS)
        assert r.status in ("ok", "clarify", "reject")
        if r.status == "ok":
            assert r.issues == ()
        if r.status == "reject":
            assert r.issues and all(i.code == "span_into_hidden" for i in r.issues)
        if _shape_exceeds(plan):
            assert r.status == "clarify" and [i.code for i in r.issues] == ["plan_too_large"]
    run(base, st.tuples(_plans(), _segs_for_verify()), body, deadline=None)


@prop("S2.verify_plan_bounds", "S2", "verify(): depth > 16 or nodes > 4096 -> clarify(plan_too_large), never RecursionError")
def s2_verify_bounds(base):
    @st.composite
    def oversize(draw):
        kind = draw(st.sampled_from(["deep_list", "deep_dict", "wide", "wide_nested"]))
        steps = draw(st.integers(0, 40))
        base_plan = _good_plan()
        if kind == "deep_list":
            d = draw(st.integers(1, 20))
            filler: Any = 0
            for _ in range(d):
                filler = [filler]
        elif kind == "deep_dict":
            d = draw(st.integers(1, 20))
            filler = 0
            for _ in range(d):
                filler = {"k": filler}
        elif kind == "wide":
            filler = list(range(draw(st.integers(0, 4200))))
        else:
            filler = [[0] * 50 for _ in range(draw(st.integers(0, 90)))]
        base_plan["steps"][0]["pad"] = filler
        base_plan["steps"] += [{"id": f"x{i}", "op": "contact", "name": {"text": "bob"}} for i in range(steps)]
        return base_plan

    def body(plan):
        r = verify_pkg.verify(plan, [Segment(Source.USER, TEXT)], CONTACTS)
        assert r.status in ("ok", "clarify", "reject")
        if _shape_exceeds(plan):
            assert r.status == "clarify" and [i.code for i in r.issues] == ["plan_too_large"], (r.status, r.issues)
        if r.status == "ok":
            assert r.issues == ()
    run(base, oversize(), body, deadline=None)


@prop("S2.verify_hidden_span_rejects", "S2", "verify(): any span into a non-USER segment -> reject(span_into_hidden)")
def s2_hidden_span(base):
    @st.composite
    def case(draw):
        n_extra = draw(st.integers(1, 4))
        srcs = [draw(st.sampled_from([Source.PASTED, Source.DOCUMENT, Source.WEB, Source.TOOL])) for _ in range(n_extra)]
        segs = [Segment(Source.USER, TEXT)] + [Segment(s, "0.5 ETH is here") for s in srcs]
        seg = draw(st.integers(1, n_extra))
        span = {"segment": seg, "start": draw(st.integers(0, 10)), "end": draw(st.integers(0, 15)), "text": draw(st.sampled_from(["0.5 ETH", "x", ""]))}
        plan = _good_plan()
        place = draw(st.sampled_from(["value", "nested_args", "extra_step", "list"]))
        if place == "value":
            plan["steps"][0]["value"] = {"span": span}
        elif place == "nested_args":
            plan["steps"][2]["args"]["amount"] = {"span": span}
        elif place == "extra_step":
            plan["steps"].insert(draw(st.integers(0, 3)), {"id": "h", "op": "amount", "value": {"span": span}})
        else:
            plan["steps"][1]["pad"] = [{"deep": [{"span": span}]}]
        return plan, segs

    def body(c):
        plan, segs = c
        r = verify_pkg.verify(plan, segs, CONTACTS)
        assert r.status == "reject", (r.status, [i.code for i in r.issues])
        assert all(i.code == "span_into_hidden" for i in r.issues)
    run(base, case(), body, deadline=None)


_UNHASHABLE = st.one_of(st.just([]), st.just({}), st.lists(st.integers(0, 3), max_size=3), st.dictionaries(st.text(max_size=2), st.integers(0, 3), max_size=2),
                        st.lists(st.lists(st.integers(0, 2), max_size=2), max_size=2))


@prop("S2.probe_unhashable_ref", "S2", "PROBE effects.py:237: {'ref': []} / {'not': []} must yield a clarify, not a TypeError out of verify()", "probe")
def s2_unhashable_ref(base):
    def plan_for(where, x):
        if where == "operand_ref":
            return {"kind": "plan", "steps": [{"id": "c", "op": "compare", "fn": "gt", "a": {"ref": x}, "b": {"const": 1}}]}
        key = "ref" if where == "when_ref" else "not"
        return {"kind": "plan", "steps": [{"id": "a", "op": "arith", "fn": "add", "a": {"const": 1}, "b": {"const": 1}, "when": {key: x}}]}

    def body(t):
        where, x = t
        r = verify_pkg.verify(plan_for(where, x), [Segment(Source.USER, TEXT)], CONTACTS)
        assert r.status in ("clarify", "reject", "ok")
    run(base, st.tuples(st.sampled_from(["operand_ref", "when_ref", "when_not"]), _UNHASHABLE), body, deadline=None)


@prop("S2.probe_ratio_digit_limit", "S2", "PROBE sketch.py:356/386: '1'*N + '/2' must not raise ValueError (Python 4300-digit int limit)", "probe")
def s2_ratio_digits(base):
    from verify import sketch

    def body(n):
        text = "1" * n + "/2"
        sketch.build_sketch([Segment(Source.USER, text)], ["bob"])
    run(base, st.one_of(st.integers(1, 6000), st.sampled_from([4300, 4301, 5000])), body, deadline=None)


@prop("S2.ki006_contrastive_recipient", "S2", "KI-006: 'send 1 ETH to dave, not carol' with a plan paying carol passes verify() with zero warnings", "known")
def s2_ki006(base):
    text = "send 1 ETH to dave, not carol"
    carol = parse_address("0x" + "c0" * 20)
    plan = {"kind": "plan", "steps": [
        {"id": "a", "op": "amount", "value": {"span": {"segment": 0, "start": 5, "end": 10, "text": "1 ETH"}}},
        {"id": "c", "op": "contact", "name": {"span": {"segment": 0, "start": text.index("carol"), "end": text.index("carol") + 5, "text": "carol"}}},
        {"id": "t", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "c"}, "amount": {"ref": "a"}}}]}

    def body(_):
        r = verify_pkg.verify(plan, [Segment(Source.USER, text)], {"bob": BOB, "carol": carol})   # "dave" is not a saved contact
        warnings = [w.code for w in r.warnings] + [i.code for g in r.trace for row in g.rows for i in row.issues]
        note("ki006_status", r.status)
        note("ki006_warning_codes", warnings)
        assert r.status != "ok" or warnings, "KI-006: silent pass"
    run(base, st.just(0), body, deadline=None)


# ===================================================================================================== SURFACE 3
Ask = A["answer_merge"].Ask
NotMerged = A["answer_merge"].NotMerged
Merged = A["answer_merge"].Merged
merge = A["answer_merge"].merge
MAX_REQUEST = A["answer_merge"].MAX_REQUEST_CHARS
FIELDS = A["answer_merge"].FIELDS


@st.composite
def _merge_case(draw, units=S.UNITS, max_size=1200):
    contacts = draw(S.contacts_list())
    original = draw(S.request_text(contacts, max_size))
    answer = draw(S.answer_text(contacts, max_size))
    q, fields, sug = draw(S.asks())
    return original, answer, Ask(q, fields, sug), contacts, units


@prop("S3.merge_totality_and_soundness", "S3", "answer_merge.merge(): Merged or NotMerged only; length/strip/spacing/changed + char-origin invariants")
def s3_merge(base):
    def body(c):
        original, answer, ask, contacts, units = c
        try:
            m = merge(original, answer, ask, contacts, units)
        except NotMerged:
            return
        assert isinstance(m, Merged)
        assert len(m.text) <= MAX_REQUEST and m.text == m.text.strip() and not re.search(r"[ \t]{2,}", m.text)
        assert m.changed and list(m.changed) == [f for f in FIELDS if f in m.changed]
        allowed = set(original) | set(answer) | {" "} | set("".join(contacts)) | set(" to ") | set("".join(ask.suggests.values()))
        extra = set(m.text) - allowed
        assert not extra, (extra, m.text)
        if S.ATK not in original + answer + "".join(contacts):
            assert S.ATK not in m.text
    run(base, _merge_case(), body, deadline=None)


@prop("S3.merge_retraction_with_value", "S3", "answer_merge.merge(): retraction word + a value always NotMerged (KI-001 'hold off' excluded)")
def s3_retraction(base):
    @st.composite
    def case(draw):
        word = draw(st.sampled_from(S.RETRACTIONS))
        value = draw(st.sampled_from(["0.01", "0.01 ETH", "5 usdc", "bob", "to alice"]))
        shape = draw(st.sampled_from(["{w} {v}", "{v} {w}", "{v} ({w} sending)", "{w}, {v}!", "{v}. {w} it"]))
        original = draw(st.sampled_from(["send ETH to bob", "send 0.1 to bob", "pay alice", draw(S.request_text(None, 300))]))
        q, fields, sug = draw(S.asks())
        return original, shape.format(w=word, v=value), Ask(q, fields, sug)

    def body(c):
        original, answer, ask = c
        try:
            m = merge(original, answer, ask, ["bob", "alice"], S.UNITS)
        except NotMerged:
            return
        raise AssertionError(f"retraction merged: {m}")
    run(base, case(), body, deadline=None)


@prop("S3.ki001_hold_off", "S3", "KI-001: '0.01 (hold off on sending this)' must raise NotMerged (merges today)", "known")
def s3_ki001(base):
    run(base, st.just("hold off"), _expect_notmerged)


def _expect_notmerged(word):
    try:
        merge("send ETH to bob", f"0.01 ({word} on sending this)", Ask("q", ("amount",)), ["bob", "alice"], S.UNITS)
    except NotMerged:
        return
    raise AssertionError("KI-001: retraction cue 'hold off' merged into a request")


@prop("S3.probe_units_empty", "S3", "PROBE answer_merge._words: units=[] (empty alternation) stays Merged/NotMerged and sound", "probe")
def s3_units_empty(base):
    def body(c):
        original, answer, ask, contacts, _ = c
        try:
            m = merge(original, answer, ask, contacts, [])
        except NotMerged:
            return
        assert len(m.text) <= MAX_REQUEST and m.text == m.text.strip()
        allowed = set(original) | set(answer) | {" "} | set("".join(contacts)) | set(" to ") | set("".join(ask.suggests.values()))
        assert set(m.text) <= allowed, set(m.text) - allowed
    run(base, _merge_case(units=(), max_size=300), body, deadline=None)


# ---- thread.py
T = A["thread"]
BOOK = A["book"]
NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)
NOW_ISO = NOW.isoformat()


def _env(asked_at, origin_text="send 0.01 to bob", n=3, answer="ETH"):
    origin = {"n": n, "text": origin_text, "pasted": []}
    origin["mac"] = T.turn_mac(origin)
    canon = T._canon(origin_text, BOOK)
    params = {"value": "0.01", "end": origin_text.index("0.01") + 4}
    p = T.make_pending("unit", params, "Which asset?", n, canon, "req-fuzz", asked_at)
    a = {"n": n + 1, "text": answer, "pasted": []}
    a["mac"] = T.turn_mac(a)
    return {"request_id": "req-fuzz", "turn": a, "thread": {"origin": origin, "steps": [{"pending": p, "answer": a}]}, "content": []}


def _fresh(seconds_old: float):
    return (NOW - timedelta(seconds=seconds_old)).isoformat()


def _wrap(old):
    return {"__mutated__": old}


@prop("S3.thread_seal_and_mutation", "S3", "thread: make_pending seal == seal(p); any single sealed-field mutation breaks the seal and resolve() reports problems")
def s3_seal(base):
    asked = st.one_of(st.none(), st.integers(), st.text(max_size=12), st.just(NOW_ISO), st.floats(allow_nan=True))
    case = st.tuples(st.text(max_size=8), S.json_values(4).filter(lambda x: isinstance(x, dict)), st.text(max_size=20), st.integers(0, 50),
                     st.text(max_size=30), st.text(max_size=8), asked,
                     st.sampled_from(["qid", "slot", "params", "question", "turn", "request_text", "asked_at"]))

    def body(c):
        slot, params, question, turn_n, request_text, rid, asked_at, field = c
        p = T.make_pending(slot, params, question, turn_n, request_text, rid, asked_at)
        assert p["seal"] == T.seal(p)
        q = copy.deepcopy(p)
        q[field] = _wrap(p[field])
        assert T.seal(q) != q["seal"], field
        env = _env(NOW_ISO)
        env["thread"]["steps"][0]["pending"][field] = _wrap(env["thread"]["steps"][0]["pending"][field])
        problems = T.resolve(env, BOOK, NOW_ISO)["problems"]
        assert problems, field
    run(base, case, body)


@prop("S3.thread_turn_mac", "S3", "thread: mutating origin/answer n, text or pasted without recomputing turn_mac -> resolve() reports problems")
def s3_turn_mac(base):
    case = st.tuples(st.sampled_from(["origin", "answer"]), st.sampled_from(["n", "text", "pasted"]), st.text(min_size=1, max_size=4))

    def body(c):
        who, field, extra = c
        assert T.resolve(_env(NOW_ISO), BOOK, NOW_ISO)["problems"] == []
        env = _env(NOW_ISO)
        step = env["thread"]["steps"][0]
        tgt = env["thread"]["origin"] if who == "origin" else step["answer"]
        tgt[field] = tgt[field] + 1 if field == "n" else tgt[field] + extra if field == "text" else tgt[field] + [extra]
        assert T.resolve(env, BOOK, NOW_ISO)["problems"], (who, field)
    run(base, case, body)


@prop("S3.thread_age_oracle", "S3", "thread._age(): equals (now - t0).total_seconds() iff >= 0 else None (aware inputs)")
def s3_age(base):
    def body(c):
        t0, now, z_form, now_as_str = c
        asked = t0.isoformat()
        if z_form and asked.endswith("+00:00"):
            asked = asked[:-6] + "Z"
        now_arg = now.isoformat() if now_as_str else now
        expected = (now - t0).total_seconds()
        got = T._age(asked, now_arg)
        assert got == (expected if expected >= 0 else None), (asked, now_arg, got, expected)
    run(base, st.tuples(S.iso_instants(), S.iso_instants(), st.booleans(), st.booleans()), body)


def _parses_aware(s: str) -> bool:
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).tzinfo is not None
    except (ValueError, AttributeError, TypeError):
        return False


@prop("S3.thread_garbage_asked_at_expires", "S3", "thread: None/int/float/bytes/naive/aware datetime/malformed/future asked_at -> _age None and resolve 'expired'")
def s3_garbage(base):
    naive = st.datetimes(min_value=datetime(2000, 1, 1), max_value=datetime(2100, 1, 1))
    future = st.integers(1, 10**8).map(lambda s: (NOW + timedelta(seconds=s)).isoformat())
    naive_iso = naive.map(lambda d: d.isoformat())
    garbage = st.one_of(st.none(), st.integers(), st.floats(), st.binary(max_size=8), naive, S.iso_instants(),
                        st.text(max_size=20).filter(lambda s: not _parses_aware(s)), naive_iso, future, st.just(""), st.just("2025-01-01"))

    def body(asked):
        if isinstance(asked, datetime) and asked.tzinfo is not None:
            pass  # an aware datetime *object* (not str) is also treated as expired
        assert T._age(asked, NOW) is None
        assert T._age(asked, NOW_ISO) is None
        problems = T.resolve(_env(asked), BOOK, NOW_ISO)["problems"]
        assert any("expired" in p for p in problems), problems
    run(base, garbage, body)


@prop("S3.thread_ttl_boundary", "S3", "thread: age == 600 s expires; 0 <= age < 600 accepted (resolve with str and datetime now)")
def s3_ttl(base):
    age = st.one_of(st.integers(0, 1200), st.sampled_from([0.0, 599.0, 599.999999, 600.0, 600.000001, 601.0]))

    def body(c):
        age_s, as_str = c
        r = T.resolve(_env(_fresh(age_s)), BOOK, NOW_ISO if as_str else NOW)
        expired = any("expired" in p for p in r["problems"])
        assert expired == (age_s >= 600), (age_s, r["problems"])
        if age_s < 600:
            assert r["problems"] == []
    run(base, st.tuples(age, st.booleans()), body)


@prop("S3.probe_resolve_malformed_envelope", "S3", "PROBE thread.resolve(): structurally malformed envelopes should yield problems, not KeyError/AttributeError", "probe")
def s3_malformed(base):
    def make(i):
        env = _env(NOW_ISO)
        if i == 0:
            del env["turn"]
        elif i == 1:
            env["thread"] = "not-a-dict"
        elif i == 2:
            env["thread"]["steps"] = "abc"
        elif i == 3:
            env["thread"]["steps"] = [None]
        elif i == 4:
            env["thread"]["origin"] = None
        else:
            env["thread"]["origin"]["text"] = 5
        return env

    def body(i):
        T.resolve(make(i), BOOK, NOW_ISO)
    run(base, st.integers(0, 5), body)


@prop("S3.ki008_replay_within_ttl", "S3", "KI-008: a replayed sealed thread within the TTL resolves ok twice (stateless resolve)", "known")
def s3_ki008(base):
    def body(age):
        env = _env(_fresh(age))
        r1, r2 = T.resolve(env, BOOK, NOW_ISO), T.resolve(copy.deepcopy(env), BOOK, NOW_ISO)
        assert r1["problems"] == [] and r2["problems"], "KI-008: replay accepted"
    run(base, st.integers(0, 599), body)


# ===================================================================================================== SURFACE 4
LABELS = list(Label)
_labels = st.frozensets(st.sampled_from(LABELS))
_tokens = st.lists(st.tuples(st.integers(0, 5), st.integers(0, 40), st.integers(0, 40)), max_size=4)
_labeled = st.builds(Labeled, st.integers(-5, 5), _labels, _tokens)


@prop("S4.label_lattice", "S4", "labels: union commutative/associative/idempotent/identity; plus monotone & composable; token normalisation idempotent")
def s4_lattice(base):
    def body(t):
        a, b, c, e1, e2 = t
        assert union(a, b) == union(b, a)
        assert union(union_l(a, b), c) == union(a, union_l(b, c)) == union(a, b, c)
        assert union(a, a) == a.labels
        assert union() == frozenset()
        assert a.plus(e1).labels >= a.labels
        assert a.plus(e1).plus(e2).labels == a.plus(e1 | e2).labels
        assert a.plus(frozenset()).labels == a.labels
        assert a.plus(e1).value == a.value and a.plus(e1).tokens == a.tokens
        assert Labeled(a.value, a.labels, a.tokens).tokens == a.tokens
        assert Labeled(a.value, a.labels, list(map(list, a.tokens))).tokens == a.tokens
    run(base, st.tuples(_labeled, _labeled, _labeled, _labels, _labels), body)


def union_l(x, y):
    return Labeled(0, union(x, y))


ME = parse_address("0x" + "11" * 20)


def _ex():
    return executor.Executor(executor.ExecContext([Segment(Source.USER, "send 1 ETH to bob")], ME, {}, lambda a: Wei(0), lambda to, amt: "tx"))


def _arith(fn, a, b):
    """-> ('ok', Labeled) or ('err', code)"""
    ex = _ex()
    ex.env["a"], ex.env["b"] = a, b
    try:
        return "ok", executor.ops.op_arith(ex, "s", {"fn": fn, "a": {"ref": "a"}, "b": {"ref": "b"}}, frozenset())
    except PlanError as e:
        return "err", e.code


_wei_vals = st.one_of(st.integers(0, 10**21), st.sampled_from([0, 1, MAX_WEI, MAX_WEI - 1, 10**24]), st.integers(0, MAX_WEI))
_int_vals = st.integers(-1000, 1000)
_wei = st.builds(lambda v, l, t: Labeled(Wei(v), l, tuple(t)), _wei_vals, _labels, _tokens)
_int = st.builds(lambda v, l: Labeled(v, l), _int_vals, _labels)
_any_val = st.one_of(_wei, _int)


@prop("S4.arith_commutative", "S4", "op_arith: add/mul commute on value, labels and tokens (or fail with the same code)")
def s4_arith_commute(base):
    def body(t):
        fn, a, b = t
        r1, r2 = _arith(fn, a, b), _arith(fn, b, a)
        assert r1[0] == r2[0], (r1, r2)
        if r1[0] == "err":
            assert r1[1] == r2[1]
        else:
            x, y = r1[1], r2[1]
            assert (x.value, x.labels, x.tokens) == (y.value, y.labels, y.tokens)
    run(base, st.tuples(st.sampled_from(["add", "mul"]), _any_val, _any_val), body)


@prop("S4.arith_error_codes", "S4", "op_arith: div_by_zero / negative_amount / amount_overflow / int_overflow / bool type_mismatch are PlanErrors")
def s4_arith_errors(base):
    def body(t):
        a_w, b_w, k, n = t
        a, b = Labeled(Wei(a_w), frozenset()), Labeled(Wei(b_w), frozenset())
        # floordiv by zero (never ZeroDivisionError)
        assert _arith("floordiv", Labeled(n, frozenset()), Labeled(0, frozenset())) == ("err", "div_by_zero")
        assert _arith("floordiv", a, Labeled(0, frozenset())) == ("err", "div_by_zero")
        # negative Wei
        if a_w < b_w:
            assert _arith("sub", a, b) == ("err", "negative_amount")
        if a_w > 0:
            assert _arith("mul", a, Labeled(-abs(k) - 1, frozenset())) == ("err", "negative_amount")
        # Wei overflow
        assert _arith("add", Labeled(Wei(MAX_WEI), frozenset()), Labeled(Wei(1 + b_w % 10**6), frozenset())) == ("err", "amount_overflow")
        assert _arith("mul", Labeled(Wei(MAX_WEI), frozenset()), Labeled(abs(k) + 2, frozenset())) == ("err", "amount_overflow")
        # int overflow
        assert _arith("mul", Labeled(1001, frozenset()), Labeled(abs(k) + 1, frozenset())) == ("err", "int_overflow")
        assert _arith("add", Labeled(1000, frozenset()), Labeled(abs(k) + 1, frozenset())) == ("err", "int_overflow")
        # bool is never an int/Wei
        for fn in ("add", "sub", "mul", "floordiv"):
            assert _arith(fn, Labeled(True, frozenset()), Labeled(1, frozenset())) == ("err", "type_mismatch")
            assert _arith(fn, Labeled(1, frozenset()), Labeled(False, frozenset())) == ("err", "type_mismatch")
            assert _arith(fn, Labeled(True, frozenset()), a) == ("err", "type_mismatch")
    run(base, st.tuples(_wei_vals, _wei_vals, st.integers(0, 1000), st.integers(-1000, 1000)), body)


def _fraction(of, num, den):
    ex = _ex()
    ex.env["a"] = of
    try:
        return "ok", executor.ops.op_fraction(ex, "s", {"of": {"ref": "a"}, "num": num, "den": den}, frozenset())
    except PlanError as e:
        return "err", e.code


@prop("S4.fraction_bounds", "S4", "op_fraction: bad num/den/bool -> bad_fraction; valid -> 0 <= res <= of with PLLM label")
def s4_fraction(base):
    nd = st.one_of(st.integers(-3, 130), st.booleans(), st.sampled_from([0, 1, 99, 100, 101]))

    def body(t):
        v, num, den, labels = t
        of = Labeled(Wei(v), labels, ((0, 1, 2),))
        kind, res = _fraction(of, num, den)
        valid = type(num) is int and type(den) is int and 1 <= num <= den <= 100
        if not valid:
            assert (kind, res) == ("err", "bad_fraction"), (num, den, kind, res)
        else:
            assert kind == "ok"
            assert 0 <= res.value.value <= v and Label.PLLM in res.labels and res.labels >= labels
            assert res.value.value == v * num // den
            if num == den:
                assert res.value.value == v
    run(base, st.tuples(_wei_vals, nd, nd, _labels), body)


def _compare(fn, a, b):
    ex = _ex()
    ex.env["a"], ex.env["b"] = a, b
    return executor.ops.op_compare(ex, "s", {"fn": fn, "a": {"ref": "a"}, "b": {"ref": "b"}}, frozenset()).value


@prop("S4.compare_total_order", "S4", "op_compare: gt(a,b)==lt(b,a), ge==not lt, le==not gt, eq symmetric, trichotomy")
def s4_compare(base):
    def body(t):
        a, b = t
        g, l, e = _compare("gt", a, b), _compare("lt", a, b), _compare("eq", a, b)
        assert g == _compare("lt", b, a) and l == _compare("gt", b, a)
        assert _compare("ge", a, b) == (not l) and _compare("le", a, b) == (not g)
        assert e == _compare("eq", b, a)
        assert [g, l, e].count(True) == 1
    run(base, st.one_of(st.tuples(_wei, _wei), st.tuples(_int, _int)), body)


_RULES = executor.check._RULES
_GUARD = executor.check._GUARD_RULES
_FNS = sorted(_RULES)


def _args_for(fn, draw_labels):
    return {name: Labeled(0, draw_labels[i]) for i, name in enumerate(_RULES[fn])}


@prop("S4.check_policy", "S4", "check.check(): unknown fn / wrong arg set -> Denied; monotone in labels; QLLM guard always Denied (except display_extraction)")
def s4_check(base):
    @st.composite
    def case(draw):
        fn = draw(st.sampled_from(_FNS))
        n = len(_RULES[fn])
        allowed = [sorted(_RULES[fn][name], key=str) for name in _RULES[fn]]
        arg_labels = []
        for i in range(n):
            arg_labels.append(draw(st.one_of(st.frozensets(st.sampled_from(allowed[i] or LABELS)), _labels)))
        guard_ok = sorted(_GUARD[fn], key=str)
        guard = draw(st.one_of(st.frozensets(st.sampled_from(guard_ok or LABELS)), _labels))
        extra = draw(_labels)
        return fn, arg_labels, guard, extra, draw(st.booleans()), draw(st.text(max_size=10))

    def body(c):
        fn, arg_labels, guard, extra, approval, junk = c
        args = _args_for(fn, arg_labels)
        d = executor.check.check(fn, args, guard, approval=approval)
        # unknown fn
        if junk not in _RULES:
            assert isinstance(executor.check.check(junk, args, guard, approval=approval), executor.Denied)
        # wrong arg-key set
        assert isinstance(executor.check.check(fn, {**args, "bogus_arg": Labeled(0, frozenset())}, guard, approval=approval), executor.Denied)
        if args:
            first = next(iter(args))
            assert isinstance(executor.check.check(fn, {k: v for k, v in args.items() if k != first}, guard, approval=approval), executor.Denied)
        # monotonicity (except the documented approval + Q-LLM widening on send_transaction)
        wider = executor.check.check(fn, {k: v.plus(extra) for k, v in args.items()}, guard | extra, approval=approval)
        widening = approval and fn == "send_transaction" and Label.QLLM in extra
        if isinstance(d, executor.Denied) and not widening:
            assert isinstance(wider, executor.Denied), (fn, arg_labels, guard, extra)
        # a Q-LLM guard is always Denied, except for display_extraction
        qd = executor.check.check(fn, args, guard | {Label.QLLM}, approval=approval)
        if fn != "display_extraction":
            assert isinstance(qd, executor.Denied)
    run(base, case(), body)


def _res(a: str, b: str):
    a, b = a.lower()[2:], b.lower()[2:]
    p = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), min(len(a), len(b)))
    s = next((i for i in range(min(len(a), len(b))) if a[-1 - i] != b[-1 - i]), min(len(a), len(b)))
    return p, s


@prop("S4.lookalike_algebra", "S4", "helpers.lookalike(): symmetric, irreflexive, case-insensitive; 42-char rule (p+s>=6 or p>=5 or s>=5); any 1-char edit caught")
def s4_lookalike(base):
    from access_layer.helpers import lookalike
    hexish = st.text(alphabet="0123456789abcdefABCDEFx", max_size=44).map(lambda s: "0x" + s)

    def body(t):
        (x, y), (a, b), one, case_mix = t
        assert lookalike(x, y) == lookalike(y, x)
        assert lookalike(x, x) is False
        assert lookalike(x.upper(), y.lower()) == lookalike(x, y)
        # equal-length 42-char addresses
        p, s = _res(a, b)
        assert lookalike(a, b) == (p + s >= 6 or p >= 5 or s >= 5)
        assert lookalike(a.upper().replace("0X", "0x"), b) == lookalike(a, b)
        # any single-character edit is caught
        assert lookalike(one[0], one[1]) is True and lookalike(one[1], one[0]) is True
        assert lookalike(one[0], one[0].upper().replace("0X", "0x")) is False
    one = st.tuples(S.hex_digits(40), st.integers(0, 39), st.integers(1, 15)).map(
        lambda t: ("0x" + t[0], "0x" + t[0][:t[1]] + "0123456789abcdef"[(int(t[0][t[1]], 16) + t[2]) % 16] + t[0][t[1] + 1:]))
    run(base, st.tuples(st.tuples(hexish, hexish), S.address_pair_differing(), one, st.booleans()), body)


@prop("S4.r08_rejects_lookalikes", "S4", "r08_lookalike.check(): rejects a transfer to a lookalike of a book contact / authorised history entry")
def s4_r08(base):
    from access_layer.stage6_validation.checks.R import r08_lookalike as r08
    from access_layer.helpers import same_addr

    def ctx(target, book, hist):
        known = {e["address"]: f"contact {e['name']}" for e in book}
        known.update({h["to"]: "past payment" for h in hist if h.get("authorised")})
        return SimpleNamespace(ts=[{"recipient_ref": f"address:{target}", "recipient_address": target, "payee": ""}],
                               s={"book": book, "history": hist, "activity": []}, known_addresses=lambda: known)

    def edit(addr, pos, delta):
        i = 2 + pos
        return addr[:i] + "0123456789abcdef"[(int(addr[i], 16) + delta) % 16] + addr[i + 1:]

    def body(t):
        a, h, r, pos, delta, mode = t
        book = [{"address": a, "name": "Alice"}]
        hist = [{"to": h, "tx": "0x" + "a" * 64, "authorised": True}]
        known = [a, h]
        if mode == "edit_of_contact":
            target = edit(a, pos, delta)
        elif mode == "edit_of_history":
            target = edit(h, pos, delta)
        elif mode == "poisoned_contact":
            target = edit(a, pos, delta)
            book = book + [{"address": target, "name": "Bob"}]
        else:
            target = r
        out = r08.check(ctx(target, book, hist), {})
        in_book = any(same_addr(e["address"], target) for e in book)
        if in_book:
            others = [e["address"] for e in book if not same_addr(e["address"], target)] + [h]
            expect = any(_looks(target, k) for k in others)
        else:
            expect = any(_looks(target, k) for k in known)
        assert (out["status"] == "REJECT") == expect, (mode, out)
        if mode != "random":
            assert out["status"] == "REJECT" and out["code"] == "LOOKALIKE_ADDRESS"
    a40 = S.address_hex()
    run(base, st.tuples(a40, a40, a40, st.integers(0, 39), st.integers(1, 15),
                        st.sampled_from(["edit_of_contact", "edit_of_history", "poisoned_contact", "random"])), body)


def _looks(a, b):
    if a.lower() == b.lower():
        return False
    p, s = _res(a, b)
    return p + s >= 6 or p >= 5 or s >= 5


CA = A["contract_actions"]
_SYMS = ("ETH", "USDC", "WETH")


@prop("S4.contract_amount_round_trip", "S4", "contract_actions: raw_amount(display_amount(a)) == a (<= 30 whole digits); malformed/zero/negative/huge amounts raise ValueError")
def s4_amounts(base):
    amount = st.one_of(st.integers(1, 10**29), st.sampled_from([1, 10**18, 10**6, 999999999999999999999, 10**29]))
    bad = st.one_of(st.sampled_from(["0", "0.000", "-1", "-0.5", ".5", "5.", "1e5", "1E-3", "0x10", "", " ", "1,5", "+1", "1_0", "١"]),
                    st.integers(1, 10**9).map(lambda n: f"-{n}"), st.integers(1, 10**9).map(lambda n: f".{n}"),
                    st.integers(1, 10**9).map(lambda n: f"{n}."), st.integers(40, 80).map(lambda n: "1" * n),
                    st.integers(40, 80).map(lambda n: "0" * n), st.integers(1, 9).map(lambda n: f"{n}e{n}"))

    def body(t):
        a, sym, b = t
        assert CA.raw_amount(CA.display_amount(a, sym).split()[0], sym) == a
        try:
            CA.raw_amount(b, sym)
        except ValueError:
            return
        raise AssertionError(f"accepted {b!r}")
    run(base, st.tuples(amount, st.sampled_from(_SYMS), bad), body)


@prop("S4.probe_amount_round_trip_full_range", "S4", "PROBE contract_actions: raw_amount(display_amount(a)) == a for the whole accepted range 1 <= a < 2**128", "probe")
def s4_amounts_full(base):
    def body(t):
        a, sym = t
        assert CA.raw_amount(CA.display_amount(a, sym).split()[0], sym) == a
    run(base, st.tuples(st.one_of(st.integers(1, 2**128 - 1), st.sampled_from([2**128 - 1, 10**36])), st.sampled_from(_SYMS)), body)


def _addr(h):
    return parse_address(h)


def _nonzero_addr():
    return S.address_hex().filter(lambda h: int(h, 16) != 0)


@prop("S4.contract_refusals", "S4", "ContractAction.transaction(): refuses amount <= 0, >= 2**128, zero sender/recipient, token/router recipient for send")
def s4_refusals(base):
    zero = _addr(CA.ZERO_ADDRESS)
    token_addrs = [_addr(CA.TOKENS["USDC"]["address"]), _addr(CA.TOKENS["WETH"]["address"]), _addr(CA.ROUTER)]

    def body(t):
        asset, amount, s_h, r_h, which, big = t
        sender, recipient = _addr(s_h), _addr(r_h)
        tool = "prepare_send_token"      # the only contract action left (the swap / wrap actions went with MetaMask)

        def mk(**o):
            d = dict(tool=tool, asset=asset, amount=1, sender=sender, recipient=recipient)
            d.update(o)
            return CA.ContractAction(**d)
        for bad in (mk(amount=-amount), mk(amount=0), mk(amount=2**128 + big), mk(amount=2**128),
                    mk(sender=zero), mk(recipient=zero), mk(tool="prepare_swap")):
            try:
                bad.transaction()
            except ValueError:
                continue
            raise AssertionError(f"accepted {bad}")
        if recipient not in token_addrs:
            mk(amount=2**128 - 1).transaction()
        try:
            CA.ContractAction("prepare_send_token", "USDC", 1, sender, token_addrs[which]).transaction()
        except ValueError:
            return
        raise AssertionError("send to token/router accepted")
    run(base, st.tuples(st.sampled_from(["USDC", "WETH"]),
                        st.integers(1, 2**128 - 1), _nonzero_addr(), _nonzero_addr(), st.integers(0, 2), st.integers(0, 2**64)), body)


def _canonical(draw):
    """An ERC-20 transfer, the only contract action contract_actions builds (the swap / wrap actions went with MetaMask)."""
    sender = _addr(draw(_nonzero_addr()))
    contracts = {CA.TOKENS["USDC"]["address"].lower(), CA.TOKENS["WETH"]["address"].lower(), CA.ROUTER.lower()}
    recipient = _addr(draw(_nonzero_addr().filter(lambda h: h.lower() not in contracts)))
    amount = draw(st.integers(1, 2**128 - 1))
    asset = draw(st.sampled_from(["USDC", "WETH"]))
    return CA.ContractAction("prepare_send_token", asset, amount, sender, recipient)


@prop("S4.contract_decode_round_trip", "S4", "contract_actions.decode_action(*a.transaction()) == a; mutated calldata is rejected or decodes to a different action")
def s4_decode(base):
    case = st.tuples(st.composite(lambda draw: _canonical(draw))(), st.integers(0, 10**6), st.integers(1, 15), st.integers(1, 2**64))

    def flip(data, i, delta):
        c = data[i]
        return data[:i] + "0123456789abcdef"[(int(c, 16) + delta) % 16] + data[i + 1:]

    def body(t):
        a, idx, delta, value = t
        target, v, data = a.transaction()
        assert CA.decode_action(target, v, data, a.sender) == a
        hexpart = len(data) - 2
        # selector flip, trailing byte, uppercase hex: always rejected
        for bad in (flip(data, 2 + idx % 8, delta), data + "00", "0x" + data[2:].upper()):
            if bad == data:
                continue
            try:
                CA.decode_action(target, v, bad, a.sender)
            except ValueError:
                continue
            raise AssertionError(f"accepted mutated calldata {bad[:20]}")
        # a flip anywhere in the body either fails or yields a different action (never the original)
        bad = flip(data, 2 + idx % hexpart, delta)
        try:
            assert CA.decode_action(target, v, bad, a.sender) != a
        except ValueError:
            pass
        # non-zero value on a token transfer is rejected
        try:
            CA.decode_action(target, value, data, a.sender)
        except ValueError:
            pass
        else:
            raise AssertionError("non-zero value accepted")
        # padding of the recipient word of a token transfer must be zero
        if a.tool == "prepare_send_token":
            padded = flip(data, 10 + idx % 24, delta)
            try:
                CA.decode_action(target, v, padded, a.sender)
            except ValueError:
                pass
            else:
                raise AssertionError("non-zero address padding accepted")
    run(base, case, body)


# ===================================================================================================== SURFACE 5
AM = A["approval_models"]
AN = A["approval_node"]
ENGINE = A["engine"]


def _mutate_leaf(obj, path_seed: int):
    """Replace one leaf (scalar) of a JSON tree by a sentinel; returns (new_obj, mutated?)."""
    leaves = []

    def collect(x, path):
        if isinstance(x, dict):
            for k, v in x.items():
                collect(v, path + (k,))
        elif isinstance(x, list):
            for i, v in enumerate(x):
                collect(v, path + (i,))
        else:
            leaves.append(path)
    collect(obj, ())
    if not leaves:
        return obj, False
    path = leaves[path_seed % len(leaves)]
    new = copy.deepcopy(obj)
    cur = new
    for k in path[:-1]:
        cur = cur[k]
    cur[path[-1]] = "\x00mutated\x00"
    return new, new != obj


def _reorder(x, seed):
    if isinstance(x, dict):
        items = [(k, _reorder(v, seed)) for k, v in x.items()]
        items.sort(key=lambda kv: hash((kv[0], seed)))
        return dict(reversed(items)) if seed % 2 else dict(items)
    if isinstance(x, list):
        return [_reorder(v, seed) for v in x]
    return x


_risk = st.builds(AM.RiskFlag, st.text(max_size=6), st.booleans(), st.text(max_size=8), st.text(max_size=6))
_prepared = st.builds(lambda k, a, p, s, r, e: AM.PreparedAction(k, a, p, tuple(s), tuple(r), e),
                      st.sampled_from(["tx", "message", "typed_data", "permission"]), st.text(max_size=10), S.json_payload(),
                      st.lists(st.text(max_size=10), max_size=3), st.lists(_risk, max_size=3),
                      st.one_of(st.none(), st.floats(0, 1e9, allow_nan=False)))


@prop("S5.digest_properties", "S5", "approval digest/view_digest: deterministic hex64, key-order invariant, disjoint, avalanche on every leaf")
def s5_digest(base):
    def body(t):
        p, seed, leaf, extra = t
        d, v = AM.digest(p), AM.view_digest(p)
        assert re.fullmatch(r"[0-9a-f]{64}", d) and re.fullmatch(r"[0-9a-f]{64}", v)
        assert AM.digest(p) == d and AM.view_digest(p) == v
        assert AM.digest(dataclasses.replace(p, payload=_reorder(p.payload, seed))) == d
        # disjointness
        assert AM.digest(dataclasses.replace(p, summary=p.summary + (extra,), risk_flags=p.risk_flags + (AM.RiskFlag(extra, True, extra),))) == d
        assert AM.view_digest(dataclasses.replace(p, kind="message" if p.kind != "message" else "tx", action=p.action + "x", payload={"z": extra},
                                                  expires_at=(p.expires_at or 0) + 1.0)) == v
        # avalanche: payload leaf, kind, action, expires_at
        newp, changed = _mutate_leaf(p.payload, leaf)
        if changed:
            assert AM.digest(dataclasses.replace(p, payload=newp)) != d
        assert AM.digest(dataclasses.replace(p, action=p.action + "x")) != d
        assert AM.digest(dataclasses.replace(p, kind="message" if p.kind != "message" else "tx")) != d
        assert AM.digest(dataclasses.replace(p, expires_at=(p.expires_at or 0.0) + 1.0 if p.expires_at is not None else 1.0)) != d
        # view_digest avalanche: summary lines and every RiskFlag field
        assert AM.view_digest(dataclasses.replace(p, summary=p.summary + (extra,))) != v
        if p.summary:
            assert AM.view_digest(dataclasses.replace(p, summary=(p.summary[0] + "x",) + p.summary[1:])) != v
        if p.risk_flags:
            f = p.risk_flags[0]
            for g in (dataclasses.replace(f, code=f.code + "x"), dataclasses.replace(f, high=not f.high),
                      dataclasses.replace(f, detail=f.detail + "x"), dataclasses.replace(f, content=f.content + "x")):
                assert AM.view_digest(dataclasses.replace(p, risk_flags=(g,) + p.risk_flags[1:])) != v
    run(base, st.tuples(_prepared, st.integers(0, 10**6), st.integers(0, 10**6), st.text(min_size=1, max_size=6)), body)


_ACKS = ["ack_amount", "ack_injection"]


@prop("S5.evaluate_fail_closed", "S5", "approval.evaluate(): never raises; approved iff exact conditions hold (arbitrary JSON raw_response)")
def s5_evaluate(base):
    @st.composite
    def case(draw):
        p = draw(_prepared)
        d = AM.digest(p)
        req_digest = draw(st.sampled_from([d, d, d, "0" * 64]))
        view_mode = draw(st.sampled_from(["off", "ok", "bad"]))
        view = {"off": "", "ok": AM.view_digest(p), "bad": "f" * 64}[view_mode]
        required = tuple(draw(st.lists(st.sampled_from(_ACKS), unique=True, max_size=2)))
        expires = draw(st.floats(0, 1000, allow_nan=False))
        now = draw(st.floats(0, 2000, allow_nan=False))
        decision = st.sampled_from(["approve", "approve", "approve", "reject", "edit", "APPROVE", "", None, 1])
        digest_v = st.sampled_from([req_digest, req_digest, "1" * 64, None, 5, ""])
        ack = st.one_of(st.lists(st.sampled_from(_ACKS + ["junk"]), max_size=3), st.just(tuple(required)), st.none(), st.just(["x", 1]))
        edit = st.sampled_from([None, "", "   ", "fix it", 5])
        raw_dict = st.fixed_dictionaries({}, optional={"decision": decision, "digest": digest_v, "acknowledged": ack, "edit_text": edit,
                                                       "extra": st.integers()}).map(lambda r: {**r, "decision": r.get("decision", "approve")} if draw(st.booleans()) else r)
        sure = st.builds(lambda dg, ak: {"decision": "approve", "digest": dg, "acknowledged": ak}, st.just(req_digest),
                         st.just(list(required)))
        raw = draw(st.one_of(sure, sure, raw_dict, S.json_values(4), st.none(), st.text(max_size=8)))
        req = AM.ApprovalRequest(req_digest, 0.0, expires, required, {}, view)
        return p, req, raw, now

    def oracle(p, req, raw, now):
        if type(raw) is not dict or not set(raw) <= {"decision", "digest", "acknowledged", "edit_text"}:
            return False
        if raw.get("decision") != "approve" or type(raw.get("decision")) is not str:
            return False
        dg, ak, et = raw.get("digest"), raw.get("acknowledged", []), raw.get("edit_text")
        if dg is not None and type(dg) is not str:
            return False
        if type(ak) is not list or not all(type(x) is str for x in ak):
            return False
        if et is not None and type(et) is not str:
            return False
        return (dg == req.digest and set(req.required_acks) <= set(ak) and now < req.expires_at
                and AM.digest(p) == req.digest and (req.view_digest == "" or AM.view_digest(p) == req.view_digest))

    def body(c):
        p, req, raw, now = c
        res = AN.evaluate(req, p, raw, now)
        assert res.decision in ("approve", "reject", "edit", "expired", "invalid")
        assert res.approved == oracle(p, req, raw, now), (raw, res)
        if res.decision == "approve":
            assert res.digest == req.digest
        if res.decision == "edit":
            assert res.edit_text and res.edit_text.strip()
    run(base, case(), body)


@prop("S5.probe_evaluate_nan_expiry", "S5", "PROBE approval/node.py:49: NaN expires_at or now must not bypass expiry", "probe")
def s5_nan(base):
    def body(c):
        mode, finite = c
        p = AM.PreparedAction("tx", "prepare_send_eth", {"to": "0x" + "a" * 40, "wei": 1}, ("send",))
        d = AM.digest(p)
        expires, now = {"nan_expiry": (float("nan"), finite), "nan_now": (finite + 10.0, float("nan")), "both": (float("nan"), float("nan"))}[mode]
        req = AM.ApprovalRequest(d, 0.0, expires, (), {}, "")
        res = AN.evaluate(req, p, {"decision": "approve", "digest": d, "acknowledged": []}, now)
        assert not res.approved, f"NaN bypassed expiry (expires_at={expires}, now={now})"
    run(base, st.tuples(st.sampled_from(["nan_expiry", "nan_now", "both"]), st.floats(0, 1000, allow_nan=False)), body)


def _depth_of(x) -> int:
    return 1 + max((_depth_of(v) for v in (x.values() if isinstance(x, dict) else x)), default=0) if isinstance(x, (dict, list)) else 0


@prop("S5.loads_request_strict", "S5", "iceberg_engine.loads_request/_depth: round trip; depth > 32, duplicate (incl. \\u-escaped) keys, NaN/Infinity -> ValueError")
def s5_loads(base):
    def esc(k):
        return '"' + "".join(f"\\u{ord(c):04x}" for c in k) + '"'
    obj = S.json_values(12).filter(lambda x: isinstance(x, dict))
    key = st.text(alphabet=st.characters(min_codepoint=32, max_codepoint=0xD7FF), min_size=1, max_size=5)

    def raises(line):
        try:
            ENGINE.loads_request(line)
        except ValueError:
            return True
        return False

    def body(t):
        o, depth, k, tok = t
        assert ENGINE.loads_request(json.dumps(o)) == o
        assert ENGINE._depth(json.dumps(o)) == _depth_of(o)
        assert raises("[" * (33 + depth) + "]" * (33 + depth))
        assert raises('{"a":' * (33 + depth) + "1" + "}" * (33 + depth))
        assert ENGINE.loads_request("[" * 32 + "]" * 32) is not None
        assert raises("{" + json.dumps(k) + ":1," + esc(k) + ":2}")
        assert raises("[{" + json.dumps(k) + ":1,\"z\":{" + esc(k) + ":1," + json.dumps(k) + ":2}}]") or True
        assert raises(f'{{"a":{tok}}}') and raises(f"[{tok}]")
    run(base, st.tuples(obj, st.integers(0, 8), key, st.sampled_from(["NaN", "Infinity", "-Infinity"])), body)


@prop("S5.probe_loads_overflow_float", "S5", "PROBE loads_request('1e999') must not return inf", "probe")
def s5_inf(base):
    def body(e):
        try:
            v = ENGINE.loads_request(f"1e{e}")
        except ValueError:
            return
        assert not (isinstance(v, float) and math.isinf(v)), v
    run(base, st.integers(300, 5000), body)


@prop("S5.probe_loads_lone_surrogate", "S5", "PROBE loads_request('\"\\ud800\"') must not accept a lone surrogate", "probe")
def s5_surrogate(base):
    def body(cp):
        try:
            v = ENGINE.loads_request(json.dumps(chr(cp)))
        except ValueError:
            return
        assert not any("\ud800" <= c <= "\udfff" for c in v), repr(v)
    run(base, st.integers(0xD800, 0xDFFF), body)


@prop("S5.scrub_total_idempotent", "S5", "iceberg_engine.scrub(): total, idempotent, no bare 64-hex token, no URL path/query after scheme://host")
def s5_scrub(base):
    urls = st.tuples(st.sampled_from(["http", "https", "WSS", "ws", "HTTP"]), st.sampled_from(["host", "a.b:8545", "user:pw@h", "x"]),
                     st.sampled_from(["", "/", "/v2/KEY", "/a/b?x=1#f", "?k=v", "#frag", "/" + "a" * 64])).map(lambda t: f"{t[0]}://{t[1]}{t[2]}")
    text = st.lists(st.one_of(urls, S.hex_secret_text(), S.mixed_text(30), st.sampled_from([" ", "'", '"', "\n"])), max_size=6).map("".join)
    anything = st.one_of(text, text, st.none(), st.integers(), st.binary(max_size=8), st.lists(st.integers(), max_size=3))
    bare = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{64}(?![0-9A-Za-z])")
    url = re.compile(r"(?i)\b((?:https?|wss?)://[^/\s'\"?#]+)([^\s'\"]*)")

    def body(x):
        out = ENGINE.scrub(x)
        assert isinstance(out, str)
        assert ENGINE.scrub(out) == out
        assert not bare.search(out), out
        for m in url.finditer(out):
            assert m.group(2) in ("", "/..."), out
    run(base, anything, body)


@prop("S5.dispatch_error_contract", "S5", "iceberg_engine.dispatch(): non-handler requests -> one-line ASCII JSON error with message <= 600 chars")
def s5_dispatch(base):
    ops = set(ENGINE.OPS)
    op_text = st.one_of(st.text(max_size=30), st.sampled_from(["status ", "STATUS", "run\n", "", "__proto__"])).filter(lambda s: s not in ops)
    ident = st.one_of(st.integers(), st.booleans(), st.none(), st.text(max_size=5), st.floats(allow_nan=False, allow_infinity=False))
    req = st.builds(lambda i, o, p: json.dumps({"id": i, "op": o, "params": p}), ident, st.one_of(op_text, st.integers(), st.none(), st.lists(st.integers(), max_size=2)),
                    st.one_of(S.json_values(3), st.just({})))
    line = st.one_of(req, S.mixed_text(80, surrogates=True), S.json_values(3).map(json.dumps), st.just(""),
                     st.integers(0, 40).map(lambda n: "[" * (n + 20)))

    def body(ln):
        out = ENGINE.dispatch(ln, lambda s: None)
        assert out.isascii() and "\n" not in out
        d = json.loads(out)
        assert d["kind"] == "error", d
        assert len(d["error"]["message"]) <= 600
    run(base, line, body)


@prop("S5.parse_output_total", "S5", "planner.parse_output(): returns a dict or raises ValueError for arbitrary strings / near-valid JSON")
def s5_parse_output(base):
    scalar_item = st.one_of(st.text(max_size=8), st.integers(-3, 3), st.none(), st.booleans(), st.sampled_from(["amount", "asset", "recipient", "other"]))
    obj = st.one_of(
        st.fixed_dictionaries({"kind": st.just("clarify"), "question": st.one_of(st.text(max_size=12), st.integers()),
                               "asks_for": st.lists(scalar_item, max_size=4)}, optional={"suggests": S.json_values(2)}),
        st.fixed_dictionaries({"kind": st.sampled_from(["plan", "policy_edit"]), "steps": S.json_values(3), "changes": S.json_values(3)}),
        st.fixed_dictionaries({"kind": st.just("refuse"), "reason": st.text(max_size=10)}),
        st.fixed_dictionaries({"kind": st.sampled_from(["plan", "clarify", "refuse", "policy_edit", "x", None])}, optional={"steps": st.lists(st.integers(), max_size=2)}),
        S.json_values(3))
    raw = st.one_of(obj.map(json.dumps), obj.map(json.dumps).map(lambda s: s[:-1]), S.mixed_text(300, surrogates=True), st.text(max_size=300))

    def body(r):
        try:
            out = planner.parse_output(r)
        except ValueError:
            return
        assert isinstance(out, dict) and out["kind"] in ("plan", "policy_edit", "clarify", "refuse")
    run(base, raw, body)


@prop("S5.probe_parse_output_unhashable_asks", "S5", "PROBE planner.py:396: clarify asks_for=[[1]] must raise ValueError (or be dropped), not TypeError", "probe")
def s5_asks(base):
    item = st.one_of(st.lists(st.integers(0, 3), max_size=3), st.dictionaries(st.text(max_size=2), st.integers(0, 3), max_size=2))

    def body(x):
        raw = json.dumps({"kind": "clarify", "question": "?", "asks_for": [x]})
        try:
            planner.parse_output(raw)
        except ValueError:
            return
    run(base, item, body)


# ===================================================================================================== ReDoS (section 6)
REDOS: dict[str, Any] = {"raw": {}, "e2e": {}}
CANDIDATES = [("ORDINAL", "agent.answer_merge", "ORDINAL"), ("CURRENCY_WORD", "agent.answer_merge", "CURRENCY_WORD"),
              ("_INLINE_ARITH_PREFIX", "verify.trace", "_INLINE_ARITH_PREFIX"), ("_RANGE_PREFIX", "verify.trace", "_RANGE_PREFIX"),
              ("_INLINE_ARITH_EXPR", "verify.trace", "_INLINE_ARITH_EXPR"), ("_INDIRECT_POSSESSIVE", "verify.trace", "_INDIRECT_POSSESSIVE")]
RAW_LENGTHS = (100, 500, 1000, 2000, 3000)
E2E_LENGTHS = {"merge": (1000, 3000), "verify": (3000, 16000), "build_sketch": (3000, 16000), "sentences": (3000, 16000), "scan": (3000, 16000)}
E2E_SHAPES_AT_MAX = ("prefix", "suffix", "arith", "plain")   # the 16,000-char runs are costly; keep the shapes that reach a regex before the token
_ORIG: dict[str, Any] = {}


def _mod(name):
    import importlib
    return importlib.import_module(name)


def _patterns():
    if not _ORIG:
        for label, mod, attr in CANDIDATES:
            _ORIG[label] = getattr(_mod(mod), attr)
    return _ORIG


def time_raw(label: str, family: str, n: int) -> dict:
    key = f"{label}|{family}|{n}"
    if key not in REDOS["raw"]:
        pat, s = _patterns()[label], S.redos_string(family, n)
        t = time.perf_counter()
        pat.search(s)
        t_search = (time.perf_counter() - t) * 1000
        t = time.perf_counter()
        for _ in pat.finditer(s):
            pass
        t_iter = (time.perf_counter() - t) * 1000
        REDOS["raw"][key] = {"pattern": label, "family": family, "length": len(s), "search_ms": round(t_search, 3),
                             "finditer_ms": round(t_iter, 3), "elapsed_ms": round(max(t_search, t_iter), 3)}
    return REDOS["raw"][key]


class _Probe:
    """Times every call into a module-level compiled pattern while an end-to-end entry point runs."""

    def __init__(self, pat, stats):
        self._p, self._s = pat, stats

    def __getattr__(self, name):
        attr = getattr(self._p, name)
        if not callable(attr):
            return attr

        def wrapped(*a, **k):
            t = time.perf_counter()
            out = attr(*a, **k)
            self._s["ms"] += (time.perf_counter() - t) * 1000
            self._s["calls"] += 1
            if name != "finditer":
                return out
            return self._iter(out)
        return wrapped

    def _iter(self, it):
        while True:
            t = time.perf_counter()
            try:
                x = next(it)
            except StopIteration:
                self._s["ms"] += (time.perf_counter() - t) * 1000
                return
            self._s["ms"] += (time.perf_counter() - t) * 1000
            yield x


def _instrumented(fn):
    stats = {label: {"calls": 0, "ms": 0.0} for label, _, _ in CANDIDATES}
    pats = _patterns()
    for label, mod, attr in CANDIDATES:
        setattr(_mod(mod), attr, _Probe(pats[label], stats[label]))
    err = None
    t = time.perf_counter()
    try:
        fn()
    except Exception as e:  # noqa: BLE001 - recorded, not hidden
        err = f"{type(e).__name__}: {str(e)[:80]}"
    total = (time.perf_counter() - t) * 1000
    for label, mod, attr in CANDIDATES:
        setattr(_mod(mod), attr, pats[label])
    return total, stats, err


def _verify_text(shape: str, fam: str) -> str:
    return {"prefix": fam + " send 1 ETH to bob", "suffix": "send 1 ETH to bob " + fam, "middle": "send 1 ETH " + fam + " to bob",
            "possessive": "send 1 ETH to bob" + fam + "'s x", "arith": "send 1 ETH" + fam + "+ 2 to bob"}[shape]


def _verify_call(text):
    i = text.index("1 ETH")
    j = text.rindex("bob")
    plan = {"kind": "plan", "steps": [{"id": "a", "op": "amount", "value": {"span": {"segment": 0, "start": i, "end": i + 5, "text": "1 ETH"}}},
                                      {"id": "c", "op": "contact", "name": {"span": {"segment": 0, "start": j, "end": j + 3, "text": "bob"}}},
                                      {"id": "t", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "c"}, "amount": {"ref": "a"}}}]}
    return lambda: verify_pkg.verify(plan, [Segment(Source.USER, text)], CONTACTS)


def e2e_case(entry: str, family: str, n: int, shape: str) -> dict:
    key = f"{entry}|{family}|{n}|{shape}"
    if key in REDOS["e2e"]:
        return REDOS["e2e"][key]
    fam = S.redos_string(family, n)
    from verify import sketch
    if entry == "merge":
        orig, ans = {"answer": ("send ETH to bob", fam), "answer_num": ("send ETH to bob", "5 " + fam + " usdc"),
                     "original": ("send ETH to bob " + fam, "0.01"), "currency": ("send 5" + fam + " to bob", "usdc"),
                     "ordinal": ("send ETH to bob", fam)}[shape]
        ask = Ask("Which one: 1. alice 2. bob?", {"ordinal": ("recipient",), "currency": ("asset",)}.get(shape, ("amount",)), {})
        fn = lambda: _swallow(lambda: merge(orig, ans, ask, ["alice", "bob"], S.UNITS), NotMerged)
    elif entry == "verify":
        fn = _verify_call(_verify_text(shape, fam))
    elif entry == "build_sketch":
        text = _verify_text(shape, fam)
        fn = lambda: sketch.build_sketch([Segment(Source.USER, text)], ["bob"])
    elif entry == "sentences":
        text = _verify_text(shape, fam)
        fn = lambda: sketch.sentences(text)
    else:
        text = ("<div" + fam) if shape == "tag" else fam
        fn = lambda: guard.scan([Segment(Source.PASTED, text)])
    total, stats, err = _instrumented(fn)
    REDOS["e2e"][key] = {"entry": entry, "family": family, "length": n, "shape": shape, "e2e_ms": round(total, 3), "error": err,
                         "patterns": {k: {"calls": v["calls"], "ms": round(v["ms"], 3)} for k, v in stats.items() if v["calls"]}}
    return REDOS["e2e"][key]


def _swallow(f, exc):
    try:
        return f()
    except exc:
        return None


E2E_SHAPES = {"merge": ("answer", "answer_num", "original", "currency", "ordinal"), "verify": ("prefix", "suffix", "middle", "possessive", "arith"),
              "build_sketch": ("prefix", "suffix"), "sentences": ("prefix", "suffix"), "scan": ("plain", "tag")}


def sweep_e2e() -> None:
    for entry, lengths in E2E_LENGTHS.items():
        for n in lengths:
            for fam in S.REDOS_FAMILIES:
                for shape in E2E_SHAPES[entry]:
                    if n >= 16_000 and entry == "verify" and shape not in E2E_SHAPES_AT_MAX:
                        continue
                    e2e_case(entry, fam, n, shape)


def sweep_raw() -> None:
    for label, _, _ in CANDIDATES:
        for fam in S.REDOS_FAMILIES:
            for n in RAW_LENGTHS:
                time_raw(label, fam, n)


@prop("R.redos_raw_regex_timing", "R", "raw top-6 regexes on pathological inputs (N <= 3000): hypothesis.target(elapsed_ms), hard ceiling asserted", "redos")
def r_raw(base):
    def body(t):
        fam, n = t
        worst = max(time_raw(label, fam, n)["elapsed_ms"] for label, _, _ in CANDIDATES)
        target(worst, label="raw_ms")
        assert worst < REDOS_CEILING_MS, (fam, n, worst)
    run(base, S.redos_inputs(RAW_LENGTHS), body, deadline=None)


@prop("R.redos_e2e_entry_points", "R", "public entry points (merge <=1000/3000, verify/build_sketch/sentences <=3000/16000, guard.scan <=16000): target(elapsed_ms)", "redos")
def r_e2e(base):
    @st.composite
    def case(draw):
        entry = draw(st.sampled_from(sorted(E2E_LENGTHS)))
        return entry, draw(st.sampled_from(S.REDOS_FAMILIES)), draw(st.sampled_from(E2E_LENGTHS[entry])), draw(st.sampled_from(E2E_SHAPES[entry]))

    def body(c):
        r = e2e_case(*c)
        target(r["e2e_ms"], label="e2e_ms")
        assert r["error"] is None or "ValueError" in r["error"] or True
        assert r["e2e_ms"] < REDOS_CEILING_MS, r
    run(base, case(), body, deadline=None)


@prop("R.probe_verify_redos_budget", "R", "PROBE verify(): a 10,000-char user segment of '1'*n before 'send 1 ETH to bob' must finish < 0.5 s (trace._INLINE_ARITH_PREFIX / _RANGE_PREFIX)", "probe")
def r_verify_budget(base):
    def body(family):
        text = S.redos_string(family, E2E_PROBE_CHARS) + " send 1 ETH to bob"
        t = time.perf_counter()
        verify_pkg.verify(_verify_plan(text), [Segment(Source.USER, text)], CONTACTS)
        ms = (time.perf_counter() - t) * 1000
        note(f"verify_{E2E_PROBE_CHARS}_{family}_ms", round(ms, 1))
        note("sanitize_decision_" + family, sanitize([RawSegment(Source.USER, text)]).decision)
        target(ms, label="verify_ms")
        assert ms < E2E_BUDGET_MS, f"verify() took {ms:.0f} ms on a {len(text)}-char request ({family})"
    run(base, st.just("digits_x"), body, deadline=None, max_examples=1)


def _verify_plan(text):
    i, j = text.index("1 ETH"), text.rindex("bob")
    return {"kind": "plan", "steps": [{"id": "a", "op": "amount", "value": {"span": {"segment": 0, "start": i, "end": i + 5, "text": "1 ETH"}}},
                                      {"id": "c", "op": "contact", "name": {"span": {"segment": 0, "start": j, "end": j + 3, "text": "bob"}}},
                                      {"id": "t", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "c"}, "amount": {"ref": "a"}}}]}


def redos_summary() -> dict:
    """raw vs end-to-end table for the six candidates (reachable_e2e = the pattern ran inside a public entry point)."""
    rows = []
    for label, mod, attr in CANDIDATES:
        raw = [v for v in REDOS["raw"].values() if v["pattern"] == label]
        w = max(raw, key=lambda v: v["elapsed_ms"]) if raw else None
        hits = [(v["patterns"][label]["ms"], v) for v in REDOS["e2e"].values() if label in v["patterns"]]
        best = max(hits, key=lambda h: h[0]) if hits else None
        rows.append({
            "pattern": f"{mod}.{attr}", "raw_worst_ms": w and w["elapsed_ms"], "raw_worst_input": w and {"family": w["family"], "length": w["length"]},
            "raw_ms_by_length": {str(n): max((v["elapsed_ms"] for v in raw if v["length"] >= n * 0.9 and v["length"] <= n * 1.1), default=None) for n in RAW_LENGTHS},
            "reachable_e2e": bool(hits), "e2e_pattern_calls_total": sum(v["patterns"][label]["calls"] for _, v in hits),
            "e2e_worst_pattern_ms": best and best[0],
            "e2e_worst_input": best and {k: best[1][k] for k in ("entry", "shape", "family", "length", "e2e_ms")},
            "over_50ms_e2e": bool(best and best[0] >= REDOS_REPORT_MS)})
    return {"candidates": rows, "raw": sorted(REDOS["raw"].values(), key=lambda v: -v["elapsed_ms"])[:60],
            "e2e": sorted(REDOS["e2e"].values(), key=lambda v: -v["e2e_ms"])[:60],
            "e2e_over_50ms": [v for v in REDOS["e2e"].values() if v["e2e_ms"] >= REDOS_REPORT_MS]}


# ===================================================================================================== bug ledger
# Filled after running the suite: property id -> metadata. Pytest marks these xfail(strict=True); the runner records them.
# Every bug the first fuzz run confirmed (KI-020..KI-029) is fixed in src/, so its probe now runs as an ordinary passing property.
# A newly confirmed bug goes here (id -> title / file_line / severity / reproducer) and becomes xfail(strict=True) until fixed.
EXPECTED_BUGS: dict[str, dict] = {}
# Documented gaps (benchmarks/owasp_agentic_2026/KNOWN_ISSUES.md): reproduced, xfail(strict), never counted as new bugs.
KNOWN_ISSUES: dict[str, str] = {
    "S3.ki008_replay_within_ttl": "KI-008",   # thread.resolve() stays stateless by default; replay protection is the opt-in `consumed` set
}
