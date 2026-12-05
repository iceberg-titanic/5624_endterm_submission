"""SMT checks on proposed rule changes (signer/smt.py). Solver tests skip when the cedar CLI is missing.
Every rule is a block rule: no rules = every send allowed."""

import os
import shutil

import pytest

from signing import PolicyEngine, PolicyError, smt
from signing.smt import AnalysisUnavailable, parse_output
from test_signer import CONTACTS, add, block, chain, contacts, edit, hour, spent, to_is, value

needs_cedar = pytest.mark.skipif(not (shutil.which(smt.CEDAR_BIN) and os.environ.get("CVC5")),
                                 reason="cedar CLI (--features analyze) + CVC5 not installed")


def engine(*rules):
    return PolicyEngine(CONTACTS, tuple(rules))


def remove(r):
    return {"op": "remove", "rule_id": r.id}


def warnings(p):
    assert p.readback[len(p.changes):] == tuple(f"WARNING: {w}" for w in p.warnings)   # shown to the owner
    return " | ".join(p.warnings)


# ---------- 1. dead rules are rejected ----------

@needs_cedar
@pytest.mark.parametrize("conds", [
    (value("gt", "5"), value("lt", "1")),                  # disjoint amount range
    (value("gte", "1"), value("lt", "1")),                 # empty at the boundary
    (value("eq", "1"), value("gt", "1")),
    (hour("gte", 23), hour("lt", 23)),
    (hour("gt", 22), hour("lt", 23)),                       # integers: nothing strictly between 22 and 23
    (chain("eq", 1),),                                      # signer only sends on CHAIN_ID
    (to_is("eq", {"contact": "Bob"}), to_is("eq", {"contact": "Alice"})),
    (to_is("in", [{"contact": "Bob"}]), to_is("not_in", [{"contact": "Bob"}])),
    (spent("lt", "1"), value("gt", "1")),                   # 24h total includes this send
    (contacts("in"), contacts("not_in")),
])
def test_dead_rule_rejected(conds):
    r = block(*conds)
    with pytest.raises(PolicyError, match=f"rule {r.id} contradicts itself"):
        engine().propose(edit(add(r)))


@needs_cedar
@pytest.mark.parametrize("conds", [
    (value("gte", "1"), value("lte", "1")),                 # exactly 1 ETH: one point, not empty
    (hour("gte", 23),),
    (spent("lte", "1"), value("lte", "1")),
    (to_is("eq", {"contact": "Bob"}), contacts("not_in")),  # contacts link not encoded (book can change)
    (value("gt", "0.000000001", "ETH"),),
])
def test_satisfiable_rule_accepted(conds):
    w = warnings(engine().propose(edit(add(block(*conds)))))
    assert "unavailable" not in w and "NOTHING" not in w


# ---------- 2. nothing sendable ----------

@needs_cedar
def test_nothing_sendable_warning():
    assert "NOTHING can be sent" in warnings(engine().propose(edit(add(block(chain("eq", 11155111))))))
    assert "NOTHING can be sent" in warnings(engine(block(value("lt", "1"))).propose(edit(add(block(value("gte", "1"))))))
    assert "NOTHING" not in warnings(engine().propose(edit(add(block(value("gt", "1"))))))


# ---------- 3. rules with no effect ----------

@needs_cedar
def test_rule_covered_by_one_existing_rule():
    big = block(value("gt", "1"))
    r = block(value("gt", "2"))
    assert f"rule {r.id} has no effect: every send it blocks is already blocked by rule {big.id}" \
        in warnings(engine(big).propose(edit(add(r))))


@needs_cedar
def test_rule_covered_only_by_rules_together():
    r = block(to_is("eq", {"contact": "Bob"}))
    w = warnings(engine(block(value("lte", "1")), block(value("gt", "1"))).propose(edit(add(r))))
    assert f"rule {r.id} has no effect" in w and "your other rules together" in w


@needs_cedar
def test_partial_overlap_has_effect():
    assert "no effect" not in warnings(engine(block(value("gt", "5"))).propose(edit(add(block(value("gt", "1"))))))


@needs_cedar
def test_user_example_cap_then_block_acme():
    """allow everyone but max 1 ETH, then block one contact: two independent block rules."""
    cap = block(value("gt", "1"))
    p = engine(cap).propose(edit(add(block(to_is("eq", {"contact": "Alice"})))))
    assert p.loosens is False and warnings(p) == ""


# ---------- 4. exact loosening ----------

@needs_cedar
def test_removing_covered_rule_does_not_loosen():
    big, small = block(value("gt", "1")), block(value("gt", "5"))
    assert engine(big, small).propose(edit(remove(small))).loosens is False


@needs_cedar
def test_removing_real_rule_loosens():
    d = block(value("gt", "1"))
    p = engine(d).propose(edit(remove(d)))
    assert p.loosens is True and "[loosens your policy]" in p.readback[0]


@needs_cedar
def test_raising_a_limit_loosens_lowering_does_not():
    one, two = block(value("gt", "1")), block(value("gt", "2"))
    assert engine(one).propose(edit(remove(one), add(two))).loosens is True
    assert engine(two).propose(edit(remove(two), add(one))).loosens is False


# ---------- fail-safe when the solver cannot answer ----------

def test_missing_cedar_keeps_syntactic_flag(monkeypatch):
    monkeypatch.setattr(smt, "CEDAR_BIN", "definitely-not-a-cedar-binary")
    d = block(value("gt", "5"))
    p = engine(d).propose(edit(remove(d)))
    assert p.loosens is True and "policy analysis unavailable" in warnings(p)
    dead = block(value("gt", "5"), value("lt", "1"))
    # B-G03: without the solver a plain interval contradiction is still refused (was accepted with a warning)
    with pytest.raises(PolicyError, match="contradicts itself"):
        engine().propose(edit(add(dead)))
    ok = block(value("gt", "1"), value("lt", "5"))
    assert "unavailable" in warnings(engine().propose(edit(add(ok))))


def test_disabled_analysis_is_shown():
    p = PolicyEngine(CONTACTS, smt_enabled=False).propose(edit(add(block(value("gt", "1")))))
    assert p.loosens is False and "turned off" in warnings(p)


@pytest.mark.parametrize("rc, out, expect", [
    (0, "✓ Policy set always denies: VERIFIED\n", True),
    (0, "✗ Policy set always denies: DOES NOT HOLD\n  Counterexample found:\ncontext: {}\n", False),
    (1, "✓ Policy set always denies: VERIFIED\n", None),
    (0, "error: CVC5 not found\n", None),
    (0, "", None),
])
def test_parse_output(rc, out, expect):
    if expect is None:
        with pytest.raises(AnalysisUnavailable):
            parse_output(rc, out)
    else:
        assert parse_output(rc, out) is expect


# ---------- C1: total SMT time budget ----------

class _FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def _fake_solver(clock, seconds_per_call, seen):
    from types import SimpleNamespace

    def run(args, **kw):
        seen.append(kw["timeout"])
        clock.t += seconds_per_call
        return SimpleNamespace(returncode=0, stdout="x: DOES NOT HOLD", stderr="")
    return run


def test_budget_used_up_makes_analysis_unavailable_but_edit_goes_through(monkeypatch):
    monkeypatch.setattr(smt, "SMT_TOTAL_BUDGET_S", 0)                      # nothing left before the first call
    monkeypatch.setattr(smt.subprocess, "run", lambda *a, **k: pytest.fail("solver must not be started"))
    p = engine(block(value("gt", "5"))).propose(edit({"op": "remove", "rule_id": block(value("gt", "5")).id}))
    w = warnings(p)
    assert smt.ANALYSIS_UNAVAILABLE in w and "timed out" in w and "time budget" in w
    assert p.loosens is True                                               # syntactic answer: any removal loosens


def test_budget_is_shared_across_solver_calls_and_caps_each_call(monkeypatch):
    clock, seen = _FakeClock(), []
    monkeypatch.setattr(smt, "time", __import__("types").SimpleNamespace(monotonic=clock))
    monkeypatch.setattr(smt, "SMT_TOTAL_BUDGET_S", 8)
    monkeypatch.setattr(smt.subprocess, "run", _fake_solver(clock, 3.0, seen))
    # several checks are needed for this edit; each fake call burns 3 s of the 8 s budget
    p = engine(block(value("gt", "9"))).propose(edit(add(block(value("gt", "5"))), add(block(hour("lt", 3)))))
    assert len(seen) == 3                                                  # 8 s of budget / 3 s per call: the 4th is refused
    assert seen[0] <= 8 and seen[1] <= 5 and seen[2] <= 2                  # each call gets min(20, time left)
    assert max(seen) <= smt.TIMEOUT_S
    assert "timed out" in warnings(p) and smt.ANALYSIS_UNAVAILABLE in warnings(p)


def test_one_solver_call_timing_out_reports_smt_timed_out(monkeypatch):
    def boom(args, **kw):
        raise smt.subprocess.TimeoutExpired(args, kw["timeout"])
    monkeypatch.setattr(smt.subprocess, "run", boom)
    w = warnings(engine().propose(edit(add(block(value("gt", "5"))))))
    assert "SMT timed out" in w and smt.ANALYSIS_UNAVAILABLE in w
