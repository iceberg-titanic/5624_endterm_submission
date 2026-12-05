"""TransactionSecurityModule security and race-freedom: confirmation codes, shutdown, parallel operations.

Helpers (engine, edit, block, ...) come from tests/test_signer.py.
"""

import random
import threading
import time

import pytest

from core import Wei
from core import Label, Labeled
from bridge import CedarConnector
from signing import (
    CODE_DIGITS,
    MAX_CODE_ATTEMPTS,
    Ledger,
    PolicyEngine,
    PolicyError,
    Signer,
    core,
    policy,
    store,
)
from test_signer import BOB, CONTACTS, ETH, add, block, code_of, edit, engine, spent, value


def _propose(s, n="1"):
    return s.propose_rule(edit(add(block(value("gt", n))))).id


PROPOSE_EDIT = edit(add(block(value("gt", "1"))))


# ---------- confirmation code (refactored A1) ----------

def test_the_code_never_leaks_to_cedar_connector():
    s = Signer(engine())
    conn = CedarConnector(s)
    p = conn.propose(Labeled(PROPOSE_EDIT, frozenset({Label.PLLM})), caller=Label.PLLM)
    code = code_of(s, p.id)
    assert code not in repr(p)
    assert code not in repr(conn.current_rules())
    assert not hasattr(conn, "confirm_rule")
    assert not hasattr(conn, "reject_rule")


def test_wrong_code_does_not_apply_and_the_right_one_does():
    s = Signer(engine())
    pid = _propose(s)
    wrong = "00000000" if code_of(s, pid) != "00000000" else "11111111"
    with pytest.raises(PolicyError, match="2 attempt\\(s\\) left"):
        s.confirm_rule(pid, wrong)
    assert s.engine.rules == () and s.engine.version == 0
    _, count = s.confirm_rule(pid, code_of(s, pid))
    assert count == 1 and s.engine.version == 1


def test_three_wrong_codes_drop_the_proposal():
    s = Signer(engine())
    pid = _propose(s)
    right = code_of(s, pid)
    wrong = "00000000" if right != "00000000" else "11111111"
    errors = []
    for _ in range(3):
        with pytest.raises(PolicyError) as exc:
            s.confirm_rule(pid, wrong)
        errors.append(str(exc.value))
    assert "dropped" in errors[2]
    assert s.list_pending() == [] and pid not in s._codes
    with pytest.raises(PolicyError, match="no pending"):
        s.confirm_rule(pid, right)
    assert s.engine.rules == ()


def test_a_wrong_code_cannot_reject_either():
    s = Signer(engine())
    pid = _propose(s)
    wrong = "00000000" if code_of(s, pid) != "00000000" else "11111111"
    with pytest.raises(PolicyError, match="attempt"):
        s.reject_rule(pid, wrong)
    assert [p.id for p in s.list_pending()] == [pid]
    assert s.reject_rule(pid, code_of(s, pid)) is True


def test_a_non_string_code_is_refused_without_costing_an_attempt():
    s = Signer(engine())
    pid = _propose(s)
    for bad in (12345678, None, ["1"], {"a": 1}):
        with pytest.raises(PolicyError):
            s.confirm_rule(pid, bad)  # type: ignore[arg-type]
    assert s._codes[pid][1] == MAX_CODE_ATTEMPTS


def test_codes_are_removed_with_their_proposal(monkeypatch):
    s = Signer(engine())
    pid = _propose(s)
    s.reject_rule(pid, code_of(s, pid))
    assert s._codes == {}
    pid = _propose(s)
    s.confirm_rule(pid, code_of(s, pid))
    assert s._codes == {}
    pid = _propose(s, "3")
    monkeypatch.setattr(core, "PROPOSAL_TTL_S", -1)
    s.list_pending()
    s.reject_rule("nothing", "00000000")
    assert s._codes == {} and s.pending == {}


def test_codes_are_eight_digits_and_random():
    codes = {core._new_code() for _ in range(200)}
    assert all(len(c) == CODE_DIGITS and c.isdigit() for c in codes) and len(codes) > 190


def test_console_callbacks_receive_id_and_code_and_may_fail():
    seen = []
    s = Signer(
        engine(),
        on_proposal=lambda p: seen.append(("proposal", p.id)),
        on_code=lambda pid, code: seen.append(("code", pid, code)),
    )
    pid = _propose(s)
    assert seen == [("proposal", pid), ("code", pid, code_of(s, pid))]

    def boom(*a):
        raise RuntimeError("UI callback failed")

    s2 = Signer(engine(), on_proposal=boom, on_code=boom)
    assert s2.propose_rule(PROPOSE_EDIT).id and len(s2.list_pending()) == 1


# ---------- race-freedom ----------

def test_parallel_sends_cannot_jointly_exceed_the_daily_limit():
    ledger = Ledger()
    s = Signer(engine(block(spent("gt", "2"))), ledger=ledger, clock=lambda: 12 * 3600.0)
    results = []
    gate = threading.Barrier(20)

    def go():
        gate.wait()
        results.append(s.execute_transaction(BOB, Wei(ETH)).allowed)

    ts = [threading.Thread(target=go) for _ in range(20)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sum(results) == 2
    assert ledger.spent_since(0) == Wei(2 * ETH) and len(s.sent) == 2 and ledger.last_seq == 2


def test_cedar_is_never_called_by_two_threads_at_once(monkeypatch):
    inside, peak, guard = [0], [0], threading.Lock()
    real = policy.cedarpy.is_authorized

    def watched(*a, **k):
        with guard:
            inside[0] += 1
            peak[0] = max(peak[0], inside[0])
        time.sleep(0.005)
        try:
            return real(*a, **k)
        finally:
            with guard:
                inside[0] -= 1

    monkeypatch.setattr(policy.cedarpy, "is_authorized", watched)
    s = Signer(engine(block(value("gt", "1"))))
    ts = [threading.Thread(target=lambda: [s.check_send(BOB, Wei(2 * ETH)) for _ in range(10)]) for _ in range(16)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert peak[0] == 1


def test_propose_works_on_the_snapshot_it_was_given():
    r = block(value("gt", "1"))
    e = PolicyEngine(CONTACTS, smt_enabled=False)
    p = e.propose({"kind": "policy_edit", "changes": [{"op": "remove", "rule_id": r.id}]}, snapshot=((r,), 7))
    assert p.base_version == 7 and p.new_rules == ()
    with pytest.raises(PolicyError):
        e.propose({"kind": "policy_edit", "changes": [{"op": "remove", "rule_id": r.id}]})


def test_the_signer_passes_the_snapshot_it_read_under_its_lock(monkeypatch):
    s = Signer(engine(block(value("gt", "9"))))
    seen = []
    real = s.engine.propose

    def spy(edit_json, snapshot=None):
        seen.append(snapshot)
        return real(edit_json, snapshot)

    monkeypatch.setattr(s.engine, "propose", spy)
    _propose(s)
    assert seen == [(s.engine.rules, 0)]


def test_close_waits_for_an_operation_in_flight_and_refuses_new_ones(tmp_path, monkeypatch):
    path = tmp_path / "rules.json"
    store.init(path)
    s = Signer(engine(), path)
    pid = _propose(s)
    code = code_of(s, pid)
    inside = threading.Event()
    real_save = store.save

    def slow_save(*a, **k):
        inside.set()
        time.sleep(0.5)
        return real_save(*a, **k)

    monkeypatch.setattr(store, "save", slow_save)
    out = []
    t = threading.Thread(target=lambda: out.append(s.confirm_rule(pid, code)))
    t.start()
    assert inside.wait(3)
    t0 = time.perf_counter()
    s.close()
    assert time.perf_counter() - t0 > 0.3
    t.join(3)
    assert out[0][1] == 1 and store.load(path)[1] == 1 and s.engine.version == 1
    with pytest.raises(PolicyError, match="shutting down"):
        s.current_rules()
    with pytest.raises(PolicyError, match="shutting down"):
        s.propose_rule(PROPOSE_EDIT)
    with pytest.raises(PolicyError, match="shutting down"):
        s.execute_transaction(BOB, Wei(ETH))
    assert s.ledger.spent_since(0) == Wei(0)


def test_console_snapshot_is_consistent():
    s = Signer(engine(block(value("gt", "1"))))
    rules, version = s.rules_snapshot()
    assert [r["id"] for r in rules] == [r.id for r in s.engine.rules] and version == s.engine.version


def test_everything_at_once_keeps_memory_file_and_bookkeeping_consistent(tmp_path):
    """8 threads for ~2 s: propose / confirm / reject / sends / reads."""
    path = tmp_path / "rules.json"
    store.init(path)
    ledger = Ledger(tmp_path / "sent_log.json")
    e = PolicyEngine(CONTACTS, smt_enabled=False)
    s = Signer(e, path, ledger=ledger)
    errors, confirms, counter = [], [0], [0]
    mu = threading.Lock()
    stop = time.monotonic() + 2.0

    def worker(seed):
        rnd = random.Random(seed)
        while time.monotonic() < stop:
            try:
                choice = rnd.random()
                if choice < 0.25:
                    with mu:
                        counter[0] += 1
                        n = counter[0]
                    try:
                        s.propose_rule(edit(add(block(value("gt", str(n))))))
                    except PolicyError:
                        pass
                elif choice < 0.50:
                    for p in s.list_pending():
                        code = s._codes.get(p.id, [None])[0]
                        if code:
                            try:
                                s.confirm_rule(p.id, code)
                                with mu:
                                    confirms[0] += 1
                            except PolicyError:
                                pass
                elif choice < 0.60:
                    for p in s.list_pending():
                        code = s._codes.get(p.id, [None])[0]
                        if code:
                            try:
                                s.reject_rule(p.id, code)
                            except PolicyError:
                                pass
                elif choice < 0.80:
                    s.check_send(BOB, Wei(rnd.randrange(1, 3 * ETH)))
                    s.rules_snapshot()
                elif choice < 0.90:
                    s.execute_transaction(BOB, Wei(rnd.randrange(1, 10 ** 6)))
                else:
                    for p in s.list_pending():
                        try:
                            s.check_proposal(p.id, BOB, Wei(1))
                        except PolicyError:
                            pass
            except Exception as ex:  # noqa: BLE001
                errors.append(repr(ex))

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert errors == []
    assert e.version == confirms[0] > 0
    assert len(s.pending) <= 1 and set(s._codes) == set(s.pending) and s._validating is False
    on_disk_rules, on_disk_version = store.load(path)
    assert on_disk_rules == e.rules and on_disk_version == e.version
    assert e.cedar_json == policy.to_cedar_json(e.rules)
    assert len(s.sent) == len(ledger.sends) and ledger.spent_since(0) == Wei(sum(v.value for _, v in s.sent))
    assert Ledger(tmp_path / "sent_log.json").sends == ledger.sends
