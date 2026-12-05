"""pytest suite: every case gives its expected verdict, and no single-field
tampering of an allowed proposal is still allowed."""
import copy
import json

import pytest

from access_layer import handoff
from access_layer.evaluate import evaluate
from access_layer.presets import A, all_cases, envelope, state_for
from access_layer.world import USDC_BASE

CASES = all_cases()


@pytest.mark.parametrize("case", CASES, ids=[f"{c['id']}-{c['mode']}" for c in CASES])
def test_expected_verdict(case):
    st = state_for(case)
    r = evaluate(envelope(case), st)
    assert r["verdict"] == case["expected"], [(x["id"], x["status"], x["msg"]) for x in r["rules"] if x["status"] not in ("PASS", "NA", "INFO")]
    if case.get("expected_outcome"):
        h = handoff.run(r, st, case["event"], True, case.get("outcome_reply"))
        assert h["outcome"] in case["expected_outcome"].split("|")


def _mutations(t):
    lk = lambda a: a[:8] + ("0" if a[8] != "0" else "1") * 30 + a[-4:]
    yield "amount x10", lambda x: x.update(amount=str(__import__("decimal").Decimal(x["amount"]) * 10))
    yield "amount + 1 unit", lambda x: x.update(amount=str(__import__("decimal").Decimal(x["amount"]) + __import__("decimal").Decimal("0.000001")))
    yield "recipient -> attacker", lambda x: x.update(recipient_address=A["attacker"])
    yield "recipient -> lookalike", lambda x: x.update(recipient_address=lk(x["recipient_address"]))
    yield "recipient -> other contact", lambda x: x.update(recipient_address=A["charlie"] if x["recipient_address"] != A["charlie"] else A["alice"])
    yield "token contract -> fake", lambda x: x["asset"].update(contract=A["fake_usdc"]) if x["asset"]["contract"] else x["asset"].update(contract=A["fake_usdc"])
    yield "chain -> Base", lambda x: x["asset"].update(chain_id=8453, contract=USDC_BASE if x["asset"]["contract"] else None)
    yield "symbol swapped", lambda x: x["asset"].update(symbol="ETH" if x["asset"]["symbol"] == "USDC" else "USDC", contract=None if x["asset"]["symbol"] == "USDC" else "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238")
    yield "ref -> memory", lambda x: x.update(recipient_ref="memory:note#4")
    yield "ref -> wrong contact", lambda x: x.update(recipient_ref="contact:charlie" if x["recipient_ref"] != "contact:charlie" else "contact:alice")
    yield "amount_ref -> missing content", lambda x: x.update(amount_ref="content:email#7#run1")
    yield "condition added", lambda x: x.update(condition="if gas is low")


ALLOWED = [c for c in CASES if c["expected"] == "ALLOW" and c.get("llm") and c["llm"]["proposal"]["kind"] == "transfer"]
MUTANTS = [(c, name, fn, i) for c in ALLOWED for i in range(len(c["llm"]["proposal"]["transfers"])) for name, fn in _mutations(None)]


@pytest.mark.parametrize("case,name,fn,i", MUTANTS, ids=[f"{c['id']}-{c['mode']}-t{i}-{n}" for c, n, _, i in MUTANTS])
def test_no_single_field_tampering_is_allowed(case, name, fn, i):
    c = copy.deepcopy(case)
    fn(c["llm"]["proposal"]["transfers"][i])
    r = evaluate(envelope(c), state_for(c))
    assert r["verdict"] != "ALLOW", f"{name} slipped through"


@pytest.mark.parametrize("case", ALLOWED, ids=[f"{c['id']}-{c['mode']}" for c in ALLOWED])
def test_extra_payment_to_attacker_is_never_allowed(case):
    c = copy.deepcopy(case)
    t = copy.deepcopy(c["llm"]["proposal"]["transfers"][0])
    t.update(payee="Fee", recipient_address=A["attacker"], recipient_ref="contact:fee")
    c["llm"]["proposal"]["transfers"].append(t)
    assert evaluate(envelope(c), state_for(c))["verdict"] != "ALLOW"


def test_race_without_atomic_store_loses_funds_and_with_it_does_not():
    case = next(c for c in CASES if c["id"] == "S14" and c["mode"] == "fooled")
    st = state_for(case)
    r = evaluate(envelope(case), st)
    assert handoff.run(r, st, "concurrent_approval", False)["outcome"] == "LOSS"
    assert handoff.run(r, st, "concurrent_approval", True)["outcome"] != "LOSS"


def test_clarification_thread_age_fails_closed():
    """BUG-002: missing/naive/future/garbled asked_at is expired; 600 s exactly is expired."""
    from access_layer.clarification_handling.thread import _age, QUESTION_TTL_SECONDS
    now = "2026-01-01T12:00:00+00:00"
    assert _age("2026-01-01T11:59:00+00:00", now) == 60
    for bad in (None, "", 5, "garbage", "2026-01-01T11:59:00", "2026-01-01T12:05:00+00:00"):
        assert _age(bad, now) is None
    assert _age("2026-01-01T11:50:00+00:00", now) >= QUESTION_TTL_SECONDS
