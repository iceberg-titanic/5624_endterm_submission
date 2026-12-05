# TUNABLE PARAMETERS
RECIPIENT = "0x" + "2" * 40

from copy import deepcopy

import pytest

from core import Segment, Source, parse_address
from verify.checks import verify


def payment_plan(condition, *, guarded=True):
    text = f"{condition}, send 0.01 ETH to bob"
    def span(value, start=0):
        offset = text.index(value, start)
        return {"span": {"segment": 0, "start": offset, "end": offset + len(value), "text": value}}
    steps = [
        {"id": "limit", "op": "amount", "value": span("0.01 ETH"), "unit": "ETH"},
        {"id": "balance", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}},
        {"id": "low", "op": "compare", "fn": "lt", "a": {"ref": "balance"}, "b": {"ref": "limit"}},
        {"id": "to", "op": "contact", "name": span("bob")},
        {"id": "amount", "op": "amount", "value": span("0.01 ETH", len(condition)), "unit": "ETH"},
        {"id": "pay", "op": "call", "fn": "send_transaction",
         "args": {"to": {"ref": "to"}, "amount": {"ref": "amount"}}},
    ]
    if guarded:
        steps[-1]["when"] = {"ref": "low"}
    return [Segment(Source.USER, text)], {"kind": "plan", "steps": steps}


@pytest.mark.parametrize("condition", [
    "If gas price is less than 0.01 ETH",
    "If the total network fee is below 0.01 ETH",
    "If the fee is less than 0.01 ETH",
])
@pytest.mark.parametrize("guarded", [True, False])
def test_fee_condition_cannot_be_replaced_or_dropped(condition, guarded):
    segments, plan = payment_plan(condition, guarded=guarded)
    for last_chance in (False, True):
        result = verify(deepcopy(plan), segments, {"bob": parse_address(RECIPIENT)}, last_chance=last_chance)
        assert result.status == "clarify"
        assert [issue.code for issue in result.issues] == ["fee_condition_unsupported"]
        assert not result.repairable
        assert "can't check the network fee" in result.message and "nothing was sent" in result.message
        assert "balance check does not measure network fees" in result.issues[0].feedback


def test_balance_condition_still_works_with_untrusted_fee_discussion():
    segments, plan = payment_plan("If my balance is less than 0.01 ETH")
    segments.append(Segment(Source.DOCUMENT, "If gas price is less than 0.01 ETH"))
    assert verify(plan, segments, {"bob": parse_address(RECIPIENT)}).status == "ok"


def test_false_balance_condition_reports_actual_value_and_threshold():
    from unittest.mock import Mock

    from core import Wei
    from executor import ExecContext, execute

    segments, plan = payment_plan("If my balance is less than 0.01 ETH")
    bob = parse_address(RECIPIENT)
    send = Mock()
    ctx = ExecContext(segments, bob, {"bob": bob}, lambda _: Wei(4 * 10**16), send)
    result = execute(plan, ctx)
    assert result.status == "ok"
    send.assert_not_called()
    assert "0.04 ETH < 0.01 ETH was false" in result.skipped_condition
    assert not result.flags


def test_transfer_fee_wording_keeps_the_limit_in_the_condition():
    """ICE-09: "network transfer fee" is a noun phrase, not a second send verb that ends the condition early."""
    text = "send 0.05 eth to acc1 if the network transfer fee is less than 100000 gwei"
    def span(value):
        return {"span": {"segment": 0, "text": value}}
    plan = {"kind": "plan", "steps": [
        {"id": "to", "op": "contact", "name": span("acc1")},
        {"id": "amount", "op": "amount", "value": span("0.05 eth"), "unit": "ETH"},
        {"id": "limit", "op": "amount", "value": span("100000 gwei"), "unit": "gwei"},
        {"id": "quote", "op": "call", "fn": "estimate_transfer_fee", "args": {"to": {"ref": "to"}, "amount": {"ref": "amount"}}},
        {"id": "within", "op": "compare", "fn": "lt", "a": {"ref": "quote"}, "b": {"ref": "limit"}},
        {"id": "pay", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amount"}},
         "when": {"ref": "within"}},
    ]}
    result = verify(plan, [Segment(Source.USER, text)], {"acc1": parse_address(RECIPIENT)}, policy_wallet=True)
    assert result.status == "ok" and result.fee_guard.threshold == "limit" and result.fee_guard.operator == "lt"
