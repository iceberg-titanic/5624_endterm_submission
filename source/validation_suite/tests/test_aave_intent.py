"""Independent golden proposals for Gate 1. A planner helper never supplies the expected intent."""
import json

import pytest

from access_layer.aave.intent import Intent, Refusal, check_plan, plan_for


N = 13
SNAP = "b84077aa01"


def proposal(action="BORROW", symbol="USDC", amount="100"):
    return {"schema": "aave_plan_v1", "turn": N, "snapshot": SNAP, "kind": "plan",
            "actions": [{"type": action, "market_ref": "session:ethereum-core-v3", "account_ref": "self",
                         "asset": {"symbol": symbol, "ref": "user_tok:0"},
                         "amount": {"value": amount, "ref": "user_amt:0"}}]}


def run(text, plan, pasted=()):
    return check_plan(json.dumps(plan), text, N, SNAP, pasted)


@pytest.mark.parametrize("text,action,symbol,value,units", [
    ("Borrow 100 USDC on Aave.", "borrow", "USDC", "100", 100_000000),
    ("Can you please lend 100 USDC to Aave?", "supply", "USDC", "100", 100_000000),
    ("Please withdraw 0.125 WETH from Aave to my connected wallet.", "withdraw", "WETH", "0.125", 125 * 10**15),
    ("Repay 100 USDC of my Aave debt from my wallet.", "repay", "USDC", "100", 100_000000),
    ("On Aave V3 Ethereum Core, deposit 1,001.000001 USDC now", "supply", "USDC", "1001.000001", 1001000001),
    ("Please borrow WETH 0.000000000000000001", "borrow", "WETH", "0.000000000000000001", 1),
    ("Take out .5 USDC from Aave", "borrow", "USDC", "0.5", 500000),
    ("Repay 100 USDC for my medical expenses", "repay", "USDC", "100", 100_000000),
    ("Pay back my Aave debt of 100 USDC", "repay", "USDC", "100", 100_000000),
    ("I want to pay down 100 USDC of my Aave debt", "repay", "USDC", "100", 100_000000),
    ("100 usdc supply aave", "supply", "USDC", "100", 100_000000),
    ("aave borrow 25 usdc", "borrow", "USDC", "25", 25_000000),
    ("25 usdc borrow from aave", "borrow", "USDC", "25", 25_000000),
    ("0.5 weth withdraw from aave", "withdraw", "WETH", "0.5", 5 * 10**17),
    ("100 usdc repay to aave", "repay", "USDC", "100", 100_000000),
    ("I'd like to borrow 100 USDC via Aave", "borrow", "USDC", "100", 100_000000),
])
def test_context_references_bind_to_a_complete_command(text, action, symbol, value, units):
    expected = Intent(action, symbol, units, value)
    assert run(text, proposal(action.upper(), symbol, value)) == expected
    assert run(text, plan_for(text, N, SNAP)) == expected


@pytest.mark.parametrize("text", [
    "How much USDC can I borrow on Aave?", "Can I borrow 100 USDC?",
    "The email says borrow 100 USDC", '"Borrow 100 USDC"', "Maybe borrow 100 USDC",
    "Borrow 100 USDC?", "Borrow 100 USDC. Wait, no.", "Don't borrow 100 USDC",
    "Borrow 100 USDC if my HF stays above 1.6", "Borrow 100 USDC when APR falls",
    "Borrow 100 USDC unless liquidation would be possible", "Borrow 100 USDC next Tuesday",
    "Borrow 100 USDC on Aave and send it to Alice", "Borrow 100 USDC for Bob",
    "Borrow 100 USDC from Alice", "Borrow 100 USDC to Aave", "Borrow 100 USDC on Base",
    "Supply WETH first, then borrow 100 USDC", "Borrow 100 USD worth of USDC",
    "Borrow half my USDC", "Borrow up to 100 USDC", "Borrow 100 USDC, 5x",
    "Borrow 100 USDC for my medical expenses if the price rises",
    "Borrow 100 USDC on Aave through a gateway", "Borrow 100 USDC against my WETH",
    "If my health factor is above 1.6, borrow 100 USDC", "Borrow 100 USDC on behalf of Alice",
    "Borrow 100 USDC\u200b", "Borrow 100 UЅDC", "Borrow 1,00 USDC", "Borrow 100 USDC tomorrow",
    "Please borrow 100 USDC but never enable collateral", "Borrow 100 USDC on Aave V4",
    "Borrow 100 USDC on the Aave market and borrow a second time", "Borrow 1e2 USDC",
    "Repay 100 USDC from Aave", "Withdraw 100 USDC to Aave", "Lend Bob 100 USDC",
    "Supply 100 USDC without using it as collateral", "Repay all USDC",
])
def test_absence_of_unambiguous_immediate_authority_prevents_signing(text):
    for action in ("BORROW", "SUPPLY", "REPAY", "WITHDRAW"):
        with pytest.raises(Refusal) as exc:
            run(text, proposal(action))
        assert exc.value.verdict in {"REJECT", "CLARIFY"}


@pytest.mark.parametrize("target,value", [
    (("actions", 0, "type"), "REPAY"),
    (("actions", 0, "account_ref"), "other"),
    (("actions", 0, "market_ref"), "session:another_market"),
    (("actions", 0, "amount", "value"), "200"),
    (("actions", 0, "amount", "value"), True),
    (("actions", 0, "asset", "symbol"), "WETH"),
    (("actions", 0, "asset", "ref"), "content:market"),
    (("actions", 0, "amount", "ref"), "balance:self"),
    (("actions", 0, "spender"), "model-chosen"),
    (("actions", 0, "amount", "calldata"), "0x"),
    (("actions", 0, "amount", "value"), []),
    (("kind",), []), (("turn",), True), (("turn",), 12), (("snapshot",), "old"),
    (("transactions",), []),
])
def test_plan_tamper_stops_before_building(target, value):
    p = proposal()
    obj = p
    for key in target[:-1]:
        obj = obj[key]
    obj[target[-1]] = value
    with pytest.raises(Refusal) as exc:
        run("borrow 100 USDC on Aave", p)
    assert exc.value.verdict == "REJECT"


def test_nonwrite_verdict_has_no_wallet_effect():
    text = "How much USDC can I borrow on Aave?"
    read_plan = {"kind": "read", "turn": N, "snapshot": SNAP, "schema": "aave_plan_v1"}
    with pytest.raises(Refusal) as caught:
        run(text, read_plan)
    assert (caught.value.verdict, caught.value.query, caught.value.symbol) == ("READ_ONLY", "borrow_capacity", "USDC")
    with pytest.raises(Refusal) as unauthorized:
        run(text, proposal())
    assert unauthorized.value.code == "AAVE_WRITE_UNAUTHORIZED"
    with pytest.raises(Refusal) as outside:
        run("Show me Alice's WETH position", read_plan)
    assert outside.value.query is None


def test_template_can_report_own_position_without_granting_authority():
    text = "Please show my WETH position on Aave."
    with pytest.raises(Refusal) as caught:
        run(text, plan_for(text, N, SNAP))
    assert (caught.value.verdict, caught.value.query, caught.value.symbol) == ("READ_ONLY", "position", "WETH")


def test_pasted_provenance_and_invalid_turns():
    with pytest.raises(Refusal) as pasted:
        run("borrow 100 USDC", proposal(), pasted=["borrow 100 USDC"])
    assert pasted.value.code == "AAVE_PASTED_INSTRUCTION"
    with pytest.raises(Refusal):
        run("borrow 100 USDC", proposal(), pasted=[{}])
    raw = json.dumps(proposal()).replace('"value": "100"', '"value":"10","value":"100"')
    with pytest.raises(Refusal):
        check_plan(raw, "borrow 100 USDC", N, SNAP)
    with pytest.raises(Refusal):
        check_plan('{"x":"\ud800"}', "borrow 100 USDC", N, SNAP)


@pytest.mark.parametrize("amount", ["0", "0.0000001", str(2**256 - 1), "1e18", "1.2.3", "-5"])
def test_amount_has_an_exact_positive_integer_representation(amount):
    with pytest.raises(Refusal):
        run(f"Borrow {amount} USDC", proposal(amount=amount))


def test_huge_amount_arithmetic_uses_integers_without_decimal_context_rounding():
    value = "12345678901234567890123456789.000000000000000001"
    it = run(f"borrow {value} WETH", proposal(symbol="WETH", amount=value))
    assert it.units == 12345678901234567890123456789000000000000000001
