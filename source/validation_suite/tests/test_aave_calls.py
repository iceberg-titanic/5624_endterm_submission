"""Offline conformance checks for direct self-owned Ethereum Core lending calls."""
import pytest

from access_layer.aave.calls import POOL, TOKENS, build_calls, decode_call, validate_calls

ACCOUNT = "0x1111111111111111111111111111111111111111"
SECOND_ACCOUNT = "0x2222222222222222222222222222222222222222"
UNITS = 12_340_000
MAX = (1 << 256) - 1


@pytest.mark.parametrize("symbol", ["USDC", "WETH"])
@pytest.mark.parametrize("action,selector", [
    ("supply", "0x617ba037"), ("withdraw", "0x69328dec"),
    ("borrow", "0xa415bcad"), ("repay", "0x573ade81"),
])
@pytest.mark.parametrize("allowance", [0, UNITS - 1, UNITS, MAX])
def test_direct_lending_permissions(action, selector, symbol, allowance):
    args = action, symbol, UNITS, ACCOUNT, allowance
    calls = build_calls(*args)
    rows = validate_calls(calls, *args)
    if action in ("supply", "repay") and allowance < UNITS:
        assert len(calls) == 2
        assert calls[0]["to"] == TOKENS[symbol]["address"]
        assert rows[0] == {"asset": symbol, "owner": ACCOUNT, "role": "approve", "units": UNITS,
                           "spender": POOL.lower(), "target": TOKENS[symbol]["address"].lower()}
    else:
        assert len(calls) == 1
    assert calls[-1]["data"].startswith(selector)
    assert calls[-1]["to"] == POOL
    assert all(call["from"] == ACCOUNT and call["chainId"] == 1 and call["value"] == 0 for call in calls)
    assert rows[-1]["role"] == action
    assert rows[-1]["asset"] == symbol and rows[-1]["units"] == UNITS
    if action == "supply":
        assert rows[-1]["beneficiary"] == ACCOUNT
    elif action == "withdraw":
        assert rows[-1]["recipient"] == ACCOUNT
    else:
        assert rows[-1]["debt_owner"] == ACCOUNT and rows[-1]["rate_mode"] == 2
    if action == "borrow":
        assert rows[-1]["recipient"] == ACCOUNT


def _word(data, index, value):
    start = 10 + index * 64
    return data[:start] + f"{value:064x}" + data[start + 64:]


@pytest.mark.parametrize("action,call_index,word,value", [
    ("supply", 0, 0, int(SECOND_ACCOUNT, 16)),  # approval spender
    ("supply", 0, 1, UNITS + 1),               # approval scope
    ("supply", -1, 2, int(SECOND_ACCOUNT, 16)), # aToken beneficiary
    ("supply", -1, 3, 1),                      # referral
    ("withdraw", -1, 2, int(SECOND_ACCOUNT, 16)),
    ("borrow", -1, 0, int(TOKENS["WETH"]["address"], 16)),
    ("borrow", -1, 1, UNITS - 1),
    ("borrow", -1, 2, 1),                      # debt mode
    ("borrow", -1, 3, 1),
    ("borrow", -1, 4, int(SECOND_ACCOUNT, 16)),
    ("repay", -1, 1, MAX),
    ("repay", -1, 2, 1),
    ("repay", -1, 3, int(SECOND_ACCOUNT, 16)),
    ("repay", -1, 0, (1 << 160) + int(TOKENS["USDC"]["address"], 16)),
])
def test_decoded_fields_bind_to_the_intent(action, call_index, word, value):
    args = action, "USDC", UNITS, ACCOUNT, 0
    calls = build_calls(*args)
    call = calls[call_index]
    call["data"] = _word(call["data"], word, value)
    with pytest.raises(ValueError):
        validate_calls(calls, *args)


@pytest.mark.parametrize("fields", [
    {"from": SECOND_ACCOUNT}, {"to": SECOND_ACCOUNT}, {"value": 1},
    {"chainId": 10}, {"chainId": True}, {"value": False}, {"nonce": 2}, {"data": "0x"},
])
def test_envelope_fields_are_checked(fields):
    args = "borrow", "USDC", UNITS, ACCOUNT, UNITS
    call, = build_calls(*args)
    call.update(fields)
    with pytest.raises(ValueError):
        validate_calls([call], *args)


def test_call_lengths_and_order_are_exact():
    args = "supply", "USDC", UNITS, ACCOUNT, 0
    approval, supply = build_calls(*args)
    for calls in ([supply], [supply, approval], [approval, supply, supply],
                  [approval, dict(supply, data=supply["data"] + "00")]):
        with pytest.raises(ValueError):
            validate_calls(calls, *args)
    with pytest.raises(ValueError):
        validate_calls([approval, supply], "supply", "USDC", UNITS, ACCOUNT, UNITS)


@pytest.mark.parametrize("value", [0, -1, True, 1.0, MAX, 1 << 256])
def test_exact_amount_range(value):
    with pytest.raises(ValueError):
        build_calls("withdraw", "USDC", value, ACCOUNT, 0)


def test_reference_calldata_vector_is_decoded_without_builder():
    # This literal represents withdraw(WETH, 1 wei, account).
    call = {"from": ACCOUNT, "value": 0, "chainId": 1, "to": POOL, "data": (
        "0x69328dec"
        "000000000000000000000000c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2"
        "0000000000000000000000000000000000000000000000000000000000000001"
        "0000000000000000000000001111111111111111111111111111111111111111"
    )}
    assert decode_call(call) == {"role": "withdraw", "asset": "WETH", "units": 1, "recipient": ACCOUNT,
                                 "owner": ACCOUNT, "target": POOL.lower()}
    assert build_calls("withdraw", "WETH", 1, ACCOUNT, 0) == [call]
