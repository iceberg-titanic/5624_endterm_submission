"""Direct Aave V3 Ethereum Core transaction construction and independent ABI checks.

The builder consumes validated intent and a block-pinned allowance. The decoder reads
the actual bytes and transaction envelope. Its selectors, argument positions and exact
lengths are independent of the builder's ABI encoder.

Deployment: https://github.com/bgd-labs/aave-address-book/blob/main/src/AaveV3Ethereum.sol
Interface: https://aave.com/docs/aave-v3/smart-contracts/pool
"""
from __future__ import annotations

import re

from ..chain import abi
from ..chain.registry import USDC, WETH

POOL = "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2"
TOKENS = {"USDC": {"address": USDC, "decimals": 6}, "WETH": {"address": WETH, "decimals": 18}}
_SYMBOL = {token["address"].lower(): symbol for symbol, token in TOKENS.items()}
_MAX = (1 << 256) - 1
_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")
_HEX = re.compile(r"0x[0-9a-fA-F]+")
_FIELDS = {"from", "to", "chainId", "value", "data"}


def _address(value: str) -> str:
    if not isinstance(value, str) or not _ADDRESS.fullmatch(value) or int(value[2:], 16) == 0:
        raise ValueError("Invalid or zero Ethereum address")
    return value.lower()


def _check_inputs(action: str, symbol: str, units: int, account: str, allowance: int) -> None:
    if action not in ("supply", "withdraw", "borrow", "repay") or not isinstance(symbol, str) or symbol not in TOKENS:
        raise ValueError("Unsupported lending action or underlying asset")
    _address(account)
    # uint256.max means the entire position for withdraw/repay. This path is exact only.
    if type(units) is not int or not 0 < units < _MAX:
        raise ValueError("Expected a positive exact base-unit amount")
    if type(allowance) is not int or not 0 <= allowance <= _MAX:
        raise ValueError("Invalid token allowance")


def build_calls(action: str, symbol: str, units: int, account: str, allowance: int) -> list[dict]:
    _check_inputs(action, symbol, units, account, allowance)
    token = TOKENS[symbol]["address"]
    envelope = {"from": account, "value": 0, "chainId": 1}
    calls = []
    if action in ("supply", "repay") and allowance < units:
        calls.append({**envelope, "to": token, "data": abi.call_data("approve(address,uint256)", POOL, units)})

    if action == "supply":
        data = abi.call_data("supply(address,uint256,address,uint16)", token, units, account, 0)
    elif action == "withdraw":
        data = abi.call_data("withdraw(address,uint256,address)", token, units, account)
    elif action == "borrow":
        data = abi.call_data("borrow(address,uint256,uint256,uint16,address)", token, units, 2, 0, account)
    else:
        data = abi.call_data("repay(address,uint256,uint256,address)", token, units, 2, account)
    calls.append({**envelope, "to": POOL, "data": data})
    return calls


# Fixed selector and word count from IPool / IERC20. Every argument is static.
_METHODS = {
    "095ea7b3": ("approve", 2),
    "617ba037": ("supply", 4),
    "69328dec": ("withdraw", 3),
    "a415bcad": ("borrow", 5),
    "573ade81": ("repay", 4),
}


def _word_address(word: str) -> str:
    if word[:24] != "0" * 24:
        raise ValueError("Noncanonical ABI address padding")
    return _address("0x" + word[24:])


def decode_call(call: dict) -> dict:
    """Decode one strict unsigned call. Scope checks against the current intent follow in validate_calls."""
    if not isinstance(call, dict) or set(call) != _FIELDS:
        raise ValueError("Unexpected transaction envelope fields")
    if type(call["chainId"]) is not int or call["chainId"] != 1:
        raise ValueError("Wrong chain")
    if type(call["value"]) is not int or call["value"] != 0:
        raise ValueError("Direct ERC-20 lending calls must carry zero ETH")
    owner, target = _address(call["from"]), _address(call["to"])
    data = call["data"]
    if not isinstance(data, str) or len(data) > 330 or not _HEX.fullmatch(data):
        raise ValueError("Invalid Aave calldata")
    method = _METHODS.get(data[2:10].lower())
    if method is None or len(data) != 10 + 64 * method[1]:
        raise ValueError("Unknown selector or incorrect calldata length")
    role = method[0]
    words = [data[i:i + 64] for i in range(10, len(data), 64)]
    units = int(words[1], 16)
    if not 0 < units < _MAX:
        raise ValueError("Call contains zero, full-position sentinel or unlimited approval")
    if role != "approve" and target != POOL.lower():
        raise ValueError("Unrecognized Pool")
    address = target if role == "approve" else _word_address(words[0])
    if address not in _SYMBOL:
        raise ValueError("Unrecognized underlying token")
    row = {"role": role, "owner": owner, "target": target, "asset": _SYMBOL[address], "units": units}
    if role == "approve":
        row["spender"] = _word_address(words[0])
    elif role == "supply":
        row.update(beneficiary=_word_address(words[2]), referral_code=int(words[3], 16))
    elif role == "withdraw":
        row["recipient"] = _word_address(words[2])
    elif role == "borrow":
        row.update(debt_owner=_word_address(words[4]), recipient=owner,
                   referral_code=int(words[3], 16), rate_mode=int(words[2], 16))
    else:
        row.update(debt_owner=_word_address(words[3]), rate_mode=int(words[2], 16))
    return row


def validate_calls(calls: list[dict], action: str, symbol: str, units: int,
                   account: str, allowance: int) -> list[dict]:
    """Accept only the exact ordered permission and Pool operation authorized by this intent."""
    _check_inputs(action, symbol, units, account, allowance)
    owner = account.lower()
    roles = [action]
    if action in ("supply", "repay") and units > allowance:
        roles.insert(0, "approve")
    if not isinstance(calls, list) or len(calls) != len(roles):
        raise ValueError("Missing or unexpected transaction")
    rows = []
    for call, expected_role in zip(calls, roles):
        row = decode_call(call)
        if (row["role"], row["owner"], row["asset"], row["units"]) != (expected_role, owner, symbol, units):
            raise ValueError("Action, sender, underlying asset or amount differs from reviewed intent")
        if "spender" in row and row["spender"] != POOL.lower():
            raise ValueError("Unexpected approval spender")
        for key in ("beneficiary", "recipient", "debt_owner"):
            if key in row and row[key] != owner:
                raise ValueError(f"Unexpected {key.replace('_', ' ')}")
        if row.get("referral_code", 0) != 0 or row.get("rate_mode", 2) != 2:
            raise ValueError("Unexpected referral code or interest rate mode")
        rows.append(row)
    return rows
