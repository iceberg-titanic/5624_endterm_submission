"""The Sepolia token registry (wallet/assets.sepolia.json) and the canonical ERC-20 transfer. The executor builds
a token send's calldata here and decodes it back (decode_action), so the Stage 6 review reads the recipient and
amount from the bytes that would be signed."""

# TUNABLE PARAMETERS
ZERO_ADDRESS = "0x" + "0" * 40
MAX_TOKEN_UNITS = 2 ** 128    # amounts at or above this are refused: no real USDC/WETH amount is near it
MAX_ACTION_WHOLE_DIGITS = len(str(MAX_TOKEN_UNITS))   # every accepted amount (< 2**128) must survive display_amount -> raw_amount

import json
import re
from dataclasses import dataclass
from pathlib import Path

import app_paths

from Crypto.Hash import keccak

from core import Address, MAX_WHOLE_DIGITS, parse_address

_CONFIG = json.loads(app_paths.app("wallet", "assets.sepolia.json").read_text())
CHAIN_ID = _CONFIG["chainId"]
TOKENS = _CONFIG["tokens"]
ROUTER = _CONFIG["swap"]["router"]


def token(symbol: str) -> str:
    name = symbol.strip().upper()
    if name not in TOKENS:
        raise ValueError("Choose supported Sepolia USDC or WETH.")
    return name


def raw_amount(text: str, symbol: str) -> int:
    match = re.fullmatch(r"([0-9]+)(?:\.([0-9]+))?", text.strip())
    decimals = 18 if symbol == "ETH" else TOKENS[symbol]["decimals"]
    if not match or len(match[1]) > MAX_ACTION_WHOLE_DIGITS:
        raise ValueError("Copy the amount as a plain decimal number.")
    fraction = (match[2] or "").rstrip("0")
    if len(fraction) > decimals:
        raise ValueError(f"{symbol} supports up to {decimals} decimal places.")
    value = int(match[1]) * 10**decimals + int(fraction.ljust(decimals, "0") or "0")
    if value <= 0:
        raise ValueError("The amount must be positive.")
    return value


def display_amount(amount: int, symbol: str) -> str:
    decimals = 18 if symbol == "ETH" else TOKENS[symbol]["decimals"]
    whole, fraction = divmod(amount, 10**decimals)
    fractional = str(fraction).zfill(decimals).rstrip("0")
    return f"{whole}.{fractional} {symbol}" if fractional else f"{whole} {symbol}"


def _selector(signature: str) -> str:
    return keccak.new(digest_bits=256, data=signature.encode()).hexdigest()[:8]


_TRANSFER = _selector("transfer(address,uint256)")
_BY_ADDRESS = {asset["address"]: symbol for symbol, asset in TOKENS.items()}


def _word(value: int | str) -> str:
    if isinstance(value, str):
        value = int(value, 16)
    if type(value) is not int or not 0 <= value < 2**256:
        raise ValueError("Invalid contract argument.")
    return f"{value:064x}"


@dataclass(frozen=True)
class ContractAction:
    """An ERC-20 transfer of `amount` base units of `asset` from `sender` to `recipient`."""
    tool: str
    asset: str
    amount: int
    sender: Address
    recipient: Address

    def transaction(self) -> tuple[Address, int, str]:
        if not 0 < self.amount < MAX_TOKEN_UNITS or str(self.sender) == ZERO_ADDRESS or str(self.recipient) == ZERO_ADDRESS:
            raise ValueError("A contract action requires a positive, bounded amount and nonzero accounts.")
        if self.tool != "prepare_send_token":
            raise ValueError("Unknown contract action.")
        if str(self.recipient) in _BY_ADDRESS or str(self.recipient) == ROUTER:
            # Tokens sent to a token contract or the router are lost: refuse, as Stage 6 R10 does.
            raise ValueError("Tokens cannot be sent to a token or router contract.")
        data = _TRANSFER + _word(str(self.recipient)) + _word(self.amount)
        return parse_address(TOKENS[self.asset]["address"]), 0, "0x" + data

    def description(self) -> str:
        return f"Send {display_amount(self.amount, self.asset)} to {self.recipient}"


def decode_action(target: Address, value: int, data: str, sender: Address) -> ContractAction:
    """Decode an ERC-20 transfer, then re-encode it for an exact ABI comparison."""
    try:
        asset = _BY_ADDRESS.get(str(target))
        body = data[10:]
        if data[2:10] != _TRANSFER or not asset or value:
            raise ValueError("Unsupported contract action.")
        action = ContractAction("prepare_send_token", asset, int(body[64:128], 16), sender,
                                parse_address("0x" + body[24:64]))
        if action.transaction() != (target, value, data):
            raise ValueError("Contract calldata differs from the canonical action.")
        return action
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("Unsupported or invalid Sepolia contract transaction.") from error
