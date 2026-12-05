"""Value types the interpreter works with: Address and Wei (integer base units).

Address is a format check only (0x + 40 hex). Amounts never pass through float: text is parsed with a
regex into integer wei.
"""

# TUNABLE PARAMETERS
UNIT_DECIMALS = {"ETH": 18, "gwei": 9, "wei": 0}
MAX_WHOLE_DIGITS = 30            # rejects absurd amounts before they reach policy
MAX_WEI = 10 ** (MAX_WHOLE_DIGITS + 18) - 1  # representation bound, not a spending authorization
ALLOWED_PADDING = " \t\r\n"

import re
from dataclasses import dataclass

_HEX40 = re.compile(r"0x[0-9a-fA-F]{40}")
_AMOUNT = re.compile(r"(?:([0-9]+)(?:\.([0-9]+))?|\.([0-9]+))")

_SOURCE_AMOUNT = re.compile(
    r"(?<![\w.,+\-])([0-9]+(?:\.[0-9]+)?|\.[0-9]+)[ \t]*(eth|gwei|wei)\b", re.IGNORECASE | re.ASCII,
)
_SOURCE_UNIT_AMOUNT = re.compile(
    r"\b(eth|gwei|wei)[ \t]+([0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?![\w.,])", re.IGNORECASE | re.ASCII,
)


def source_amounts(text: str):
    """Yield explicitly denominated decimal amounts and their numeric spans."""
    found = []
    for match in _SOURCE_AMOUNT.finditer(text):
        unit = match[2].lower()
        found.append((match.span(1), match[1], "ETH" if unit == "eth" else unit))
    for match in _SOURCE_UNIT_AMOUNT.finditer(text):
        unit = match[1].lower()
        found.append((match.span(2), match[2], "ETH" if unit == "eth" else unit))
    yield from sorted(found, key=lambda item: item[0][0])


class TypeErrorInPlan(ValueError):
    """Raised when text cannot be read as the requested type. The executor turns it into a PlanError."""


@dataclass(frozen=True)
class Address:
    hex: str  # stored lowercase so the same address always compares equal

    def __post_init__(self) -> None:
        if not isinstance(self.hex, str) or not _HEX40.fullmatch(self.hex):
            raise TypeErrorInPlan("address must be exactly 0x plus 40 ASCII hex digits")
        object.__setattr__(self, "hex", self.hex.lower())

    def __str__(self) -> str:
        return self.hex


def parse_address(text: str) -> Address:
    if not isinstance(text, str):
        raise TypeErrorInPlan("address must be a string")
    text = text.strip(ALLOWED_PADDING)
    if not _HEX40.fullmatch(text):
        raise TypeErrorInPlan(f"not a 0x-prefixed 40-hex-digit address: {text!r}")
    return Address(text.lower())


@dataclass(frozen=True, order=True)
class Wei:
    value: int

    def __post_init__(self) -> None:
        if type(self.value) is not int or not 0 <= self.value <= MAX_WEI:
            raise TypeErrorInPlan(f"wei must be a non-negative int, got {self.value!r}")

    def __str__(self) -> str:
        return format_wei(self)


def parse_amount(text: str, unit: str) -> Wei:
    """'0.5', 'ETH' -> Wei(5 * 10**17). Rejects signs, commas, exponents and sub-wei fractions."""
    if not isinstance(unit, str) or unit not in UNIT_DECIMALS:
        raise TypeErrorInPlan(f"unknown unit {unit!r}")
    if not isinstance(text, str):
        raise TypeErrorInPlan("amount must be a string")
    m = _AMOUNT.fullmatch(text.strip(ALLOWED_PADDING))
    if not m:
        raise TypeErrorInPlan(f"not a plain decimal amount: {text!r}")
    whole, frac = m.group(1) or "0", (m.group(2) or m.group(3) or "").rstrip("0")
    if len(whole) > MAX_WHOLE_DIGITS:
        raise TypeErrorInPlan(f"amount too large: {text!r}")
    decimals = UNIT_DECIMALS[unit]
    if len(frac) > decimals:
        raise TypeErrorInPlan(f"{text} {unit} is finer than 1 wei")
    return Wei(int(whole) * 10 ** decimals + (int(frac.ljust(decimals, "0")) if frac else 0))


def format_wei(w: Wei) -> str:
    """Exact ETH string, no rounding: Wei(5*10**17) -> '0.5 ETH'."""
    whole, frac = divmod(w.value, 10 ** 18)
    frac_s = str(frac).zfill(18).rstrip("0")
    return f"{whole}.{frac_s} ETH" if frac_s else f"{whole} ETH"