"""Tests for core/types.py (Address, Wei, parse_address, parse_amount, format_wei).

Scenario ids refer to notes/test_types.md when available.
"""

import pytest

from core import Address, Wei, TypeErrorInPlan, parse_address, parse_amount, format_wei
from core.types import MAX_WHOLE_DIGITS, MAX_WEI, UNIT_DECIMALS

# ---- Constants -----------------------------------------------------------------------

ETH = 10 ** 18
GWEI = 10 ** 9
ME_HEX = "0x" + "11" * 20
BOB_HEX = "0x" + "b0" * 20

# ---- Address: valid ------------------------------------------------------------------

def test_parse_address_lowercase():
    """A1: parse_address normalizes to lowercase."""
    addr = parse_address(BOB_HEX)
    assert isinstance(addr, Address)
    assert addr.hex == "0xb0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"


def test_parse_address_uppercase_normalized():
    """A2: uppercase hex digits are normalized to lowercase."""
    # Only uppercase the hex part; 0x must stay lowercase (regex requires it)
    addr = parse_address("0x" + "B0" * 20)
    assert addr.hex == "0xb0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"


def test_parse_address_mixed_case_normalized():
    """A3: mixed-case input is normalized."""
    addr = parse_address("0x" + ("AaBb" * 10))
    assert addr.hex == "0xaabbaabbaabbaabbaabbaabbaabbaabbaabbaabb"


def test_parse_address_strips_padding():
    """A4: whitespace padding is stripped before validation."""
    for ch in (" ", "\t", "\r", "\n"):
        addr = parse_address(f"{ch}{BOB_HEX}{ch}")
        assert addr.hex == "0xb0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"


def test_address_hashable():
    """A5: Address is hashable (frozen dataclass)."""
    addr = parse_address(BOB_HEX)
    s = {addr}
    assert addr in s
    assert parse_address(BOB_HEX) in s  # same address, different instance


def test_address_str():
    """A6: str(Address) returns the hex string."""
    addr = parse_address(BOB_HEX)
    assert str(addr) == "0xb0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"


def test_address_equality_case_insensitive():
    """A7: Two addresses with same hex but different case in constructor are equal."""
    a = Address("0x" + "AB" * 20)
    b = Address("0x" + "ab" * 20)
    assert a == b
    assert a.hex == b.hex  # both lowercase


# ---- Address: invalid ----------------------------------------------------------------

@pytest.mark.parametrize("bad", [
    "0x" + "12" * 19,        # too short (38 hex)
    "0x" + "12" * 21,        # too long (42 hex)
    "0x" + "gg" * 20,        # non-hex
    "xyz" + "12" * 20,       # no 0x prefix
    "0x" + "12" * 20 + "z",  # extra char
    "",                       # empty
    "hello",                  # no hex chars
])
def test_parse_address_rejects_bad_format(bad):
    """B1: parse_address raises TypeErrorInPlan for malformed input."""
    with pytest.raises(TypeErrorInPlan):
        parse_address(bad)


def test_parse_address_non_string():
    """B2: non-string input raises TypeErrorInPlan."""
    for val in [123, None, [], {}, Address("0x" + "12" * 20)]:
        with pytest.raises(TypeErrorInPlan):
            parse_address(val)


def test_address_constructor_rejects_bad():
    """B3: Address() constructor rejects malformed hex."""
    with pytest.raises(TypeErrorInPlan):
        Address("not_an_address")
    with pytest.raises(TypeErrorInPlan):
        Address(123)


# ---- Wei: valid ----------------------------------------------------------------------

def test_wei_zero():
    """C1: Wei(0) is valid."""
    w = Wei(0)
    assert w.value == 0


def test_wei_one():
    """C2: Wei(1) is valid (1 wei)."""
    w = Wei(1)
    assert w.value == 1


def test_wei_max():
    """C3: Wei(MAX_WEI) is valid."""
    assert Wei(MAX_WEI).value == MAX_WEI


def test_wei_large_value():
    """C4: Wei(1 ETH) is valid."""
    w = Wei(ETH)
    assert w.value == ETH


def test_wei_hashable():
    """C5: Wei is hashable (frozen dataclass)."""
    w = Wei(ETH)
    s = {w}
    assert w in s
    assert Wei(ETH) in s


def test_wei_comparable():
    """C6: Wei supports comparison (order=True)."""
    assert Wei(1) < Wei(2)
    assert Wei(100) > Wei(1)
    assert Wei(50) == Wei(50)


def test_wei_str():
    """C7: str(Wei) calls format_wei."""
    assert str(Wei(ETH)) == "1 ETH"
    assert str(Wei(ETH // 2)) == "0.5 ETH"


# ---- Wei: invalid --------------------------------------------------------------------

@pytest.mark.parametrize("bad", [
    -1,                    # negative
    MAX_WEI + 1,           # exceeds MAX_WEI
    "100",                 # string (not int)
    1.5,                   # float
    None,                  # None
    1e18,                  # float masquerading as int
])
def test_wei_rejects_invalid_value(bad):
    """D1: Wei rejects non-integer or out-of-range values."""
    with pytest.raises(TypeErrorInPlan):
        Wei(bad)


# ---- parse_amount: valid amounts -----------------------------------------------------

def test_parse_amount_whole_eth():
    """E1: Whole ETH amounts."""
    assert parse_amount("1", "ETH") == Wei(ETH)
    assert parse_amount("100", "ETH") == Wei(100 * ETH)


def test_parse_amount_fractional_eth():
    """E2: Fractional ETH amounts."""
    assert parse_amount("0.5", "ETH") == Wei(ETH // 2)
    assert parse_amount("0.01", "ETH") == Wei(10 ** 16)
    assert parse_amount("0.001", "ETH") == Wei(10 ** 15)
    assert parse_amount("0.000000000000000001", "ETH") == Wei(1)


def test_parse_amount_gwei():
    """E3: Gwei amounts."""
    assert parse_amount("1", "gwei") == Wei(GWEI)
    assert parse_amount("100", "gwei") == Wei(100 * GWEI)
    assert parse_amount("0.5", "gwei") == Wei(int(GWEI / 2))


def test_parse_amount_wei():
    """E4: Wei amounts (no decimals)."""
    assert parse_amount("1", "wei") == Wei(1)
    assert parse_amount("100", "wei") == Wei(100)


def test_parse_amount_trailing_zeros_stripped():
    """E5: Trailing zeros in fractional part are ignored."""
    a = parse_amount("1.00", "ETH")
    b = parse_amount("1", "ETH")
    assert a == b


def test_parse_amount_large_whole():
    """E6: Large whole numbers (under MAX_WHOLE_DIGITS)."""
    # 30 digits is the limit
    large = "1" + "0" * 29
    assert parse_amount(large, "ETH") == Wei(10 ** 29 * ETH)


# ---- parse_amount: invalid amounts ---------------------------------------------------

@pytest.mark.parametrize("bad", [
    "-1",                    # negative sign
    "+1",                    # positive sign
    "1e18",                  # scientific notation
    "1,000",                 # comma
    "1.0.0",                 # multiple decimals
    "",                      # empty
    " ",                     # whitespace only
    "0.5.1",                 # malformed decimal
    "100000000000000000000000000000000",  # 31 digits (> MAX_WHOLE_DIGITS)
])
def test_parse_amount_rejects_bad_format(bad):
    """F1: parse_amount rejects malformed amounts."""
    with pytest.raises(TypeErrorInPlan):
        parse_amount(bad, "ETH")


def test_parse_amount_unknown_unit():
    """F2: Unknown unit raises TypeErrorInPlan."""
    with pytest.raises(TypeErrorInPlan):
        parse_amount("1", "BTC")
    with pytest.raises(TypeErrorInPlan):
        parse_amount("1", "eth")  # case-sensitive


@pytest.mark.parametrize("unit", ["BTC", "eth", "Usd", ""])
def test_parse_amount_invalid_unit(unit):
    """F3: Various invalid units rejected."""
    with pytest.raises(TypeErrorInPlan):
        parse_amount("1", unit)


def test_parse_amount_sub_wei_fraction():
    """F4: Fraction finer than 1 wei is rejected."""
    # ETH has 18 decimals; 19 fractional digits is too fine
    with pytest.raises(TypeErrorInPlan):
        parse_amount("0.0000000000000000001", "ETH")


def test_parse_amount_non_string_text():
    """F5: Non-string text raises TypeErrorInPlan."""
    for val in [123, None, 1.5]:
        with pytest.raises(TypeErrorInPlan):
            parse_amount(val, "ETH")


# ---- format_wei: ETH conversion ------------------------------------------------------

def test_format_wei_whole_eth():
    """G1: Whole ETH amounts (no trailing .0)."""
    assert format_wei(Wei(0)) == "0 ETH"
    assert format_wei(Wei(ETH)) == "1 ETH"
    assert format_wei(Wei(2 * ETH)) == "2 ETH"


def test_format_wei_fractional_eth():
    """G2: Fractional ETH amounts."""
    assert format_wei(Wei(ETH // 2)) == "0.5 ETH"
    assert format_wei(Wei(ETH // 4)) == "0.25 ETH"
    assert format_wei(Wei(ETH // 8)) == "0.125 ETH"


def test_format_wei_one_wei():
    """G3: 1 wei."""
    assert format_wei(Wei(1)) == "0.000000000000000001 ETH"


def test_format_wei_mixed():
    """G4: Mixed whole and fractional."""
    assert format_wei(Wei(ETH + ETH // 2)) == "1.5 ETH"
    assert format_wei(Wei(ETH + 1)) == "1.000000000000000001 ETH"


def test_format_wei_no_trailing_zeros():
    """G5: No trailing zeros after decimal point."""
    assert format_wei(Wei(5 * ETH)) == "5 ETH"  # no ".0"
    assert format_wei(Wei(2 * ETH)) == "2 ETH"


def test_format_wei_exact():
    """G6: Exact conversion for powers of 10."""
    # For i < 18, the result has a decimal point
    for i in range(1, 18):
        w = Wei(10 ** i)
        s = format_wei(w)
        assert "ETH" in s
        assert "." in s
    # For i >= 18, it's a whole number
    assert format_wei(Wei(10 ** 18)) == "1 ETH"
    assert format_wei(Wei(10 ** 19)) == "10 ETH"


# ---- UNIT_DECIMALS constant ----------------------------------------------------------

def test_unit_decimals_values():
    """H1: UNIT_DECIMALS has correct values."""
    assert UNIT_DECIMALS == {"ETH": 18, "gwei": 9, "wei": 0}


# ---- MAX_WHOLE_DIGITS and MAX_WEI consistency ----------------------------------------

def test_max_wei_is_correct():
    """H2: MAX_WEI = 10^(MAX_WHOLE_DIGITS + 18) - 1."""
    expected = 10 ** (MAX_WHOLE_DIGITS + 18) - 1
    assert MAX_WEI == expected