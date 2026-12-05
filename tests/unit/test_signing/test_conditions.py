"""Tests for signing/conditions.py (typed condition language, Cedar compilation).

Scenario ids (C1, C2, ...) refer to notes/conditions_scenarios.md.
"""

import json

import pytest

from core import Address, Wei, parse_address
from signing.conditions import (
    Cond, GWEI, CEDAR_LONG_MAX, INT_RANGES, OP_WORDS, FIELD_WORDS,
    PolicyError, make_resolver, parse_condition, to_cedar,
)

ETH = 10 ** 18
BOB = parse_address("0x" + "b0" * 20)
ALICE = parse_address("0x" + "a1" * 20)
CHARLIE = parse_address("0x" + "c2" * 20)
CONTACTS = {"bob": BOB, "alice": ALICE}
RESOLVER = make_resolver(CONTACTS)


# ---- Helpers -----------------------------------------------------------------------

def cond(src, field, op, kind, value):
    return Cond(src, field, op, kind, value)


def cond_json(src, field, op, value):
    """Create a condition dict as the P-LLM would write it."""
    return {"field_source": src, "field": field, "operator": op, "value": value}


# ---- make_resolver: address and contact lookup --------------------------------------

def test_resolver_address():
    """C1: resolve a raw address string."""
    addr = RESOLVER({"address": "0xb0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"}, "test")
    assert addr == BOB


def test_resolver_contact():
    """C2: resolve by contact name (case-insensitive)."""
    addr = RESOLVER({"contact": "Bob"}, "test")
    assert addr == BOB
    addr = RESOLVER({"contact": "ALICE"}, "test")
    assert addr == ALICE


def test_resolver_contact_with_spaces():
    """C3: contact names stripped of whitespace."""
    addr = RESOLVER({"contact": "  bob  "}, "test")
    assert addr == BOB


def test_resolver_unknown_contact():
    """C4: unknown contact name raises PolicyError."""
    with pytest.raises(PolicyError, match="not in the address book"):
        RESOLVER({"contact": "charlie"}, "test")


def test_resolver_invalid_address():
    """C5: invalid address string raises PolicyError."""
    with pytest.raises(PolicyError):
        RESOLVER({"address": "not_an_address"}, "test")


def test_resolver_wrong_kind():
    """C6: target dict with wrong structure raises PolicyError."""
    with pytest.raises(PolicyError, match="invalid target"):
        RESOLVER({"address": 123}, "test")
    with pytest.raises(PolicyError, match="target must be"):
        RESOLVER({"address": "0xb0" * 20, "contact": "bob"}, "test")
    with pytest.raises(PolicyError, match="invalid target"):
        RESOLVER({"unknown": "value"}, "test")


# ---- Cond dataclass -----------------------------------------------------------------

def test_cond_is_frozen():
    """C7: Cond is a frozen dataclass."""
    c = cond("ethereum_transaction", "to", "eq", "address", BOB)
    with pytest.raises(Exception):
        c.op = "neq"


def test_cond_sort_key():
    """C8: sort_key produces stable JSON string."""
    c = cond("ethereum_transaction", "to", "eq", "address", BOB)
    k = c.sort_key()
    assert isinstance(k, str)
    parsed = json.loads(k)
    assert parsed == c.to_json()


def test_cond_describe_address():
    """C9: describe() for address condition."""
    c = cond("ethereum_transaction", "to", "eq", "address", BOB)
    assert "0xb0b0" in c.describe()
    assert "=" in c.describe()


def test_cond_describe_amount():
    """C10: describe() for amount condition."""
    c = cond("ethereum_transaction", "value", "lte", "amount", Wei(ETH))
    assert "amount" in c.describe().lower()


def test_cond_describe_reference():
    """C11: describe() for reference condition."""
    c = cond("reference", "to", "in", "reference", "contacts")
    assert "recipient" in c.describe()
    assert "in" in c.describe()


def test_cond_to_json():
    """C12: to_json() produces the canonical format."""
    c = cond("ethereum_transaction", "to", "eq", "address", BOB)
    j = c.to_json()
    assert j == {
        "field_source": "ethereum_transaction",
        "field": "to",
        "operator": "eq",
        "value": {"address": str(BOB)},
    }


# ---- parse_condition: valid inputs --------------------------------------------------

def test_parse_condition_address_eq():
    """C13: parse a simple address equality condition."""
    c = parse_condition(cond_json("ethereum_transaction", "to", "eq", {"address": str(BOB)}), "test", RESOLVER)
    assert c.field == "to"
    assert c.op == "eq"
    assert c.kind == "address"
    assert c.value == BOB


def test_parse_condition_address_in():
    """C14: parse an address_list in condition."""
    c = parse_condition(cond_json("ethereum_transaction", "to", "in", [
        {"address": str(BOB)}, {"address": str(ALICE)}
    ]), "test", RESOLVER)
    assert c.kind == "address_list"
    assert len(c.value) == 2


def test_parse_condition_amount_lte():
    """C15: parse an amount condition."""
    c = parse_condition(cond_json("ethereum_transaction", "value", "lte", {
        "amount": "1000000000", "unit": "wei"
    }), "test", RESOLVER)
    assert c.kind == "amount"
    assert c.value.value == Wei(1000000000).value


def test_parse_condition_int_eq():
    """C16: parse an int condition."""
    c = parse_condition(cond_json("ethereum_transaction", "chain_id", "eq", 1), "test", RESOLVER)
    assert c.kind == "int"
    assert c.value == 1


def test_parse_condition_reference():
    """C17: parse a reference condition."""
    c = parse_condition(cond_json("reference", "to", "in", "contacts"), "test", RESOLVER)
    assert c.kind == "reference"
    assert c.value == "contacts"


def test_parse_condition_contact_resolution():
    """C18: contact names resolved to addresses in address_list."""
    c = parse_condition(cond_json("ethereum_transaction", "to", "in", [
        {"contact": "bob"}
    ]), "test", RESOLVER)
    assert BOB in c.value


# ---- parse_condition: invalid inputs ------------------------------------------------

def test_parse_condition_wrong_keys():
    """C19: condition must have exactly the four required keys."""
    with pytest.raises(PolicyError, match="exactly"):
        parse_condition({"field_source": "ethereum_transaction", "field": "to"}, "test", RESOLVER)
    with pytest.raises(PolicyError, match="exactly"):
        parse_condition({"field_source": "ethereum_transaction", "field": "to", "operator": "eq", "value": 1, "extra": 1}, "test", RESOLVER)


def test_parse_condition_unknown_field():
    """C20: unknown field raises PolicyError."""
    with pytest.raises(PolicyError, match="unknown field"):
        parse_condition(cond_json("ethereum_transaction", "nonexistent", "eq", 1), "test", RESOLVER)


def test_parse_condition_operator_not_allowed():
    """C21: operator not allowed on field raises PolicyError."""
    with pytest.raises(PolicyError, match="not allowed"):
        parse_condition(cond_json("ethereum_transaction", "to", "lt", {"address": str(BOB)}), "test", RESOLVER)


def test_parse_condition_int_out_of_range():
    """C22: int value outside valid range raises PolicyError."""
    with pytest.raises(PolicyError, match="must be a whole number"):
        parse_condition(cond_json("ethereum_transaction", "chain_id", "eq", -1), "test", RESOLVER)
    with pytest.raises(PolicyError, match="must be a whole number"):
        parse_condition(cond_json("system", "hour_utc", "eq", 25), "test", RESOLVER)


def test_parse_condition_amount_not_whole_gwei():
    """C23: amount that is not a whole gwei raises PolicyError."""
    with pytest.raises(PolicyError, match="not a whole number of gwei"):
        parse_condition(cond_json("ethereum_transaction", "value", "lte", {
            "amount": "1500000000", "unit": "wei"
        }), "test", RESOLVER)


def test_parse_condition_amount_too_large():
    """C24: amount exceeding Cedar long max raises PolicyError."""
    with pytest.raises(PolicyError, match="too large"):
        parse_condition(cond_json("ethereum_transaction", "value", "lte", {
            "amount": str((CEDAR_LONG_MAX + 1) * GWEI), "unit": "wei"
        }), "test", RESOLVER)


def test_parse_condition_invalid_amount_format():
    """C25: amount with wrong structure raises PolicyError."""
    with pytest.raises(PolicyError, match="amount must be"):
        parse_condition(cond_json("ethereum_transaction", "value", "lte", {"amount": "1 ETH"}), "test", RESOLVER)
    with pytest.raises(PolicyError):
        parse_condition(cond_json("ethereum_transaction", "value", "lte", {"amount": "1", "unit": "BTC"}), "test", RESOLVER)


def test_parse_condition_empty_list():
    """C26: empty list raises PolicyError."""
    with pytest.raises(PolicyError, match="must be a list"):
        parse_condition(cond_json("ethereum_transaction", "to", "in", []), "test", RESOLVER)


def test_parse_condition_list_too_long():
    """C27: list exceeding MAX_LIST raises PolicyError."""
    from signing.edit_schema import MAX_LIST
    with pytest.raises(PolicyError, match="must be a list"):
        parse_condition(cond_json("ethereum_transaction", "to", "in", [{"address": str(BOB)}] * (MAX_LIST + 1)), "test", RESOLVER)


def test_parse_condition_unknown_reference_list():
    """C28: unknown reference list raises PolicyError."""
    with pytest.raises(PolicyError, match="unknown list"):
        parse_condition(cond_json("reference", "to", "in", "nonexistent"), "test", RESOLVER)


# ---- to_cedar: Cedar JSON compilation -----------------------------------------------

def test_cedar_address_eq():
    """C29: address equality compiles to Cedar ==."""
    c = cond("ethereum_transaction", "to", "eq", "address", BOB)
    cedar = to_cedar(c)
    assert "eq" in str(cedar) or "==" in str(cedar)


def test_cedar_address_neq():
    """C30: address inequality compiles to Cedar !=."""
    c = cond("ethereum_transaction", "to", "neq", "address", BOB)
    cedar = to_cedar(c)
    assert "neq" in str(cedar) or "!=" in str(cedar)


def test_cedar_address_in():
    """C31: address_list in compiles to Cedar contains."""
    c = cond("ethereum_transaction", "to", "in", "address_list", (BOB, ALICE))
    cedar = to_cedar(c)
    assert "contains" in str(cedar)


def test_cedar_address_not_in():
    """C32: address_list not_in compiles to Cedar !contains."""
    c = cond("ethereum_transaction", "to", "not_in", "address_list", (BOB, ALICE))
    cedar = to_cedar(c)
    assert "!" in str(cedar)


def test_cedar_amount_lte():
    """C33: amount lte compiles to ceil comparison."""
    c = cond("ethereum_transaction", "value", "lte", "amount", Wei(ETH))
    cedar = to_cedar(c)
    assert "ceil" in str(cedar) or "ceil_gwei" in str(cedar)


def test_cedar_amount_gte():
    """C34: amount gte compiles to floor comparison."""
    c = cond("ethereum_transaction", "value", "gte", "amount", Wei(ETH))
    cedar = to_cedar(c)
    assert "floor" in str(cedar) or "floor_gwei" in str(cedar)


def test_cedar_amount_eq():
    """C35: amount eq compiles to both ceil and floor equality."""
    c = cond("ethereum_transaction", "value", "eq", "amount", Wei(ETH))
    cedar = to_cedar(c)
    assert "&&" in str(cedar)
    assert "ceil" in str(cedar) and "floor" in str(cedar)


def test_cedar_reference_contacts():
    """C36: reference to contacts compiles to to_is_contact."""
    c = cond("reference", "to", "in", "reference", "contacts")
    cedar = to_cedar(c)
    assert "to_is_contact" in str(cedar)


def test_cedar_int_eq():
    """C37: int equality compiles correctly."""
    c = cond("ethereum_transaction", "chain_id", "eq", "int", 1)
    cedar = to_cedar(c)
    assert "eq" in str(cedar) or "==" in str(cedar)


def test_cedar_hour_utc():
    """C38: hour_utc int compiles correctly."""
    c = cond("system", "hour_utc", "lte", "int", 12)
    cedar = to_cedar(c)
    assert "hour_utc" in str(cedar)


# ---- INT_RANGES and constants -------------------------------------------------------

def test_int_ranges_chain_id():
    """C39: chain_id range is (1, CEDAR_LONG_MAX)."""
    assert INT_RANGES["chain_id"] == (1, CEDAR_LONG_MAX)


def test_int_ranges_hour_utc():
    """C40: hour_utc range is (0, 23)."""
    assert INT_RANGES["hour_utc"] == (0, 23)


def test_op_words_complete():
    """C41: OP_WORDS maps all operator symbols to words."""
    expected = {"eq", "neq", "lt", "lte", "gt", "gte", "in", "not_in"}
    assert set(OP_WORDS.keys()) == expected


def test_field_words_complete():
    """C42: FIELD_WORDS maps all known fields to display words."""
    assert ("ethereum_transaction", "to") in FIELD_WORDS
    assert ("ethereum_transaction", "value") in FIELD_WORDS
    assert ("ethereum_transaction", "chain_id") in FIELD_WORDS
    assert ("system", "hour_utc") in FIELD_WORDS
    assert ("system", "spent_24h") in FIELD_WORDS


def test_gwei_constant():
    """C43: GWEI is 10^9."""
    assert GWEI == 10 ** 9


def test_cedar_long_max():
    """C44: CEDAR_LONG_MAX is 2^63 - 1."""
    assert CEDAR_LONG_MAX == 2 ** 63 - 1


# ---- _value_json (canonical serialization) ------------------------------------------

def test_value_json_address():
    """C45: address value serializes to {address: str}."""
    c = cond("ethereum_transaction", "to", "eq", "address", BOB)
    from signing.conditions import _value_json
    v = _value_json(c)
    assert v == {"address": str(BOB)}


def test_value_json_amount():
    """C46: amount value serializes to {amount: str, unit: "wei"}."""
    c = cond("ethereum_transaction", "value", "lte", "amount", Wei(ETH))
    from signing.conditions import _value_json
    v = _value_json(c)
    assert v == {"amount": "1000000000000000000", "unit": "wei"}


def test_value_json_reference():
    """C47: reference value serializes as string."""
    c = cond("reference", "to", "in", "reference", "contacts")
    from signing.conditions import _value_json
    v = _value_json(c)
    assert v == "contacts"


def test_value_json_int_list():
    """C48: int_list value serializes as list."""
    c = cond("ethereum_transaction", "chain_id", "in", "int_list", (1, 10, 5))
    from signing.conditions import _value_json
    v = _value_json(c)
    assert v == [1, 10, 5]  # stored in original order


def test_value_json_address_list():
    """C49: address_list value serializes as list of {address: str}."""
    c = cond("ethereum_transaction", "to", "in", "address_list", (ALICE, BOB))
    from signing.conditions import _value_json
    v = _value_json(c)
    assert len(v) == 2
    assert all("address" in item for item in v)