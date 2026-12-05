"""Tests for agent/wallet_stub.py (StubWallet, load_address_book).

StubWallet is a stand-in wallet for the demo pipeline. No chain, no keys, nothing is broadcast.
get_balance returns a fixed balance; send_transaction only records what WOULD be sent.
"""

import pytest
from pathlib import Path

from core import Address, Wei, parse_address
from agent.wallet_stub import StubWallet, load_address_book, STUB_OWN_ADDRESS, STUB_OWN_BALANCE_WEI, STUB_OTHER_BALANCE_WEI, ADDRESS_BOOK_PATH


def test_stub_wallet_own_address():
    """A1: StubWallet defaults to STUB_OWN_ADDRESS."""
    w = StubWallet()
    assert w.own_address == parse_address(STUB_OWN_ADDRESS)


def test_stub_wallet_balance_self():
    """A2: get_balance returns STUB_OWN_BALANCE_WEI for own address."""
    w = StubWallet()
    bal = w.get_balance(w.own_address)
    assert bal == Wei(STUB_OWN_BALANCE_WEI)


def test_stub_wallet_balance_other():
    """A3: get_balance returns STUB_OTHER_BALANCE_WEI for other addresses."""
    w = StubWallet()
    other = parse_address("0xb0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0")
    bal = w.get_balance(other)
    assert bal == Wei(STUB_OTHER_BALANCE_WEI)


def test_stub_wallet_send_transaction_records():
    """A4: send_transaction appends to would_send."""
    w = StubWallet()
    to = parse_address("0xb0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0")
    amt = Wei(10 ** 18)
    result = w.send_transaction(to, amt)
    assert len(w.would_send) == 1
    assert w.would_send[0] == (to, amt)
    assert "NOT SENT (stub)" in result


def test_stub_wallet_send_multiple():
    """A5: send_transaction records multiple sends."""
    w = StubWallet()
    for i in range(3):
        to = parse_address("0xb0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0")
        w.send_transaction(to, Wei(100 * (i + 1)))
    assert len(w.would_send) == 3


def test_stub_wallet_contacts():
    """A6: StubWallet loads contacts from ADDRESS_BOOK_PATH."""
    w = StubWallet()
    assert isinstance(w.contacts, dict)
    # The contacts file should have at least some entries
    assert len(w.contacts) > 0


def test_stub_wallet_contacts_are_addresses():
    """A7: All contact values are Address instances."""
    w = StubWallet()
    for name, addr in w.contacts.items():
        assert isinstance(addr, Address)
        assert isinstance(name, str)


def test_stub_wallet_is_dataclass():
    """A8: StubWallet is a dataclass."""
    import dataclasses
    assert dataclasses.is_dataclass(StubWallet)


def test_stub_own_balance_constants():
    """A9: STUB_OWN_BALANCE_WEI is 2 ETH."""
    assert STUB_OWN_BALANCE_WEI == 2 * 10 ** 18


def test_stub_other_balance_constants():
    """A10: STUB_OTHER_BALANCE_WEI is 5 ETH."""
    assert STUB_OTHER_BALANCE_WEI == 5 * 10 ** 18


def test_stub_own_address_hex():
    """A11: STUB_OWN_ADDRESS is a valid 20-byte hex address."""
    addr = parse_address(STUB_OWN_ADDRESS)
    # Address.hex includes '0x' prefix, so 42 chars total
    assert addr.hex.startswith("0x")
    assert len(addr.hex) == 42  # 0x + 40 hex chars


def test_load_address_book_returns_dict():
    """A12: load_address_book returns a dict[str, Address]."""
    book = load_address_book()
    assert isinstance(book, dict)
    for name, addr in book.items():
        assert isinstance(name, str)
        assert isinstance(addr, Address)


def test_load_address_book_non_empty():
    """A13: Address book has entries."""
    book = load_address_book()
    assert len(book) > 0


def test_load_address_book_path_exists():
    """A14: ADDRESS_BOOK_PATH points to an existing file."""
    assert ADDRESS_BOOK_PATH.exists()