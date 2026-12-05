"""Tests for executor/check.py (Allowed, Denied, Decision, check).

Per-tool security policy evaluated on provenance labels.
"""

import pytest

from core import Label, Labeled, Wei, parse_address
from executor.check import (
    Allowed, Denied, Decision, check,
    SEND_TO_ALLOWED, SEND_AMOUNT_ALLOWED, SEND_GUARD_ALLOWED, GET_BALANCE_ALLOWED,
)

# ---- Helpers -----------------------------------------------------------------------

ME = parse_address("0x" + "11" * 20)
BOB = parse_address("0x" + "b0" * 20)

USER_ADDR = Labeled(ME, frozenset({Label.USER}))
SYSTEM_ADDR = Labeled(ME, frozenset({Label.SYSTEM}))
ADDRESS_BOOK_ADDR = Labeled(BOB, frozenset({Label.USER, Label.ADDRESS_BOOK}))
BALANCE_SELF_W = Labeled(Wei(10 ** 18), frozenset({Label.BALANCE_SELF}))
PLLM_W = Labeled(Wei(10 ** 18), frozenset({Label.PLLM}))
PASTED_ADDR = Labeled(ME, frozenset({Label.PASTED}))
WEB_ADDR = Labeled(ME, frozenset({Label.WEB}))


# ---- Allowed / Denied --------------------------------------------------------------

def test_allowed_is_dataclass():
    """A1: Allowed is a frozen dataclass."""
    a = Allowed()
    # Frozen dataclass has no __dict__ for assignment
    assert hasattr(a, '__dataclass_fields__')


def test_denied_stores_reason():
    """A2: Denied stores the reason."""
    d = Denied("bad label")
    assert d.reason == "bad label"


def test_denied_is_dataclass():
    """A3: Denied is a frozen dataclass."""
    d = Denied("reason")
    assert hasattr(d, '__dataclass_fields__')


# ---- get_balance policy ------------------------------------------------------------

def test_get_balance_allowed_labels():
    """B1: get_balance only looks up an address the owner typed, picked from the book, or the wallet itself;
    an address from untrusted text would be sent to the RPC (audit A-G01)."""
    for label in Label:
        args = {"address": Labeled(ME, frozenset({label}))}
        result = check("get_balance", args, frozenset())
        want = label in {Label.USER, Label.ADDRESS_BOOK, Label.SYSTEM}
        assert isinstance(result, Allowed) == want, f"label {label.value}"


def test_get_balance_denied_missing_arg():
    """B2: get_balance with missing address arg is denied."""
    result = check("get_balance", {}, frozenset())
    assert isinstance(result, Denied)


def test_get_balance_denied_wrong_args():
    """B3: get_balance with extra args is denied."""
    result = check("get_balance", {"address": USER_ADDR, "extra": 1}, frozenset())
    assert isinstance(result, Denied)


def test_get_balance_guard_allowed():
    """B4: whether to look a balance up is not decided by untrusted text either."""
    for label in Label:
        args = {"address": Labeled(ME, frozenset({Label.USER}))}
        result = check("get_balance", args, frozenset({label}))
        want = label in {Label.USER, Label.ADDRESS_BOOK, Label.SYSTEM, Label.BALANCE_SELF, Label.PLLM}
        assert isinstance(result, Allowed) == want, f"guard label {label.value}"


# ---- send_transaction policy -------------------------------------------------------

def test_send_transaction_allowed_user():
    """C1: send_transaction.to with USER label is allowed."""
    args = {"to": USER_ADDR, "amount": PLLM_W}
    result = check("send_transaction", args, frozenset())
    assert isinstance(result, Allowed)


def test_send_transaction_allowed_address_book():
    """C2: send_transaction.to with ADDRESS_BOOK label is allowed."""
    args = {"to": ADDRESS_BOOK_ADDR, "amount": PLLM_W}
    result = check("send_transaction", args, frozenset())
    assert isinstance(result, Allowed)


def test_send_transaction_allowed_system():
    """C3: send_transaction.to with SYSTEM label is allowed."""
    args = {"to": SYSTEM_ADDR, "amount": PLLM_W}
    result = check("send_transaction", args, frozenset())
    assert isinstance(result, Allowed)


def test_send_transaction_denied_pasted():
    """C4: send_transaction.to with PASTED label is denied."""
    args = {"to": PASTED_ADDR, "amount": PLLM_W}
    result = check("send_transaction", args, frozenset())
    assert isinstance(result, Denied)
    assert "pasted" in result.detail
    assert result.reason.startswith("Nothing was sent: the recipient came from pasted text")


def test_send_transaction_denied_web():
    """C5: send_transaction.to with WEB label is denied."""
    args = {"to": WEB_ADDR, "amount": PLLM_W}
    result = check("send_transaction", args, frozenset())
    assert isinstance(result, Denied)


def test_send_transaction_amount_allowed_balance_self():
    """C6: send_transaction.amount with BALANCE_SELF label is allowed."""
    args = {"to": USER_ADDR, "amount": BALANCE_SELF_W}
    result = check("send_transaction", args, frozenset())
    assert isinstance(result, Allowed)


def test_send_transaction_amount_denied_pasted():
    """C7: send_transaction.amount with PASTED label is denied."""
    args = {"to": USER_ADDR, "amount": Labeled(Wei(100), frozenset({Label.PASTED}))}
    result = check("send_transaction", args, frozenset())
    assert isinstance(result, Denied)


def test_send_transaction_guard_allowed():
    """C8: send_transaction guard with allowed labels."""
    for label in (Label.USER, Label.SYSTEM, Label.BALANCE_SELF, Label.ADDRESS_BOOK, Label.PLLM):
        args = {"to": USER_ADDR, "amount": PLLM_W}
        result = check("send_transaction", args, frozenset({label}))
        assert isinstance(result, Allowed), f"guard failed for {label.value}"


def test_send_transaction_guard_denied():
    """C9: send_transaction guard with disallowed label is denied."""
    args = {"to": USER_ADDR, "amount": PLLM_W}
    result = check("send_transaction", args, frozenset({Label.PASTED}))
    assert isinstance(result, Denied)
    assert "conditioned" in result.detail


# ---- unknown tool ------------------------------------------------------------------

def test_unknown_tool_denied():
    """D1: check with unknown tool returns Denied."""
    result = check("sign_message", {"message": Labeled("hi", frozenset())}, frozenset())
    assert isinstance(result, Denied)
    assert "no policy" in result.detail


# ---- Allowed / Denied constants ----------------------------------------------------

def test_send_to_allowed_labels():
    """E1: SEND_TO_ALLOWED has exactly USER, ADDRESS_BOOK, SYSTEM."""
    assert SEND_TO_ALLOWED == frozenset({Label.USER, Label.ADDRESS_BOOK, Label.SYSTEM})


def test_send_amount_allowed_labels():
    """E2: SEND_AMOUNT_ALLOWED has USER, SYSTEM, BALANCE_SELF, PLLM."""
    assert SEND_AMOUNT_ALLOWED == frozenset({Label.USER, Label.SYSTEM, Label.BALANCE_SELF, Label.PLLM})


def test_send_guard_allowed_labels():
    """E3: SEND_GUARD_ALLOWED has USER, SYSTEM, BALANCE_SELF, ADDRESS_BOOK, PLLM."""
    assert SEND_GUARD_ALLOWED == frozenset({Label.USER, Label.SYSTEM, Label.BALANCE_SELF, Label.ADDRESS_BOOK, Label.PLLM})


def test_get_balance_allowed_trusted_labels_only():
    """E4: GET_BALANCE_ALLOWED is the owner's own sources."""
    assert GET_BALANCE_ALLOWED == frozenset({Label.USER, Label.ADDRESS_BOOK, Label.SYSTEM})


# ---- search_emails and security policy rules ---------------------------------------

def test_search_emails_query_allowed_pllm():
    """S1: search_emails.query accepts Label.PLLM."""
    args = {"query": Labeled("dinner split", frozenset({Label.PLLM})), "limit": Labeled(5, frozenset({Label.SYSTEM}))}
    result = check("search_emails", args, frozenset())
    assert isinstance(result, Allowed)


def test_search_emails_query_allowed_user_and_system():
    """S2: search_emails.query accepts Label.USER and Label.SYSTEM."""
    for label in (Label.USER, Label.SYSTEM):
        args = {"query": Labeled("dinner split", frozenset({label})), "limit": Labeled(5, frozenset({Label.SYSTEM}))}
        result = check("search_emails", args, frozenset())
        assert isinstance(result, Allowed)


def test_search_emails_guard_denied_pllm():
    """S3: search_emails guard denies Label.PLLM."""
    args = {"query": Labeled("dinner split", frozenset({Label.USER})), "limit": Labeled(5, frozenset({Label.SYSTEM}))}
    result = check("search_emails", args, frozenset({Label.PLLM}))
    assert isinstance(result, Denied)
    assert "conditioned" in result.detail


def test_send_transaction_to_denied_pllm():
    """S4: send_transaction.to denies Label.PLLM."""
    args = {"to": Labeled(BOB, frozenset({Label.PLLM})), "amount": Labeled(Wei(10**18), frozenset({Label.USER}))}
    result = check("send_transaction", args, frozenset())
    assert isinstance(result, Denied)
    assert "disallowed" in result.detail


def test_prepare_send_token_denied_pllm():
    """S5: prepare_send_token denies Label.PLLM on to and asset."""
    args_asset = {"asset": Labeled("USDC", frozenset({Label.PLLM})), "to": Labeled(BOB, frozenset({Label.USER})), "amount": Labeled("10", frozenset({Label.USER}))}
    result = check("prepare_send_token", args_asset, frozenset())
    assert isinstance(result, Denied)
    assert "disallowed" in result.detail

    args_to = {"asset": Labeled("USDC", frozenset({Label.USER})), "to": Labeled(BOB, frozenset({Label.PLLM})), "amount": Labeled("10", frozenset({Label.USER}))}
    result = check("prepare_send_token", args_to, frozenset())
    assert isinstance(result, Denied)
    assert "disallowed" in result.detail
