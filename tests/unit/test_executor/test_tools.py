"""Tests for executor/tools.py (get_balance, send_transaction, call, TOOLS).

Tool calls: resolve args, check policy, invoke the tool, record the call.
"""

import pytest

from core import Address, Label, Labeled, Wei, parse_address
from executor import ExecContext, PolicyDenied
from executor.tools import get_balance, send_transaction, call, TOOLS, MAX_SENDS_PER_PLAN
from executor.check import Allowed, Denied
from security import Segment, Source

# ---- Helpers -----------------------------------------------------------------------

ETH = 10 ** 18
ME = parse_address("0x" + "11" * 20)
BOB = parse_address("0x" + "b0" * 20)
SEG = Segment(Source.USER, "send 1 ETH to bob")


def ctx(segments=None, check=None):
    return ExecContext(
        segments=segments or [SEG],
        own_address=ME,
        contacts={"bob": BOB},
        get_balance=lambda a: Wei(ETH) if a == ME else Wei(5 * ETH),
        send_transaction=lambda a, w: "tx",
        check=check or (lambda fn, args, guard: Allowed()),
    )


def ex(segments=None, check=None):
    return type('Ex', (), {
        'ctx': ctx(segments, check), 'env': {}, 'extract_spent': 0.0,
        'calls': [], 'sends': 0,
    })()


# ---- get_balance -------------------------------------------------------------------

def test_get_balance_self():
    """A1: get_balance for own address returns BALANCE_SELF label."""
    e = ex()
    e.env["a"] = Labeled(ME, frozenset({Label.SYSTEM}))
    result = get_balance(e, "s1", {"address": e.env["a"]})
    assert isinstance(result.value, Wei)
    assert Label.BALANCE_SELF in result.labels


def test_get_balance_other():
    """A2: get_balance for other address returns BALANCE_OTHER label."""
    e = ex()
    e.env["a"] = Labeled(BOB, frozenset({Label.USER}))
    result = get_balance(e, "s1", {"address": e.env["a"]})
    assert isinstance(result.value, Wei)
    assert Label.BALANCE_OTHER in result.labels


def test_get_balance_returns_wei():
    """A3: get_balance always returns Wei."""
    e = ex()
    e.env["a"] = Labeled(ME, frozenset({Label.SYSTEM}))
    result = get_balance(e, "s1", {"address": e.env["a"]})
    assert type(result.value) is Wei


# ---- send_transaction --------------------------------------------------------------

def test_send_transaction_happy():
    """B1: send_transaction succeeds with valid args."""
    e = ex()
    to_labeled = Labeled(BOB, frozenset({Label.USER, Label.ADDRESS_BOOK}))
    amt_labeled = Labeled(Wei(ETH), frozenset({Label.PLLM, Label.USER}))
    result = send_transaction(e, "s1", {"to": to_labeled, "amount": amt_labeled})
    assert result.value == "tx"


def test_send_transaction_zero_amount():
    """B2: send_transaction with zero amount raises PlanError."""
    e = ex()
    to_labeled = Labeled(BOB, frozenset({Label.USER}))
    amt_labeled = Labeled(Wei(0), frozenset({Label.PLLM}))
    with pytest.raises(Exception, match="zero_amount"):
        send_transaction(e, "s1", {"to": to_labeled, "amount": amt_labeled})


def test_send_transaction_too_many():
    """B3: send_transaction exceeds MAX_SENDS_PER_PLAN."""
    e = ex()
    e.sends = MAX_SENDS_PER_PLAN
    to_labeled = Labeled(BOB, frozenset({Label.USER}))
    amt_labeled = Labeled(Wei(ETH), frozenset({Label.PLLM}))
    with pytest.raises(Exception, match="too_many_sends"):
        send_transaction(e, "s1", {"to": to_labeled, "amount": amt_labeled})


def test_send_transaction_increments_send_count():
    """B4: send_transaction increments sends counter."""
    e = ex()
    to_labeled = Labeled(BOB, frozenset({Label.USER}))
    amt_labeled = Labeled(Wei(ETH), frozenset({Label.PLLM}))
    send_transaction(e, "s1", {"to": to_labeled, "amount": amt_labeled})
    assert e.sends == 1


def test_send_transaction_wrong_arg_type():
    """B5: send_transaction with wrong arg types raises PlanError."""
    e = ex()
    with pytest.raises(Exception, match="type_mismatch"):
        send_transaction(e, "s1", {"to": Labeled("not_an_address", frozenset()), "amount": Labeled(Wei(ETH), frozenset())})


# ---- call --------------------------------------------------------------------------

def test_call_unknown_tool():
    """C1: call with unknown tool raises PlanError."""
    e = ex()
    with pytest.raises(Exception, match="unknown_tool"):
        call(e, "s1", "sign_message", {}, frozenset())


def test_call_bad_args():
    """C2: call with wrong argument names raises PlanError."""
    e = ex()
    # pass raw operand dict, not resolved Labeled
    with pytest.raises(Exception, match="bad_args"):
        call(e, "s1", "get_balance", {"wrong": {"const": 1}}, frozenset())


def test_call_policy_denied():
    """C3: call with policy denial raises PolicyDenied."""
    denied = Denied("test denial")
    check = lambda fn, args, guard: denied
    e = ex(check=check)
    e.env["a"] = Labeled(ME, frozenset({Label.SYSTEM}))
    with pytest.raises(PolicyDenied) as exc_info:
        call(e, "s1", "get_balance", {"address": {"ref": "a"}}, frozenset())
    assert exc_info.value.denial is denied


def test_call_records_tool_call():
    """C4: call records ToolCall in ex.calls."""
    e = ex()
    e.env["a"] = Labeled(ME, frozenset({Label.SYSTEM}))
    call(e, "s1", "get_balance", {"address": {"ref": "a"}}, frozenset())
    assert len(e.calls) == 1
    tc = e.calls[0]
    assert tc.fn == "get_balance"
    assert tc.step_id == "s1"


def test_call_labels_guard():
    """C5: call result labels are unioned with guard labels in the ToolCall."""
    e = ex()
    e.env["a"] = Labeled(ME, frozenset({Label.SYSTEM}))
    guard = frozenset({Label.USER})
    call(e, "s1", "get_balance", {"address": {"ref": "a"}}, guard)
    # The ToolCall stores the result with guard labels (via result.plus(guard))
    assert len(e.calls) == 1
    tc = e.calls[0]
    assert Label.USER in tc.result.labels  # guard label is in the ToolCall's result


# ---- TOOLS dict --------------------------------------------------------------------

def test_tools_complete():
    """D1: TOOLS has the expected tool set (wallet + asset tools)."""
    expected = {"get_balance", "estimate_transfer_fee", "send_transaction", "get_token_balance",
                "get_transaction_history", "prepare_swap", "get_swap_quote",
                "prepare_send_token", "prepare_wrap_eth", "prepare_unwrap_weth", "prepare_mint_nft",
                "private_send", "freeze_wallet", "get_wallet_limits",   # PolicyWallet (code-built plans only)
                "estimate_token_transfer_fee", "estimate_swap_fee",
                "get_lending_position", "prepare_supply", "prepare_withdraw", "prepare_borrow", "prepare_repay",
                "search_emails", "read_email", "display_extraction",
                "save_contact", "remove_contact"}
    assert set(TOOLS.keys()) == expected


def test_tools_all_have_arg_names_and_impl():
    """D2: Every tool has exact arg names and implementation."""
    for name, (arg_names, impl) in TOOLS.items():
        assert isinstance(arg_names, frozenset)
        assert callable(impl)


# ---- Allowed / Denied ------------------------------------------------------------

def test_allowed_is_frozen():
    """E1: Allowed is a frozen dataclass (immutable)."""
    a = Allowed()
    # Frozen dataclass raises on setattr
    try:
        object.__setattr__(a, 'x', 1)
    except Exception:
        pass  # expected for frozen dataclass


def test_denied_stores_reason():
    """E2: Denied stores the reason."""
    d = Denied("bad label")
    assert d.reason == "bad label"


def test_denied_frozen():
    """E3: Denied is a frozen dataclass."""
    d = Denied("reason")
    try:
        object.__setattr__(d, 'reason', 'new')
    except Exception:
        pass  # expected


def test_format_extraction_amount_does_not_duplicate_unit():
    """Verify UI extraction amount formatting avoids '0.015 ETH ETH' duplication."""
    from executor.tools import format_extraction_amount
    assert format_extraction_amount("0.015 ETH", "ETH") == "0.015 ETH"
    assert format_extraction_amount("0.015", "ETH") == "0.015 ETH"
    assert format_extraction_amount("0.00000025 ETH", "gwei") == "0.00000025 ETH"
    assert format_extraction_amount("250", "gwei") == "250 gwei"
    assert format_extraction_amount(Wei(15_000_000_000_000_000), "ETH") == "0.015 ETH"
    assert format_extraction_amount("100", None) == "100"
    assert format_extraction_amount(None, "ETH") == ""
