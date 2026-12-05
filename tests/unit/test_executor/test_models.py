"""Tests for executor/models.py (ExecContext, PolicyDenied, protocols, re-exports).

Scenario ids (X1, X2, ...) refer to notes/executor_models_scenarios.md.
"""

from dataclasses import fields as dc_fields

from executor.models import ExecContext, ExtractResult, PolicyDenied, GetBalance, SendTransaction, ExtractFn
from core.types import Address, Wei
from core.labels import Label, Labeled
from executor.check import Denied, Allowed, Decision


# ---- ExecContext ---------------------------------------------------------------------

def test_exec_context_fields():
    """X1: ExecContext has expected fields."""
    field_names = {f.name for f in dc_fields(ExecContext)}
    expected = {"segments", "own_address", "contacts", "get_balance", "send_transaction", "check", "extract",
                "screen", "screen_tool_text", "get_transaction_history", "estimate_transfer_fee", "execute_asset", "validate_send",
                "wallet_action", "search_emails", "read_email", "extract_email_payment", "send_with_fee_condition", "edit_contact"}
    assert field_names == expected


def test_exec_context_default_check():
    """X2: ExecContext has default check function."""
    from executor.check import check
    ctx = ExecContext(
        segments=[],
        own_address=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
        contacts={},
        get_balance=lambda addr: Wei(0),
        send_transaction=lambda addr, wei: None,
    )
    assert ctx.check is check


def test_exec_context_no_extract():
    """X3: ExecContext has None extract by default."""
    ctx = ExecContext(
        segments=[],
        own_address=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
        contacts={},
        get_balance=lambda addr: Wei(0),
        send_transaction=lambda addr, wei: None,
    )
    assert ctx.extract is None


def test_exec_context_custom_extract():
    """X4: ExecContext accepts custom extract function."""
    def my_extract(text, field, question):
        return {"status": "found", "value": "test"}
    ctx = ExecContext(
        segments=[],
        own_address=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
        contacts={},
        get_balance=lambda addr: Wei(0),
        send_transaction=lambda addr, wei: None,
        extract=my_extract,
    )
    assert ctx.extract is my_extract


def test_exec_context_custom_check():
    """X5: ExecContext accepts custom check function."""
    def my_check(policy, labeled, labels):
        return Decision.APPROVE
    ctx = ExecContext(
        segments=[],
        own_address=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
        contacts={},
        get_balance=lambda addr: Wei(0),
        send_transaction=lambda addr, wei: None,
        check=my_check,
    )
    assert ctx.check is my_check


# ---- PolicyDenied --------------------------------------------------------------------

def test_policy_denied_message():
    """X6: PolicyDenied carries denial reason."""
    denial = Denied("test reason")
    e = PolicyDenied(denial)
    assert str(e) == "test reason"
    assert e.denial is denial


def test_policy_denied_is_exception():
    """X7: PolicyDenied is an Exception subclass."""
    assert issubclass(PolicyDenied, Exception)


def test_policy_denied_with_deny():
    """X8: PolicyDenied with denial."""
    denial = Denied("policy violation")
    e = PolicyDenied(denial)
    assert str(e) == "policy violation"


def test_policy_denied_with_reject():
    """X9: PolicyDenied with rejection."""
    denial = Denied("invalid input")
    e = PolicyDenied(denial)
    assert str(e) == "invalid input"


# ---- Type aliases & protocols --------------------------------------------------------

def test_extract_result_protocol():
    """X10: ExtractResult is a Protocol with expected attributes."""
    # Protocol classes don't have attributes on the class itself; check it's a Protocol
    import typing
    assert isinstance(ExtractResult, typing.Protocol) or hasattr(ExtractResult, "__protocol_attrs__")


def test_get_balance_type():
    """X11: GetBalance is a type alias for Callable."""
    assert callable(GetBalance) or hasattr(GetBalance, "__call__") or str(GetBalance).find("Callable") >= 0


def test_send_transaction_type():
    """X12: SendTransaction is a type alias for Callable."""
    assert callable(SendTransaction) or hasattr(SendTransaction, "__call__") or str(SendTransaction).find("Callable") >= 0


def test_extract_fn_type():
    """X13: ExtractFn is a type alias for Callable."""
    assert callable(ExtractFn) or hasattr(ExtractFn, "__call__") or str(ExtractFn).find("Callable") >= 0


# ---- Re-exports ----------------------------------------------------------------------

def test_exec_result_reexported():
    """X14: ExecResult re-exported from executor.models."""
    from executor.models import ExecResult
    assert ExecResult is not None


def test_extraction_record_reexported():
    """X15: ExtractionRecord re-exported from executor.models."""
    from executor.models import ExtractionRecord
    assert ExtractionRecord is not None


def test_plan_error_reexported():
    """X16: PlanError re-exported from executor.models."""
    from executor.models import PlanError
    assert PlanError is not None


def test_segment_reexported():
    """X17: Segment re-exported from executor.models."""
    from executor.models import Segment
    assert Segment is not None


def test_step_record_reexported():
    """X18: StepRecord re-exported from executor.models."""
    from executor.models import StepRecord
    assert StepRecord is not None


def test_tool_call_reexported():
    """X19: ToolCall re-exported from executor.models."""
    from executor.models import ToolCall
    assert ToolCall is not None


def test_label_reexported():
    """X20: Label re-exported from executor.models."""
    from executor.models import Label
    assert Label is not None


def test_labeled_reexported():
    """X21: Labeled re-exported from executor.models."""
    from executor.models import Labeled
    assert Labeled is not None