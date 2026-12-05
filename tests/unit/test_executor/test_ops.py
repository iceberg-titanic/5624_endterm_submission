"""Tests for executor/ops.py (contact, address, amount, arith, compare, extract).

Step operations resolve operands and produce Labeled results.
"""

import pytest

from core import Address, Label, Labeled, Wei, parse_address
from executor import ExecContext
from executor.ops import (
    op_address, op_amount, op_arith, op_compare, op_contact, op_extract, OPS, EXTRACT_FIELDS, EXTRACT_BUDGET_S,
)
from security import Segment, Source

# ---- Helpers -----------------------------------------------------------------------

ETH = 10 ** 18
ME = parse_address("0x" + "11" * 20)
BOB = parse_address("0x" + "b0" * 20)
USER_TEXT = "send 1 ETH to bob"


def make_ctx(segments=None, extract=None):
    return ExecContext(
        segments=segments or [Segment(Source.USER, USER_TEXT)],
        own_address=ME,
        contacts={"bob": BOB},
        get_balance=lambda a: Wei(ETH),
        send_transaction=lambda a, w: "tx",
        extract=extract,
    )


def make_ex(segments=None, extract=None, contacts=None):
    """Create executor-like object with contacts."""
    ctx = make_ctx(segments, extract)
    if contacts is not None:
        ctx.contacts = contacts
    ex_obj = type('Ex', (), {'ctx': ctx, 'env': {}, 'extract_spent': 0.0})()
    ex_obj.contacts = ctx.contacts
    ex_obj.flags = []
    ex_obj.comparisons = {}
    def flag(sid, code, message):
        if not any(f.step_id == sid and f.code == code for f in ex_obj.flags):
            from core.segments import Flag
            ex_obj.flags.append(Flag(code, message, sid))
    ex_obj.flag = flag
    return ex_obj


def span_in(text):
    """Create a span operand for text in USER_TEXT."""
    start = USER_TEXT.index(text)
    return {"span": {"segment": 0, "start": start, "end": start + len(text), "text": text}}


# ---- op_contact --------------------------------------------------------------------

def test_op_contact_known():
    """A1: op_contact with known contact returns ADDRESS_BOOK label."""
    e = make_ex()
    step = {"name": span_in("bob")}
    result = op_contact(e, "s1", step, frozenset())
    assert isinstance(result.value, Address)
    assert str(result.value) == str(BOB)
    assert result.labels == frozenset({Label.USER, Label.ADDRESS_BOOK})


def test_op_contact_unknown():
    """A2: op_contact with unknown contact raises PlanError."""
    segs = [Segment(Source.USER, "send to unknown")]
    e = make_ex(segs, contacts={"alice": ME})
    e.env["name"] = Labeled("unknown", frozenset({Label.USER}))
    step = {"name": {"ref": "name"}}
    with pytest.raises(Exception, match="unknown_contact"):
        op_contact(e, "s1", step, frozenset())


def test_op_contact_case_insensitive():
    """A3: contact names matched case-insensitively."""
    segs = [Segment(Source.USER, "send to BOB")]
    e = make_ex(segs, contacts={"bob": BOB, "alice": parse_address("0x" + "a1" * 20)})
    e.env["name"] = Labeled("BOB", frozenset({Label.USER}))
    step = {"name": {"ref": "name"}}
    result = op_contact(e, "s1", step, frozenset())
    assert str(result.value) == str(BOB)


# ---- op_address --------------------------------------------------------------------

def test_op_address_valid():
    """B1: op_address with valid address returns Address."""
    segs = [Segment(Source.USER, "0xb0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0")]
    e = make_ex(segs)
    start = segs[0].text.index("0xb0")
    step = {"value": {"span": {"segment": 0, "start": start, "end": start + 42, "text": segs[0].text}}}
    result = op_address(e, "s1", step, frozenset())
    assert isinstance(result.value, Address)
    assert str(result.value) == "0xb0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"


def test_op_address_invalid():
    """B2: op_address with invalid address raises PlanError."""
    segs = [Segment(Source.USER, "not_an_address")]
    e = make_ex(segs)
    step = {"value": {"span": {"segment": 0, "start": 0, "end": 14, "text": "not_an_address"}}}
    with pytest.raises(Exception, match="bad_address"):
        op_address(e, "s1", step, frozenset())


# ---- op_amount ---------------------------------------------------------------------

def test_op_amount_eth():
    """C1: op_amount with ETH unit."""
    e = make_ex()
    step = {"value": span_in("1"), "unit": "ETH"}
    result = op_amount(e, "s1", step, frozenset({Label.USER}))
    assert isinstance(result.value, Wei)
    assert result.value.value == ETH
    assert Label.PLLM in result.labels


def test_op_amount_gwei():
    """C2: op_amount with gwei unit."""
    # "100" not in USER_TEXT; use a segment that contains it
    segs = [Segment(Source.USER, "send 100 gwei to bob")]
    e = make_ex(segs)
    start = segs[0].text.index("100")
    step = {"value": {"span": {"segment": 0, "start": start, "end": start + 3, "text": "100"}}, "unit": "gwei"}
    result = op_amount(e, "s1", step, frozenset({Label.USER}))
    assert result.value.value == 100 * 10 ** 9


def test_op_amount_bad_unit():
    """C3: op_amount with non-string unit raises PlanError."""
    e = make_ex()
    step = {"value": span_in("1"), "unit": 123}
    with pytest.raises(Exception, match="bad_amount"):
        op_amount(e, "s1", step, frozenset())


# ---- op_arith ----------------------------------------------------------------------

def test_arith_add_wei():
    """D1: Wei + Wei."""
    e = make_ex()
    e.env["a"] = Labeled(Wei(ETH), frozenset({Label.PLLM}))
    e.env["b"] = Labeled(Wei(ETH), frozenset({Label.PLLM}))
    step = {"fn": "add", "a": {"ref": "a"}, "b": {"ref": "b"}}
    result = op_arith(e, "s1", step, frozenset())
    assert result.value == Wei(2 * ETH)


def test_arith_sub_wei():
    """D2: Wei - Wei."""
    e = make_ex()
    e.env["a"] = Labeled(Wei(2 * ETH), frozenset({Label.PLLM}))
    e.env["b"] = Labeled(Wei(ETH), frozenset({Label.PLLM}))
    step = {"fn": "sub", "a": {"ref": "a"}, "b": {"ref": "b"}}
    result = op_arith(e, "s1", step, frozenset())
    assert result.value == Wei(ETH)


def test_arith_mul_wei_int():
    """D3: Wei * int."""
    e = make_ex()
    e.env["a"] = Labeled(Wei(ETH), frozenset({Label.PLLM}))
    e.env["b"] = Labeled(2, frozenset({Label.PLLM}))
    step = {"fn": "mul", "a": {"ref": "a"}, "b": {"ref": "b"}}
    result = op_arith(e, "s1", step, frozenset())
    assert result.value == Wei(2 * ETH)


def test_arith_floordiv_wei():
    """D4: Wei // int."""
    e = make_ex()
    e.env["a"] = Labeled(Wei(3 * ETH), frozenset({Label.PLLM}))
    e.env["b"] = Labeled(2, frozenset({Label.PLLM}))
    step = {"fn": "floordiv", "a": {"ref": "a"}, "b": {"ref": "b"}}
    result = op_arith(e, "s1", step, frozenset())
    assert result.value == Wei(3 * ETH // 2)


def test_arith_int_int():
    """D5: int + int."""
    e = make_ex()
    e.env["a"] = Labeled(100, frozenset({Label.PLLM}))
    e.env["b"] = Labeled(200, frozenset({Label.PLLM}))
    step = {"fn": "add", "a": {"ref": "a"}, "b": {"ref": "b"}}
    result = op_arith(e, "s1", step, frozenset())
    assert result.value == 300


def test_arith_negative_wei():
    """D6: Wei subtraction resulting in negative raises PlanError."""
    e = make_ex()
    e.env["a"] = Labeled(Wei(ETH), frozenset({Label.PLLM}))
    e.env["b"] = Labeled(Wei(2 * ETH), frozenset({Label.PLLM}))
    step = {"fn": "sub", "a": {"ref": "a"}, "b": {"ref": "b"}}
    with pytest.raises(Exception, match="negative_amount"):
        op_arith(e, "s1", step, frozenset())


def test_arith_int_overflow():
    """D7: int overflow exceeds MAX_CONST raises PlanError."""
    from executor.operands import MAX_CONST
    e = make_ex()
    e.env["a"] = Labeled(MAX_CONST, frozenset({Label.PLLM}))
    e.env["b"] = Labeled(2, frozenset({Label.PLLM}))
    step = {"fn": "mul", "a": {"ref": "a"}, "b": {"ref": "b"}}
    with pytest.raises(Exception, match="int_overflow"):
        op_arith(e, "s1", step, frozenset())


def test_arith_div_by_zero():
    """D8: floordiv by zero raises PlanError."""
    e = make_ex()
    e.env["a"] = Labeled(100, frozenset({Label.PLLM}))
    e.env["b"] = Labeled(0, frozenset({Label.PLLM}))
    step = {"fn": "floordiv", "a": {"ref": "a"}, "b": {"ref": "b"}}
    with pytest.raises(Exception, match="div_by_zero"):
        op_arith(e, "s1", step, frozenset())


def test_arith_type_mismatch():
    """D9: incompatible types raise PlanError."""
    e = make_ex()
    e.env["a"] = Labeled(Wei(ETH), frozenset({Label.PLLM}))
    e.env["b"] = Labeled(100, frozenset({Label.PLLM}))
    step = {"fn": "add", "a": {"ref": "a"}, "b": {"ref": "b"}}
    with pytest.raises(Exception, match="type_mismatch"):
        op_arith(e, "s1", step, frozenset())


def test_arith_unknown_fn():
    """D10: unknown arith function raises PlanError."""
    e = make_ex()
    step = {"fn": "sqrt", "a": {"const": 4}, "b": {"const": 2}}
    with pytest.raises(Exception, match="unknown_fn"):
        op_arith(e, "s1", step, frozenset())


def test_arith_labels_unioned():
    """D11: result labels are the union of input labels."""
    e = make_ex()
    e.env["a"] = Labeled(Wei(ETH), frozenset({Label.USER}))
    e.env["b"] = Labeled(Wei(ETH), frozenset({Label.SYSTEM}))
    step = {"fn": "add", "a": {"ref": "a"}, "b": {"ref": "b"}}
    result = op_arith(e, "s1", step, frozenset())
    assert result.labels == frozenset({Label.USER, Label.SYSTEM})


# ---- op_compare --------------------------------------------------------------------

def test_compare_gt_wei():
    """E1: Wei > Wei."""
    e = make_ex()
    e.env["a"] = Labeled(Wei(2 * ETH), frozenset({Label.PLLM}))
    e.env["b"] = Labeled(Wei(ETH), frozenset({Label.PLLM}))
    step = {"fn": "gt", "a": {"ref": "a"}, "b": {"ref": "b"}}
    result = op_compare(e, "s1", step, frozenset())
    assert result.value is True


def test_compare_lt_int():
    """E2: int < int."""
    e = make_ex()
    e.env["a"] = Labeled(1, frozenset({Label.PLLM}))
    e.env["b"] = Labeled(2, frozenset({Label.PLLM}))
    step = {"fn": "lt", "a": {"ref": "a"}, "b": {"ref": "b"}}
    result = op_compare(e, "s1", step, frozenset())
    assert result.value is True


def test_compare_eq():
    """E3: int == int."""
    e = make_ex()
    e.env["a"] = Labeled(5, frozenset({Label.PLLM}))
    e.env["b"] = Labeled(5, frozenset({Label.PLLM}))
    step = {"fn": "eq", "a": {"ref": "a"}, "b": {"ref": "b"}}
    result = op_compare(e, "s1", step, frozenset())
    assert result.value is True


def test_compare_type_mismatch():
    """E4: Wei compared with int raises PlanError."""
    e = make_ex()
    e.env["a"] = Labeled(Wei(ETH), frozenset({Label.PLLM}))
    e.env["b"] = Labeled(100, frozenset({Label.PLLM}))
    step = {"fn": "gt", "a": {"ref": "a"}, "b": {"ref": "b"}}
    with pytest.raises(Exception, match="type_mismatch"):
        op_compare(e, "s1", step, frozenset())


def test_compare_unknown_fn():
    """E5: unknown compare function raises PlanError."""
    e = make_ex()
    step = {"fn": "abs", "a": {"const": 1}, "b": {"const": 2}}
    with pytest.raises(Exception, match="unknown_fn"):
        op_compare(e, "s1", step, frozenset())


# ---- OPS dict ----------------------------------------------------------------------

def test_ops_complete():
    """F1: OPS has exactly the expected operations."""
    expected = {"contact", "address", "amount", "call", "arith", "compare", "extract", "fraction"}
    assert set(OPS.keys()) == expected


def test_ops_all_have_fields_and_impl():
    """F2: Every op has fields tuple and implementation."""
    for name, (fields, impl) in OPS.items():
        assert isinstance(fields, frozenset)
        assert callable(impl)


def test_extract_fields():
    """F3: EXTRACT_FIELDS has address, amount, and payment_details."""
    assert EXTRACT_FIELDS == ("address", "amount", "payment_details")


def test_op_extract_auto_links_earlier_email_ref():
    """F4: op_extract auto-links ref to earlier read_email in env when ref and segment are omitted."""
    from executor.ops import op_extract
    from llm.extractor import EmailExtraction
    e = make_ex()
    e.extractions = []
    e.env["mail"] = Labeled({"body": "pay 0.5 ETH to bob", "candidate_addresses": ()}, frozenset({Label.TOOL, Label.UNTRUSTED_EMAIL}))
    e.ctx.extract_email_payment = lambda body, cand, q: EmailExtraction("found", True, "Bob", 0, BOB, Wei(ETH // 2), "ETH")
    step = {"field": "payment_details", "question": "details"}
    result = op_extract(e, "ext", step, frozenset())
    assert result.value["recipient_name"] == "Bob"
    assert result.value["amount"] == Wei(ETH // 2)

def _email_env(e, cand=()):
    e.extractions = []
    e.env["mail"] = Labeled({"body": "send 0.001 ETH", "candidate_addresses": cand}, frozenset({Label.TOOL, Label.UNTRUSTED_EMAIL}))


def test_email_address_step_records_not_found_when_reader_found_only_an_amount():
    """The reader's 'found' covered the amount alone; the address step's record said 'found' with no value."""
    from executor.ops import op_extract
    from executor.models import StepError
    from llm.extractor import EmailExtraction
    e = make_ex()
    _email_env(e)
    e.ctx.extract_email_payment = lambda body, cand, q: EmailExtraction("found", True, None, None, None, Wei(ETH // 1000), "ETH")
    with pytest.raises(StepError) as err:
        op_extract(e, "s3", {"field": "address", "question": "pay to?", "ref": "mail"}, frozenset())
    assert err.value.code == "not_found"
    assert e.extractions[-1].status == "not_found" and e.extractions[-1].value is None


def test_email_ambiguous_address_gets_its_own_message():
    from executor.ops import op_extract
    from executor.models import StepError
    from llm.extractor import AMBIGUOUS_EMAIL_ERROR, EmailExtraction
    e = make_ex()
    _email_env(e)
    e.ctx.extract_email_payment = lambda body, cand, q: EmailExtraction("failed", False, error=f"{AMBIGUOUS_EMAIL_ERROR}: 2 distinct candidates")
    with pytest.raises(StepError) as err:
        op_extract(e, "s3", {"field": "address", "question": "pay to?", "ref": "mail"}, frozenset())
    assert "more than one address" in err.value.message
