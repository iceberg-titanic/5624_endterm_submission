"""Tests for executor/operands.py (resolve, resolve_typed, expect_type, _ref, _span).

Operand resolution turns {"ref"|"span"|"self"|"const": ...} into a Labeled value.
"""

import pytest

from core import Address, Label, Labeled, Wei, parse_address
from executor import ExecContext
from executor.operands import resolve, resolve_typed, expect_type
from security import Segment, Source

# ---- Helpers -----------------------------------------------------------------------

ETH = 10 ** 18
ME = parse_address("0x" + "11" * 20)
BOB = parse_address("0x" + "b0" * 20)

SEG = Segment(Source.USER, "send 1 ETH to bob")


def make_ex(env=None, segments=None):
    """Create a minimal executor-like object for operand resolution."""
    ctx = ExecContext(
        segments=segments or [SEG],
        own_address=ME,
        contacts={"bob": BOB},
        get_balance=lambda a: Wei(ETH),
        send_transaction=lambda a, w: "tx",
    )
    return type('Ex', (), {'ctx': ctx, 'env': env or {}, 'extract_spent': 0.0})()


# ---- resolve: ref ------------------------------------------------------------------

def test_resolve_ref_looks_up_env():
    """A1: ref resolves to a previous step result."""
    env = {'x': Labeled(42, frozenset({Label.PLLM}))}
    ex = make_ex(env=env)
    result = resolve(ex, {"ref": "x"}, "s1")
    assert result.value == 42
    assert Label.PLLM in result.labels


def test_resolve_ref_skipped_step():
    """A2: ref to a skipped step (when-guard False) raises PlanError."""
    ex = make_ex(env={'x': None})
    with pytest.raises(Exception, match="ref_skipped"):
        resolve(ex, {"ref": "x"}, "s1")


def test_resolve_ref_nonexistent_step():
    """A3: ref to a non-existent step raises PlanError."""
    ex = make_ex(env={})
    with pytest.raises(Exception, match="unknown_ref"):
        resolve(ex, {"ref": "nonexistent"}, "s1")


def test_resolve_ref_non_string():
    """A4: ref with non-string value raises PlanError."""
    ex = make_ex(env={'x': Labeled(1, frozenset())})
    with pytest.raises(Exception, match="unknown_ref"):
        resolve(ex, {"ref": 123}, "s1")


# ---- resolve: span -----------------------------------------------------------------

def test_resolve_span_matches_text():
    """B1: span validates text against segment."""
    segs = [Segment(Source.USER, "send 1 ETH to bob")]
    ex = make_ex(segments=segs)
    result = resolve(ex, {"span": {"segment": 0, "start": 5, "end": 6, "text": "1"}}, "s1")
    assert result.value == "1"


def test_resolve_span_mismatch():
    """B2: span with wrong text raises PlanError."""
    segs = [Segment(Source.USER, "send 1 ETH to bob")]
    ex = make_ex(segments=segs)
    with pytest.raises(Exception, match="span_mismatch"):
        resolve(ex, {"span": {"segment": 0, "start": 0, "end": 4, "text": "wrong"}}, "s1")


def test_resolve_span_out_of_range():
    """B3: span with out-of-range start/end and matching empty text → PlanError."""
    segs = [Segment(Source.USER, "hello")]
    ex = make_ex(segments=segs)
    # When text="" and actual="" but start/end are out-of-range, _span raises span_mismatch
    # because the condition is: not text OR actual != text → both are True when text=""
    with pytest.raises(Exception, match="span_mismatch"):
        resolve(ex, {"span": {"segment": 0, "start": 10, "end": 20, "text": ""}}, "s1")


def test_resolve_span_bad_segment_index():
    """B4: span with segment index out of range raises PlanError."""
    segs = [SEG]
    ex = make_ex(segments=segs)
    with pytest.raises(Exception, match="segment 5 does not exist"):
        resolve(ex, {"span": {"segment": 5, "start": 0, "end": 4, "text": "test"}}, "s1")


def test_resolve_span_labels_with_source():
    """B5: span result is labeled with the segment's source."""
    segs = [Segment(Source.WEB, "invoice from alice")]
    ex = make_ex(segments=segs)
    result = resolve(ex, {"span": {"segment": 0, "start": 0, "end": 7, "text": "invoice"}}, "s1")
    assert result.labels == frozenset({Label.WEB})


def test_resolve_span_bad_fields():
    """B6: span with missing or extra fields raises PlanError."""
    segs = [SEG]
    ex = make_ex(segments=segs)
    with pytest.raises(Exception, match="bad_span"):
        resolve(ex, {"span": {"segment": 0}}, "s1")
    with pytest.raises(Exception, match="bad_span"):
        resolve(ex, {"span": {"segment": 0, "start": 0, "end": 4, "text": "hi", "extra": 1}}, "s1")


def test_resolve_span_non_int_fields():
    """B7: span with non-int segment/start/end raises PlanError."""
    segs = [SEG]
    ex = make_ex(segments=segs)
    with pytest.raises(Exception, match="bad_span"):
        resolve(ex, {"span": {"segment": "0", "start": 0, "end": 4, "text": "hi"}}, "s1")


# ---- resolve: self -----------------------------------------------------------------

def test_resolve_self_returns_own_address():
    """C1: self returns the wallet's own address with SYSTEM label."""
    ex = make_ex()
    result = resolve(ex, {"self": True}, "s1")
    assert result.value == ME
    assert result.labels == frozenset({Label.SYSTEM})


def test_resolve_self_rejects_false():
    """C2: self must be True."""
    ex = make_ex()
    with pytest.raises(Exception, match="self must be true"):
        resolve(ex, {"self": False}, "s1")


# ---- resolve: const ----------------------------------------------------------------

def test_resolve_const_valid():
    """D1: const returns a PLLM-labeled int."""
    ex = make_ex()
    result = resolve(ex, {"const": 42}, "s1")
    assert result.value == 42
    assert result.labels == frozenset({Label.PLLM})


def test_resolve_const_negative():
    """D2: negative const is allowed (within MAX_CONST)."""
    ex = make_ex()
    result = resolve(ex, {"const": -100}, "s1")
    assert result.value == -100


def test_resolve_const_exceeds_max():
    """D3: const exceeding MAX_CONST raises PlanError."""
    from executor.operands import MAX_CONST
    ex = make_ex()
    with pytest.raises(Exception, match="bad_const"):
        resolve(ex, {"const": MAX_CONST + 1}, "s1")


def test_resolve_const_non_int():
    """D4: non-int const raises PlanError."""
    ex = make_ex()
    for val in ["42", 42.0, None, [1]]:
        with pytest.raises(Exception, match="bad_const"):
            resolve(ex, {"const": val}, "s1")


# ---- resolve: unknown kind ---------------------------------------------------------

def test_resolve_unknown_kind():
    """E1: unknown operand kind raises PlanError."""
    ex = make_ex()
    with pytest.raises(Exception, match="unknown operand kind"):
        resolve(ex, {"unknown": 42}, "s1")


def test_resolve_no_keys():
    """E2: operand with no keys raises PlanError."""
    ex = make_ex()
    with pytest.raises(Exception, match="bad_operand"):
        resolve(ex, {}, "s1")


def test_resolve_multiple_keys():
    """E3: operand with multiple keys raises PlanError."""
    ex = make_ex()
    with pytest.raises(Exception, match="bad_operand"):
        resolve(ex, {"ref": "x", "const": 1}, "s1")


# ---- resolve_typed -----------------------------------------------------------------

def test_resolve_typed_correct_type():
    """F1: resolve_typed passes through correct type."""
    ex = make_ex()
    result = resolve_typed(ex, {"const": 42}, "s1", int, "int_val")
    assert result.value == 42


def test_resolve_typed_wrong_type():
    """F2: resolve_typed raises PlanError for wrong type."""
    ex = make_ex()
    with pytest.raises(Exception, match="type_mismatch"):
        resolve_typed(ex, {"const": 42}, "s1", str, "str_val")


# ---- expect_type -------------------------------------------------------------------

def test_expect_type_correct():
    """G1: expect_type passes through correct type."""
    labeled = Labeled("hello", frozenset({Label.USER}))
    result = expect_type(labeled, str, "s1", "str_val")
    assert result.value == "hello"


def test_expect_type_wrong():
    """G2: expect_type raises PlanError for wrong type."""
    labeled = Labeled(42, frozenset({Label.PLLM}))
    with pytest.raises(Exception, match="type_mismatch"):
        expect_type(labeled, str, "s1", "str_val")


# ---- resolve: text -----------------------------------------------------------------

def test_resolve_text_valid():
    """T1: text operand resolves to Labeled string with Label.PLLM."""
    ex = make_ex()
    result = resolve(ex, {"text": "dinner split"}, "s1")
    assert result.value == "dinner split"
    assert result.labels == frozenset({Label.PLLM})


def test_resolve_text_strips_whitespace():
    """T2: text operand strips leading and trailing whitespace."""
    ex = make_ex()
    result = resolve(ex, {"text": "   dinner split   "}, "s1")
    assert result.value == "dinner split"
    assert result.labels == frozenset({Label.PLLM})


def test_resolve_text_invalid():
    """T3: text operand rejects non-string, empty, whitespace-only, and too-long strings."""
    ex = make_ex()
    for bad in (123, None, [], "", "   ", "a" * 129):
        with pytest.raises(Exception, match="bad_text"):
            resolve(ex, {"text": bad}, "s1")
