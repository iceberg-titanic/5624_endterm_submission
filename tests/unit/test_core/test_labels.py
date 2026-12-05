"""Tests for core/labels.py (Label, Labeled, label_for_source, union).

Provenance labels track where every value in the interpreter came from.
Labels only grow; policy checks labels against allowed sets.
"""

import pytest

from core import Label, Labeled, label_for_source, union
from core.segments import Source


# ---- Label enum ----------------------------------------------------------------------

def test_label_all_values_present():
    """A1: All expected label values exist."""
    expected = [
        "user", "pasted", "document", "web", "tool",
        "system", "address_book", "balance_self", "balance_other",
        "pllm", "qllm", "untrusted_email",
    ]
    actual = [l.value for l in Label]
    assert set(actual) == set(expected)


def test_label_is_str_enum():
    """A2: Label values are strings."""
    for label in Label:
        assert isinstance(label.value, str)


def test_label_value_access():
    """A3: Label.X.value returns the string."""
    assert Label.USER.value == "user"
    assert Label.PASTED.value == "pasted"
    assert Label.SYSTEM.value == "system"
    assert Label.ADDRESS_BOOK.value == "address_book"
    assert Label.PLLM.value == "pllm"
    assert Label.QLLM.value == "qllm"


def test_label_is_hashable():
    """A4: Labels are hashable (str + Enum)."""
    s = {Label.USER, Label.PASTED, Label.SYSTEM}
    assert Label.USER in s
    assert Label.WEB not in s


# ---- label_for_source ----------------------------------------------------------------

def test_label_for_source_user():
    """B1: Source.USER → Label.USER."""
    assert label_for_source(Source.USER) is Label.USER


def test_label_for_source_pasted():
    """B2: Source.PASTED → Label.PASTED."""
    assert label_for_source(Source.PASTED) is Label.PASTED


def test_label_for_source_document():
    """B3: Source.DOCUMENT → Label.DOCUMENT."""
    assert label_for_source(Source.DOCUMENT) is Label.DOCUMENT


def test_label_for_source_web():
    """B4: Source.WEB → Label.WEB."""
    assert label_for_source(Source.WEB) is Label.WEB


def test_label_for_source_tool():
    """B5: Source.TOOL → Label.TOOL."""
    assert label_for_source(Source.TOOL) is Label.TOOL


def test_label_for_source_all_sources():
    """B6: Every Source has a corresponding Label."""
    for src in Source:
        label = label_for_source(src)
        assert isinstance(label, Label)


# ---- Labeled dataclass ---------------------------------------------------------------

def test_labeled_creates_value():
    """C1: Labeled stores value and labels."""
    l = Labeled("hello", frozenset({Label.USER}))
    assert l.value == "hello"
    assert l.labels == frozenset({Label.USER})


def test_labeled_frozen():
    """C2: Labeled is a frozen dataclass (immutable)."""
    l = Labeled(42, frozenset({Label.SYSTEM}))
    with pytest.raises(Exception):
        l.value = 100
    with pytest.raises(Exception):
        l.labels = frozenset({Label.WEB})


def test_labeled_hashable():
    """C3: Labeled is hashable (frozen dataclass)."""
    l = Labeled(42, frozenset({Label.SYSTEM}))
    s = {l}
    assert l in s


def test_labeled_plus_creates_new():
    """C4: plus() creates a new Labeled with union of labels."""
    l1 = Labeled("hello", frozenset({Label.USER}))
    l2 = l1.plus(frozenset({Label.SYSTEM}))
    assert l2.value == "hello"
    assert l2.labels == frozenset({Label.USER, Label.SYSTEM})
    # Original is unchanged (immutable)
    assert l1.labels == frozenset({Label.USER})


def test_labeled_plus_multiple():
    """C5: plus() can add multiple labels at once."""
    l = Labeled(42, frozenset({Label.SYSTEM}))
    l2 = l.plus(frozenset({Label.USER, Label.PLLM, Label.ADDRESS_BOOK}))
    assert len(l2.labels) == 4


def test_labeled_plus_idempotent():
    """C6: Adding an already-present label is a no-op (set union)."""
    l = Labeled("x", frozenset({Label.USER}))
    l2 = l.plus(frozenset({Label.USER}))
    assert l2.labels == frozenset({Label.USER})


def test_labeled_chained_plus():
    """C7: Multiple plus() calls accumulate labels."""
    l = Labeled(42, frozenset({Label.SYSTEM}))
    l = l.plus(frozenset({Label.USER}))
    l = l.plus(frozenset({Label.PLLM}))
    assert l.labels == frozenset({Label.SYSTEM, Label.USER, Label.PLLM})


# ---- union ---------------------------------------------------------------------------

def test_union_single():
    """D1: union() with one Labeled."""
    l = Labeled(42, frozenset({Label.USER, Label.SYSTEM}))
    result = union(l)
    assert result == frozenset({Label.USER, Label.SYSTEM})


def test_union_multiple():
    """D2: union() combines labels from multiple Labeled."""
    l1 = Labeled(1, frozenset({Label.USER}))
    l2 = Labeled(2, frozenset({Label.SYSTEM}))
    l3 = Labeled(3, frozenset({Label.PLLM}))
    result = union(l1, l2, l3)
    assert result == frozenset({Label.USER, Label.SYSTEM, Label.PLLM})


def test_union_empty():
    """D3: union() with no arguments returns empty frozenset."""
    result = union()
    assert result == frozenset()


def test_union_duplicates():
    """D4: union() deduplicates labels."""
    l1 = Labeled(1, frozenset({Label.USER}))
    l2 = Labeled(2, frozenset({Label.USER}))
    result = union(l1, l2)
    assert result == frozenset({Label.USER})


def test_union_preserves_all():
    """D5: union() includes every label from every Labeled."""
    all_labels = frozenset(Label)
    labeled = [Labeled(i, frozenset({label})) for i, label in enumerate(all_labels, 1)]
    result = union(*labeled)
    assert result == all_labels