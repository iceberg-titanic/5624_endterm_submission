"""Tests for signing/smt.py (spending rules merge tool - Cedar analysis)."""

import pytest
from signing.smt import parse_output, AnalysisUnavailable


# parse_output — the solver outputs ": VERIFIED" and ": DOES NOT HOLD" with a colon prefix
def test_parse_output_verified():
    result = parse_output(0, ": VERIFIED")
    assert result is True


def test_parse_output_does_not_hold():
    result = parse_output(0, ": DOES NOT HOLD")
    assert result is False


def test_parse_output_non_zero_rc():
    with pytest.raises(AnalysisUnavailable):
        parse_output(1, "error output")


def test_parse_output_empty():
    with pytest.raises(AnalysisUnavailable):
        parse_output(0, "")


def test_parse_output_both_keywords():
    """Both VERIFIED and DOES NOT HOLD in output -> unavailable."""
    with pytest.raises(AnalysisUnavailable):
        parse_output(0, ": VERIFIED and DOES NOT HOLD")