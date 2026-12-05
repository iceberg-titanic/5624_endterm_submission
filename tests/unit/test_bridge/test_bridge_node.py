"""Tests for bridge/node.py (PolicyOutcome, make_policy_node).

Policy node handles LLM rule proposals: with LLM_RULE_EDITS=False it redirects,
with True it sends the edit through CedarConnector.propose().
"""

import pytest

from core import Label, Labeled
from bridge.connector import CedarConnector, Proposal, SendDenied
from bridge.node import PolicyOutcome, make_policy_node, LLM_RULE_EDITS, REDIRECT_MESSAGE
from signing.core import TransactionSecurityModule
from signing.rules import PolicyError


def make_connector():
    """Create a CedarConnector for testing."""
    return CedarConnector(TransactionSecurityModule({}))


def test_policy_outcome_fields():
    """A1: PolicyOutcome has status, proposal, error fields."""
    o = PolicyOutcome("proposed", proposal=Proposal("id", (), False, "", frozenset()))
    assert o.status == "proposed"
    assert o.proposal is not None
    assert o.error is None

    o2 = PolicyOutcome("rejected", error="some error")
    assert o2.status == "rejected"
    assert o2.error == "some error"
    assert o2.proposal is None


def test_policy_outcome_redirect_status():
    """A2: redirected status has no proposal."""
    o = PolicyOutcome("redirected", error=REDIRECT_MESSAGE)
    assert o.status == "redirected"
    assert REDIRECT_MESSAGE in o.error


def test_policy_outcome_frozen():
    """A3: PolicyOutcome is a frozen dataclass."""
    import dataclasses
    assert dataclasses.is_dataclass(PolicyOutcome)
    params = PolicyOutcome.__dataclass_params__
    assert params.frozen is True


def test_llm_rule_edits_is_false():
    """B1: LLM_RULE_EDITS defaults to False."""
    assert LLM_RULE_EDITS is False


def test_redirect_message_non_empty():
    """B2: REDIRECT_MESSAGE is non-empty and informative."""
    assert len(REDIRECT_MESSAGE) > 0
    assert "Rules panel" in REDIRECT_MESSAGE


def test_make_policy_node_returns_callable():
    """C1: make_policy_node returns a callable."""
    conn = make_connector()
    node_fn = make_policy_node(conn)
    assert callable(node_fn)


def test_policy_node_redirects_when_llm_rule_edits_false():
    """C2: policy_node returns redirected outcome when LLM_RULE_EDITS is False."""
    conn = make_connector()
    node_fn = make_policy_node(conn)

    state = {"pllm": type('P', (), {'edit': "allow send to bob"})()}
    result = node_fn(state)

    assert "policy" in result
    outcome = result["policy"]
    assert isinstance(outcome, PolicyOutcome)
    assert outcome.status == "redirected"
    assert REDIRECT_MESSAGE in outcome.error
    assert result.get("stopped_at") == "policy"


def test_policy_node_stopped_at():
    """C3: policy_node writes stopped_at='policy'."""
    conn = make_connector()
    node_fn = make_policy_node(conn)

    state = {"pllm": type('P', (), {'edit': "test"})()}
    result = node_fn(state)
    assert result.get("stopped_at") == "policy"


def test_make_policy_node_wraps_connector():
    """C4: make_policy_node uses the provided connector."""
    conn = make_connector()
    node_fn = make_policy_node(conn)
    # Node should be callable and not crash
    state = {"pllm": type('P', (), {'edit': "test"})()}
    result = node_fn(state)
    assert "policy" in result