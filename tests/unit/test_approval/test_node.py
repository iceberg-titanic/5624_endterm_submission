"""Tests for approval/node.py (evaluate, route_after_approve, _Response).

Scenario ids (A1, A2, ...) refer to notes/approval_node_scenarios.md.
"""

import time
from approval.node import _Response, evaluate, route_after_approve
from approval.models import ApprovalRequest, PreparedAction, digest
from core import Wei


NOW = time.time()
EXPIRY = NOW + 300  # 5 minutes from now


def base_request() -> ApprovalRequest:
    from approval.models import digest as make_digest
    from approval.models import PreparedAction
    prep = PreparedAction(
        kind="tx",
        action="send",
        payload={"to": "0x52908400098527886E0F7030069857D2E4169EE7", "value": 10**18},
        summary=("Send 1 ETH",),
    )
    return ApprovalRequest(
        digest=make_digest(prep),
        issued_at=NOW,
        expires_at=EXPIRY,
        required_acks=("user_confirmation",),
        preview={"summary": "Send 1 ETH", "action": "send"},
    )


def base_prepared() -> PreparedAction:
    return PreparedAction(
        kind="tx",
        action="send",
        payload={"to": "0x52908400098527886E0F7030069857D2E4169EE7", "value": 10**18},
        summary=("Send 1 ETH",),
    )


# ---- _Response -----------------------------------------------------------------------

def test_response_valid_approve():
    """A1: valid approve response."""
    r = _Response(decision="approve", digest="abc", acknowledged=["user_confirmation"])
    assert r.decision == "approve"
    assert r.digest == "abc"
    assert r.acknowledged == ["user_confirmation"]


def test_response_valid_reject():
    """A2: valid reject response."""
    r = _Response(decision="reject")
    assert r.decision == "reject"


def test_response_valid_edit():
    """A3: valid edit response."""
    r = _Response(decision="edit", edit_text="Send 2 ETH instead")
    assert r.decision == "edit"
    assert r.edit_text == "Send 2 ETH instead"


def test_response_extra_field_forbidden():
    """A4: extra fields forbidden."""
    try:
        _Response(decision="approve", digest="abc", acknowledged=[], extra="field")
        assert False, "should have raised"
    except Exception:
        pass


def test_response_invalid_decision():
    """A5: invalid decision value."""
    try:
        _Response(decision="invalid")
        assert False, "should have raised"
    except Exception:
        pass


# ---- evaluate ------------------------------------------------------------------------

def test_evaluate_approve():
    """A6: user approves -> approve."""
    req = base_request()
    prep = base_prepared()
    resp = {"decision": "approve", "digest": digest(prep), "acknowledged": ["user_confirmation"]}
    result = evaluate(req, prep, resp, NOW)
    assert result.decision == "approve"
    assert result.reason == "approved by user"


def test_evaluate_reject():
    """A7: user rejects -> reject."""
    req = base_request()
    prep = base_prepared()
    resp = {"decision": "reject"}
    result = evaluate(req, prep, resp, NOW)
    assert result.decision == "reject"
    assert result.reason == "Nothing was sent: you declined it."


def test_evaluate_edit():
    """A8: user edits -> edit."""
    req = base_request()
    prep = base_prepared()
    resp = {"decision": "edit", "edit_text": "Send 2 ETH"}
    result = evaluate(req, prep, resp, NOW)
    assert result.decision == "edit"
    assert result.reason == "user edited the request"
    assert result.edit_text == "Send 2 ETH"


def test_evaluate_expired():
    """A9: expired approval window -> expired."""
    req = base_request()
    from approval.models import ApprovalRequest
    req = ApprovalRequest(
        digest=req.digest,
        issued_at=req.issued_at,
        expires_at=NOW - 10,  # expired 10 seconds ago
        required_acks=req.required_acks,
        preview=req.preview,
    )
    prep = base_prepared()
    resp = {"decision": "approve", "digest": digest(prep), "acknowledged": ["user_confirmation"]}
    result = evaluate(req, prep, resp, NOW)
    assert result.decision == "expired"
    assert "closed" in result.reason.lower()


def test_evaluate_digest_mismatch():
    """A10: prepared action changed -> invalid."""
    req = base_request()
    prep = base_prepared()
    # Tampered payload
    bad_prep = PreparedAction(
        kind="tx", action="send",
        payload={"to": "0x0000000000000000000000000000000000000000", "value": 10**18},
        summary=("Send 1 ETH",),
    )
    resp = {"decision": "approve", "digest": digest(prep), "acknowledged": ["user_confirmation"]}
    result = evaluate(req, bad_prep, resp, NOW)
    assert result.decision == "invalid"
    assert "changed" in result.reason.lower()


def test_evaluate_response_digest_mismatch():
    """A11: response digest doesn't match -> invalid."""
    req = base_request()
    prep = base_prepared()
    resp = {"decision": "approve", "digest": "wrong_digest", "acknowledged": ["user_confirmation"]}
    result = evaluate(req, prep, resp, NOW)
    assert result.decision == "invalid"
    assert "match" in result.reason.lower()


def test_evaluate_missing_ack():
    """A12: missing required acknowledgements -> invalid."""
    req = base_request()
    prep = base_prepared()
    resp = {"decision": "approve", "digest": digest(prep), "acknowledged": []}
    result = evaluate(req, prep, resp, NOW)
    assert result.decision == "invalid"
    assert "confirmed every warning" in result.reason.lower()


def test_evaluate_malformed_response():
    """A13: malformed response -> invalid."""
    req = base_request()
    prep = base_prepared()
    result = evaluate(req, prep, {"bad_key": "bad_value"}, NOW)
    assert result.decision == "invalid"


def test_evaluate_edit_no_text():
    """A14: edit without text -> invalid."""
    req = base_request()
    prep = base_prepared()
    resp = {"decision": "edit"}  # no edit_text
    result = evaluate(req, prep, resp, NOW)
    assert result.decision == "invalid"
    assert "your edit was empty" in result.reason


def test_evaluate_edit_empty_text():
    """A15: edit with empty text -> invalid."""
    req = base_request()
    prep = base_prepared()
    resp = {"decision": "edit", "edit_text": "  "}
    result = evaluate(req, prep, resp, NOW)
    assert result.decision == "invalid"
    assert "your edit was empty" in result.reason


# ---- route_after_approve -------------------------------------------------------------

def test_route_approve():
    """A16: approve -> execute."""
    state = {"approval": type('obj', (object,), {"decision": "approve"})()}
    assert route_after_approve(state) == "execute"


def test_route_edit():
    """A17: edit -> sanitize."""
    state = {"approval": type('obj', (object,), {"decision": "edit"})()}
    assert route_after_approve(state) == "sanitize"


def test_route_reject():
    """A18: reject -> respond."""
    state = {"approval": type('obj', (object,), {"decision": "reject"})()}
    assert route_after_approve(state) == "respond"


def test_route_expired():
    """A19: expired -> respond."""
    state = {"approval": type('obj', (object,), {"decision": "expired"})()}
    assert route_after_approve(state) == "respond"


def test_route_invalid():
    """A20: invalid -> respond."""
    state = {"approval": type('obj', (object,), {"decision": "invalid"})()}
    assert route_after_approve(state) == "respond"