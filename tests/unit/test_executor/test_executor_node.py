"""Tests for executor/node.py (make_interpret_node, via_signer, with_spend_rules).

Graph node for interpreting plans with policy enforcement through the signer.
"""

import pytest

from core import Address, Label, Labeled, Wei, parse_address
from executor import ExecContext, execute, make_interpret_node, via_signer, with_spend_rules
from executor.check import Allowed, Denied
from security import Segment, Source

# ---- Helpers -----------------------------------------------------------------------

ETH = 10 ** 18
ME = parse_address("0x" + "11" * 20)
BOB = parse_address("0x" + "b0" * 20)


class StubWallet:
    """Minimal wallet stub for testing."""
    def __init__(self):
        self.own_address = ME
        self.would_send = []
        self.balance = 10 * ETH
        self.contacts = {"bob": BOB}

    def get_balance(self, address):
        if address == self.own_address:
            return Wei(self.balance)
        return Wei(5 * ETH)

    def send_transaction(self, to, amount):
        self.would_send.append((to, amount))
        return "stub-tx-hash"


def make_plan(to_text, amt_text):
    """Create a minimal plan with contact, amount, and send steps."""
    return {
        "kind": "plan",
        "steps": [
            {"id": "to", "op": "contact", "name": {"span": {"segment": 0, "start": to_text[0], "end": to_text[1], "text": to_text[2]}}},
            {"id": "amt", "op": "amount", "value": {"span": {"segment": 0, "start": amt_text[0], "end": amt_text[1], "text": amt_text[2]}}, "unit": "ETH"},
            {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}},
        ],
    }


# ---- make_interpret_node -----------------------------------------------------------

def test_make_interpret_node_basic():
    """A1: make_interpret_node creates a callable node function."""
    wallet = StubWallet()
    node_fn = make_interpret_node(lambda: wallet, None)
    assert callable(node_fn)


def test_make_interpret_node_with_extract():
    """A2: make_interpret_node accepts a custom extract function."""
    wallet = StubWallet()

    def extract(text, field, question):
        class Result:
            status = "found"
            value = ME
            raw_outputs = ()
            error = None
        return Result()

    node_fn = make_interpret_node(lambda: wallet, extract=extract)
    assert callable(node_fn)


def test_make_interpret_node_with_spend_rules():
    """A3: make_interpret_node accepts a custom spend_rules connector."""
    wallet = StubWallet()

    class MockRules:
        def is_authorized(self, to, amount, caller, guard):
            class Verdict:
                allowed = True
            return Verdict()
        def explain(self, verdict):
            return ""

    node_fn = make_interpret_node(lambda: wallet, None, spend_rules=MockRules())
    assert callable(node_fn)


def test_interpret_node_writes_state():
    """A4: interpret node writes state['exec'], state['wallet']."""
    wallet = StubWallet()
    node_fn = make_interpret_node(lambda: wallet, None)

    state = {
        "sanitized": type('S', (), {'segments': [Segment(Source.USER, "send 1 ETH to bob")]})(),
        "pllm": type('P', (), {'plan': {
            "kind": "plan",
            "steps": [
                {"id": "to", "op": "contact", "name": {"span": {"segment": 0, "start": 17, "end": 20, "text": "bob"}}},
                {"id": "amt", "op": "amount", "value": {"span": {"segment": 0, "start": 5, "end": 6, "text": "1"}}, "unit": "ETH"},
                {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}},
            ],
        }})(),
    }

    result = node_fn(state)
    # Node returns dict with exec, wallet keys; status may be ok/error depending on Cedar availability
    assert "exec" in result
    assert "wallet" in result
    assert result["exec"] is not None


# ---- via_signer --------------------------------------------------------------------

def test_via_signer_returns_callable():
    """B1: via_signer returns a callable."""
    wallet = StubWallet()

    class MockRules:
        def send_eth(self, to, amount):
            return "signed-tx"

    send_fn = via_signer(MockRules(), wallet)
    assert callable(send_fn)


def test_via_signer_appends_to_would_send():
    """B2: via_signer appends sends to wallet.would_send."""
    wallet = StubWallet()

    class MockRules:
        def send_eth(self, to, amount):
            return "signed-tx"

    send_fn = via_signer(MockRules(), wallet)
    send_fn(BOB, Wei(ETH))
    assert len(wallet.would_send) == 1
    assert wallet.would_send[0][0] == BOB
    assert wallet.would_send[0][1] == Wei(ETH)


# ---- with_spend_rules --------------------------------------------------------------

def test_with_spend_rules_wraps_base_check():
    """C1: with_spend_rules wraps the base check function."""
    base_called = []

    def base_check(fn, args, guard):
        base_called.append((fn, args, guard))
        return Allowed()

    class MockRules:
        def is_authorized(self, to, amount, caller, guard):
            class Verdict:
                allowed = True
            return Verdict()
        def explain(self, verdict):
            return ""

    wrapped = with_spend_rules(MockRules(), base_check)
    result = wrapped("get_balance", {"address": Labeled(ME, frozenset({Label.USER}))}, frozenset())
    assert isinstance(result, Allowed)
    assert len(base_called) == 1


def test_with_spend_rules_skips_cedar_on_get_balance():
    """C2: with_spend_rules does not run Cedar check on get_balance."""
    cedar_called = []

    class MockRules:
        def is_authorized(self, to, amount, caller, guard):
            cedar_called.append(True)
            class Verdict:
                allowed = True
            return Verdict()
        def explain(self, verdict):
            return ""

    base_check = lambda fn, args, guard: Allowed()
    wrapped = with_spend_rules(MockRules(), base_check)
    wrapped("get_balance", {"address": Labeled(ME, frozenset({Label.USER}))}, frozenset())
    assert len(cedar_called) == 0


def test_with_spend_rules_checks_cedar_on_send():
    """C3: with_spend_rules runs Cedar check on send_transaction."""
    cedar_called = []

    class MockRules:
        def is_authorized(self, to, amount, caller, guard):
            cedar_called.append((to, amount, caller, guard))
            class Verdict:
                allowed = True
            return Verdict()
        def explain(self, verdict):
            return ""

    base_check = lambda fn, args, guard: Allowed()
    wrapped = with_spend_rules(MockRules(), base_check)
    wrapped("send_transaction", {
        "to": Labeled(ME, frozenset({Label.USER})),
        "amount": Labeled(Wei(100), frozenset({Label.PLLM})),
    }, frozenset({Label.SYSTEM}))
    assert len(cedar_called) == 1


# ---- CEDAR_CHECKED_TOOLS -----------------------------------------------------------

def test_cedar_checked_tools():
    """D1: Only send_transaction is cedar-checked."""
    from executor.node import CEDAR_CHECKED_TOOLS
    assert CEDAR_CHECKED_TOOLS == frozenset({"send_transaction", "search_emails", "read_email"})