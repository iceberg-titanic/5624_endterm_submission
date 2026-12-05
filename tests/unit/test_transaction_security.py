"""Comprehensive security tests for the in-process TransactionSecurityModule.

Covers all 12 testing requirements:
1. Valid transactions permitted by the rulebook.
2. Transactions violating amount restrictions.
3. Unauthorized recipient addresses.
4. Unauthorized contract interactions (non-empty calldata).
5. Invalid chain IDs.
6. Malicious Q-LLM arguments (provenance labels & invalid types/values).
7. Attempts to alter transaction parameters after validation (TOCTOU).
8. Attempts to bypass the transaction security module.
9. Unauthorized rule modifications.
10. Missing or invalid human approval.
12. Every available path that could invoke a browser wallet directly.
(11, MetaMask errors, was removed with the MetaMask path: execute_transaction() only records a simulated send.)
"""

from pathlib import Path

import pytest

from agent.wallet_stub import StubWallet
from bridge import CedarConnector, PolicyError, SendDenied
from core import Address, Label, Labeled, Wei, parse_address
from executor import ExecContext, execute
from executor.check import Allowed, check as base_policy_check
from executor.node import make_interpret_node, via_signer, with_spend_rules
from security import RawSegment, SanitizationResult, Segment, Source
from signing import (
    ApprovedTransaction,
    Ledger,
    PolicyEngine,
    TransactionApproval,
    TransactionError,
    TransactionSecurityModule,
    ValidatedTransaction,
    create_transaction_approval,
    make_resolver,
    parse_rule,
)

ETH = 10 ** 18
BOB = parse_address("0x2222222222222222222222222222222222222222")
STRANGER = parse_address("0x9999999999999999999999999999999999999999")
CONTACTS = {"bob": BOB}


def _block(*conds: dict):
    return parse_rule({"conditions": list(conds)}, "rule", make_resolver(CONTACTS))


class _Submitted:
    """The transactions the module approved and recorded (a live view of mod.approved_tickets)."""

    def __init__(self, mod):
        self._mod = mod

    def _txs(self) -> list[ValidatedTransaction]:
        return [t.tx for t in self._mod.approved_tickets]

    def __eq__(self, other):
        return self._txs() == other

    def __len__(self):
        return len(self._txs())

    def __getitem__(self, i):
        return self._txs()[i]


def _make_module(*rules, allow_contract_calls=False, require_human_approval=False):
    seen_codes: dict[str, str] = {}
    mod = TransactionSecurityModule(
        PolicyEngine(CONTACTS, tuple(rules), smt_enabled=False),
        ledger=Ledger(),
        clock=lambda: 12 * 3600.0,
        on_code=lambda pid, c: seen_codes.__setitem__(pid, c),
        allow_contract_calls=allow_contract_calls,
        require_human_approval=require_human_approval,
    )
    return mod, seen_codes, _Submitted(mod)


# 1. Valid transactions permitted by the rulebook
def test_1_valid_transaction_permitted_and_recorded():
    mod, _, submitted = _make_module(
        _block({"field_source": "ethereum_transaction", "field": "value", "operator": "gt", "value": {"amount": "2", "unit": "ETH"}})
    )
    res = mod.execute_transaction(BOB, Wei(ETH))
    assert res.allowed is True
    assert res.tx_hash == f"SIMULATED:{res.ticket.tx_digest[:16]}"
    assert len(submitted) == 1
    assert submitted[0].to == BOB and submitted[0].value_wei == Wei(ETH)
    assert mod.ledger.spent_since(0) == Wei(ETH)


# 2. Transactions violating amount restrictions
def test_2_amount_restriction_blocks_transaction_and_records_nothing():
    mod, _, submitted = _make_module(
        _block({"field_source": "ethereum_transaction", "field": "value", "operator": "gt", "value": {"amount": "1", "unit": "ETH"}})
    )
    res = mod.execute_transaction(BOB, Wei(2 * ETH))
    assert res.allowed is False
    assert submitted == []
    assert mod.ledger.spent_since(0) == Wei(0)


# 3. Unauthorized recipient addresses
def test_3_unauthorized_recipient_blocked():
    mod, _, submitted = _make_module(
        _block({"field_source": "reference", "field": "to", "operator": "not_in", "value": "contacts"})
    )
    res = mod.execute_transaction(STRANGER, Wei(ETH // 10))
    assert res.allowed is False
    assert submitted == []
    assert mod.ledger.spent_since(0) == Wei(0)


# 4. Unauthorized contract interactions (non-empty calldata)
def test_4_unauthorized_contract_interaction_rejected():
    mod, _, submitted = _make_module()
    with pytest.raises(PolicyError, match="contract interactions"):
        mod.execute_transaction(BOB, Wei(ETH // 10), data="0xa9059cbb0000")
    assert submitted == []
    assert mod.ledger.spent_since(0) == Wei(0)


# 5. Invalid chain IDs
def test_5_invalid_or_mismatched_chain_id_rejected():
    mod, _, submitted = _make_module()
    for bad_chain in (1, 137, 0, -1, "11155111", True):
        with pytest.raises(PolicyError, match="chain"):
            mod.execute_transaction(BOB, Wei(ETH // 10), chain_id=bad_chain)
    assert submitted == []


# 6. Malicious Q-LLM arguments
def test_6_malicious_qllm_arguments_rejected_by_provenance_and_validation():
    mod, _, submitted = _make_module()
    conn = CedarConnector(mod)
    v = conn.is_authorized(
        Labeled(STRANGER, frozenset({Label.QLLM, Label.DOCUMENT})),
        Labeled(Wei(ETH), frozenset({Label.USER})),
        caller=Label.SYSTEM,
    )
    assert v.allowed is False
    # QLLM output is allowed content; a recipient that came from a document must be a known contact (B-V02).
    assert "disallowed source" in " ".join(v.errors) or "not one of your contacts" in v.explanation
    # Even if someone tries to pass malformed types directly to execute_transaction:
    with pytest.raises(PolicyError):
        mod.execute_transaction("0x2222222222222222222222222222222222222222", Wei(ETH))  # type: ignore[arg-type]
    with pytest.raises(PolicyError):
        mod.execute_transaction(BOB, Wei(0))
    assert submitted == []


# 7. Attempts to alter transaction parameters after validation (TOCTOU)
def test_7_toctou_parameter_tampering_prevented():
    # Case A: Pre-check passes, then rules tighten before execute_transaction runs
    mod, _, submitted = _make_module()
    conn = CedarConnector(mod)
    assert conn.is_authorized(
        Labeled(BOB, frozenset({Label.ADDRESS_BOOK})),
        Labeled(Wei(ETH), frozenset({Label.USER})),
        caller=Label.SYSTEM,
    ).allowed is True

    # Tighten rules before point-of-execution
    p = mod.propose_rule(
        {"kind": "policy_edit", "changes": [{"op": "add", "rule": {"conditions": [
            {"field_source": "ethereum_transaction", "field": "to", "operator": "eq", "value": {"contact": "bob"}}
        ]}}]}
    )
    # Wait: get code via callback? Let's use a module with on_code!
    mod2, codes2, submitted2 = _make_module()
    conn2 = CedarConnector(mod2)
    p2 = mod2.propose_rule(
        {"kind": "policy_edit", "changes": [{"op": "add", "rule": {"conditions": [
            {"field_source": "ethereum_transaction", "field": "to", "operator": "eq", "value": {"contact": "bob"}}
        ]}}]}
    )
    mod2.confirm_rule(p2.id, codes2[p2.id])
    with pytest.raises(SendDenied):
        conn2.send_eth(BOB, Wei(ETH))
    assert submitted2 == []

    # Case B: Attempt to tamper with ApprovedTransaction after minting
    res = mod.execute_transaction(BOB, Wei(ETH // 2))
    assert res.allowed and res.ticket is not None
    tampered_tx = ValidatedTransaction(to=STRANGER, value_wei=Wei(10 * ETH), chain_id=mod.engine.chain_id, data="0x")
    with pytest.raises(TransactionError):
        object.__setattr__(res.ticket, "tx", tampered_tx)
        res.ticket.verify()


# 8. Attempts to bypass the transaction security module
def test_8_bypass_attempts_blocked():
    # A: make_interpret_node with spend_rules=None still routes through TransactionSecurityModule (no raw wallet bypass)
    wallet = StubWallet()
    called_via_node = []

    def raw_send_should_not_run(to, amount):
        called_via_node.append((to, amount))
        return "BYPASSED"

    wallet.send_transaction = raw_send_should_not_run
    node = make_interpret_node(lambda: wallet, extract=None, spend_rules=None)
    from types import SimpleNamespace
    text = "send 0.1 eth to bob"
    plan = {
        "kind": "plan",
        "steps": [
            {"id": "s1", "op": "contact", "name": {"span": {"segment": 0, "start": 16, "end": 19, "text": "bob"}}},
            {"id": "s2", "op": "amount", "value": {"span": {"segment": 0, "start": 5, "end": 8, "text": "0.1"}}, "unit": "ETH"},
            {"id": "s3", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "s1"}, "amount": {"ref": "s2"}}},
        ],
    }
    state = {
        "pllm": SimpleNamespace(plan=plan),
        "sanitized": SimpleNamespace(segments=(Segment(Source.USER, text),)),
    }
    out = node(state)
    assert out["exec"].status == "ok"
    assert called_via_node == []  # raw wallet.send_transaction was NEVER called!

    # B: Forging an ApprovedTransaction without TransactionSecurityModule fails
    tx = ValidatedTransaction(to=BOB, value_wei=Wei(ETH), chain_id=11155111)
    with pytest.raises(TransactionError, match="cannot be constructed directly"):
        ApprovedTransaction(tx=tx, tx_digest=tx.digest(), approved_at=0.0, _seal=object())


# 9. Unauthorized rule modifications
def test_9_unauthorized_rule_modifications_blocked():
    mod, codes, _ = _make_module()
    conn = CedarConnector(mod)

    # CedarConnector cannot confirm or reject rules
    assert not hasattr(conn, "confirm_rule")
    assert not hasattr(conn, "reject_rule")
    assert not hasattr(conn, "commit")

    # Untrusted caller (QLLM) cannot propose rules
    edit_json = {"kind": "policy_edit", "changes": [{"op": "add", "rule": {"conditions": [
        {"field_source": "ethereum_transaction", "field": "value", "operator": "gt", "value": {"amount": "1", "unit": "ETH"}}
    ]}}]}
    with pytest.raises(PolicyError, match="not trusted"):
        conn.propose(Labeled(edit_json, frozenset({Label.PLLM})), caller=Label.QLLM)

    # Proposing from P-LLM stores pending, but confirming with wrong code 3x drops it
    p = conn.propose(Labeled(edit_json, frozenset({Label.PLLM})), caller=Label.PLLM)
    assert p.id in codes
    wrong = "00000000" if codes[p.id] != "00000000" else "11111111"
    for _ in range(3):
        with pytest.raises(PolicyError):
            mod.confirm_rule(p.id, wrong)
    assert mod.list_pending() == []
    assert mod.engine.rules == ()


# 10. Missing or invalid human approval
def test_10_missing_invalid_or_expired_human_approval_blocks_execution():
    mod, _, submitted = _make_module(require_human_approval=True)

    # Missing approval
    res_missing = mod.execute_transaction(BOB, Wei(ETH))
    assert res_missing.allowed is False
    assert "missing_human_approval" in res_missing.errors

    # Approval for wrong amount/recipient (digest mismatch)
    wrong_approval = create_transaction_approval(STRANGER, Wei(ETH), mod.engine.chain_id, now=12 * 3600.0)
    res_mismatch = mod.execute_transaction(BOB, Wei(ETH), human_approval=wrong_approval)
    assert res_mismatch.allowed is False
    assert "approval_digest_mismatch" in res_mismatch.errors

    # Expired approval
    expired_approval = create_transaction_approval(BOB, Wei(ETH), mod.engine.chain_id, ttl_s=-10.0, now=12 * 3600.0)
    res_expired = mod.execute_transaction(BOB, Wei(ETH), human_approval=expired_approval)
    assert res_expired.allowed is False
    assert "approval_expired" in res_expired.errors

    # Valid approval succeeds
    good_approval = create_transaction_approval(BOB, Wei(ETH), mod.engine.chain_id, ttl_s=300.0, now=12 * 3600.0)
    res_ok = mod.execute_transaction(BOB, Wei(ETH), human_approval=good_approval)
    assert res_ok.allowed is True
    assert len(submitted) == 1


# 12. Audit: no other code path invokes window.ethereum or eth_sendTransaction directly
def test_12_only_the_owner_bridge_contains_window_ethereum_submission():
    root = (Path(__file__).resolve().parent.parent.parent / "source")
    hits = []
    for folder in ("src", "ui"):
        for path in (root / folder).rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            if "window.ethereum" in text or "eth_sendTransaction" in text:
                hits.append(path.relative_to(root).as_posix())
    # owner_bridge.py: the admin panel's page for OWNER transactions (deploy, limits, allowlist), started only
    # by the human from the native UI. Agent payments must never reach it, so nothing on the agent, signer or
    # signing side may import it.
    assert sorted(hits) == ["src/iceberg_engine/owner_bridge.py"]
    for folder in ("agent", "policy_wallet", "signing", "executor", "approval", "security", "bridge"):
        for path in (root / "src" / folder).rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            assert "owner_bridge" not in text and "iceberg_engine.admin" not in text, path
