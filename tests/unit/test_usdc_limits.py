"""USDC spending limits: their own rule fields (per send, 24h total), checked on USDC spends; an ETH limit
without its USDC counterpart still refuses USDC; adding an ETH limit adds the USDC twin at a live price."""

# TUNABLE PARAMETERS
USDC_PER_ETH = 2_500_123_456          # 2500.123456 USDC for 1 ETH, in base units
TO = "0x" + "11" * 20

import pytest

from core import Wei, parse_address
from fixtures.ui import rule_templates as rt
from signing import PolicyEngine, TransactionSecurityModule
from signing.ledger import Ledger


def _module(*rules):
    sm = TransactionSecurityModule(PolicyEngine({}), usdc_ledger=Ledger())
    for r in rules:
        p = sm.engine.propose(rt.add_edit(r))
        sm.engine.commit(p)
    return sm


def test_usdc_per_send_limit_blocks_only_usdc_over_it():
    sm = _module(rt.max_per_tx("10", "USDC"))
    to = parse_address(TO)
    assert sm.check_usdc_spend(to, 10_000_000)[0].allowed
    assert not sm.check_usdc_spend(to, 10_000_001)[0].allowed
    assert sm.engine.authorize(to, Wei(10 ** 20)).allowed          # an ETH send is not a USDC spend


def test_usdc_daily_limit_counts_the_usdc_ledger():
    sm = _module(rt.daily_limit("25", "USDC"))
    sm.usdc_ledger.record(sm.clock(), Wei(20_000_000))
    to = parse_address(TO)
    assert sm.check_usdc_spend(to, 5_000_000)[0].allowed
    assert not sm.check_usdc_spend(to, 5_000_001)[0].allowed


def test_eth_limit_without_usdc_counterpart_refuses_usdc():
    sm = _module(rt.max_per_tx("0.1", "ETH"))
    v, why = sm.check_usdc_spend(parse_address(TO), 1)
    assert not v.allowed and "no USDC per-send limit" in why
    sm2 = _module(rt.max_per_tx("0.1", "ETH"), rt.max_per_tx("100", "USDC"))
    assert sm2.check_usdc_spend(parse_address(TO), 1_000_000)[0].allowed


def test_recipient_rules_still_apply_to_usdc():
    sm = _module(rt.block_recipient(rt.AN_ADDRESS, address=TO))
    assert not sm.check_usdc_spend(parse_address(TO), 1)[0].allowed


def test_usdc_rule_readback_and_canonical_form():
    sm = _module(rt.max_per_tx("12.5", "USDC"))
    assert sm.engine.current_rules()[0]["description"].endswith("> 12.5 USDC")
    with pytest.raises(Exception):
        sm.engine.propose(rt.add_edit(rt.max_per_tx("0.0000001", "USDC")))   # finer than 6 decimals


@pytest.mark.parametrize("key,form,want", [
    ("max_tx", {"amount": "0.1", "unit": "ETH"}, "250.01"),        # 250.0123456 rounded DOWN to cents
    ("daily", {"amount": "1", "unit": "ETH"}, "2500.12"),
    ("max_tx", {"amount": "0.1", "unit": "USDC"}, None),           # already USDC
    ("quiet", {"start": 1, "end": 2}, None),                       # no twin
])
def test_usdc_counterpart_amount(key, form, want):
    twin = rt.usdc_counterpart(key, form, USDC_PER_ETH)
    got = None if twin is None else twin["conditions"][-1]["value"]["amount"]
    assert got == want


def test_counterpart_keeps_the_scope():
    twin = rt.usdc_counterpart("max_tx", {"amount": "1", "unit": "ETH", "scope": rt.NOT_CONTACTS}, USDC_PER_ETH)
    assert twin["conditions"][0] == {"field_source": "reference", "field": "to", "operator": "not_in", "value": "contacts"}
    assert twin["conditions"][1]["field_source"] == "usdc_transaction"


def test_propose_adds_the_usdc_twin_only_when_missing(monkeypatch):
    import iceberg_engine
    monkeypatch.setattr(iceberg_engine, "_usdc_per_eth", lambda: USDC_PER_ETH)
    sm = _module()
    twin, note = iceberg_engine._usdc_twin(sm, "max_tx", {"amount": "0.1", "unit": "ETH"})
    assert twin is not None and note is None
    sm = _module(rt.max_per_tx("50", "USDC"))
    assert iceberg_engine._usdc_twin(sm, "max_tx", {"amount": "0.1", "unit": "ETH"}) == (None, None)
    monkeypatch.setattr(iceberg_engine, "_usdc_per_eth", lambda: None)
    twin, note = iceberg_engine._usdc_twin(_module(), "daily", {"amount": "1", "unit": "ETH"})
    assert twin is None and "No USDC limit" in note
