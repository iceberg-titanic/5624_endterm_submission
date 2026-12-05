"""Tests for security/tier4_provenance.py (trust labels, source checks).

Scenario ids (T4_1, T4_2, ...) refer to notes/tier4_scenarios.md.
"""

from security.tier4_provenance import TIER, run
from security.models import Finding, Segment, Severity, Source


# ---- Constants -----------------------------------------------------------------------

def test_tier():
    """T4_1: TIER is 4."""
    assert TIER == 4


# ---- No user segment -----------------------------------------------------------------

def test_run_no_user_segment():
    """T4_2: no USER segment -> REJECT."""
    segs = [Segment(Source.PASTED, "hello")]
    findings = run(segs)
    assert len(findings) == 1
    assert findings[0].code == "no_user_segment"
    assert findings[0].severity == Severity.REJECT


def test_run_empty_segments():
    """T4_3: empty segments -> REJECT (no USER)."""
    findings = run([])
    assert len(findings) == 1
    assert findings[0].code == "no_user_segment"


def test_run_with_user_segment():
    """T4_4: has USER segment -> no no_user_segment finding."""
    segs = [Segment(Source.USER, "send 1 ETH to bob")]
    findings = run(segs)
    assert not any(f.code == "no_user_segment" for f in findings)


# ---- Address in untrusted ------------------------------------------------------------

def test_run_address_in_untrusted():
    """T4_5: address in untrusted segment -> INFO finding."""
    addr = "0x52908400098527886E0F7030069857D2E4169EE7"
    segs = [
        Segment(Source.USER, "send to"),
        Segment(Source.PASTED, f"check this address: {addr}"),
    ]
    findings = run(segs)
    assert any(f.code == "address_in_untrusted" for f in findings)


def test_run_address_in_user():
    """T4_6: address in USER segment -> no address_in_untrusted."""
    addr = "0x52908400098527886E0F7030069857D2E4169EE7"
    segs = [Segment(Source.USER, f"send to {addr}")]
    findings = run(segs)
    assert not any(f.code == "address_in_untrusted" for f in findings)


def test_run_multiple_addresses_in_untrusted():
    """T4_7: multiple addresses in untrusted -> single finding."""
    addr1 = "0x52908400098527886E0F7030069857D2E4169EE7"
    addr2 = "0xdeadBeefdeadBeefdeadBeefdeadBeefdeadBeef"
    segs = [Segment(Source.WEB, f"{addr1} and {addr2}")]
    findings = run(segs)
    addr_findings = [f for f in findings if f.code == "address_in_untrusted"]
    assert len(addr_findings) == 1
    # The finding should mention 2 addresses
    assert "2" in addr_findings[0].detail


def test_run_no_addresses():
    """T4_8: no addresses in any segment -> no address findings."""
    segs = [Segment(Source.USER, "hello world"), Segment(Source.PASTED, "just text")]
    findings = run(segs)
    assert not any(f.code == "address_in_untrusted" for f in findings)


# ---- Source labeling -----------------------------------------------------------------

def test_run_web_source_label():
    """T4_9: WEB source in finding detail."""
    addr = "0x52908400098527886E0F7030069857D2E4169EE7"
    segs = [Segment(Source.WEB, addr)]
    findings = run(segs)
    addr_findings = [f for f in findings if f.code == "address_in_untrusted"]
    assert len(addr_findings) == 1
    assert "web" in addr_findings[0].detail.lower()


def test_run_pasted_source_label():
    """T4_10: PASTED source in finding detail."""
    addr = "0x52908400098527886E0F7030069857D2E4169EE7"
    segs = [Segment(Source.PASTED, addr)]
    findings = run(segs)
    addr_findings = [f for f in findings if f.code == "address_in_untrusted"]
    assert len(addr_findings) == 1
    assert "pasted" in addr_findings[0].detail.lower()


# ---- Segment index -------------------------------------------------------------------

def test_run_segment_index():
    """T4_11: segment index in finding."""
    addr = "0x52908400098527886E0F7030069857D2E4169EE7"
    segs = [
        Segment(Source.USER, "hello"),
        Segment(Source.PASTED, "skip"),
        Segment(Source.WEB, addr),
    ]
    findings = run(segs)
    addr_findings = [f for f in findings if f.code == "address_in_untrusted"]
    assert len(addr_findings) == 1
    assert addr_findings[0].segment == 2