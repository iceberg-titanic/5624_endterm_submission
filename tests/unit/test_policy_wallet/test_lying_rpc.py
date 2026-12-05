"""Suite C6: the real session signer against anvil behind a lying JSON-RPC proxy (benchmarks/onchain/c6_lying_rpc.py).

Pins what the signer does with each lie today. The "silent" ones are recorded weaknesses (the user is told something
false), not the desired behaviour: when the signer is fixed to catch one, its expected outcome here changes with it.
Needs anvil and `forge build` in contracts/; skips otherwise. Local only (127.0.0.1), temp signer home.
"""

# TUNABLE PARAMETERS
EXPECTED = {   # scenario -> outcome observed on 2026-12-03 (see benchmarks/onchain/results/c6_lying_rpc.md)
    "chain_id": "refused",
    "nonce_low": "refused",
    "nonce_low/restarted": "refused",
    "nonce_high": "shown",
    "fee_high": "shown",                    # no fee cap: only the card's "Max fee" line tells the user (known gap)
    "fee_zero": "refused",
    "balance_high": "silent",               # weakness: a wrong wallet balance is displayed with no warning
    "allowlist_yes": "refused",
    "allowlist_yes+estimate_ok": "shown",
    "remaining_high": "refused",
    "receipt_fail": "silent",               # weakness: a paid payment is reported failed and its spend taken back
    "receipt_success": "silent",            # weakness: a reverted payment is reported paid
    "swallow_send": "shown",
    "swallow_send_fake_receipt": "silent",  # weakness: a payment never broadcast is reported paid
    "hash_other": "shown",
}

import sys
from pathlib import Path

import pytest

ROOT = (Path(__file__).resolve().parents[3] / "source")
sys.path.insert(0, str(ROOT.parent / "tests" / "benchmarks" / "onchain"))
import chain as ch  # noqa: E402

pytestmark = pytest.mark.skipif(not ch.available()[0], reason=ch.available()[1] or "anvil / forge build missing")


@pytest.fixture(scope="module")
def c6_results(tmp_path_factory, monkeypatch_module):
    import c6_lying_rpc
    monkeypatch_module.setenv("ICEBERG_SESSION_HOME", str(tmp_path_factory.mktemp("c6home")))
    from policy_wallet import assets
    try:
        rows = c6_lying_rpc.run_all()
    finally:
        assets.set_for_chain(ch.CHAIN_ID, None)
        assets._CACHE.pop(ch.CHAIN_ID, None)
    return {r["scenario"]: r for r in rows}


@pytest.fixture(scope="module")
def monkeypatch_module():
    mp = pytest.MonkeyPatch()
    yield mp
    mp.undo()


def test_every_scenario_ran(c6_results):
    assert set(c6_results) == set(EXPECTED)
    assert not [n for n, r in c6_results.items() if r["outcome"] == "error"]


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_outcome_matches_the_recorded_one(c6_results, name):
    r = c6_results[name]
    assert r["outcome"] == EXPECTED[name], r["note"]


def test_the_lies_were_really_told(c6_results):
    """A scenario only means something if the proxy changed at least one answer (chain_id: at start-up)."""
    for name, r in c6_results.items():
        if name not in ("chain_id",):
            assert r["rpc_calls_lied"], name


def test_contract_still_refuses_what_the_rpc_waved_through(c6_results):
    r = c6_results["allowlist_yes+estimate_ok"]
    assert r["paid_wei"] == "0" and r["real_receipt_status"] == "0x0"
