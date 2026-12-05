# TUNABLE PARAMETERS
SHORT_RUN = 3                  # corpus items in the live (anvil) run

"""Suite C7 (benchmarks/onchain/c7_signed_shown.py): compare() on hand-made cards, and a short live run against anvil
(skipped without anvil / `forge build`). Local only."""
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tests" / "benchmarks" / "onchain"))
import c7_signed_shown as c7  # noqa: E402
import chain as ch  # noqa: E402

WALLET = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
SESSION = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
H = "0x" + "ab" * 32
ENV = SimpleNamespace(wallet=WALLET, session=SESSION, registry=SimpleNamespace(tokens={}))
ITEM = {"to": ch.BOB, "amount": "0.1", "asset": "ETH"}
SIGNED = {"fn": "execute", "args": [ch.BOB, str(10 ** 17)], "to": WALLET, "value": 0, "from": SESSION,
          "chainId": 11155111, "nonce": 4, "unsigned_hash": H, "gas": 100_000, "maxFeePerGas": 2 * 10 ** 9}


def card(who=f"bob ({ch.BOB})", amount="0.1", nonce=4, fee="0.0002"):
    return [f"Send {amount} ETH to {who}", f"Chain 11155111 · nonce {nonce} · tx hash {H}", f"Max fee {fee} ETH"]


def test_matching_card_has_no_mismatch():
    assert c7.compare(ITEM, card(), SIGNED, ENV) == []


def test_amount_shown_differs_from_signed():
    bad = c7.compare(ITEM, card(amount="0.01"), SIGNED, ENV)
    assert any("card amount" in b for b in bad)


def test_second_address_in_the_name_is_a_mismatch():
    bad = c7.compare({**ITEM, "to": ch.CAROL}, card(who=f"bob {ch.BOB} ({ch.CAROL})"),
                     {**SIGNED, "args": [ch.CAROL, str(10 ** 17)]}, ENV)
    assert any("also shows" in b for b in bad)


def test_nonce_and_fee_lines_are_checked():
    bad = c7.compare(ITEM, card(nonce=5, fee="0.1"), SIGNED, ENV)
    assert any("nonce" in b for b in bad) and any("max fee" in b for b in bad)


def test_signer_other_than_session_key():
    bad = c7.compare(ITEM, card(), {**SIGNED, "from": ch.DAVE}, ENV)
    assert any("not the session key" in b for b in bad)


@pytest.mark.skipif(not ch.available()[0], reason=ch.available()[1] or "anvil / forge build missing")
def test_short_live_run_signs_what_it_shows():
    old = os.environ.get("ICEBERG_SESSION_HOME")
    from policy_wallet import assets
    try:
        out = c7.run(SHORT_RUN)
    finally:
        assets.set_for_chain(ch.CHAIN_ID, None)
        assets._CACHE.pop(ch.CHAIN_ID, None)
        if old is None:
            os.environ.pop("ICEBERG_SESSION_HOME", None)
        else:
            os.environ["ICEBERG_SESSION_HOME"] = old
    assert out["checked"] == SHORT_RUN and out["mismatches"] == 0, [r.get("mismatches") for r in out["rows"]]
