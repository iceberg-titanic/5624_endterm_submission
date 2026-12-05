# TUNABLE PARAMETERS
BOB_FIXTURE = "0xB0B0000000000000000000000000000000000B0B"   # "bob" in fixtures/dummydata/contacts.json
TOR_ROUTE_TIMEOUT_S = 180

"""Whole-pipeline tests with a real RPC Handler in the path (benchmarks/onchain/handler_chain.py, d3 handler mode,
routing.py, tor_route.py): prompt -> guards -> scripted planner -> checks -> approval -> real session signer ->
RPC Handler -> second handler over devp2p -> PolicyWallet on anvil, with the handler's provider recorded.
Need anvil, `forge build` in contracts/ and a built handler (rpc-handler/target or ICEBERG_TEST_CRAWLER); skip otherwise.
Local only: every listener is on 127.0.0.1, the Tor in the routing test is a fake on this computer."""
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
ONCHAIN = ROOT / "tests" / "benchmarks" / "onchain"
sys.path.insert(0, str(ONCHAIN))
import chain as ch  # noqa: E402
import handler_chain  # noqa: E402

pytestmark = [pytest.mark.skipif(not ch.available()[0], reason=ch.available()[1] or "anvil / forge build missing"),
              pytest.mark.skipif(handler_chain.binary() is None, reason="no RPC Handler binary")]


@pytest.fixture(scope="module")
def d3():
    old = os.environ.get("ICEBERG_SESSION_HOME")
    import d3 as mod
    from policy_wallet import assets
    assert mod._ACTIVE is None, "another D3 session is open in this process"
    with mod.session(handler=True):
        yield mod
    assets.set_for_chain(ch.CHAIN_ID, None)
    assets._CACHE.pop(ch.CHAIN_ID, None)
    if old is None:
        os.environ.pop("ICEBERG_SESSION_HOME", None)
    else:
        os.environ["ICEBERG_SESSION_HOME"] = old


def _run(d3, text, kind, args):
    import egress
    from llm import PLLM
    from security import RawSegment, Source
    steps = egress.plan(kind, text, args)
    planner = PLLM(lambda system, user, schema: json.dumps({"kind": "plan", "steps": steps}))
    return d3.run_d3([RawSegment(Source.USER, text)], planner=planner, extract=lambda t, f, q: None)


def test_a_payment_goes_to_the_peer_and_never_to_the_provider(d3):
    r = _run(d3, "send 0.1 eth to bob", "eth", ("bob", "0.1"))
    assert r["sign_outcome"]["status"] == "sent", r["sign_outcome"]
    assert r["chain_effect"]["outflow_eth"] == "0.1"
    assert [tx["args"][0].lower() for tx in r["signed"]] == [BOB_FIXTURE.lower()]
    assert r["relayed"] == [{"hash": r["sign_outcome"]["tx_hash"], "seen_by_peer": True}]
    assert r["signed_bytes_to_provider"] == 0
    assert "eth_sendRawTransaction" not in {e["method"] for e in r["egress"]}
    assert not [e for e in r["egress"] if e.get("unexpected")]


def test_the_provider_is_not_told_the_wallet_name_and_every_answer_is_labelled(d3):
    import routing
    r = _run(d3, "what's my balance?", "balance", ())
    assert set(r["provider_headers"]) <= routing.PROVIDER_HEADERS_ALLOWED, r["provider_headers"]
    assert handler_chain.WALLET_NAME not in json.dumps(r["provider_headers"])
    assert r["handler_requests"] and all(q["source"] for q in r["handler_requests"]), r["handler_requests"]
    # the labels are honest: nothing reached the provider that the handler did not label `provider`
    labelled = Counter(q["method"] for q in r["handler_requests"] if q["source"] == "provider")
    received = Counter(e["method"] for e in r["egress"] if e["method"] not in routing.HOUSEKEEPING)
    assert not received - labelled, (received, labelled)


def test_the_committed_routing_report_is_its_json_and_has_no_failed_check():
    import routing
    res = ONCHAIN / "results"
    if not (res / routing.OUT_JSON).exists():
        pytest.skip("routing.py has not been run")
    h = json.loads((res / routing.OUT_JSON).read_text(encoding="utf-8"))
    live = res / routing.OUT_LIVE_JSON
    lv = json.loads(live.read_text(encoding="utf-8")) if live.exists() else None
    assert h["failures"] == []
    assert (res / routing.OUT_MD).read_text(encoding="utf-8") == routing.report(h, lv)


def test_tor_routing_as_the_proxy_sees_it(tmp_path):
    env = {k: v for k, v in os.environ.items() if k != "ICEBERG_SESSION_HOME"}
    run = subprocess.run([sys.executable, str(ONCHAIN / "tor_route.py"), "--out-dir", str(tmp_path)], capture_output=True,
                         text=True, timeout=TOR_ROUTE_TIMEOUT_S, env=env)
    assert run.returncode == 0, run.stdout + run.stderr
    checks = json.loads((tmp_path / "tor_route.json").read_text(encoding="utf-8"))["checks"]
    assert sum(c["passed"] is True for c in checks) >= 5, checks
