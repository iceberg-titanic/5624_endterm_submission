"""Public HTTP contract, signature release, privacy boundary, and durable receipt handling."""
import copy
from concurrent.futures import ThreadPoolExecutor

import pytest
pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from access_layer.aave.demo import ReplayMarket
from access_layer.aave.handoff import Ledger
from access_layer.aave.receipts import EVENTS
from access_layer.aave.calls import POOL, TOKENS
from access_layer.world import A
from api import server
from api import aave_routes as routes

UI = {"Authorization": "Bearer ui-dev-token"}
OWNER = A["you"]
HASH = "0x" + "93" * 32
BLOCK = "0x" + "51" * 32


class ReceiptRPC:
    transaction = None
    mined = None

    def chain_id(self):
        return 1

    def tx(self, h):
        return self.transaction

    def receipt(self, h):
        return self.mined

    def at(self, block):
        return self

    def eth_call(self, token, data):
        return "0x" + word(100_000_000)

    def block(self, tag=None):
        return {"hash": BLOCK}

    def call(self, method, *args):
        if method == "web3_clientVersion":
            return "fixture"
        assert method == "eth_getTransactionCount"
        return "0x7"


@pytest.fixture
def app(tmp_path, monkeypatch):
    market = ReplayMarket()
    market.rpc = ReceiptRPC()
    monkeypatch.setattr(routes, "MARKET", market)
    monkeypatch.setattr(routes, "LEDGER", Ledger(tmp_path / "ledger.sqlite"))
    return TestClient(server.app)


def start(client, text="Supply 100 USDC on Aave."):
    session = client.post("/v1/sessions", headers=UI, json={"aave_account": OWNER, "aave_chain_id": 1}).json()
    base = "/v1/sessions/" + session["session_id"]
    client.post(base + "/turns", headers=UI, json={"text": text}).raise_for_status()
    lm = {"Authorization": "Bearer " + session["llm_token"]}
    q = {"Authorization": "Bearer " + session["q_token"]}
    plan = client.post(base + "/aave/example", headers=UI).json()["plan"]
    return base, lm, q, plan


def ready(client, text="Supply 100 USDC on Aave."):
    base, lm, q, plan = start(client, text)
    result = client.post(base + "/aave/evaluate", headers=lm, json=plan).json()
    assert result["verdict"] in ("ALLOW", "FLAG"), result
    assert "review" not in result and "digest" not in result
    path = "/v1/aave/" + result["request_id"]
    full = client.get(path, headers=UI).json()
    approval = {"digest": full["digest"], "acknowledged_flags": full["review"]["flags"]}
    return path, approval, base, lm


def word(value):
    return f"{int(value, 16) if isinstance(value, str) else value:064x}"


def test_role_and_scoped_tool_boundary(app):
    base, lm, q, plan = start(app, "How much USDC can I borrow on Aave?")
    result = app.post(base + "/aave/evaluate", headers=lm, json=plan).json()
    assert result["verdict"] == "READ_ONLY"
    assert app.get(base + "/aave/reads/borrow_capacity", headers=q).json()["facts"]["collateral_based_headroom_usd8"] > 0
    assert app.get(base + "/aave/reads/position", headers=q).status_code == 403
    assert app.get(base + "/aave/reads/borrow_capacity", headers=lm).status_code == 403
    other, *_ = start(app)
    assert app.get(other + "/aave/reads/position", headers=q).status_code == 403
    rid = result["request_id"]
    assert app.post(f"/v1/aave/{rid}/confirm", headers=q, json={}).status_code == 401
    assert app.post(f"/v1/aave/{rid}/confirm", headers=UI, json={}).status_code == 409


def test_review_validation_and_stale_turn(app):
    path, approval, base, lm = ready(app)
    assert app.get(path, headers=lm).status_code == 403
    assert app.post(path + "/confirm", headers=lm, json=approval).status_code == 403
    for fields in ({"digest":"x"}, {"acknowledged_flags":[]}):
        assert app.post(path + "/confirm", headers=UI, json=approval | fields).status_code == 409
    app.post(base + "/turns", headers=UI, json={"text":"Cancel."}).raise_for_status()
    assert app.post(path + "/confirm", headers=UI, json=approval).status_code == 409


def test_racing_sessions_and_durable_reservation(app):
    first = ready(app)
    second = ready(app)
    def issue(case):
        return app.post(case[0] + "/confirm", headers=UI, json=case[1]).status_code
    with ThreadPoolExecutor(max_workers=2) as workers:
        outcomes = list(workers.map(issue, (first, second)))
    assert sorted(outcomes) == [200, 409]
    winner = (first, second)[outcomes.index(200)]
    assert Ledger(routes.LEDGER.path).busy(OWNER)
    assert app.post(winner[0] + "/receipt", headers=UI, json={"tx_hash":HASH}).json()["outcome"] == "unknown"
    assert app.post(winner[0] + "/confirm", headers=UI, json=winner[1]).status_code == 409
    assert app.post(winner[0] + "/cancel", headers=UI, json={"reason":"wallet_rejected"}).json()["outcome"] == "cancelled"
    assert not routes.LEDGER.busy(OWNER)


def test_canonical_approval_then_partial_failure(app):
    path, approval, *_ = ready(app)
    first = app.post(path + "/confirm", headers=UI, json=approval).json()["transaction"]
    rpc = routes.MARKET.rpc
    def mine(tx, h, logs, status):
        rpc.transaction = dict(tx, input=tx["data"], hash=h, blockHash=BLOCK, accessList=[])
        rpc.mined = {"status": status, "transactionHash":h, "blockNumber":"0x1", "blockHash":BLOCK, "logs":logs}
    event = {"address": TOKENS["USDC"]["address"], "topics":[EVENTS["approve"], "0x"+word(OWNER), "0x"+word(POOL)],
             "data":"0x"+word(100_000_000)}
    mine(first, HASH, [event], "0x1")
    rpc.transaction["to"] = OWNER
    assert app.post(path + "/receipt", json={"tx_hash":HASH}, headers=UI).status_code == 409
    rpc.transaction["to"] = first["to"]
    rpc.mined["logs"] = []
    assert app.post(path + "/receipt", json={"tx_hash":HASH}, headers=UI).status_code == 409
    rpc.mined["logs"] = [event]
    assert app.post(path + "/receipt", json={"tx_hash":HASH}, headers=UI).json()["outcome"] == "next"
    routes.MARKET.nonce += 1
    routes.MARKET.allowance = 100_000_000
    second = app.post(path + "/confirm", headers=UI, json=approval).json()["transaction"]
    h2 = "0x" + "ac" * 32
    mine(second, h2, [], "0x0")
    result = app.post(path + "/receipt", json={"tx_hash":h2}, headers=UI).json()
    assert result["outcome"] == "partial" and result["confirmed_hashes"] == [HASH]
    assert result["last_verified_allowance"]["units"] == "100000000"
    assert app.get(path + "/status", headers=UI).json() == result
    assert not routes.LEDGER.busy(OWNER)


def test_fail_closed_when_plan_or_review_changes(app):
    base, lm, _, plan = start(app)
    altered = copy.deepcopy(plan)
    altered["actions"][0]["account_ref"] = "other"
    result = app.post(base + "/aave/evaluate", headers=lm, json=altered).json()
    assert result["verdict"] == "REJECT" and "rules" not in result
    assert app.post(base + "/aave/evaluate", headers=lm, json=plan).status_code == 429
    path, approval, *_ = ready(app)
    routes.MARKET.allowance = 50
    assert app.post(path + "/confirm", headers=UI, json=approval).json()["detail"]["code"] == "ALLOWANCE_CHANGED"


def test_contract_and_exact_review_quantities(app):
    assert app.get("/v1/contract").json()["aave_plan_v1"]["schema"]["schema"] == "aave_plan_v1"
    path, *_ = ready(app, "Borrow 50 USDC on Aave.")
    p = app.get(path, headers=UI).json()["review"]
    assert isinstance(p["after"]["health_factor"], str)
    assert p["account"].lower() == OWNER.lower() and p["decoded"][0]["role"] == "borrow"


def test_successful_borrow_and_repeat_receipt(app):
    path, approval, *_ = ready(app, "Borrow 50 USDC on Aave.")
    tx = app.post(path + "/confirm", headers=UI, json=approval).json()["transaction"]
    rpc = routes.MARKET.rpc
    rpc.transaction = dict(tx, hash=HASH, input=tx["data"], blockHash=BLOCK)
    assert app.post(path + "/receipt", headers=UI, json={"tx_hash":HASH}).json()["outcome"] == "pending"
    event = {"address":POOL, "topics":[EVENTS["borrow"], "0x"+word(TOKENS["USDC"]["address"]),
             "0x"+word(OWNER), "0x"+word(0)], "data":"0x"+word(OWNER)+word(50_000_000)+word(2)+word(10**25)}
    rpc.mined = {"transactionHash":HASH, "blockHash":BLOCK, "blockNumber":"0x1", "status":"0x1", "logs":[event]}
    done = app.post(path + "/receipt", headers=UI, json={"tx_hash":HASH}).json()
    assert done["outcome"] == "confirmed" and done["completed_steps"] == 1
    assert app.post(path + "/receipt", headers=UI, json={"tx_hash":HASH}).json() == done
    assert app.post(path + "/confirm", headers=UI, json=approval).status_code == 409
