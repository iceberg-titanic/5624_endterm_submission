"""Exercise the actual Ethereum Core contracts on a disposable child Anvil only.

AAVE_TEST_FORK=1 python -m pytest -q tests/test_aave_fork.py
The archive endpoint is read-only. All setup and test transactions use a fresh
random account on the child. No wallet keys are needed.
"""
import json
import os
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

from access_layer.aave.calls import TOKENS
from access_layer.aave.evaluate import evaluate
from access_layer.aave.handoff import Ledger
from access_layer.aave.intent import plan_for
from access_layer.aave.market import Market
from access_layer.chain.abi import call_data
from access_layer.chain.registry import FORK_BLOCK
from access_layer.chain.rpc import RPC, RPCError
from access_layer.helpers import snapshot_of
from access_layer.clarification_handling.thread import turn_mac
from access_layer.world import default_state

pytestmark = [pytest.mark.fork, pytest.mark.skipif(os.getenv("AAVE_TEST_FORK") != "1",
              reason="opt in to the disposable Aave fork with AAVE_TEST_FORK=1")]


@pytest.fixture(scope="module")
def child():
    exe = shutil.which("anvil") or str(Path.home() / ".foundry/bin/anvil.exe")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    rpc = RPC(f"http://127.0.0.1:{port}", timeout=12)
    upstream = os.getenv("AAVE_TEST_UPSTREAM", "http://127.0.0.1:8545")
    process = subprocess.Popen([exe, "--host", "127.0.0.1", "--port", str(port), "--chain-id", "1",
        "--fork-url", upstream, "--fork-block-number", str(FORK_BLOCK), "--silent"],
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    try:
        for _ in range(60):
            if process.poll() is not None:
                pytest.fail("Disposable Anvil exited before initialization")
            try:
                if rpc.chain_id() == 1 and rpc.block_number() == FORK_BLOCK:
                    break
            except RPCError:
                pass
            time.sleep(.3)
        else:
            pytest.fail("Disposable Anvil did not start")
        assert rpc.call("web3_clientVersion").lower().startswith("anvil")
        rpc.call("anvil_setTime", rpc.timestamp() + 1)
        yield rpc
    finally:
        process.terminate()
        process.wait(timeout=15)


def test_supply_borrow_repay_withdraw(child, tmp_path):
    rpc = child
    owner = "0x" + secrets.token_hex(20)
    rpc.call("anvil_impersonateAccount", owner)
    rpc.call("anvil_setBalance", owner, hex(4 * 10**18))
    h = rpc.send({"from":owner, "to":TOKENS["WETH"]["address"], "data":call_data("deposit()"), "value":2 * 10**18})
    assert int(rpc.wait(h)["status"], 16) == 1
    state = default_state()
    state["wallet"].update(account=owner, chain_id=1)
    ledger, market = Ledger(tmp_path/"fork.sqlite"), Market(rpc)
    for n, text in enumerate(("Supply 1 WETH on Aave", "Borrow 100 USDC on Aave",
                              "Repay 50 USDC on Aave", "Withdraw 0.1 WETH from Aave"), 1):
        now = int(time.time())
        turn = {"n":n, "text":text, "pasted":[]}
        turn["mac"] = turn_mac(turn)
        snap = snapshot_of(text, [])
        rid = f"fork-{n}"
        env = {"turn":turn, "snapshot":snap, "content":[], "request_id":rid,
               "llm_raw":json.dumps(plan_for(text, n, snap))}
        result = evaluate(env, state, market, now)
        assert result["verdict"] in ("ALLOW", "FLAG"), (text, result)
        packet = result["review"]
        for index in range(len(packet["transactions"])):
            released = ledger.release(packet, result["digest"], packet["flags"], int(time.time()), market)
            assert released["step"] == index + 1
            h = rpc.send(released["transaction"])
            assert int(rpc.wait(h)["status"], 16) == 1
            progress = ledger.settle(rid, h, rpc)
            assert progress["completed_steps"] == index + 1
        assert progress["outcome"] == "confirmed"
    pos = market.snapshot(owner, "USDC")
    assert 50_000_000 <= pos.debt < 50_001_000
    assert pos.allowance == 0
    pos = market.snapshot(owner, "WETH")
    assert 9 * 10**17 - 2 <= pos.supplied < 91 * 10**16
