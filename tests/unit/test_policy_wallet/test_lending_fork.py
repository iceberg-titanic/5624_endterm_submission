"""PolicyWallet lending through the session signer (prepare_lend / lending_position / approve_and_send) against Aave
V3 on an anvil FORK of Sepolia: the real pool, oracle, WETH and test USDC.

Runs only when SEPOLIA_FORK_URL is set (e.g. the app's local RPC Handler, http://127.0.0.1:8000), and needs anvil
and `forge build` in contracts/. EXTERNAL: anvil reads Sepolia state through that URL.

anvil asks for every read at its fork block number. The RPC Handler answers locally only at its current head, so once
the chain moves on (~12 s) a fork's reads are forwarded to the handler's provider (over Tor): a fork run measures the
contracts, not the handler's local serving. The retry flags below ride out a failed provider request.
"""

# TUNABLE PARAMETERS
POOL = "0x6Ae43d3271ff6888e7Fc43Fd7321a503ff738951"        # Aave V3 Pool (Sepolia)
ORACLE = "0x2da88497588bf89281816106c7259e31af45a663"
FAUCET = "0xC959483DBa39aa9E78757139af0e9a2EDEb3f42D"      # Aave testnet faucet: mint(token, to, amount), open
AAVE_WETH = "0xC558DBdd856501FCd9aaF1E62eae57A9F0629a3c"
AAVE_USDC = "0x94a9D9AC8a22534E3FaCa9F4e7F2E2cf85d5E4C8"
FLOOR = 15 * 10 ** 17                                       # 1.5
SUPPLY_WEI = 10 ** 17                                       # 0.1 ETH
BORROW_UNITS = 20 * 10 ** 6                                 # 20 USDC
FORK_RETRIES = 5                                            # anvil: retries per failed upstream request
FORK_RETRY_BACKOFF_MS = 2_000                               # anvil: first wait before a retry
FORK_TIMEOUT_MS = 60_000                                    # anvil: one upstream request (the handler allows 25 s + Tor)

import json
import os
import subprocess
import time
from pathlib import Path

import pytest

from tests.unit.test_policy_wallet.test_session_signer import (ANVIL, OUT, Owner, PASSWORD, _free_port, approve,
                                                          bare_ctor, make_signer)

FORK_URL = os.environ.get("SEPOLIA_FORK_URL", "")
pytestmark = pytest.mark.skipif(
    not FORK_URL or not Path(ANVIL).exists() or not (OUT / "PolicyWallet.sol" / "PolicyWallet.json").exists(),
    reason="needs SEPOLIA_FORK_URL, anvil and `forge build` in contracts/",
)


@pytest.fixture(scope="module")
def fork():
    port = _free_port()
    proc = subprocess.Popen([ANVIL, "--port", str(port), "--silent", "--fork-url", FORK_URL, "--chain-id", "31337",
                             "--retries", str(FORK_RETRIES), "--fork-retry-backoff", str(FORK_RETRY_BACKOFF_MS),
                             "--timeout", str(FORK_TIMEOUT_MS)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    from policy_wallet.rpc import Rpc
    rpc = Rpc(f"http://127.0.0.1:{port}")
    for _ in range(600):
        if proc.poll() is not None:   # anvil exits when it cannot fetch the fork block: fail now, not after polling
            pytest.fail(f"anvil exited ({proc.returncode}): {proc.stderr.read()[-400:].strip()}")
        try:
            rpc.chain_id()
            break
        except Exception:
            time.sleep(0.2)
    else:
        proc.kill()
        pytest.fail("anvil did not answer within 120 s")
    yield rpc
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture()
def lsetup(fork, tmp_path, monkeypatch):
    monkeypatch.setenv("ICEBERG_SESSION_HOME", str(tmp_path))
    from eth_account import Account
    from eth_utils import to_checksum_address as cs
    from policy_wallet import assets
    from policy_wallet.config import Paths
    from policy_wallet.keystore import encrypt_key, write_new

    session = Account.create()
    write_new(Paths.keystore, encrypt_key(bytes(session.key), PASSWORD, session.address))
    Paths.policy.write_text(json.dumps({"chainId": 31337, "maxEthPerTx": "2", "dailyLimitEth": "5",
                                        "privateRecipients": {}}))
    owner = Owner(fork)
    z = "0x" + "0" * 40
    wallet = cs(owner.deploy(OUT / "PolicyWallet.sol" / "PolicyWallet.json",
                             bare_ctor(owner.acct.address, (z, z, [], POOL, AAVE_WETH, FLOOR))))
    owner.call(wallet, "setSession", session.address, int(time.time()) + 86400, 2 * 10 ** 18, 3 * 10 ** 18)
    owner.call(wallet, "setTokenLimits", cs(AAVE_USDC), 1_000 * 10 ** 6, 2_000 * 10 ** 6)
    owner.send(wallet, value=10 ** 18)
    owner.send(session.address, value=10 ** 18)
    Paths.wallet.write_text(json.dumps({"address": wallet, "chainId": 31337}))
    lend = assets.Lending(cs(POOL), cs(ORACLE), assets.Token("WETH", cs(AAVE_WETH), 18),
                          {"USDC": assets.Token("USDC", cs(AAVE_USDC), 6)}, cs(FAUCET))
    assets.set_for_chain(31337, assets.Registry(31337, {}, None, None, 0, lend))
    yield {"rpc": fork, "owner": owner, "wallet": wallet}
    assets.set_for_chain(31337, None)


def _sent(rpc, result):
    assert result.status == "sent", result
    r = rpc.wait_receipt(result.tx_hash)
    if r["status"] != "0x1":
        tx = rpc.call("eth_getTransactionByHash", [result.tx_hash])
        try:
            rpc.call("eth_call", [{"from": tx["from"], "to": tx["to"], "data": tx["input"], "gas": tx["gas"]},
                                  hex(int(r["blockNumber"], 16) - 1)])
            why = "replay at the previous block succeeds"
        except Exception as e:   # noqa: BLE001 - diagnostics only
            why = f"replay: {e} {getattr(e, 'data', '')}"
        pytest.fail(f"reverted on-chain: gasUsed {int(r['gasUsed'], 16)} of {int(tx['gas'], 16)}; {why}")


def test_supply_borrow_refuse_over_floor_repay_all_withdraw_all(lsetup):
    from policy_wallet.signer import PolicyWalletRefused
    rpc, wallet = lsetup["rpc"], lsetup["wallet"]
    signer = make_signer(rpc)

    # ETH cannot be borrowed; nothing supplied yet: no borrow
    with pytest.raises(PolicyWalletRefused, match="collateral"):
        signer.prepare_lend("borrow", "ETH", 1)
    with pytest.raises(PolicyWalletRefused, match="no collateral"):
        signer.prepare_lend("borrow", "USDC", BORROW_UNITS)

    p = signer.prepare_lend("supply", "ETH", SUPPLY_WEI)
    assert p.payload["call"]["function"] == "supply" and any("Supply 0.1 ETH" in s for s in p.summary)
    _sent(rpc, approve(signer, p))
    assert signer.spent_today() == SUPPLY_WEI                  # an ETH supply counts like a payment

    p = signer.prepare_lend("borrow", "USDC", BORROW_UNITS)
    assert any("USDC (Aave test)" in s for s in p.summary) and any("Health factor" in s for s in p.summary)
    _sent(rpc, approve(signer, p))
    assert rpc.read(AAVE_USDC, "balanceOf", wallet)[0] == BORROW_UNITS

    pos = signer.lending_position()
    assert pos["enabled"] and pos["min_health_factor"] == "1.5"
    usdc = next(a for a in pos["assets"] if a["symbol"] == "USDC")
    # Aave rounds the scaled debt: read in the borrow's own block it can show 19.999999
    assert abs(float(usdc["debt"]) - 20) < 0.01 and float(usdc["max_borrow_now"]) > 0, (usdc, pos.get("position"))

    # more than the floor allows: refused before anything is prepared, with the most that fits
    too_much = int(float(usdc["max_borrow_now"]) * 1.2 * 10 ** 6)
    with pytest.raises(PolicyWalletRefused, match="below this wallet's floor"):
        signer.prepare_lend("borrow", "USDC", min(too_much, 1_000 * 10 ** 6))

    # withdrawing all collateral while owing: refused
    with pytest.raises(PolicyWalletRefused, match="still owes"):
        signer.prepare_lend("withdraw", "ETH", "max")

    # interest: the faucet tops up, then repay all and withdraw all (back as ETH)
    from policy_wallet import abi
    lsetup["owner"].send(FAUCET, abi.encode_call("faucetMint", AAVE_USDC, wallet, 5 * 10 ** 6))
    _sent(rpc, approve(signer, signer.prepare_lend("repay", "USDC", "max")))
    before = rpc.balance(wallet)
    _sent(rpc, approve(signer, signer.prepare_lend("withdraw", "ETH", "max")))
    assert rpc.balance(wallet) >= before + SUPPLY_WEI
    pos = signer.lending_position()
    assert pos["position"]["debt_usd"] == "0.00" and pos["position"]["health_factor"] is None


def test_supply_of_a_full_reserve_is_refused_with_aaves_reason(lsetup):
    """Aave's Sepolia USDC supply cap is full: the reserve check names it instead of a bare revert."""
    from policy_wallet import abi
    from policy_wallet.signer import PolicyWalletRefused
    rpc, wallet = lsetup["rpc"], lsetup["wallet"]
    lsetup["owner"].send(FAUCET, abi.encode_call("faucetMint", AAVE_USDC, wallet, 10 * 10 ** 6))
    with pytest.raises(PolicyWalletRefused, match="supply cap"):
        make_signer(rpc).prepare_lend("supply", "USDC", 10 * 10 ** 6)
