"""PolicyWallet tokens and swaps: the session signer's prepare_send_token / quote / prepare_swap / token_status
against anvil with mock USDC, WETH, a SwapRouter02-shaped router and a QuoterV2-shaped quoter
(contracts/test/PolicyWalletTokens.t.sol), wrap / unwrap, plus the PolicyWallet-mode routing of the asset tools.

Needs anvil and `forge build` in contracts/. Skips otherwise. Uses a temporary signer home.
"""

# TUNABLE PARAMETERS
USDC_PER_ETH = 2000           # mock pool price
FEE = 3000                    # pool fee tier pinned on-chain and in the test registry

import json
import time
from pathlib import Path

import pytest

from tests.unit.test_policy_wallet.test_session_signer import (ANVIL, BOB, DAVE, OUT, Owner, PASSWORD, approve, bare_ctor,  # noqa: F401
                                                          chain, make_signer)

pytestmark = pytest.mark.skipif(
    not Path(ANVIL).exists() or not (OUT / "PolicyWalletTokens.t.sol" / "MockQuoter.json").exists(),
    reason="needs anvil and `forge build` in contracts/",
)
MOCKS = OUT / "PolicyWalletTokens.t.sol"
E18, E6 = 10 ** 18, 10 ** 6


@pytest.fixture()
def tsetup(chain, tmp_path, monkeypatch):
    monkeypatch.setenv("ICEBERG_SESSION_HOME", str(tmp_path))
    from eth_account import Account
    from eth_utils import to_checksum_address
    from policy_wallet import abi, assets
    from policy_wallet.config import Paths
    from policy_wallet.keystore import encrypt_key, write_new

    session = Account.create()
    write_new(Paths.keystore, encrypt_key(bytes(session.key), PASSWORD, session.address))
    Paths.policy.write_text(json.dumps({"chainId": 31337, "maxEthPerTx": "2", "dailyLimitEth": "5",
                                        "privateRecipients": {}}))
    owner = Owner(chain)
    z = "0x" + "0" * 40
    wallet = to_checksum_address(owner.deploy(OUT / "PolicyWallet.sol" / "PolicyWallet.json",
                                              bare_ctor(owner.acct.address)))
    usdc = to_checksum_address(owner.deploy(MOCKS / "MockToken.json", (["uint8"], [6])))
    weth = to_checksum_address(owner.deploy(MOCKS / "MockWETH.json"))
    router = to_checksum_address(owner.deploy(MOCKS / "MockRouter.json"))
    quoter = to_checksum_address(owner.deploy(MOCKS / "MockQuoter.json", (["address"], [router])))

    def call(to, sig, types, *args):
        from eth_abi import encode
        from eth_utils import keccak
        owner.send(to, "0x" + keccak(text=sig)[:4].hex() + encode(types, list(args)).hex())

    call(router, "setRate(address,address,uint256,uint256)", ["address", "address", "uint256", "uint256"],
         weth, usdc, USDC_PER_ETH * E6, E18)
    call(router, "setRate(address,address,uint256,uint256)", ["address", "address", "uint256", "uint256"],
         usdc, weth, E18, USDC_PER_ETH * E6)
    call(usdc, "mint(address,uint256)", ["address", "uint256"], router, 1_000_000 * E6)
    call(usdc, "mint(address,uint256)", ["address", "uint256"], wallet, 500 * E6)
    call(weth, "mint(address,uint256)", ["address", "uint256"], router, 5 * E18)   # the router's WETH stock ...
    owner.send(weth, value=5 * E18)                                                # ... backed by ETH for unwraps

    owner.call(wallet, "setRecipient", BOB, True)
    owner.call(wallet, "setSession", session.address, int(time.time()) + 86400, 2 * E18, 3 * E18)
    owner.call(wallet, "setTokenLimits", usdc, 100 * E6, 300 * E6)
    owner.call(wallet, "setSwapRouter", router, weth)
    owner.call(wallet, "setSwapPair", weth, usdc, FEE)
    owner.send(wallet, value=10 * E18)
    owner.send(session.address, value=E18)
    Paths.wallet.write_text(json.dumps({"address": wallet, "chainId": 31337}))

    reg = assets.Registry(31337, {"USDC": assets.Token("USDC", usdc, 6), "WETH": assets.Token("WETH", weth, 18)},
                          router, quoter, FEE)
    assets.set_for_chain(31337, reg)
    yield {"rpc": chain, "owner": owner, "wallet": wallet, "usdc": usdc, "weth": weth, "router": router,
           "abi": abi, "reg": reg}
    assets.set_for_chain(31337, None)


def _bal(rpc, token, who):
    return rpc.read(token, "balanceOf", who)[0]


def test_token_status_reads_balances_limits_and_swaps(tsetup):
    s = make_signer(tsetup["rpc"]).token_status()
    assert s["token_support"] is True
    usdc = next(t for t in s["tokens"] if t["symbol"] == "USDC")
    assert usdc == {"symbol": "USDC", "address": tsetup["usdc"], "decimals": 6, "balance": "500", "per_tx": "100",
                    "daily": "300", "remaining_today": "300", "allowed": True}
    assert next(t for t in s["tokens"] if t["symbol"] == "WETH")["allowed"] is False
    assert s["swaps"]["enabled"] is True and s["swaps"]["pairs"] == [["USDC", "ETH"]]


def test_send_token_prepares_then_password_sends(tsetup):
    rpc, signer = tsetup["rpc"], make_signer(tsetup["rpc"])
    prepared = signer.prepare_send_token("usdc", BOB, 5 * E6, "bob")
    assert prepared.action == "policy_wallet_send_token"
    assert prepared.summary[0] == f"Send 5 USDC to bob ({BOB})"
    assert approve(signer, prepared).status == "sent"
    assert _bal(rpc, tsetup["usdc"], BOB) == 5 * E6
    assert signer.spent_today() == 0                     # token payments do not count against the ETH limit
    from policy_wallet.config import Paths
    from policy_wallet.history import activity, sent_payments
    rows = activity(Paths.audit)
    assert [(r["kind"], r["to"], r["amount"]) for r in rows] == [("token", BOB, "5 USDC")]
    assert sent_payments(Paths.audit) == []              # the validator's history stays ETH-only


@pytest.mark.parametrize("args, why", [
    (("USDC", DAVE, E6), "not on this wallet's allow-list"),
    (("WETH", BOB, 1), "WETH has no limit set for this wallet"),
    (("USDC", BOB, 101 * E6), "limit of 100 USDC per payment"),
    (("DAI", BOB, 1), "not a supported token"),
])
def test_send_token_refusals(tsetup, args, why):
    from policy_wallet.signer import PolicyWalletRefused
    with pytest.raises(PolicyWalletRefused, match=why):
        make_signer(tsetup["rpc"]).prepare_send_token(*args)


def test_swap_eth_for_usdc_counts_against_eth_limit_and_output_stays_in_wallet(tsetup):
    rpc, signer, wallet = tsetup["rpc"], make_signer(tsetup["rpc"]), tsetup["wallet"]
    assert signer.quote("ETH", "USDC", E18 // 100) == 20 * E6
    prepared = signer.prepare_swap("eth", "usdc", E18 // 100, 50)
    call = prepared.payload["call"]
    assert (call["minOut"], call["quoted"]) == (str(19_900_000), str(20 * E6))
    assert prepared.summary[0] == "Swap 0.01 ETH for at least 19.9 USDC"
    eth_before, usdc_before = rpc.balance(wallet), _bal(rpc, tsetup["usdc"], wallet)
    res = approve(signer, prepared)
    assert res.status == "sent", res
    assert rpc.wait_receipt(res.tx_hash)["status"] == "0x1"
    assert eth_before - rpc.balance(wallet) == E18 // 100
    assert _bal(rpc, tsetup["usdc"], wallet) - usdc_before == 20 * E6
    assert signer.spent_today() == E18 // 100
    assert signer.outcome(prepared.payload["pendingId"])["valueWei"] == str(E18 // 100)   # Cedar ledger records it


def test_swap_usdc_for_eth_unwraps_and_counts_against_usdc_limit(tsetup):
    rpc, signer, wallet = tsetup["rpc"], make_signer(tsetup["rpc"]), tsetup["wallet"]
    eth_before = rpc.balance(wallet)
    res = approve(signer, signer.prepare_swap("USDC", "ETH", 20 * E6))
    assert res.status == "sent", res
    rpc.wait_receipt(res.tx_hash)
    assert rpc.balance(wallet) - eth_before == E18 // 100
    assert signer.spent_today() == 0
    usdc = next(t for t in signer.token_status()["tokens"] if t["symbol"] == "USDC")
    assert usdc["remaining_today"] == "280"


def test_swap_refusals(tsetup):
    from policy_wallet.signer import PolicyWalletRefused
    signer = make_signer(tsetup["rpc"])
    with pytest.raises(PolicyWalletRefused, match="same asset"):
        signer.prepare_swap("ETH", "WETH", 1)
    with pytest.raises(PolicyWalletRefused, match="price tolerance"):
        signer.prepare_swap("ETH", "USDC", 1, 301)
    with pytest.raises(PolicyWalletRefused, match="WETH has no limit set for this wallet"):
        signer.prepare_swap("WETH", "USDC", 1)
    tsetup["owner"].call(tsetup["wallet"], "setSwapPair", tsetup["weth"], tsetup["usdc"], 0)
    with pytest.raises(PolicyWalletRefused, match="not allowed on this wallet"):
        signer.prepare_swap("ETH", "USDC", E18 // 100)
    tsetup["owner"].call(tsetup["wallet"], "setSwapRouter", "0x" + "0" * 40, "0x" + "0" * 40)
    with pytest.raises(PolicyWalletRefused, match="swaps are not turned on"):
        signer.prepare_swap("ETH", "USDC", E18 // 100)


def test_wrap_and_unwrap_keep_the_value_in_the_wallet_and_use_no_limit(tsetup):
    rpc, signer, wallet, weth = tsetup["rpc"], make_signer(tsetup["rpc"]), tsetup["wallet"], tsetup["weth"]
    eth_before = rpc.balance(wallet)
    prepared = signer.prepare_wrap(E18 // 2)
    assert prepared.action == "policy_wallet_wrap"
    assert prepared.summary[0] == "Wrap 0.5 ETH into WETH"
    assert prepared.payload["call"] == {"function": "wrap", "amount": str(E18 // 2), "decimals": 18,
                                        "assetIn": "ETH", "assetOut": "WETH", "weth": weth}
    res = approve(signer, prepared)
    assert res.status == "sent", res
    assert rpc.wait_receipt(res.tx_hash)["status"] == "0x1"
    assert eth_before - rpc.balance(wallet) == E18 // 2 and _bal(rpc, weth, wallet) == E18 // 2
    assert signer.spent_today() == 0                                       # nothing left the wallet
    assert signer.outcome(prepared.payload["pendingId"])["valueWei"] == "0"   # Cedar ledgers record nothing

    res = approve(signer, unwrapped := signer.prepare_unwrap(E18 // 5))
    assert unwrapped.action == "policy_wallet_unwrap" and unwrapped.summary[0] == "Unwrap 0.2 WETH into ETH"
    assert res.status == "sent", res
    rpc.wait_receipt(res.tx_hash)
    assert _bal(rpc, weth, wallet) == 3 * E18 // 10 and signer.spent_today() == 0
    from policy_wallet.config import Paths
    from policy_wallet.history import activity
    assert [(r["kind"], r["amount"]) for r in activity(Paths.audit)] == [("wrap", "0.5 ETH -> 0.5 WETH"),
                                                                         ("wrap", "0.2 WETH -> 0.2 ETH")]


def test_wrap_refusals(tsetup):
    from policy_wallet.signer import PolicyWalletRefused
    signer = make_signer(tsetup["rpc"])
    with pytest.raises(PolicyWalletRefused, match="amount must be more than zero"):
        signer.prepare_wrap(0)
    with pytest.raises(PolicyWalletRefused, match="holds only 10 ETH"):
        signer.prepare_wrap(11 * E18)
    with pytest.raises(PolicyWalletRefused, match="holds only 0 WETH"):
        signer.prepare_unwrap(1)
    tsetup["owner"].call(tsetup["wallet"], "setSwapRouter", "0x" + "0" * 40, "0x" + "0" * 40)
    with pytest.raises(PolicyWalletRefused, match="wrapping is not turned on"):
        signer.prepare_wrap(1)


def test_policy_wallet_account_routes_asset_tools(tsetup):
    from core import parse_address
    from policy_wallet.agent import PolicyWalletAccount, PolicyWalletQuote
    signer = make_signer(tsetup["rpc"])
    account = PolicyWalletAccount.connect(signer)
    account.contacts = {"bob": parse_address(BOB)}
    assert account.asset_action("get_token_balance", {"asset": "usdc"}) == "500 USDC"
    quote = account.asset_action("get_swap_quote", {"asset_in": "eth", "asset_out": "usdc", "amount": "0.01"})
    assert type(quote) is PolicyWalletQuote and quote.amount_out == 20 * E6
    prepared = account.asset_action("prepare_swap", {"quote": quote, "max_slippage_bps": 50})
    assert prepared.action == "policy_wallet_swap"
    with pytest.raises(ValueError, match="one wallet transaction per request"):
        account.asset_action("prepare_send_token", {"asset": "usdc", "to": parse_address(BOB), "amount": "1"})
    account.discard()
    assert signer.outcome(prepared.payload["pendingId"])["status"] == "declined"
    account.prepared_ids.clear()
    wrapped = account.asset_action("prepare_wrap_eth", {"amount": "0.01 ETH"})
    assert wrapped.action == "policy_wallet_wrap" and wrapped.payload["call"]["amount"] == str(E18 // 100)
    with pytest.raises(ValueError, match="one wallet transaction per request"):
        account.asset_action("prepare_unwrap_weth", {"amount": "0.01"})
