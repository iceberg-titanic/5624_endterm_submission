"""Read-only checks for the pinned Aave V3 Ethereum Core deployment.

Deployment: github.com/bgd-labs/aave-address-book/blob/main/src/AaveV3Ethereum.sol
ABI and rounding: aave-dao/aave-v3-origin, IPool, DataTypes.ReserveDataLegacy,
ReserveConfiguration, UserConfiguration and TokenMath. This backend does not
possess a signer or publish transactions. All monetary quantities are integers.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..chain import abi
from ..chain.registry import CONTRACTS
from .calls import POOL, TOKENS


PROVIDER = "0x2f39d218133AFaB8F2B819B1066c7E434Ad94E9e"
ORACLE = "0x54586bE62E3c3580375aE3723C145253060Ca0C2"
POOL_IMPL = "0x4295Fe69b3e978Eb511e4558B4407AD871612fCb"
IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
RESERVES = {
    "USDC": ("0x98C23E9d8f34FEFb1B7BD6a91B7FF122F4e16F5c", "0x72E95b8931767C79bA4EeE721354d6E99a61D004"),
    "WETH": ("0x4d5F47FA6A74757f35C14fD3a6Ef8E3C9BC514E8", "0xeA51d7853EEFb32b6ee06b1C12E6dcCA88Be0fFE"),
}
RAY = 10**27
MAX_UINT = 2**256 - 1
MAX_GAS = 1_500_000
_HEX_DATA = re.compile(r"0x(?:[a-fA-F0-9]{2})*\Z")
_ADDRESS = re.compile(r"0x[a-fA-F0-9]{40}\Z")


class MarketError(ValueError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


def _check(ok, code, detail):
    if not ok:
        raise MarketError(code, detail)


def _words(data, count):
    _check(isinstance(data, str) and len(data) == 2 + count * 64 and _HEX_DATA.fullmatch(data),
           "AAVE_CHAIN_DATA", "A contract read returned invalid ABI data.")
    return abi.words(data)


def _read(rpc, target, signature, *args, count=1):
    return _words(rpc.eth_call(target, abi.call_data(signature, *args)), count)


def _address(word):
    _check(word >> 160 == 0, "AAVE_CHAIN_DATA", "The address read has nonzero ABI padding.")
    return f"0x{word:040x}"


@dataclass(frozen=True)
class Snapshot:
    account: str
    symbol: str
    token: str
    decimals: int
    block_number: int
    block_hash: str
    timestamp: int
    nonce: int
    base_fee: int
    native_balance: int
    allowance: int
    balance: int
    supplied: int
    debt: int
    health_factor: int | None
    collateral_enabled: bool
    available_borrows_base: int
    price_base: int
    supply_rate_ray: int
    borrow_rate_ray: int
    reserve_id: int
    config: int
    user_config: int
    pool_liquidity: int
    total_supply: int
    total_debt: int
    emode: int
    trusted_risk_prices: bool


def _verify_market(rpc, account):
    _check(rpc.chain_id() == 1, "AAVE_CHAIN", "The market requires Ethereum chain ID 1.")
    _check(rpc.code(account) == "0x", "AAVE_ACCOUNT", "This route requires a plain externally owned wallet.")
    pool = _address(_read(rpc, PROVIDER, "getPool()")[0])
    provider = _address(_read(rpc, POOL, "ADDRESSES_PROVIDER()")[0])
    oracle = _address(_read(rpc, PROVIDER, "getPriceOracle()")[0])
    impl = _address(_words(rpc.call("eth_getStorageAt", POOL, IMPL_SLOT, rpc.tag), 1)[0])
    _check((pool, provider, oracle, impl) == (POOL.lower(), PROVIDER.lower(), ORACLE.lower(), POOL_IMPL.lower()),
           "AAVE_MARKET_IDENTITY", "The market, oracle, or reviewed Pool implementation changed.")
    _check(_read(rpc, ORACLE, "BASE_CURRENCY_UNIT()")[0] == 10**8,
           "AAVE_MARKET_IDENTITY", "The market oracle has an unexpected base unit.")


def _reserve(rpc, symbol):
    token = TOKENS[symbol]["address"]
    data = _read(rpc, POOL, "getReserveData(address)", token, count=15)
    atoken, vtoken = RESERVES[symbol]
    _check((_address(data[8]), _address(data[10])) == (atoken.lower(), vtoken.lower())
           and data[7] < 128 and ((data[0] >> 48) & 255) == TOKENS[symbol]["decimals"],
           "AAVE_RESERVE_IDENTITY", "The reserve token addresses, decimals or index differ from the deployment.")
    return data


def _price_is_current(rpc, symbol, price, now):
    # Aave's aggregate account data has no observation timestamp. Independently
    # check the USD feeds for every supported asset backing a risk increase.
    feed = CONTRACTS["chainlink_eth_usd" if symbol == "WETH" else "chainlink_usdc_usd"]
    round_id, answer, _, updated, answered_in = _read(rpc, feed, "latestRoundData()", count=5)
    decimals = _read(rpc, feed, "decimals()")[0]
    return (decimals == 8 and 0 < answer < 2**255 and answered_in >= round_id > 0 and updated > 0
            and 0 <= now - updated <= 86_400 and abs(price - answer) * 10_000 <= 200 * answer)


def _probes(symbol, user):
    token = TOKENS[symbol]["address"]
    atoken, vtoken = RESERVES[symbol]
    return [
        ("wallet", token, "balanceOf(address)", (user,), 1),
        ("allowance", token, "allowance(address,address)", (user, POOL), 1),
        ("supplied", atoken, "balanceOf(address)", (user,), 1),
        ("debt", vtoken, "balanceOf(address)", (user,), 1),
        ("scaled_supply", atoken, "scaledBalanceOf(address)", (user,), 1),
        ("scaled_debt", vtoken, "scaledBalanceOf(address)", (user,), 1),
        ("supply_index", POOL, "getReserveNormalizedIncome(address)", (token,), 1),
        ("debt_index", POOL, "getReserveNormalizedVariableDebt(address)", (token,), 1),
        ("account_data", POOL, "getUserAccountData(address)", (user,), 6),
        ("configuration", POOL, "getUserConfiguration(address)", (user,), 1),
        ("reserve_data", POOL, "getReserveData(address)", (token,), 15),
    ]


def _position(rows, probes, reserve_id):
    data = {}
    for (key, _, _, _, n), row in zip(probes, rows, strict=True):
        values = _words(row.get("returnData"), n)
        data[key] = values[0] if n == 1 else values
    collateral, debt, capacity, _, _, health = data.pop("account_data")
    reserve = data.pop("reserve_data")
    data.update(collateral_base=collateral, debt_base=debt, available_borrows_base=capacity,
                health_factor=health if debt else None, collateral_enabled=bool(data["configuration"] & (2 << (2 * reserve_id))),
                supply_rate_ray=reserve[2], borrow_rate_ray=reserve[4])
    return data


def _eligible(s, action, units):
    _check(action in ("supply", "borrow", "withdraw", "repay") and type(units) is int and 0 < units < MAX_UINT,
           "AAVE_AMOUNT", "A positive exact amount and a supported action are required.")
    _check(s.config & (1 << 56) and not s.config & (1 << 60), "AAVE_RESERVE_STATUS", "This reserve is inactive or paused.")
    if action in ("supply", "borrow"):
        _check(not s.config & (1 << 57), "AAVE_RESERVE_STATUS", "This reserve is frozen for new supply and borrowing.")
        supply = action == "supply"
        cap = ((s.config >> (116 if supply else 80)) & ((1 << 36) - 1)) * 10**s.decimals
        outstanding = s.total_supply if supply else s.total_debt
        _check(not cap or units + outstanding <= cap, "AAVE_RESERVE_CAP", "The requested amount exceeds the market cap.")
    if action in ("supply", "repay"):
        _check(s.balance >= units, "AAVE_WALLET_BALANCE", "The underlying balance is below the requested amount.")
    if action in ("withdraw", "borrow"):
        _check(s.pool_liquidity >= units, "AAVE_LIQUIDITY", "The reserve has insufficient available liquidity.")
    if action == "withdraw":
        _check(s.supplied >= units, "AAVE_SUPPLY_BALANCE", "The requested withdrawal exceeds the supplied position.")
    if action == "repay":
        _check(s.debt >= units, "AAVE_DEBT_BALANCE", "The requested exact repayment exceeds this wallet's debt.")
    if action == "borrow" or (action == "withdraw" and s.collateral_enabled and s.health_factor is not None):
        _check(s.trusted_risk_prices, "AAVE_RISK_PRICES", "Current risk prices for the entire position could not be verified.")
    if action == "borrow":
        _check(s.emode or s.config & (1 << 58), "AAVE_BORROW_DISABLED", "Borrowing is disabled for this reserve.")
        _check(units * s.price_base <= s.available_borrows_base * 10**s.decimals,
               "AAVE_BORROW_CAPACITY", "The requested borrowing exceeds available collateral capacity.")


def _verify_effects(s, before, after, action, units, approved):
    spend = action in ("supply", "repay")
    _check(after["wallet"] - before["wallet"] == (-units if spend else units),
           "AAVE_WALLET_EFFECT", "The underlying wallet movement differs from the approved amount.")
    for name, positive, negative in (("supply", "supply", "withdraw"), ("debt", "borrow", "repay")):
        index = after[f"{name}_index"]
        _check(index >= RAY, "AAVE_CHAIN_DATA", "The reserve index is invalid.")
        delta = 0
        if action in (positive, negative):
            numerator = units * RAY
            shares = (numerator + index - 1) // index if action in ("borrow", "withdraw") else numerator // index
            _check(shares > 0, "AAVE_AMOUNT", "The amount rounds to zero scaled units.")
            delta = shares if action == positive else -shares
        key = f"scaled_{name}"
        _check(after[key] - before[key] == delta, "AAVE_POSITION_EFFECT",
               "The wallet's scaled supply or variable debt changed by an unexpected amount.")
    starting_allowance = units if approved else before["allowance"]
    expected = {starting_allowance - units} if spend else {starting_allowance}
    if spend and starting_allowance == MAX_UINT:
        expected.add(MAX_UINT)   # some ERC-20s leave pre-existing infinite allowance unchanged
    _check(after["allowance"] in expected, "AAVE_ALLOWANCE_EFFECT", "The remaining Pool allowance differs from the review.")
    # A supply can auto-enable collateral on first deposit; a full withdrawal can clear it.
    collateral_bit, borrow_bit = 2 << (2*s.reserve_id), 1 << (2*s.reserve_id)
    allowed_bit = collateral_bit if action in ("supply", "withdraw") else borrow_bit
    _check(not ((before["configuration"] ^ after["configuration"]) & ~allowed_bit),
           "AAVE_COLLATERAL_EFFECT", "An unrelated collateral or borrowing flag changed.")
    if before["collateral_enabled"] != after["collateral_enabled"]:
        ok = ((action == "supply" and before["scaled_supply"] == 0 and after["collateral_enabled"])
              or (action == "withdraw" and after["scaled_supply"] == 0 and not after["collateral_enabled"]))
        _check(ok, "AAVE_COLLATERAL_EFFECT", "The operation changed a collateral election outside its scope.")
    if action in ("borrow", "repay"):
        _check(bool(after["configuration"] & borrow_bit) == (after["scaled_debt"] > 0),
               "AAVE_POSITION_EFFECT", "The debt configuration does not match the simulated debt.")


class Market:
    """Caller supplies its configured node, optionally a quorum. No method writes to chain."""

    def __init__(self, rpc):
        self.rpc = rpc

    def snapshot(self, account, symbol):
        _check(symbol in RESERVES and isinstance(account, str) and _ADDRESS.fullmatch(account)
               and int(account, 16) != 0, "AAVE_MARKET", "Unknown asset or invalid wallet.")
        number = self.rpc.block_number()
        rpc = self.rpc.at(number)
        block = rpc.block()
        block_hash, now = block["hash"], int(block["timestamp"], 16)
        _check(re.fullmatch(r"0x[a-fA-F0-9]{64}", block_hash) and int(block["number"], 16) == number,
               "AAVE_CHAIN_DATA", "The pinned block identity is invalid.")
        _verify_market(rpc, account)
        rows = {sym: _reserve(rpc, sym) for sym in RESERVES}
        reserve = rows[symbol]
        token = TOKENS[symbol]["address"]
        atoken, vtoken = RESERVES[symbol]
        cfg = _read(rpc, POOL, "getUserConfiguration(address)", account)[0]
        account_data = _read(rpc, POOL, "getUserAccountData(address)", account, count=6)
        price = _read(rpc, ORACLE, "getAssetPrice(address)", token)[0]
        _check(price > 0, "AAVE_PRICE", "The Aave asset price is unavailable.")
        known = sum(3 << (2 * r[7]) for r in rows.values())
        risk_prices = not (cfg & ~known)
        for sym, r in rows.items():
            if sym == symbol or cfg & (3 << (2 * r[7])):
                px = price if sym == symbol else _read(rpc, ORACLE, "getAssetPrice(address)", TOKENS[sym]["address"])[0]
                risk_prices = _price_is_current(rpc, sym, px, now) and risk_prices
        snapshot = Snapshot(
            account=account, symbol=symbol, token=token, decimals=TOKENS[symbol]["decimals"],
            block_number=number, block_hash=block_hash, timestamp=now, nonce=rpc.nonce(account),
            base_fee=int(block["baseFeePerGas"], 16), native_balance=rpc.balance(account),
            allowance=_read(rpc, token, "allowance(address,address)", account, POOL)[0],
            balance=_read(rpc, token, "balanceOf(address)", account)[0],
            supplied=_read(rpc, atoken, "balanceOf(address)", account)[0], debt=_read(rpc, vtoken, "balanceOf(address)", account)[0],
            health_factor=account_data[5] if account_data[1] else None, collateral_enabled=bool(cfg & (2 << (2 * reserve[7]))),
            available_borrows_base=account_data[2], price_base=price, supply_rate_ray=reserve[2], borrow_rate_ray=reserve[4],
            reserve_id=reserve[7], config=reserve[0], user_config=cfg, total_supply=_read(rpc, atoken, "totalSupply()")[0],
            total_debt=_read(rpc, vtoken, "totalSupply()")[0], emode=_read(rpc, POOL, "getUserEMode(address)", account)[0],
            pool_liquidity=min(_read(rpc, POOL, "getVirtualUnderlyingBalance(address)", token)[0],
                               _read(rpc, token, "balanceOf(address)", atoken)[0]),
            trusted_risk_prices=risk_prices,
        )
        _check(rpc.block()["hash"] == block_hash, "AAVE_REORG", "The pinned block changed during the position reads.")
        return snapshot

    def simulate(self, snapshot, calls, action, units):
        s, action = snapshot, action.lower()
        _eligible(s, action, units)
        rpc = self.rpc.at(s.block_number)
        _check(rpc.block()["hash"] == s.block_hash, "AAVE_REORG", "The reviewed block was replaced.")
        approved = action in ("supply", "repay") and s.allowance < units
        _check(len(calls) == 1 + int(approved), "AAVE_CALL_COUNT", "Unexpected number of wallet calls.")
        probes = _probes(s.symbol, s.account)
        reads = [{"to": target, "data": abi.call_data(sig, *args), "gas": hex(MAX_GAS)}
                 for _, target, sig, args, _ in probes]
        # Observe before and after in *one simulated block*: interest also accrues
        # on pre-existing positions between the parent block and the simulation.
        txs = []
        for tx in calls:
            _check(tx["from"].lower() == s.account.lower() and tx.get("value", 0) == 0,
                   "AAVE_ACCOUNT", "The simulated sender or native value differs from the reviewed route.")
            txs.append({"from": s.account, "to": tx["to"], "data": tx["data"], "value": "0x0", "gas": hex(MAX_GAS)})
        result = rpc.simulate(reads + txs + reads)
        n = len(probes)
        _check(len(result) == 2*n + len(txs) and all(r.get("status") == "0x1" for r in result),
               "AAVE_SIMULATION", "A protocol action or required position read reverted in the simulated sequence.")
        before = _position(result[:n], probes, s.reserve_id)
        after = _position(result[-n:], probes, s.reserve_id)
        effects = result[n:-n]
        if action in ("repay", "withdraw"):
            _check(_words(effects[-1].get("returnData"), 1)[0] == units,
                   "AAVE_POSITION_EFFECT", "The Pool returned a different amount from the exact request.")
        _verify_effects(s, before, after, action, units, approved)
        gas = [int(row["gasUsed"], 16) for row in effects]
        _check(all(0 < g <= MAX_GAS for g in gas), "AAVE_GAS", "A simulated action exceeded its gas limit.")
        cost = sum(gas) * (2 * s.base_fee + 10**9)
        _check(cost <= s.native_balance, "AAVE_GAS", "Insufficient ETH for the estimated transaction fees.")
        _check(rpc.block()["hash"] == s.block_hash, "AAVE_REORG", "The pinned block changed during simulation.")
        return {"before": before, "after": after, "gas_units": gas, "gas_cost_wei": cost,
                "block_number": s.block_number, "block_hash": s.block_hash}
