"""The parts of the PolicyWallet / PrivateVault ABI the off-chain code uses (contracts/src/*.sol).

Encoding and decoding are by function signature, so the signer can decode the exact calldata it is about to
sign and compare it with what the user approved.
"""

# TUNABLE PARAMETERS
# Calls the SESSION key may sign. Everything else (setSession, setRecipient, unpause, ...) is owner-only
# and is never signed by this package.
SESSION_CALLS = ("execute(address,uint256)", "depositToVault(uint256,bytes)", "pause()",
                 "transferToken(address,address,uint256)", "swap(address,address,uint256,uint256,uint256)",
                 "mint(bytes)",   # mint: IcebergNFT (contracts/src/IcebergNFT.sol), always to the collection owner
                 "supply(address,uint256)", "withdraw(address,uint256)", "borrow(address,uint256)",
                 "repay(address,uint256)",   # lending: the wallet builds the Aave call itself, for itself
                 "wrap(uint256)", "unwrap(uint256)")   # ETH <-> the wallet's WETH; the value stays in the wallet

from eth_abi import decode, encode
from eth_utils import keccak, to_checksum_address

FUNCTIONS = {
    # session-key calls
    "execute": ("execute(address,uint256)", ["address", "uint256"]),
    "depositToVault": ("depositToVault(uint256,bytes)", ["uint256", "bytes"]),
    "pause": ("pause()", []),
    "transferToken": ("transferToken(address,address,uint256)", ["address", "address", "uint256"]),
    "swap": ("swap(address,address,uint256,uint256,uint256)", ["address", "address", "uint256", "uint256", "uint256"]),
    # lending (Aave V3). `withdraw` is PrivateVault's below, so the wallet's own withdraw is `lendWithdraw`.
    "supply": ("supply(address,uint256)", ["address", "uint256"]),
    "lendWithdraw": ("withdraw(address,uint256)", ["address", "uint256"]),
    "borrow": ("borrow(address,uint256)", ["address", "uint256"]),
    "repay": ("repay(address,uint256)", ["address", "uint256"]),
    # ETH <-> WETH inside the wallet (the swap WETH, PolicyWallet.weth)
    "wrap": ("wrap(uint256)", ["uint256"]),
    "unwrap": ("unwrap(uint256)", ["uint256"]),
    # views
    "owner": ("owner()", []),
    "session": ("session()", []),
    "isAllowedRecipient": ("isAllowedRecipient(address)", ["address"]),
    "remainingToday": ("remainingToday()", []),
    "paused": ("paused()", []),
    "guardian": ("guardian()", []),
    "privateVault": ("privateVault()", []),
    "vaultDailyLimit": ("vaultDailyLimit()", []),
    "vaultRemainingToday": ("vaultRemainingToday()", []),
    "spendDay": ("spendDay()", []),
    "spentToday": ("spentToday()", []),
    "vaultSpendDay": ("vaultSpendDay()", []),
    "vaultSpentToday": ("vaultSpentToday()", []),
    "mandateCount": ("mandateCount()", []),
    "activeMandates": ("activeMandates()", []),
    "mandates": ("mandates(uint256)", ["uint256"]),
    "denomination": ("denomination()", []),   # PrivateVault
    "hasher": ("hasher()", []),               # PrivateVault: checked before a vault is recorded or set
    "verifier": ("verifier()", []),
    "tokenLimits": ("tokenLimits(address)", ["address"]),
    "tokenRemainingToday": ("tokenRemainingToday(address)", ["address"]),
    "swapRouter": ("swapRouter()", []),
    "weth": ("weth()", []),
    "swapFee": ("swapFee(address,address)", ["address", "address"]),
    "lendingPool": ("lendingPool()", []),
    "lendingWeth": ("lendingWeth()", []),
    "minHealthFactor": ("minHealthFactor()", []),
    # Aave V3 Pool and its oracle (reads only), and the testnet faucet (an owner-page call: mints test tokens)
    "getUserAccountData": ("getUserAccountData(address)", ["address"]),
    "getReserveData": ("getReserveData(address)", ["address"]),
    "getAssetPrice": ("getAssetPrice(address)", ["address"]),
    "faucetMint": ("mint(address,address,uint256)", ["address", "address", "uint256"]),
    # other contracts: ERC-20 and the Uniswap v3 QuoterV2 (a quote is an eth_call; it changes nothing)
    "balanceOf": ("balanceOf(address)", ["address"]),
    "quoteExactInputSingle": ("quoteExactInputSingle((address,address,uint256,uint24,uint160))",
                              ["(address,address,uint256,uint24,uint160)"]),
    # IcebergNFT: the session key's mint, and the views the signer checks before preparing one
    "mint": ("mint(bytes)", ["bytes"]),
    "minter": ("minter()", []),
    "totalSupply": ("totalSupply()", []),
    "ownerOf": ("ownerOf(uint256)", ["uint256"]),
    "tokenURI": ("tokenURI(uint256)", ["uint256"]),
    "MAX_URI_BYTES": ("MAX_URI_BYTES()", []),
    "setMinter": ("setMinter(address)", ["address"]),   # IcebergNFT owner only
    "maxMintsPerDay": ("maxMintsPerDay()", []),
    "mintsLeftToday": ("mintsLeftToday()", []),
    "setMaxMintsPerDay": ("setMaxMintsPerDay(uint32)", ["uint32"]),   # IcebergNFT owner only
    # owner-only calls (encoded for the owner page / tests; the session signer never signs these)
    "setSession": ("setSession(address,uint64,uint128,uint128)", ["address", "uint64", "uint128", "uint128"]),
    "setRecipient": ("setRecipient(address,bool)", ["address", "bool"]),
    "setPrivateVault": ("setPrivateVault(address,uint128)", ["address", "uint128"]),
    "setGuardian": ("setGuardian(address)", ["address"]),
    "revokeSession": ("revokeSession()", []),
    "unpause": ("unpause()", []),
    "setLimits": ("setLimits(uint128,uint128)", ["uint128", "uint128"]),
    "setTokenLimits": ("setTokenLimits(address,uint128,uint128)", ["address", "uint128", "uint128"]),
    "setSwapRouter": ("setSwapRouter(address,address)", ["address", "address"]),
    "setSwapPair": ("setSwapPair(address,address,uint24)", ["address", "address", "uint24"]),
    "setLendingPool": ("setLendingPool(address,address)", ["address", "address"]),
    "setMinHealthFactor": ("setMinHealthFactor(uint96)", ["uint96"]),
    # PrivateVault.withdraw: the receiver's proof (a, b, c), the tree root, the note's nullifier, who gets the money
    "withdraw": ("withdraw(uint256[2],uint256[2][2],uint256[2],uint256,uint256,address)",
                 ["uint256[2]", "uint256[2][2]", "uint256[2]", "uint256", "uint256", "address"]),
    # several owner calls in one transaction (each runs as the owner, timelock checks included)
    "multicall": ("multicall(bytes[])", ["bytes[]"]),
    # owner timelock (queueCall wraps another owner call once `delay` is not 0); cancelQueued is the guardian's
    "queueCall": ("queueCall(bytes,bool)", ["bytes", "bool"]),
    "executeQueued": ("executeQueued(uint256,bytes)", ["uint256", "bytes"]),
    "cancelQueued": ("cancelQueued(uint256)", ["uint256"]),
    "setDelay": ("setDelay(uint64)", ["uint64"]),
    "lowerLimit": ("lowerLimit(uint128,uint128)", ["uint128", "uint128"]),
    "delay": ("delay()", []),
    "queuedCount": ("queuedCount()", []),
    "queued": ("queued(uint256)", ["uint256"]),
}

RETURNS = {
    "owner": ["address"], "session": ["address", "uint64", "uint128", "uint128"],
    "isAllowedRecipient": ["bool"], "remainingToday": ["uint256"], "paused": ["bool"], "guardian": ["address"],
    "privateVault": ["address"], "vaultDailyLimit": ["uint128"], "vaultRemainingToday": ["uint256"],
    "denomination": ["uint256"], "hasher": ["address"], "verifier": ["address"],
    "spendDay": ["uint64"], "spentToday": ["uint128"], "vaultSpendDay": ["uint64"], "vaultSpentToday": ["uint128"],
    "mandateCount": ["uint256"], "activeMandates": ["uint32"],
    # Mandate: to, amount, period, total, paid, nextDue, cancelled
    "mandates": ["address", "uint128", "uint64", "uint32", "uint32", "uint64", "bool"],
    "delay": ["uint64"], "queuedCount": ["uint256"],
    # TokenLimit: perTx, daily, day, spent
    "tokenLimits": ["uint128", "uint128", "uint64", "uint128"], "tokenRemainingToday": ["uint256"],
    "swapRouter": ["address"], "weth": ["address"], "swapFee": ["uint24"], "balanceOf": ["uint256"],
    # amountOut, sqrtPriceX96After, initializedTicksCrossed, gasEstimate
    "quoteExactInputSingle": ["uint256", "uint160", "uint32", "uint256"],
    # QueuedCall: dataHash, eta, slow, executed, cancelled
    "queued": ["bytes32", "uint64", "bool", "bool", "bool"],
    "minter": ["address"], "totalSupply": ["uint256"], "ownerOf": ["address"], "tokenURI": ["string"],
    "MAX_URI_BYTES": ["uint256"], "maxMintsPerDay": ["uint32"], "mintsLeftToday": ["uint32"],
    "lendingPool": ["address"], "lendingWeth": ["address"], "minHealthFactor": ["uint96"],
    # Aave: collateral, debt and available borrows in the base currency (USD, 8 decimals), liquidation threshold
    # and LTV (basis points), health factor (1e18 = 1.0; max uint when there is no debt)
    "getUserAccountData": ["uint256", "uint256", "uint256", "uint256", "uint256", "uint256"],
    # ReserveDataLegacy: configuration, liquidityIndex, currentLiquidityRate, variableBorrowIndex,
    # currentVariableBorrowRate, currentStableBorrowRate, lastUpdateTimestamp, id, aToken, stableDebtToken,
    # variableDebtToken, interestRateStrategy, accruedToTreasury, unbacked, isolationModeTotalDebt
    "getReserveData": ["uint256", "uint128", "uint128", "uint128", "uint128", "uint128", "uint40", "uint16",
                       "address", "address", "address", "address", "uint128", "uint128", "uint128"],
    "getAssetPrice": ["uint256"],
    "supply": ["uint256"], "lendWithdraw": ["uint256"], "borrow": ["uint256"], "repay": ["uint256"],
}

# Events read back for the admin panel's on-chain details (topic0 = keccak of the signature).
EVENTS = {
    "RecipientSet": "RecipientSet(address,bool)",                         # recipient indexed, allowed in data
    "OwnershipTransferred": "OwnershipTransferred(address,address)",     # both indexed; from 0x0 in the constructor
    "Executed": "Executed(address,address,uint256,bool)",                 # by, to indexed; value, viaSession in data
    "MandatePaid": "MandatePaid(uint256,address,uint256,uint32,address)",  # id, to indexed; amount, n, triggeredBy
    "TokenSent": "TokenSent(address,address,address,uint256,bool)",      # by, token, to indexed; amount, viaSession
    "Swapped": "Swapped(address,address,address,uint256,uint256,bool)",  # by, tokenIn, tokenOut indexed; in, out, via
    "Lent": "Lent(address,uint8,address,uint256,bool)",                  # by, action, asset indexed; amount, viaSession
    "Wrapped": "Wrapped(address,uint256,bool)",                          # by indexed; amount, viaSession
    "Unwrapped": "Unwrapped(address,uint256,bool)",                      # by indexed; amount, viaSession
}

ERRORS = [
    "NotOwner()", "NotAuthorized()", "SessionExpired()", "RecipientNotAllowed(address)", "ZeroValue()",
    "PerTxLimitExceeded(uint256,uint256)", "DailyLimitExceeded(uint256,uint256)", "TransferFailed()",
    "Reentrancy()", "ZeroAddress()", "VaultNotSet()", "WalletPaused()", "VaultDailyLimitExceeded(uint256,uint256)",
    "NoSuchMandate()", "MandateIsCancelled()", "MandateComplete()", "NotDueYet(uint64)", "TooManyMandates()",
    "BadMandate()", "BadSetup()", "NotLower()", "MustQueue()", "NotReady(uint64)", "NoSuchQueued()", "AlreadyDone()",
    "DataMismatch()", "DelayTooLong()", "CannotCancel()", "NoSession()",
    "TokenNotAllowed(address)", "TokenPerTxLimitExceeded(address,uint256,uint256)",
    "TokenDailyLimitExceeded(address,uint256,uint256)", "TokenCallFailed(address)", "SwapsDisabled()",
    "PairNotAllowed(address,address)", "DeadlinePassed(uint256)", "InsufficientOutput(uint256,uint256)", "BadSwap()",
    "LendingDisabled()", "HealthFactorTooLow(uint256,uint256)", "WrapDisabled()",
    # IcebergNFT
    "NotMinter()", "BadUri()", "NoToken()", "NotAllowed()", "BadRecipient()", "WriteFailed()", "DailyCapReached()",
    # PrivateVault
    "WrongAmount()", "BadCiphertext()", "OutOfField()", "CommitmentExists()", "TreeFull()", "UnknownRoot()",
    "NullifierUsed()", "InvalidProof()", "ZeroRecipient()",
]


def selector(signature: str) -> bytes:
    return keccak(text=signature)[:4]


_ERROR_BY_SELECTOR = {selector(e).hex(): e.split("(")[0] for e in ERRORS}
_FN_BY_SELECTOR = {selector(sig).hex(): (name, types) for name, (sig, types) in FUNCTIONS.items()}


def encode_call(name: str, *args) -> str:
    sig, types = FUNCTIONS[name]
    return "0x" + (selector(sig) + encode(types, list(args))).hex()


def function_name(data: str) -> str | None:
    """The name of the PolicyWallet function `data` calls, from its selector alone; None if not one of ours."""
    entry = _FN_BY_SELECTOR.get(str(data).removeprefix("0x")[:8].lower())
    return entry[0] if entry else None


def decode_call(data: str) -> tuple[str, tuple]:
    raw = bytes.fromhex(data.removeprefix("0x"))
    if len(raw) < 4 or raw[:4].hex() not in _FN_BY_SELECTOR:
        raise ValueError("unknown function selector")
    name, types = _FN_BY_SELECTOR[raw[:4].hex()]
    values = decode(types, raw[4:]) if types else ()
    if encode_call(name, *values) != "0x" + raw.hex():
        raise ValueError("calldata is not canonically encoded")
    return name, tuple(to_checksum_address(v) if t == "address" else v for v, t in zip(values, types))


def decode_return(name: str, data: str) -> tuple:
    values = decode(RETURNS[name], bytes.fromhex(data.removeprefix("0x")))
    return tuple(to_checksum_address(v) if t == "address" else v for v, t in zip(values, RETURNS[name]))


def event_topic(name: str) -> str:
    return "0x" + keccak(text=EVENTS[name]).hex()


def revert_name(data: str | None) -> str | None:
    """'0x...' revert data -> contract error name such as 'RecipientNotAllowed', or None."""
    if not isinstance(data, str) or len(data) < 10:
        return None
    return _ERROR_BY_SELECTOR.get(data[2:10].lower())
