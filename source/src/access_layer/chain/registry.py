"""Pinned registry for swaps on Ethereum mainnet (chain 1), as seen on the local fork.

Nothing here comes from a model, a user or a document. Addresses are Uniswap's and Circle's published
deployments; code hashes were read from the fork at FORK_BLOCK and are checked again before every build and in
Gate 2, so a different contract at a pinned address (or a proxy upgraded behind it) is noticed."""
from __future__ import annotations

CHAIN_ID = 1
FORK_BLOCK = 26_470_000
FORK_URL = "https://ethereum-rpc.publicnode.com"
ZERO = "0x0000000000000000000000000000000000000000"
MSG_SENDER = "0x0000000000000000000000000000000000000001"     # Universal Router: "the caller"
ADDRESS_THIS = "0x0000000000000000000000000000000000000002"   # Universal Router: "the router itself" (mid-route)

USDC = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
WETH = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"

# The user may name only these. WETH is used inside routes, never offered as an asset.
TOKENS = {
    "ETH": {"symbol": "ETH", "address": None, "decimals": 18, "native": True},
    "USDC": {"symbol": "USDC", "address": USDC, "decimals": 6, "native": False},
}
WORDS = {"eth": "ETH", "ether": "ETH", "usdc": "USDC"}

CONTRACTS = {
    "universal_router": "0x66a9893cc07d91d95644aedd05d03f95e1dba8af",
    "permit2": "0x000000000022D473030F116dDEE9F6B43aC78BA3",
    "pool_manager": "0x000000000004444c5dc75cB358380D2e3dE08A90",
    "v4_quoter": "0x52f0e24d1c21c8a0cb1e5a5dd6198556bd9e1203",
    "v4_state_view": "0x7ffe42c4a5deea5b0fec41c94c136cf115597227",
    "v3_quoter_v2": "0x61fFE014bA17989E743c5F6cB21bF9697530B21e",
    "v3_factory": "0x1F98431c8aD98523631AE4a59f267346ea31F984",
    "usdc": USDC,
    "weth": WETH,
    "chainlink_eth_usd": "0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419",
    "chainlink_usdc_usd": "0x8fFfFfd4AfB6115b954Bd326cbe7B4BA576818f6",
    "v3_pool_500": "0x88e6A0c2dDD26FEEb64F039a2c41296FcB3f5640",
    "v3_pool_3000": "0x8ad599c3A0ff1De082011EFDDc58f1908eb6e6D8",
}
CODE_HASHES = {
    "universal_router": "0x6a5f46971b50c6e1b7eef97902311444e479d734e4f80ad88367783cf373fe7f",
    "permit2": "0xc67d1657868aa5146eaf24fb879fb1fdec3d2d493b3683a61c9c2f4fb2851131",
    "pool_manager": "0x785f1014552b7ce7d5fb7d0c970ca60edee94fd00425d7ca21609acac7ce1293",
    "v4_quoter": "0x06de58fa119c5deaa7a667fb92d3894e25d9160e62fb82c8d86d43b47eefe441",
    "v4_state_view": "0xd7947778589cf4aac9a092a4451292a2056380941635ab7006d3c691d8dfd878",
    "v3_quoter_v2": "0x06148f47d0f41a68d3bc970030a7150e5d608cfbc28d372440a2e41ce543d92b",
    "v3_factory": "0x4d7b8525cd5d14343fa67a732fba5b24cddba11620ca88392f4ec6c52f91fd69",
    "usdc": "0xd80d4b7c890cb9d6a4893e6b52bc34b56b25335cb13716e0d1d31383e6b41505",
    "weth": "0xd0a06b12ac47863b5c7be4185c2deaad1c61557033f56c7d4ea74429cbb25e23",
    "chainlink_eth_usd": "0x4b79b5c8aee6da0f7b393e8b53e6265ef7320a1d16184c65bd3841b5aa3d700d",
    "chainlink_usdc_usd": "0xbd6f524cdc4268b6bd1bb6f77a8821faeea9c52ee9e0afa0b6d948ce82c966c2",
    "v3_pool_500": "0xa981b66c747a3d9fa29d7e200d5faaa2826960523d0e5a0df8148e8868c480b4",
    "v3_pool_3000": "0xf2b8b58f95b1471751302e520a0e7c410ce9846ed46020be253dbd25fbb6da11",
}
# Pools the builder may route through: ETH/USDC only, no hooks. A v4 hook runs arbitrary code inside the swap.
POOLS = [
    {"id": "v3-500", "venue": "v3", "fee": 500, "address": CONTRACTS["v3_pool_500"]},
    {"id": "v3-3000", "venue": "v3", "fee": 3000, "address": CONTRACTS["v3_pool_3000"]},
    {"id": "v4-100", "venue": "v4", "fee": 100, "tick_spacing": 1, "hooks": ZERO},
    {"id": "v4-500", "venue": "v4", "fee": 500, "tick_spacing": 10, "hooks": ZERO},
    {"id": "v4-3000", "venue": "v4", "fee": 3000, "tick_spacing": 60, "hooks": ZERO},
]
# Universal Router 2.0 command bytes (Commands.sol) and v4-periphery action bytes (Actions.sol).
CMD = {"V3_SWAP_EXACT_IN": 0x00, "V3_SWAP_EXACT_OUT": 0x01, "PERMIT2_TRANSFER_FROM": 0x02, "PERMIT2_PERMIT_BATCH": 0x03, "SWEEP": 0x04,
       "TRANSFER": 0x05, "PAY_PORTION": 0x06, "V2_SWAP_EXACT_IN": 0x08, "V2_SWAP_EXACT_OUT": 0x09, "PERMIT2_PERMIT": 0x0A, "WRAP_ETH": 0x0B,
       "UNWRAP_WETH": 0x0C, "PERMIT2_TRANSFER_FROM_BATCH": 0x0D, "BALANCE_CHECK_ERC20": 0x0E, "V4_SWAP": 0x10, "V3_POSITION_MANAGER_PERMIT": 0x11,
       "V3_POSITION_MANAGER_CALL": 0x12, "V4_INITIALIZE_POOL": 0x13, "V4_POSITION_MANAGER_CALL": 0x14, "EXECUTE_SUB_PLAN": 0x21}
V4 = {"SWAP_EXACT_IN_SINGLE": 0x06, "SWAP_EXACT_IN": 0x07, "SWAP_EXACT_OUT_SINGLE": 0x08, "SWAP_EXACT_OUT": 0x09, "SETTLE": 0x0B,
      "SETTLE_ALL": 0x0C, "SETTLE_PAIR": 0x0D, "TAKE": 0x0E, "TAKE_ALL": 0x0F, "TAKE_PORTION": 0x10, "TAKE_PAIR": 0x11, "SWEEP": 0x14}

# Swap policy defaults. The sealed copy lives in the wallet state's policy (swap/state.py) and is MAC'd.
SWAP_POLICY = {
    "tokens": ["ETH", "USDC"],
    "per_swap_usd": "500",
    "daily_swap_usd": "1000",
    "default_slippage_bps": 50,
    "max_slippage_bps": 100,
    "max_price_impact_bps": 100,
    "max_oracle_deviation_bps": 150,
    "max_worst_case_bps": 250,          # the bound itself (minimum output / maximum input) against the oracle price
    "oracle_max_age_s": 86_400,
    "deadline_s": 300,
    "gas_reserve_eth": "0.005",
    "max_gas_per_tx": 600_000,
    "max_fee_gwei": 200,
    "gas_to_notional_flag_bps": 300,
    "duplicate_window_s": 600,
    "send_after_swap": True,
}
