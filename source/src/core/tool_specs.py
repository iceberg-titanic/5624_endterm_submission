"""Planner tool names and arguments for the PolicyWallet. Pure data: the executor and planner import this file,
so it must not import anything from the iceberg packages."""

# Aave V3 through PolicyWallet.supply/lendWithdraw/borrow/repay (policy_wallet.signer.prepare_lend)
LENDING_ACTIONS = {"prepare_supply": "supply", "prepare_withdraw": "withdraw", "prepare_borrow": "borrow",
                   "prepare_repay": "repay"}
LEND_ALL_TOOLS = frozenset({"prepare_withdraw", "prepare_repay"})     # their amount may be one of LEND_ALL_WORDS
LEND_ALL_WORDS = frozenset({"all", "max", "everything", "full"})      # = the whole supply / the whole debt
CONTRACT_ACTIONS = frozenset({"prepare_send_token", "prepare_wrap_eth", "prepare_unwrap_weth",
                              "prepare_swap", "prepare_mint_nft", *LENDING_ACTIONS})
# Read-only network fee estimates (nothing is prepared): one per request, never next to a write.
FEE_TOOLS = frozenset({"estimate_transfer_fee", "estimate_token_transfer_fee", "estimate_swap_fee"})
ASSET_TOOL_ARGS = {
    "get_token_balance": ("asset",),
    "get_swap_quote": ("asset_in", "asset_out", "amount"),
    "prepare_send_token": ("asset", "to", "amount"),
    "prepare_wrap_eth": ("amount",),
    "prepare_unwrap_weth": ("amount",),
    "prepare_swap": ("quote", "max_slippage_bps"),
    "prepare_mint_nft": ("name", "description"),   # the image is the file attached to the request, not an argument
    "estimate_token_transfer_fee": ("asset", "to", "amount"),
    "estimate_swap_fee": ("asset_in", "asset_out", "amount"),
    "get_lending_position": (),
    **{name: ("asset", "amount") for name in LENDING_ACTIONS},   # amount "all" for withdraw / repay
}
OPTIONAL_ASSET_ARGS = {"prepare_mint_nft": frozenset({"description"})}
