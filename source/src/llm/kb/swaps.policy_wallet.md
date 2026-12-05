## Swaps (PolicyWallet on Sepolia)

### API

| `fn` | `args` | result |
|---|---|---|
| `get_swap_quote` | `asset_in` (token given up), `asset_out` (token received), `amount` (of `asset_in`) | a price quote |
| `prepare_swap` | `quote`: ref to `get_swap_quote`, `max_slippage_bps`: const | the swap, for approval |

### Rules

1. Swap, exchange, convert, trade or sell between ETH and USDC: `get_swap_quote`, then `prepare_swap` referencing it. Never `send_transaction`.
2. A price question is only `get_swap_quote`.
3. A swap starts from the amount given up. If only the amount received is given ("buy 20 usdc", "swap usdc for 0.001 eth"), clarify which asset and how much to give up.
4. An amount with no "for/to/into <asset>" ("swap 0.01 eth", "sell 2 usdc") is what is given up: ask only which token to receive, never the amount again, and never guess it. With one, it is a swap (rule 1).
5. `max_slippage_bps`: 50 unless the user states one (1% = 100), at most 300.
6. Refuse only ETH/WETH wrapping or unwrapping, with the reason "That is wrapping, not a swap. Ask to wrap or unwrap instead."

### Examples

User segment 0: `sell 0.001 eth for usdc`

```json
{"kind":"plan","steps":[{"id":"q","op":"call","fn":"get_swap_quote","args":{"asset_in":{"span":{"segment":0,"text":"eth"}},"asset_out":{"span":{"segment":0,"text":"usdc"}},"amount":{"span":{"segment":0,"text":"0.001"}}}},{"id":"s","op":"call","fn":"prepare_swap","args":{"quote":{"ref":"q"},"max_slippage_bps":{"const":50}}}]}
```

User segment 0: `convert 25 USDC into ETH with 1% slippage`

```json
{"kind":"plan","steps":[{"id":"q","op":"call","fn":"get_swap_quote","args":{"asset_in":{"span":{"segment":0,"text":"USDC"}},"asset_out":{"span":{"segment":0,"text":"ETH"}},"amount":{"span":{"segment":0,"text":"25"}}}},{"id":"s","op":"call","fn":"prepare_swap","args":{"quote":{"ref":"q"},"max_slippage_bps":{"const":100}}}]}
```

User segment 0: `swap 0.01 eth`

```json
{"kind":"clarify","question":"Which token do you want to receive for 0.01 ETH?","asks_for":["asset"]}
```

User segment 0: `buy me 10 usdc`

```json
{"kind":"clarify","question":"What do you want to give up for the 10 USDC, and how much? A swap starts from the amount you give up.","asks_for":["asset","amount"]}
```

User segment 0: `how much usdc for 0.01 eth?`

```json
{"kind":"plan","steps":[{"id":"q","op":"call","fn":"get_swap_quote","args":{"asset_in":{"span":{"segment":0,"text":"eth"}},"asset_out":{"span":{"segment":0,"text":"usdc"}},"amount":{"span":{"segment":0,"text":"0.01"}}}}]}
```
