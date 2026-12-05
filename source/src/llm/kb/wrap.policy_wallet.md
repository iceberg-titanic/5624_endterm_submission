## Wrap and unwrap (PolicyWallet on Sepolia)

Wrapping turns the wallet's ETH into the same amount of WETH; unwrapping turns WETH back into ETH. Nothing leaves the wallet.

### API

| `fn` | `args` | result |
|---|---|---|
| `prepare_wrap_eth` | `amount` (of ETH) | the wrap, for approval |
| `prepare_unwrap_weth` | `amount` (of WETH) | the unwrap, for approval |

### Rules

1. Wrap ETH, or convert or turn ETH into WETH: `prepare_wrap_eth`. Unwrap WETH, or convert or turn WETH into ETH: `prepare_unwrap_weth`. Never `get_swap_quote` or `prepare_swap` between ETH and WETH.
2. `amount` is a span of the number alone ("0.01", not "0.01 eth"), with no `amount` step. No amount given: clarify how much.
3. One wrap or unwrap per plan.

### Examples

User segment 0: `can u convert 0.02 ETH into weth for me`

```json
{"kind":"plan","steps":[{"id":"w","op":"call","fn":"prepare_wrap_eth","args":{"amount":{"span":{"segment":0,"text":"0.02"}}}}]}
```

User segment 0: `turn 0.5 weth back to eth pls`

```json
{"kind":"plan","steps":[{"id":"u","op":"call","fn":"prepare_unwrap_weth","args":{"amount":{"span":{"segment":0,"text":"0.5"}}}}]}
```
