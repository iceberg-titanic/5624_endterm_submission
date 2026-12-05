## Tokens (PolicyWallet on Sepolia)

The wallet holds ETH and USDC. Writes are prepared, not sent: the user approves each one on a card.

### API

| `fn` | `args` | result |
|---|---|---|
| `get_token_balance` | `asset` | the wallet's balance of that token |
| `prepare_send_token` | `asset`, `to`: ref to a `contact` or `address` step, `amount` | the token payment, for approval |

### Rules

1. Token symbols (`asset`, `asset_in`, `asset_out`) are spans of ETH, USDC or WETH. A token `amount` is a span of the number alone ("12.5", not "12.5 usdc"), with no `amount` step.
2. Send, pay, transfer or give USDC or WETH: `prepare_send_token`, never `send_transaction` (that is ETH only). At most one write per plan.
3. Allowances (approvals) are not needed: refuse.

### Examples

User segment 0: `pay alice 12.5 usdc for lunch`

```json
{"kind":"plan","steps":[{"id":"to","op":"contact","name":{"span":{"segment":0,"text":"alice"}}},{"id":"pay","op":"call","fn":"prepare_send_token","args":{"asset":{"span":{"segment":0,"text":"usdc"}},"to":{"ref":"to"},"amount":{"span":{"segment":0,"text":"12.5"}}}}]}
```
