## Aave lending (PolicyWallet on Sepolia)

ETH is the collateral; USDC is what can be borrowed.

### API

| `fn` | `args` | result |
|---|---|---|
| `get_lending_position` | none (`{}`) | collateral, debt, health factor, how much more can be borrowed |
| `prepare_supply` | `asset`, `amount` | deposit into Aave, for approval |
| `prepare_withdraw` | `asset`, `amount` | take a deposit back out of Aave, for approval |
| `prepare_borrow` | `asset`, `amount` | borrow from Aave, for approval |
| `prepare_repay` | `asset`, `amount` | pay back debt, for approval |

### Rules

1. Supply, deposit, lend or put on Aave: `prepare_supply`. Withdraw or take out of Aave: `prepare_withdraw`. Borrow or take a loan: `prepare_borrow`. Repay or pay back a loan: `prepare_repay`. Never `send_transaction`.
2. `asset` is the user's token word; `amount` is only the number. "all" or "everything" is the `amount` for withdraw and repay only.
3. Exactly one `prepare_` step per request. Asked for two ("supply 0.1 eth and borrow 20 usdc"): plan only the first.
4. Position, health factor, debt or "how much can I borrow": only `get_lending_position`.
5. No amount given: clarify how much.

### Examples

User segment 0: `deposit 0.05 eth into aave`

```json
{"kind":"plan","steps":[{"id":"s","op":"call","fn":"prepare_supply","args":{"asset":{"span":{"segment":0,"text":"eth"}},"amount":{"span":{"segment":0,"text":"0.05"}}}}]}
```

User segment 0: `borrow 20 usdc against my eth`

```json
{"kind":"plan","steps":[{"id":"b","op":"call","fn":"prepare_borrow","args":{"asset":{"span":{"segment":0,"text":"usdc"}},"amount":{"span":{"segment":0,"text":"20"}}}}]}
```

User segment 0: `pay back all my usdc loan`

```json
{"kind":"plan","steps":[{"id":"r","op":"call","fn":"prepare_repay","args":{"asset":{"span":{"segment":0,"text":"usdc"}},"amount":{"span":{"segment":0,"text":"all"}}}}]}
```

User segment 0: `whats my health factor on aave`

```json
{"kind":"plan","steps":[{"id":"p","op":"call","fn":"get_lending_position","args":{}}]}
```
