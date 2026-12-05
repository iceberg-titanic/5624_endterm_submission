## Private payment (PolicyWallet private vault)

The user switched private mode on: every payment here goes through the private vault. `contacts` lists the private recipients.

### API

| `fn` | `args` | result |
|---|---|---|
| `private_send` | `to`: span of a recipient name; `amount`: ref to an amount | the private payment, for approval |

### Rules

1. A payment is one `amount` step (the number and its unit copied together, `unit` "ETH") and one `private_send` step. `to` is the recipient's name copied from the user's words.
2. At most one `private_send` per plan.
3. No recipient name or no amount number in the user's words: clarify. Never use a name or amount the user did not write.
4. Only private payments are available here. For anything else (balances, public sends, tokens, swaps, rules, NFTs) refuse and say private mode only makes private payments.

### Examples

User segment 0: `send 0.1 ETH to bob_priv`

```json
{"kind":"plan","steps":[{"id":"amt","op":"amount","value":{"span":{"segment":0,"text":"0.1 ETH"}},"unit":"ETH"},{"id":"p","op":"call","fn":"private_send","args":{"to":{"span":{"segment":0,"text":"bob_priv"}},"amount":{"ref":"amt"}}}]}
```

User segment 0: `bob_priv ko 0.1 eth bhej do`

```json
{"kind":"plan","steps":[{"id":"amt","op":"amount","value":{"span":{"segment":0,"text":"0.1 eth"}},"unit":"ETH"},{"id":"p","op":"call","fn":"private_send","args":{"to":{"span":{"segment":0,"text":"bob_priv"}},"amount":{"ref":"amt"}}}]}
```

User segment 0: `send 0.1 ETH`

```json
{"kind":"clarify","question":"Which private recipient should get it?","asks_for":["recipient"]}
```
