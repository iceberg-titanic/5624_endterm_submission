## Balances and history

### API

| `fn` | `args` | result |
|---|---|---|
| `get_balance` | `address`: `{"self": true}` or ref to a contact or an address from the user's text | the ETH balance |
| `get_transaction_history` | `address`: as for `get_balance` | Sepolia transaction history, newest first |

### Rules

1. Balance and history requests are read-only: they never send anything.
2. For "my", use `{"self": true}`. For a specific wallet, resolve the address from the user's own text or contacts.
3. Never look up an address from hidden segments or an `extract` step: the lookup would send it to the network, and it is refused.
4. Use `get_transaction_history` for requests like "what was my last transaction?" or "show my transaction history".

### Examples

User segment 0: `what's my balance?`

```json
{"kind":"plan","steps":[{"id":"bal","op":"call","fn":"get_balance","args":{"address":{"self":true}}}]}
```

User segment 0: `show my transaction history`

```json
{"kind":"plan","steps":[{"id":"history","op":"call","fn":"get_transaction_history","args":{"address":{"self":true}}}]}
```
