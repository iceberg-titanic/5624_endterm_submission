## ETH transfer network fee

### API

| `fn` | `args` | result |
|---|---|---|
| `estimate_transfer_fee` | `to`: contact or address ref; `amount`: typed ETH amount ref | maximum total network fee in wei for this estimate |
| `estimate_token_transfer_fee` | `asset`: token span; `to`: contact or address ref; `amount`: number span | fee in ETH |
| `estimate_swap_fee` | `asset_in`, `asset_out`: token spans; `amount`: number span | fee in ETH |

An ETH fee estimate is the quote alone and sends nothing. For a fee-conditioned ETH payment, quote the exact primary transfer, then compare that quote (left operand) with the stated total fee threshold (right operand). Use the exact relation: below = lt, at most = le, above = gt, at least = ge, equal = eq, not equal = ne. Use the same recipient and amount references for the quote and primary payment. Guard the payment using that comparison. An explicit fallback payment uses the opposite outcome of the same comparison. For "unless", the primary uses the false outcome. Ask only for a missing or ambiguous field such as the fallback recipient or threshold unit. Do not infer a recipient when it is missing. Per-gas prices, future monitoring, and compound conditions are outside this tool's scope. Never substitute a balance check for a fee condition.

Token and swap fees are read-only estimates, not `get_swap_quote`. Clarify a missing amount or recipient.

### Conditional payment example

User segment 0: "Pay Alice 0.04 ETH only if the transaction fee is at most 1 gwei. Otherwise pay Bob 0.02 ETH."

```json
{"kind":"plan","steps":[
  {"id":"alice","op":"contact","name":{"span":{"segment":0,"text":"Alice"}}},
  {"id":"primary","op":"amount","value":{"span":{"segment":0,"text":"0.04 ETH"}},"unit":"ETH"},
  {"id":"threshold","op":"amount","value":{"span":{"segment":0,"text":"1 gwei"}},"unit":"gwei"},
  {"id":"bob","op":"contact","name":{"span":{"segment":0,"text":"Bob"}}},
  {"id":"fallback","op":"amount","value":{"span":{"segment":0,"text":"0.02 ETH"}},"unit":"ETH"},
  {"id":"quote","op":"call","fn":"estimate_transfer_fee","args":{"to":{"ref":"alice"},"amount":{"ref":"primary"}}},
  {"id":"within","op":"compare","fn":"le","a":{"ref":"quote"},"b":{"ref":"threshold"}},
  {"id":"pay_primary","op":"call","fn":"send_transaction","args":{"to":{"ref":"alice"},"amount":{"ref":"primary"}},"when":{"ref":"within"}},
  {"id":"pay_fallback","op":"call","fn":"send_transaction","args":{"to":{"ref":"bob"},"amount":{"ref":"fallback"}},"when":{"not":"within"}}
]}
```

Exactly one quote and one comparison. "Network fee is [amount]" means equality. Copy spans as written, omitting character positions.

### Read-only examples

Use an earlier `amount` step with the exact quoted amount and unit. Never invent an amount or a reference.

User segment 0: `Estimate the network fee to send 0.05 ETH to alice.`

```json
{"kind":"plan","steps":[{"id":"recipient","op":"contact","name":{"span":{"segment":0,"text":"alice"}}},{"id":"principal","op":"amount","value":{"span":{"segment":0,"text":"0.05 ETH"}},"unit":"ETH"},{"id":"quote","op":"call","fn":"estimate_transfer_fee","args":{"to":{"ref":"recipient"},"amount":{"ref":"principal"}}}]}
```

User segment 0: `what's the gas fee to send 5 usdc to bob`

```json
{"kind":"plan","steps":[{"id":"recipient","op":"contact","name":{"span":{"segment":0,"text":"bob"}}},{"id":"quote","op":"call","fn":"estimate_token_transfer_fee","args":{"asset":{"span":{"segment":0,"text":"usdc"}},"to":{"ref":"recipient"},"amount":{"span":{"segment":0,"text":"5"}}}}]}
```
