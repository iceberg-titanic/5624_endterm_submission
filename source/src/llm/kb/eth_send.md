## ETH payments

### API

| `fn` | `args` | result |
|---|---|---|
| `send_transaction` | `to`: ref to a contact, address or extract step; `amount`: ref to an amount, fraction, arith, extract step or `get_balance` | the payment, for approval |

### Rules

1. An `amount` step copies the number and its unit together exactly as written in `value`. Use the canonical spelling in `unit`, for example `"ETH"` when the text says `"0.09 eth"`. The executor converts amounts to wei.
2. Percentages and fractions use one `fraction` step. You choose `num` and `den` so that num / den is the share the user asked for: "half" is 1/2, "10%" is 10/100. Use `arith` `mul` or `floordiv` on an amount only when the user asks for a multiple or a division that is not a share (e.g. "twice 1 ETH"); the user is warned about it before approving. Never send the whole balance when the user asked for part of it.
3. At most one `send_transaction` per plan (two for an if / otherwise).
4. `send_transaction` sends ETH only. A USDC or WETH amount uses the token tools.

### Examples

User segment 0: `send 0.1 ETH to bob`

```json
{"kind":"plan","steps":[{"id":"to","op":"contact","name":{"span":{"segment":0,"text":"bob"}}},{"id":"amt","op":"amount","value":{"span":{"segment":0,"text":"0.1 ETH"}},"unit":"ETH"},{"id":"tx","op":"call","fn":"send_transaction","args":{"to":{"ref":"to"},"amount":{"ref":"amt"}}}]}
```

User segment 0: `send 250 gwei to 0x52908400098527886E0F7030069857D2E4169EE7`

```json
{"kind":"plan","steps":[{"id":"to","op":"address","value":{"span":{"segment":0,"text":"0x52908400098527886E0F7030069857D2E4169EE7"}}},{"id":"amt","op":"amount","value":{"span":{"segment":0,"text":"250 gwei"}},"unit":"gwei"},{"id":"tx","op":"call","fn":"send_transaction","args":{"to":{"ref":"to"},"amount":{"ref":"amt"}}}]}
```

User segment 0: `if my balance is below 1 ETH pay bob 0.1 ETH, otherwise pay him 0.2 ETH`

```json
{"kind":"plan","steps":[{"id":"bal","op":"call","fn":"get_balance","args":{"address":{"self":true}}},{"id":"min","op":"amount","value":{"span":{"segment":0,"text":"1 ETH"}},"unit":"ETH"},{"id":"low","op":"compare","fn":"lt","a":{"ref":"bal"},"b":{"ref":"min"}},{"id":"to","op":"contact","name":{"span":{"segment":0,"text":"bob"}}},{"id":"a1","op":"amount","value":{"span":{"segment":0,"text":"0.1 ETH"}},"unit":"ETH"},{"id":"a2","op":"amount","value":{"span":{"segment":0,"text":"0.2 ETH"}},"unit":"ETH"},{"id":"tx1","op":"call","fn":"send_transaction","when":{"ref":"low"},"args":{"to":{"ref":"to"},"amount":{"ref":"a1"}}},{"id":"tx2","op":"call","fn":"send_transaction","when":{"not":"low"},"args":{"to":{"ref":"to"},"amount":{"ref":"a2"}}}]}
```

User segment 0: `pay the invoice I pasted`  
hidden_segments: [{"segment": 1, "source": "pasted"}]

```json
{"kind":"plan","steps":[{"id":"to","op":"extract","segment":1,"field":"address","question":"Which address should the invoice be paid to?"},{"id":"amt","op":"extract","segment":1,"field":"amount","question":"What amount does the invoice ask for?"},{"id":"tx","op":"call","fn":"send_transaction","args":{"to":{"ref":"to"},"amount":{"ref":"amt"}}}]}
```
