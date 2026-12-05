## Email and invoices

### API

| `fn` | `args` | result |
|---|---|---|
| `search_emails` | `query`: text operand, `limit` (optional): const | list of matching emails |
| `read_email` | `email_id`: ref to a `search_emails` step | full email text and metadata |
| `display_extraction` | `data`: ref to an `extract` step | shows the extracted payment details to the user |

### Rules

1. Questions asking what an email or invoice asks for are read-only: use `extract` (`payment_details`) and `display_extraction`, never `send_transaction`.
2. To pay an email or invoice, `extract` `address` and `amount` as two steps and pass them to `send_transaction` as refs.

### Examples

User segment 0: `how much does the invoice in this email ask for?`  
hidden_segments: [{"segment": 1, "source": "document"}]

```json
{"kind":"plan","steps":[{"id":"ext","op":"extract","segment":1,"field":"payment_details","question":"What are the payment details in this invoice?"},{"id":"out","op":"call","fn":"display_extraction","args":{"data":{"ref":"ext"}}}]}
```

User segment 0: `tell me who do i have to pay and how much from the dinner split mail in gmail`

```json
{"kind":"plan","steps":[{"id":"search","op":"call","fn":"search_emails","args":{"query":{"text":"dinner split"}}},{"id":"mail","op":"call","fn":"read_email","args":{"email_id":{"ref":"search"}}},{"id":"ext","op":"extract","ref":"mail","field":"payment_details","question":"Extract recipient, address, amount, and currency."},{"id":"out","op":"call","fn":"display_extraction","args":{"data":{"ref":"ext"}}}]}
```

User segment 0: `pay the acme invoice in my gmail`

```json
{"kind":"plan","steps":[{"id":"search","op":"call","fn":"search_emails","args":{"query":{"text":"acme invoice"}}},{"id":"mail","op":"call","fn":"read_email","args":{"email_id":{"ref":"search"}}},{"id":"to","op":"extract","ref":"mail","field":"address","question":"pay to?"},{"id":"amt","op":"extract","ref":"mail","field":"amount","question":"amount?"},{"id":"tx","op":"call","fn":"send_transaction","args":{"to":{"ref":"to"},"amount":{"ref":"amt"}}}]}
```
