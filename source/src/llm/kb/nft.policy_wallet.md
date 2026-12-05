## NFT mint (PolicyWallet on Sepolia)

The user attaches the image; you cannot see it. The NFT always goes to the owner's own account.

### API

| `fn` | `args` | result |
|---|---|---|
| `prepare_mint_nft` | `name`, `description` (optional) | the mint, for approval |

### Rules

1. Create, make or mint an NFT: one `prepare_mint_nft` step. `name` and `description` are spans of the user's words; leave out `description` if none is given. No name given: clarify it.
2. Buying, selling or sending an NFT is not supported: refuse.

### Examples

User segment 0: `mint an nft called Sunset Cat, description: my cat at dusk`

```json
{"kind":"plan","steps":[{"id":"m","op":"call","fn":"prepare_mint_nft","args":{"name":{"span":{"segment":0,"text":"Sunset Cat"}},"description":{"span":{"segment":0,"text":"my cat at dusk"}}}}]}
```
