# Iceberg Wallet

A wallet panel inside the Iceberg Streamlit app. Connect MetaMask to send test ETH or a supported test token, copy your receive address, see your balance, or look up the status of a transfer. Swaps are not part of this version.

## Run it

From this folder, with Node.js 22.18 or newer:

```sh
npm ci
npm run build
```

Open Iceberg in a browser with the MetaMask extension and expand **MetaMask and Sepolia history**. In MetaMask, switch to **Sepolia** or add **Local Anvil**. For Local Anvil, start `anvil` with its default settings and add a network with RPC URL `http://127.0.0.1:8545`, chain ID `31337`, and currency symbol `ETH`. Use a dedicated test account funded on the chosen test network. Never use Anvil's public development keys for real funds.

- **Local Anvil:** ETH works immediately on a funded account. To test token sends locally, deploy a six-decimal test ERC-20 and set `VITE_LOCAL_TOKEN_ADDRESS` in `.env.local`, then rebuild the wallet and restart Streamlit. It will appear as `DEMO`.
- **Sepolia:** ETH and [Circle's test USDC](https://developers.circle.com/stablecoins/usdc-contract-addresses#testnet) are supported. You need test ETH for network fees even when sending USDC.
- **Mainnet:** Not supported. The app never asks MetaMask to change networks for you.

Run `npm test` to verify behavior with a simulated MetaMask provider. Run `npm run build` to type-check and build the Streamlit wallet component in `dist/`.

## How the pieces fit

- `src/drafts.ts` defines the shared payment draft and turns it into an ETH or ERC-20 transfer. It does not touch the wallet.
- `src/payments.ts` checks network, balance, and fees before opening the one-time MetaMask confirmation. A preview expires after two minutes or is discarded if the form, account, or network changes.
- `src/wallet.ts` is the MetaMask adapter. MetaMask handles private keys and signing. Reads use the selected wallet network; status checks pause if you switch networks.
- `src/main.ts` mounts the Streamlit wallet component to the other modules. An explicit send or agent approval opens the transaction confirmation in MetaMask. There is no HTTP signing endpoint, external AI connection, or analytics.

### On-chain transaction history API

Start your own Ethereum node, then run the standalone, read-only history server. Neither the browser nor MetaMask needs to be open. The server indexes blocks and token transfer logs in the background, storing the results in `.wallet-data/history.sqlite` using Node's built-in SQLite. It resumes from its last saved block after a restart, updates as blocks arrive, and removes activity from replaced blocks after a chain reorganization. Lookups read SQLite and fetch missing receipts only for transactions on the returned page. If a receipt is unavailable, the transaction remains visible with unknown status and a null fee. Without settings it reads Sepolia through the local RPC Handler that the Iceberg app starts (`rpc-handler/`, `http://127.0.0.1:8000/rpc`, chain 11155111). For Local Anvil, set `HISTORY_RPC_URL` and `HISTORY_CHAIN_ID=31337`:

```sh
HISTORY_RPC_URL=http://127.0.0.1:8545 HISTORY_CHAIN_ID=31337 npm run history:api
curl 'http://127.0.0.1:8787/api/transaction-history?address=0x1111111111111111111111111111111111111111&chainId=31337'
curl 'http://127.0.0.1:8787/api/history-index-status'
```

Search Sepolia activity from the wallet panel in Streamlit or ask the agent for your transaction history. Leave the manual address blank to use the connected Sepolia account. Select **Next · Older transactions** to continue from the last searched range. Streamlit queries the local API on the server side. Set `HISTORY_API_PORT` in both processes when using a custom port.

For a repeatable Sepolia setup, copy `history.env.example` to `.env.history.local`, replace the placeholder with your Sepolia RPC URL, and run `npm run history:api`. That local settings file is ignored by Git. Restart the server after changing settings. Exported shell variables take precedence over the file, so unset old values or use a new terminal if needed. The status response reports the actual `rpcChainId` separately from the saved index `chainId`. With `HISTORY_CHAIN_ID` set, the index refuses to write data from a different chain.

- Required: `address`, `chainId`.
- Optional: inclusive `fromBlock` and `toBlock`, inclusive `startTimestamp` and exclusive `endTimestamp` (Unix seconds), and `blocksPerPage` (default 30, max 100 for standard RPC scans).
- Pass `nextCursor` as `cursor` with the same filters. A standard RPC scans older blocks a page at a time, so empty pages can have a next cursor.
- The background index scans the newest `HISTORY_WINDOW_BLOCKS` blocks (default 500) in batches of `HISTORY_BATCH_SIZE` (default 10). `index.coverage` reports the recent window. `scanned` reports the range covered by the current lookup.
- An Alchemy Sepolia endpoint uses its account transfer index for historical ETH and ERC-20 activity. The same endpoint receives the queried address. Set `HISTORY_REMOTE_LOOKUP=0` to use the standard block scan. The standard scan sends the address as a token-log filter during older lookups. Historical pages are saved in SQLite and can be displayed with a stale-data notice if the provider is unavailable.
- A transaction can appear as both a top-level transaction and an ERC-20 transfer event. Historical provider results reflect its indexed transfer coverage. Pending activity, internal ETH transfers, NFTs and staking withdrawals are outside the lookup.

### Browser-only transaction history

History automatically records sends made through Iceberg Wallet after history was added. **Add a past transfer** imports a mined ETH or supported ERC-20 send by hash on the active account and network using MetaMask's node. No signature or explorer API is needed. It does not scan for incoming transfers or activity from other apps. Entries stay in this browser at this site's address (including its hostname and port). Clear local history removes entries for the current account and chain without changing on-chain activity.

`getTransactionHistory(account, chainId, { startTimestamp, endTimestamp, limit, cursor })` is a local read, not a web endpoint. The UI supplies the connected account and chain. With no filters it returns the newest 20 sends. Dates use submission time for sends recorded by Iceberg Wallet and mining time for imported sends. Both timestamps are optional Unix milliseconds; the start is inclusive and the end is exclusive. The date selector includes the whole “Through” day in the browser’s local time. Pass the returned `nextCursor` with the same filters to load older sends.

Clicking a row calls `getTransactionDetails(chainId, hash)` using the active network in MetaMask. It looks up the transaction and receipt and calculates the actual execution fee from the receipt. It does not prompt for a signature. If the node cannot be reached, the saved submission still shows in the detail view, but the fee and status are unavailable.

### Connect in Iceberg

In **MetaMask and Sepolia history**, select **Connect MetaMask**. For an agent transfer, select **Approve transfer** in Streamlit to open the confirmation in MetaMask. To enter a payment yourself, expand **Send manually** and select **Send with MetaMask**.
Browser-saved transfers belong to the Streamlit origin. Use **Add a past transfer** to recover a previously sent payment by hash.
