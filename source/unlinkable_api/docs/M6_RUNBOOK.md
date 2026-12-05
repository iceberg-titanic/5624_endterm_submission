# Milestone M6 Live Demonstration Runbook

This runbook documents how to run the live M6 acceptance check (`spec.md` section 11 M6): public EVM testnet deployment, a real OpenRouter test account with minimal credit (rule R8), Tor routing for both the member client and the minter-to-minter peer channel, and structured timing capture (`handshake`, `mint`, `settle`).

## 1. Prerequisites (external to this repository)

1. **Tor daemon** running locally (`socks5h://127.0.0.1:9050`) plus optional Tor hidden services for minters `0` and `1`:
   - Configure `HiddenServicePort 9100 127.0.0.1:9100` for Minter 0 and `HiddenServicePort 9101 127.0.0.1:9101` for Minter 1 in `torrc`.
   - Export `LIVE_PEER_0_ADDR=<minter0>.onion:9100`, `LIVE_PEER_1_ADDR=<minter1>.onion:9101`, and `LIVE_TOR_PROXY=socks5h://127.0.0.1:9050`.
2. **Testnet RPC and funded keys:**
   - `LIVE_RPC_URL`: EVM testnet JSON-RPC endpoint (e.g. Base Sepolia or Ethereum Sepolia).
   - `LIVE_DEPLOYER_KEY`: Funded with testnet native gas (and 6-decimal token balance if `LIVE_TOKEN` is set; otherwise `MockUSD` is deployed and minted automatically).
   - `LIVE_RELAY_KEY`: Funded with testnet native gas for anonymous `requestSession` / `withdraw`.
   - `LIVE_MINTER_SENDER_KEY`: Optional gas key for `attestMint` and `settle` (defaults to `LIVE_DEPLOYER_KEY`).
3. **OpenRouter test account (rule R8):**
   - Create a throwaway test account with minimal credit (e.g. `$1.00`).
   - Create one management key and set `LIVE_OPENROUTER_MGMT_KEY` (passed strictly via stdin to `dealer split`; never passed as a CLI flag or written unencrypted).

## 2. Preflight & Live Execution

```bash
# Check environment and CLI prerequisites:
node e2e/run_live.mjs --preflight-only

# Execute full live M6 flow with release binaries:
node e2e/run_live.mjs
```

Artifacts produced under `e2e/runs/live/` (git-ignored):

- `store-{0..2}.json`, `state-{0..2}.json`, `bundles/bundle-{0..2}.json`, `wallet.json`
- `timings.jsonl` (per-minter structured 2PC phase metrics) and `timings.json` (`handshake_ms`, `x1_ms`, `x2_ms`, `x3_ms`, `tx_ms`, `completionMs`, `mintWallMs`, `settleWallMs`).

## 3. Empirical Checks to Record in M6

Update `docs/M0_VERIFICATION.md` with the observed live answers to M0 items still open:

- **V3:** Whether live `openrouter.ai` `POST /api/v1/keys` and `GET /api/v1/keys` use `Content-Length` or `Transfer-Encoding: chunked`, and list page size.
- **V4 / V5:** Exact management key length and minimum usable key limit / expiry.
- **V6:** Whether Tor exit nodes (`socks5h://127.0.0.1:9050`) succeed for `POST /api/v1/chat/completions` against Cloudflare/OpenRouter.
- **V9:** Exact byte size of `deliveryA` / `deliveryB` calldata from live `openrouter.ai` create responses.
