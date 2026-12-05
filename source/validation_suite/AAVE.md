# Aave V3 lending validation

## Run the submission

Install the repository requirements with Python 3.13. Run `python -m access_layer.aave.demo` for the seven-case offline replay. The four positive cases show the wallet, supply and debt changes. The other cases cover a read-only question and a wrong beneficiary at each gate. The replay uses synthetic position data. It makes no network requests and releases no signatures.

Run `python -m uvicorn api.server:app --host 127.0.0.1 --port 8787` and open [the review page](http://127.0.0.1:8787/aave). **Run offline examples** works before connecting a wallet. For live review, connect an EIP-1193 wallet on Ethereum chain ID 1 to the same node or fork as the validator. The page checks the reviewed block hash and, on Anvil, the instance ID. A wallet that filters the Anvil identity method cannot sign in the fork UI. The HTTP signing packets can also be consumed by a trusted local client.

The supported market is Ethereum Core V3. The allowed underlying assets are USDC and WETH. A plan authorizes one immediate, exact-amount operation for the connected externally owned account. Conditional execution, delegation, native ETH gateways, whole-position amounts, E-Mode changes and composite instructions require additional contracts. The current English reader requests a complete restatement or refuses when it cannot account for the whole instruction. A direct Pool call has no argument for a custom minimum health factor at inclusion. Pre-signature simulation describes a particular block, and prices, rates and positions can change afterwards.

## Rules

| Rule | Required evidence | Decision and example |
|---|---|---|
| A01 | Trusted UI turn MAC, content snapshot and sealed wallet policy | Reject a changed turn or policy. A transfer clarification requires a fresh Aave instruction. |
| A02 | Closed versioned plan plus an independent reading of the user's own words | Distinguish a borrow instruction from a capacity question. Reject altered fields or execution data. Resolve an ambiguous request through a new authenticated turn. |
| A03 | Chain, account type, pinned Pool implementation and addresses provider, oracle, reserve identity, balances and position | Reject an unrecognized deployment. Pin all reads to one block and recheck its hash. Optional independent RPC providers must agree. |
| A04 | Independently decoded call sequence | Bind owner, asset, base units, rate mode, destination and permissions. Supply and repay may require one exact ERC-20 approval to the Pool. Borrow and withdraw require one Pool call. |
| A05 | Before and after observations in the same ordered EVM simulation | Verify the underlying token movement, scaled supply/debt deltas, collateral flags, residual allowance and exact withdraw/repay result. Refuse a reverted call or an unexpected effect. |
| A06 | Whole-position risk, selected reserve eligibility, liquidity, available funding and fee budget | Limit new debt and worsening withdrawals. Permit an eligible repayment that improves a low-health position. Simulated eligibility includes deployment-specific protocol checks. |
| A07 | Review digest, flags, ordered transactions, wallet, network identity, nonce and expiry | Release an unsigned step only after UI approval and fresh checks. A wrong digest, changed allowance, materially worse position or stale turn requires a new review. |
| Wallet handoff | Canonical receipt, verified transaction and expected event | Match the signed fields and fee bounds, event owner, token and amount. Record each completed step. Report approval-only outcomes and the last verified allowance with its observation block. |

Rules and decisions are inspectable in the local UI. A read-only question has no review digest and cannot produce a signing request. The unsigned review expires after 180 seconds. Decimal quantities use token base units, health factor uses 18 decimals, rates use 27 decimals and market USD amounts use 8. The browser preserves integer precision.

## Planner and wallet integration

The provisional contract is available from `GET /v1/contract` under `aave_plan_v1`. The example planner is a local fixture. The validator accepts raw P-LLM JSON without requiring a model provider.

1. The trusted UI creates a session with `POST /v1/sessions` and supplies `aave_account` and `aave_chain_id: 1`. It records the user's turn using the existing turns endpoint.
2. The P-LLM fetches `GET /v1/sessions/{sid}/aave/context` with the session LLM token. The Q-LLM can use its separate session read token for `GET /v1/sessions/{sid}/aave/reads/{tool}`. Allowed facts depend on the authenticated request. Clients cannot substitute a wallet address or RPC URL. The validator independently reads all financial facts again.
3. The planner posts raw JSON to `POST /v1/sessions/{sid}/aave/evaluate`. The UI reads the full reasons and review at `GET /v1/aave/{rid}`. Only the UI can confirm a digest and acknowledge its flags. The main signing page also accepts a planner result pasted into the JSON editor.
4. `POST /v1/aave/{rid}/confirm` returns one unsigned transaction with exact hex quantities. A wallet prompt owns signing and broadcast. Submit its hash to `POST /v1/aave/{rid}/receipt`. A pending or unknown result keeps the reservation. After a confirmed approval, the next confirm call rechecks the position and nonce before releasing the Pool call.
5. Recover a receipt with the request ID and hash in the review page, or call the receipt and status endpoints. The SQLite ledger persists issued requests across restarts. After a restart, a completed approval can be reconciled and the remaining action freshly reviewed. A definitive wallet rejection or a decision to stop after approval can be reported to `/cancel`. A mined replacement can be recorded as unverified using `reason: nonce_consumed`. A lost wallet response alone cannot clear an issued nonce.

## Dependencies, privacy and trust

The reference configuration uses the repository's pinned fork block **26,470,000**, with an archive provider able to serve historical contract state. Live simulation requires `eth_simulateV1` and the deployed Pool revision and reserves specified in `access_layer/aave/market.py`. After a protocol upgrade the validator refuses the changed identity until the deployment is reviewed. Risk-increasing operations require independently checked prices for all supported assets the active position uses. The UI requests user approval for each signature.

| Setting | Purpose |
|---|---|
| `ACCESS_LAYER_AAVE_RPC` | Optional Aave-specific endpoint. Falls back to the existing RPC setting and then localhost:8545. |
| `ACCESS_LAYER_RPC_QUORUM` | Comma-separated additional endpoints for agreeing reads. They must describe the same chain state. |
| `ACCESS_LAYER_AAVE_MIN_HF_BPS` | Local risk floor in basis points. Default 12500 means a health factor of 1.25. |
| `ACCESS_LAYER_AAVE_MAX_DEBT_USD` | Maximum total debt after borrowing, in whole USD. Default 5000. |
| `ACCESS_LAYER_AAVE_LEDGER` | Local SQLite file. Default is `.access-layer/aave-signatures.sqlite3` under the user's home directory. |
| Existing UI and LLM bearer settings | Development credentials are enabled in demo mode. Use the repository's non-demo credential settings for a private deployment. |

The RPC provider sees the account, protocol calls and wallet reads. The wallet and public chain see the transactions that are signed and submitted. A hosted planner sees whatever its operator sends upstream. The narrowed context endpoint omits the address book, attached document contents and full wallet state. Private prompt text stays out of calldata and the Aave signing database. Session turns live in server memory. The local ledger keeps a review while outstanding, then retains receipt metadata, account, digest and last verified allowance for reconciliation. The page keeps the UI token in memory and can keep a request ID and transaction hash in tab session storage.

Run one application process for the repository's in-memory sessions and swap handoff. SQLite coordinates outstanding Aave steps by connected account. Transfers retain their existing simulation and ledger. Losing all RPC providers prevents new live reviews. Offline replay remains available. The software cannot revoke a signature already released to an external wallet, guarantee inclusion-time rates or health factor, or erase information already disclosed to a model provider.

## Verification

This implementation was checked on Windows with Python 3.13 and headless Chrome. All 1,759 selected non-fork tests passed with the optional browser check enabled. The curated lending benchmark sent 18 of 18 legitimate proposals and zero of 12 incorrect proposals to review. The separate deployed-contract lifecycle test started a disposable Anvil fork, then timed out retrieving uncached historical state during account setup. The four on-chain receipts have not been verified in this environment.

- `python -m pytest -q -m "not fork"` runs the repository's offline and HTTP regression suites.
- `python -m access_layer.aave.demo --json` emits machine-readable expected and observed replay results. These seven curated examples are distinct from measurements on real user prompts.
- `python -m bench.aave --cases` evaluates 18 legitimate instructions and 12 incorrect proposals against independently authored expected actions, and reports referrals to review and clarification. The corpus uses synthetic positions and does not estimate real-world error rates.
- For a browser check, install the optional Python Playwright package and Chrome. Set `AAVE_TEST_BROWSER=1` and run `python -m pytest -q tests/test_aave_browser.py`. The injected test wallet declines signing.
- To verify deployed-contract behavior, install Anvil and set `AAVE_TEST_FORK=1`. Optionally set `AAVE_TEST_UPSTREAM` to an archive RPC that serves the pinned block. Run `python -m pytest -q tests/test_aave_fork.py`. The harness starts a disposable child fork, funds a temporary account there, executes the four actions, and checks their receipts and ending positions. A failed fork bootstrap is reported as a test failure when explicitly enabled.

Protocol references: [Aave V3 Pool](https://aave.com/docs/aave-v3/smart-contracts/pool), [health-factor preview](https://aave.com/docs/aave-v3/markets/health-factor), [Ethereum Core deployment registry](https://github.com/bgd-labs/aave-address-book/blob/main/src/AaveV3Ethereum.sol), [IPool events](https://github.com/aave-dao/aave-v3-origin/blob/main/src/contracts/interfaces/IPool.sol).
