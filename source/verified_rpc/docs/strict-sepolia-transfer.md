# Strict Sepolia EOA transfer fixture

The standalone crawler baseline is `48b5f68f637618b2ad7745bdd57732355dea8ab6`. The first scope is a Sepolia EIP-1559 ETH transfer with positive value, empty calldata and access list, a non-delegated EOA sender, and an EOA or proven-absent recipient. The disposable fixture key has funds in the synthetic trie. The fixture enters through `prepare_transfer` and `execute_transfer` in `src/evm/strict_transfer.rs`.

The standalone wallet smoke entry point is `scripts/sepolia_tools.py::submit_test`. It signs a type 2 draft with `Account.sign_transaction` and submits through `eth_sendRawTransaction`. The native Iceberg PolicyWallet payment has its own fixture below.

## Baseline

Tests ran from an archive of the exact commit under Ubuntu WSL with Cargo and rustc 1.100.1 and Python 3.12. Cargo used the default test profile and the local lockfile and dependency cache. The Python RPC tests used a dev-profile crawler, a temporary SQLite journal, loopback-only mock endpoints, and no public peers.

| Command | Passed | Failed | Skipped |
| --- | ---: | ---: | ---: |
| `cargo test --locked --offline` | 154 | 0 | 0 |
| `python3 -m unittest discover -s scripts -p 'test_*.py' -v` | 48 | 0 | 0 |

Windows PowerShell lacked Cargo for `cargo test --locked` and `eth_account` for `test_dashboard`, `test_transaction_queue`, and the two signing tests in `test_tools`. Ubuntu WSL supplied Cargo and its cache, and a temporary dependency directory supplied `scripts/requirements.txt`. A temporary `target` directory enabled screenshots in `test_missing_key_is_masked_and_session_only`, `test_network_selection_confirms_and_returns_restart_request`, and `test_workspaces`. A local `.exe` alias for the Linux crawler enabled the 15 `test_rpc_server` integration tests. These environment blockers were resolved for the baseline run.

The Rust baseline exercised the finalized header archive, hash-linked peer log history, SNAP proofs, BAL healing, reorgs, eviction and local REVM execution. Concurrent archive and large-log workload measurements remain part of live qualification.

## Fixture configuration

| Setting | Effective value |
| --- | --- |
| Chain | Sepolia, `11155111`, post-Amsterdam synthetic headers |
| `execution_rpc_enabled` | `false` |
| `state_rpc_url`, `proof_rpc_pool` | Unset, empty |
| `provisional_tip`, `forward_over_budget` | `false`, `false` |
| `snap_enabled` | `true`, one controlled SNAP/2 peer |
| Estimate freshness | One block of lag, with the existing 30-second publication limit |
| Storage and chain source | Temporary SQLite, synthetic verified publication at the existing `StateView` boundary |
| Final phase | Fresh REVM overlay for each probe and a database with access only to prepared facts |

## Fixture results

The focused transfer fixture recorded 10 preparation peer attempts and zero final-phase outbound attempts. At the pinned block, the gas estimate was 21,000 for the existing EOA and 207,391 for creating the proven-absent recipient. The fixture rejected the unknown recipient, missing fee-recipient coverage, the wrong sender nonce, a provisional head, and a review whose block was removed by a reorg. A verified advance of one block preserved the eligible pin.

## Independent replay

Exact independent replay is blocked. The local client checks did not find a Geth or other independent execution binary, and Docker's local Linux engine was unavailable. The outcome and gas estimates against the exact synthetic state root and block environment therefore remain unverified by an independent client. The earlier Geth 1.17 Sepolia vectors cover the same transfer shapes.

## Strict raw submission

Set `strict_review_enabled = true` and `execution_rpc_enabled = false` in the Sepolia crawler profile. Strict mode requires local execution, guarded relay and an unset simulation backend. Call `crawler_prepareTransfer` with two positional parameters, the sender and a finalized type 2 draft with `chainId`, `nonce`, `gas`, `maxFeePerGas`, `maxPriorityFeePerGas`, `to`, `value`, `accessList`, and `input`. The response supplies the version, sender, canonical draft, signing hash, verified block hash and gas results. The wallet signs the returned draft and submits the signed bytes through `eth_sendRawTransaction`.

The review lasts at most 20 seconds and remains subject to the verified pin's freshness, canonicality and prepared coverage. The crawler checks the recovered signer and all encoded type 2 transaction fields. The relay rechecks validity at activation, batch handoff and pooled-body serving.

SQLite commits the signed hash, submission history and nonce reservation as one operation. A retry with the same hash acknowledges that operation without requeueing, including after reopening the journal. An acknowledgement records local admission. Peer delivery after a crash between the journal commit and first network handoff remains unknown.

Run both deterministic gates with `cargo test --locked --offline strict_ -- --nocapture`. A second peer received the exact approved signed bytes over loopback RLPx. Changed, wrong-signer, expired, orphaned and unreviewed submissions produced no delivery. Concurrent duplicates and retries after journal reopen yielded one recorded operation and one delivery. The Python HTTP test verified that RPC and queue submissions both require a review.

The updated crawler passed all 156 locked Rust tests and all 49 Python tests. Live Beacon and peer qualification, Iceberg integration and release soak remain pending.

## Native Iceberg payment

The local Iceberg checkout was on `v2_agent` at `2451f610`. The native PolicyWallet signer and contract came from the local `Iceberg2.0-RPC (1).zip` archive at `90d26872cda0913debb05485ad6c4ea367da32cc`.

- Review starts in `src/policy_wallet/agent.py:128`. `SessionSigner.prepare_send` checks local policy and the contract's allowlist and daily budget, builds the type 2 draft, and registers `policy_wallet_send` with an unsigned signing hash and approval digest. See `src/policy_wallet/signer.py:328,373,393`.
- The native approval handler passes the pending ID, digest, and password to `SessionSigner.approve_and_send`. The signer validates the digest, unlocks the session key, rechecks authorization and nonce, signs, and decodes the result to compare the full draft and expected ABI call. It records the signed hash before calling `Rpc.send_raw`, which invokes `eth_sendRawTransaction`. See `src/iceberg_engine/payments.py:314`, `src/policy_wallet/signer.py:764,894`, and `src/policy_wallet/rpc.py:316`.
- The outer transaction is Sepolia chain `11155111`, type `0x2`, from the session key to the PolicyWallet address with zero outer value and an empty access list. The 68-byte input is `0x3b89bb86` followed by the ABI-encoded 32-byte recipient and 32-byte wei amount. `PolicyWallet.execute(address,uint256)` debits the contract's balance and sends ETH with empty inner calldata. The session key pays the outer transaction fee.

The captured payment was produced by the archive's actual prepare, approval, signing and raw submission methods using a disposable key and an in-memory RPC stub. The stub supplied nonce 4, gas limit 180,000, a 20-wei fee cap and a 2-wei priority fee. The synthetic wallet is `0x9090909090909090909090909090909090909090`. The recipient is the existing EOA `0x9191919191919191919191919191919191919191` and the amount is 5,000 wei. The signed hash is `0xb4df4603f5ce62ce8183a240de4512388fd965009aa6761cc92c28f8176dcc48`. The fixture replays those signed bytes in REVM. The pinned contract runtime is from `contracts/artifacts/PolicyWallet.json`, compiled with solc 0.8.24. Its Keccak-256 is `0xf14725951a3e67212d9bf5f18225ae40760f9cd1564cd64d3001cf2b62e85551`.

Verified preparation needs the session EOA account and nonce, the wallet account and runtime code, the recipient and fee-beneficiary accounts, and the pinned block's chain rules, timestamp, gas limit and base fee. The session path reads wallet storage slots 0 for the owner, 1 for the session key and expiry, 2 for per-payment and daily limits, `keccak256(abi.encode(recipient, uint256(3)))` for the allowlist, 4 for the UTC-day spend counter and reentrancy lock, and 6 for the paused flag. A production scope for recipients with code would need to cover the inner call's own dependencies.

The dedicated contract fixture is test-only. Strict raw admission remains scoped to EOA transfers. Independent replay still requires a compatible local client. Windows and WSL client checks and the Docker image-cache check did not provide one.

Run the fixture with `cargo test --locked --offline policy_wallet_native_payment -- --nocapture`. At synthetic block `0x757ea26a43b302b75eebe2ca3a7691a6c779922dcac673e29dd4ae7dcbf7939d`, REVM used 55,527 gas and estimated 57,939 gas. The test verified the wallet debit, recipient credit, daily-spend update, and indexed `Executed` event. It also verified the `WalletPaused()` revert against a separate proven state and a host error when the prepared allowlist slot was unavailable. Final simulation and gas probes made zero outbound attempts. The full locked Rust suite passed 157 tests, including the standalone EOA and loopback admission fixtures.

All 49 Python tests passed on rerun against the rebuilt crawler. The first run timed out in `test_interrupt_exits_promptly`, which passed on rerun.

## Operation registry (W3)

`src/evm/operations.rs` holds a versioned registry (`REGISTRY_VERSION = 1`). `crawler_prepareOperation(sender, draft)` resolves a draft to one approved operation and returns `operation` and `registryVersion` with the existing review fields. `crawler_prepareTransfer` remains an alias.

| Operation | Match | Proven before review |
| --- | --- | --- |
| `eth_transfer_v1` | empty calldata, positive value, EOA or proven-absent recipient | sender, recipient, fee beneficiary |
| `policy_wallet_execute_v1` | `to` in `strict_policy_wallets`, selector `0x3b89bb86`, 68-byte calldata, zero outer value, clean address word | the above plus the wallet account (runtime code hash pinned to `0xf147…5551`) and slots 0, 1, 2, `keccak(recipient . 3)`, 4, 6 |

Set `strict_policy_wallets = ["0x…"]` next to `strict_review_enabled = true`. Any other target, selector, chain, access list or wallet code is `unsupported_scope`.

`PreparedState` replaces the account-only database. An account mapped to `None` is verified absent. An account, slot or block hash that was not proven is a host error, never zero. The final phase and every gas probe use a fresh overlay over this state.

Error messages begin with a stable reason: `unsupported_scope`, `no_fresh_verified_state`, `review_expired`, `review_orphaned`, `missing_coverage`, `peer_data_unavailable`, `execution_reverted`, `execution_failed`, `nonce_occupied`, `delivery_unknown`.

A creating payment costs more gas than an existing recipient. In the fixture the signed 180,000 gas limit is too low for a proven-absent recipient (239,127 used, 242,192 estimated), and the review reports that as `execution_failed`.

## Delivery state and nonce conflicts (W0)

`strict_operations.state` is `staged`, `handed_off` or `delivery_unknown`. The relay reports a reviewed transaction once its bytes are given to a peer session, and the journal records it within one second. When the journal opens, any `staged` row becomes `delivery_unknown`. A retry of the same signed bytes for such a row is refused with `delivery_unknown` until a fresh review of the same draft passes; then it is staged and relayed once. A different transaction for an occupied sender nonce is refused with `nonce_occupied`. There is no replacement path in v1; recovery is manual.

## Beacon endpoint order

A Beacon endpoint that fails is tried after the healthy ones for 30 seconds, so a dead primary costs one timeout per cooldown instead of one per request. The first-start checkpoint still comes only from the primary.

## Relay guard and readiness

With `strict_review_enabled`, `Relay::stage` refuses any unreviewed local transaction, so the only local way into the relay is `stage_reviewed`. `eth_sendRawTransaction` is the only RPC that accepts raw bytes. `crawler_operationReadiness(sender, draft)` reports `ready`, `unsupported`, `stale`, `missing_coverage` or `would_fail` with a reason, without issuing a review. It is on demand; a background worker that keeps declared operations ready is not built.

## Availability and footprint (W1, W5)

- `crawler_availability`: every second is attributed to one cause (`serving`, `no_peers`, `beacon_stale`, `no_header_or_bal`, `applied_lag`, `integrity_quarantine`). It also reports zero-supplier time and episodes for header/BAL and SNAP, serving time without a SNAP peer, SNAP and eth pool overlap, a head report that keeps consensus freshness, applied-head lag and `operation_ready` separate, and the dial backoff state. Discovery and dial failures are not yet separated from `no_peers`.
- Dial backoff (`src/dial_backoff.rs`): saved SNAP peers are redialed at most four per round and only when due. A dial that produces no session backs off from 20 s to 10 min. `TooManyPeers` backs off 5 to 30 min. A useless or incompatible peer is left alone for an hour. A session of 60 s or more clears the penalty.
- `discovery_dns_https_fallback_urls` adds resolvers tried in order. Static TCP seeds are the existing `bootnodes` setting; no peer list was added because none could be verified from here.
- `crawler_footprint`: bytes by component (state and header archive including WAL and SHM, layer journal, transaction journal, peer books, checkpoint) with peaks and a 1 GiB flag. In-memory staging and retained readers are not counted.

## Complete storage at a served root (W2)

When the newest root is not served, complete storage is verified in full at the newest recent ancestor root a peer serves (depths 1, 2, 4, 8, 16, 32, 64, 100) and published at that block. The verified access-list layers above it carry the coverage to the target. Success is reported only when the target snapshot is complete, so a lifecycle wipe in between never yields completeness. No proof at the target's own root is needed. This relies on each block's access list being complete, which the header commits to.

## Durability tests (W5)

Fault hook (`fail_next_commit`) now covers `flatten` and `learn`. Tests reopen the SQLite file as a restart would and check that a failed commit leaves neither slots nor completeness, that a failed wipe keeps coverage and a committed wipe ends it, and that a reset hides the older epoch's coverage. Layer tests cover coverage learned on an abandoned branch (a late proof for the orphaned block is discarded), layers staying bounded through a finality stall with a reorg below the disk layer refused, and pinned readers seeing their own branch or an explicit expiry across a reorg and flatten. Readiness is never persisted: reviews live in memory, so after a restart a retry is `delivery_unknown` until a fresh review passes.

## Independent replay (W3.6)

`REPLAY_EXPORT_DIR=<dir> cargo test policy_wallet_native` writes the exact pre-state, block environment and signed bytes of the paid and paused cases in `evm t8n` format, with the crawler's own status, gas and post-state. `scripts/geth_replay.py <dir> --evm <path>` replays them and exits non-zero on any difference. The binary is a pinned `geth-alltools` release kept outside the repo (`geth-alltools-linux-amd64-1.17.10-1df30b18`, MD5 checked against the download server's header: `+HH0oAk6ouGQyeLNoNPcZQ==`; sha256 `f991c32e5b7bb68db97a1b06d50c7c06f6aa9ae84d8f6f9b2301dc02cad2a7cf`).

Result at the Amsterdam fork: the PolicyWallet payment matches (status 1, 55,527 gas, wallet and recipient balances, slot 4) and the paused case matches (status 0, 35,078 gas). The script stubs the system request contracts Geth runs after every block (EIP-7002, EIP-7251 and the two builder queues); none touches the transaction. Only the payment and revert cases are replayed. Gas estimates and the proven-absent and plain-transfer cases are not yet compared against Geth.

## Readiness worker (W3.4)

`strict_watch = [{ sender, to, recipient }]` declares operations to keep prepared. Every 6 seconds the crawler prepares each one (acquiring and learning its accounts and slots ahead of any wallet request) and records `ready`, `stale`, `unsupported` or `missing_coverage` with a reason, readable through `crawler_watchedOperations`. Readiness is rebuilt from verified state after a restart and never persisted. The watch drafts are never signed or relayed. Invalidation relies on each cycle re-proving against the current verified pin; a code, delegation or structural-slot change makes the next cycle report `unsupported` or `stale`, but there is no event-driven invalidation between cycles.

## Iceberg integration (W6, partly)

- Wallet RPC use: every method on the PolicyWallet payment path (`eth_chainId`, `eth_getBalance`, `eth_getBlockByNumber`, `eth_call`, `eth_estimateGas`, `eth_maxPriorityFeePerGas`, `eth_getTransactionCount`, `eth_getCode`, `eth_blockNumber`, `eth_sendRawTransaction`, `eth_getTransactionReceipt`) is implemented by the crawler. Filters and a few other methods used elsewhere in the app are not.
- `docs/iceberg-integration/` holds `strict_review.py` (client), `test_strict_review.py` (6 tests against a stub crawler, passing) and `signer-strict.patch`, a diff against `src/policy_wallet/signer.py` of the `Iceberg2.0-RPC` archive (`90d2687`). With `ICEBERG_STRICT_REVIEW=1` the signer asks `crawler_prepareOperation` for the exact transaction it built, requires the same signing hash and sender, and asks `crawler_validateTransferReview` again right before it decrypts the key. The patch has not been applied to any repository: the local `Iceberg2.0` checkout (`v2_agent`) does not contain the PolicyWallet code.
- `config.iceberg.sepolia.strict.toml` is the strict profile (no execution endpoint, own state directory). A test checks that it parses and that no execution or proof endpoint remains after the policy is applied.
- Smoke run of the strict binary with no reachable peers (UDP blocked in this environment): it starts, logs no execution-endpoint hostnames, answers `eth_chainId`, refuses `eth_call` with "execution RPC is disabled and the request was not forwarded", reports an unsupported target as `unsupported_scope`, reports the approved wallet payment as `stale` / `no_fresh_verified_state`, and attributes all downtime to `no_peers`.
- Not done: applying the patch in a real checkout, running the app UI, a funded Sepolia payment, and per-process traffic capture of app, access layer and crawler.

## Milestone verification, 2026-11-30 (all local, no public network)

**1. Native PolicyWallet payment through the strict endpoint: passed.** `docs/iceberg-integration/e2e_strict_payment.py` runs the app's own `SessionSigner` (archive `90d2687`, patched with `signer-strict.patch` in a fresh isolated copy) against the crawler's real HTTP router. The router is served by the ignored Rust test `serve_strict_endpoint_for_an_external_wallet` over a synthetic Sepolia chain with the approved PolicyWallet deployed. A second local RLPx peer stands in for the network. The session key is generated by the harness and holds nothing. Result: 11 of 11 checks passed (`docs/iceberg-integration/e2e-report-2026-11-30.json`). The wallet's own reads, fees and nonce all worked against the strict endpoint; the crawler reviewed the exact transaction (`policy_wallet_execute_v1`) before signing; the same unsigned hash went through review, signing and relay. Not covered: a receipt and reconcile after inclusion (the synthetic chain mines nothing), the app UI, and real peers.

**2. Review invalidated between worker cycles cannot authorize signing or relay: passed.** Harness: after a review, a reorg replaces the tip. The signer refuses before the key is used (`review_orphaned`, "nothing was signed", no `submitting` audit event). The same transaction signed outside the wallet is refused by the crawler. With the invalidation between signing and relay, the crawler refuses the bytes (`review_orphaned`) and the peer receives nothing. Crawler test (both operations): the watch worker's last report still says `ready` for the old block after the reorg, but `crawler_validateTransferReview` and `eth_sendRawTransaction` refuse it, and the next cycle reports the new head.

**3. Approved bytes reach a second local peer: passed.** The peer received exactly one transaction whose bytes equal the signed bytes (hash `0x05d6…78e4` in the recorded run), it decodes to `execute` on the PolicyWallet at nonce 4, and a retry of the same bytes was acknowledged without a second relay. Bytes refused after invalidation were never delivered. The refused and the later accepted bytes were identical, so a refusal does not poison the journal.

**4. Geth comparisons on the same state: passed.** Geth 1.17.10 at the Amsterdam fork, five cases, each compared on status, gas used and post-state balances and storage:

| Case | Status | Gas used | Estimate (crawler) | Geth minimal gas limit |
| --- | --- | ---: | ---: | ---: |
| plain transfer, existing recipient | 1 | 21,000 | 21,000 | 21,000 (equal) |
| plain transfer, proven-absent recipient | 1 | 204,600 | 207,391 | 204,600 (estimate 2,791 above) |
| PolicyWallet payment, existing recipient (captured signature) | 1 | 55,527 | 57,939 | not varied |
| PolicyWallet payment, proven-absent recipient | 1 | 239,127 | 242,192 | 241,315 (estimate 877 above) |
| PolicyWallet paused | 0 (revert) | 35,078 | none | n/a |

Estimates succeed in Geth at the estimate and are never below Geth's minimum. Where they differ they are conservative by the amounts shown. The estimate for the captured-signature payment is not compared, because its gas limit cannot be varied without the original key.

**5. Staged-byte cap: passed.** `snap::MAX_STAGED_BYTES` (8 MiB, 64 KiB under test) bounds the bytes received by one complete-storage acquisition across all pages and pivot moves, with a typed `StagedBytesExceeded` error. A test with a 2,000-slot contract (well inside the slot budget) stops with that error on both the target-root path and the ancestor path, and publishes no completeness.

**6. Transaction-journal and header-archive crash tests: passed.** Journal: a failure injected at each statement of a strict admission (insert of the operation, insert and update of the transaction row, insert of the nonce floor) leaves no partial operation; an admission in flight at a kill (database and write-ahead log copied mid-transaction) is absent after recovery; a committed one is `delivery_unknown` after restart; a failed handoff record leaves the state `staged`, never wrongly `handed_off`. The statement-failure test was flaky when it reused one trigger name across iterations (11 of 30 runs failed); with a distinct trigger per failure, created and dropped on a dedicated connection, it passed 30 of 30, and the other crash and kill tests passed 30 of 30 each. Archive: a failure halfway through a batch leaves the run unchanged and the archive resumes to one linked run after restart; an uncommitted batch is absent after a kill, with a control showing the same copy does hold committed rows.

## Status of this revision

Rust: 188 passed, 0 failed (`cargo test --locked --offline`, WSL). Python: 49 passed, 0 failed against the rebuilt binary. The PolicyWallet operation passes the same loopback admission suite as the plain transfer: no review, expired, orphaned, mutated, wrong signer, restart, duplicate retry and one delivery to a second peer. Not built or not verified: independent Geth replay, proactive readiness worker, adversarial pivot fixtures beyond those listed, crash injection at each commit boundary, deep reorg and finality stall fixtures, Iceberg integration, live qualification and the 24-hour run.
