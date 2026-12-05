# C3 (Halmos) and C4 (Slither): triage

Tools: Slither 0.11.6 with crytic-compile 0.4.2, and Halmos 0.3.3 with z3 4.12.6 and yices 2.6.4. Both were installed into a throwaway venv outside the repo, and both ran on the local Foundry build. Commands are in `benchmarks/onchain/README.md`. The raw outputs are `c4_slither.txt` and `c3_halmos.txt`.

## C4 Slither: 55 results on `contracts/src` (2 High, 12 Medium, 25 Low, 16 Informational); no new bug

Slither's line numbers are 8 to 20 lines below the real ones in the CRLF sources, so the results below are cited by function.

| Detector (count) | Where | Verdict |
|---|---|---|
| arbitrary-send-eth (2, High) | `PrivateVault.withdraw` | False positive. The recipient is a public input of the proof, so a front-runner cannot change it (Audit.t.sol `test_HELD_k_recipientBindingFrontRunAndNullifierReuse`, mock verifier). |
| | `PolicyWallet._forward` | False positive. It is called only from the constructor, which forwards gas money to the session key and the guardian the deployer named. |
| incorrect-equality (8, Medium) | `today == spendDay` and the same test in `_recordEthSpend`, `_recordTokenSpend`, `depositToVault`, `remainingToday`, `tokenRemainingToday`, `vaultRemainingToday`, `IcebergNFT.mintsLeftToday` | By design: the day-index comparison of the fixed UTC-day window. The weakness of that window is finding c (C2, and C3 `check_knownViolation_rolling24h`), not the equality itself. |
| uninitialized-local (2, Medium) | `viaSession` in `execute` and `depositToVault` | False positive. Every branch assigns it or reverts. |
| unused-return (2, Medium) | `swap`: `exactInputSingle` amountOut | False positive. The wallet measures the output by its balance delta (`_balanceOf` before and after) and checks that. |
| | `_lend`: `getUserAccountData` | False positive. Only the health factor is used, and it is used. |
| missing-zero-check (4, Low) | `setGuardian(0)` | By design: it removes the guardian, and it is timelocked. |
| | `IcebergNFT` minter in the constructor and `setMinter`; `safeTransferFrom.from` | Low. A zero minter only disables minting, and only the owner can set it. |
| calls-loop (3, Low) | `multicall` delegatecall to self; `PrivateVault._hash` Poseidon per level | Accepted. Self-calls, and a fixed 20 levels. |
| reentrancy-events (1, Low) | `executeQueued` emits after the self-call | Owner-only, and state is updated before the call. Informational. |
| timestamp (17, Low) | every day-window and expiry check | By design. A validator's 15-second skew cannot move a day boundary by more than that. |
| assembly, low-level-calls, cyclomatic-complexity (Informational) | | No action. |

Nothing here is new. The real problems (C2 findings c, d, g, j) are behavioural, and Slither's detectors do not see them.

## C3 Halmos: 6 checks on the daily-window and limit arithmetic; 5 hold, and 1 fails as expected (finding c)

The source is `contracts/test/symbolic/PolicyWalletLimits.t.sol`. Halmos ran on the real PolicyWallet: the session key calls `execute` / `transferToken`, then the views are read.

What is symbolic and what is fixed:
- Symbolic: the limits (any uint128) and the amounts (uint256 for ETH, uint128 for the token).
- Fixed: the timestamps, as four concrete pairs chosen by a symbolic index:
  - same UTC day;
  - the next day;
  - across midnight, 2 s apart;
  - the last second of one day, then the first second of the next.

| Check | Result | Meaning |
|---|---|---|
| `check_ethTwoSendsWithinLimits` | PASS | every successful send is ≤ perTx and ≤ daily; two on the same UTC day sum to ≤ daily |
| `check_ethSendWithinLimitsSucceeds` | PASS | a send ≤ min(perTx, daily) on a fresh day is never refused |
| `check_remainingTodayAfterOneSend` | PASS | `remainingToday()` is daily − v on the same day, and resets to daily on the next |
| `check_tokenTwoSendsWithinLimits` | PASS | same as the first row, per-token limits |
| `check_tokenRemainingTodayAfterOneSend` | PASS | same as `remainingToday`, for `tokenRemainingToday()` |
| `check_knownViolation_rolling24h` | FAIL (expected) | counterexample: perTx = daily = 2^127, sends of 1 wei at 23:59:59 and 2^127 wei at 00:00:01 (2 s apart) or 00:00:00 (1 s apart): daily + 1 in under 24 h |

The solver found this violation of finding c (fixed UTC-day window) with the limits left symbolic. C2's seeded test shows the same thing for a 2 ETH limit.

Limits of this run:
1. Fully symbolic timestamps (256-bit `block.timestamp / 1 days`) were tried first. They had not finished after about 8 minutes of solver time per query (yices) and were replaced by the four boundary pairs. Results therefore hold at those day positions, not at every timestamp.
2. With uint256 token amounts and the remaining-today assertion in the same check, the check timed out (300 s). It was split in two, with uint128 amounts; uint128 is the token-limit type.
3. Only the arithmetic is covered: no owner paths, vault, swaps, lending or mandates. Those belong to C2.
