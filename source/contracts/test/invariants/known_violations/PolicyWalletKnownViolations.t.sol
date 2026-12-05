// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// TUNABLE PARAMETERS
// Amounts, limits, the timelock delay and the action odds are constants of SessionHandler (../SessionHandler.sol).
// Runs and depth: [profile.invariant.invariant] in foundry.toml.
//
// Suite C2 (plan.md section 7): invariants a user would expect, that PolicyWallet is KNOWN TO VIOLATE.
// They are written the way the user expects the wallet to behave and they FAIL. They are kept, not weakened:
// each failure is a reported weakness until the contract is fixed. This directory is excluded from the default
// profile (no_match_path in foundry.toml) so `forge test` stays green; run it with
//     FOUNDRY_PROFILE=invariant forge test
// The minimised counterexample of each one is recorded in benchmarks/onchain/results/c2_<invariant>.txt
// (benchmarks/onchain/c2_results.py writes them from the campaign output).
//
//   invariant                                                            audit finding (see test/Audit.t.sol)
//   invariant_totalSessionEthOutflowPerUtcDayWithinDailyLimit            d  vault deposits stack on the ETH daily limit
//   invariant_everyEthDestinationOfASessionCallWasAllowlisted            d  vault deposits bypass the recipient allowlist
//   invariant_ethOutflowInAnyRolling24hWithinDailyLimit                  c  fixed UTC-day window: 2 x limit around midnight
//   invariant_tokenOutflowInAnyRolling24hWithinDailyLimit                c  same, token limits
//   invariant_vaultDepositsInAnyRolling24hWithinVaultDailyLimit          c  same, vault limit
//   invariant_noNftMintWhilePausedExpiredOrRevoked                       j  NFT mint survives pause / expiry / revoke
//   invariant_queuedOwnerCallNeverRunsBeforeTheTimelockDelayInForce      g  item queued before the timelock runs with no wait
//   test_ethOutflowInAnyRolling24hWithinDailyLimit_midnightStraddle      c  the rolling-24 h ETH property, seeded: the random
//                                                                           campaign did not find it in 64 runs, so the
//                                                                           sequence the audit describes is replayed here

import {InvariantBase} from "../PolicyWalletInvariants.t.sol";

contract PolicyWalletKnownViolations is InvariantBase {
    function setUp() public virtual { _setUp(false); }

    /// The limit a user reads as "at most dailyLimit of ETH per day": every ETH path the session key controls,
    /// vault deposits INCLUDED. The wallet counts vault deposits under vaultDailyLimit only.
    function invariant_totalSessionEthOutflowPerUtcDayWithinDailyLimit() public view {
        assertEq(h.ethTotalOverDaily(), 0, "finding d: ETH out by session key in one UTC day (vault deposits included) exceeded dailyLimit");
    }

    function invariant_everyEthDestinationOfASessionCallWasAllowlisted() public view {
        assertEq(h.ethDestNotAllowlisted(), 0, "finding d: session ETH went to an address that is not allowlisted (the vault, any commitment)");
    }

    function invariant_ethOutflowInAnyRolling24hWithinDailyLimit() public view {
        assertEq(h.ethRollingOverDaily(), 0, "finding c: ETH out within 24 h exceeded dailyLimit (window is the fixed UTC day)");
    }

    function invariant_tokenOutflowInAnyRolling24hWithinDailyLimit() public view {
        assertEq(h.tokenRollingOverDaily(), 0, "finding c: token out within 24 h exceeded the token daily limit");
    }

    function invariant_vaultDepositsInAnyRolling24hWithinVaultDailyLimit() public view {
        assertEq(h.vaultRollingOverDaily(), 0, "finding c: vault deposits within 24 h exceeded vaultDailyLimit");
    }

    function invariant_noNftMintWhilePausedExpiredOrRevoked() public view {
        assertEq(h.nftMintWhileBlocked(), 0, "finding j: NFT mint by the session key succeeded while the wallet was paused / expired / revoked");
    }
}

/// Same handler, but the owner queued one limit raise BEFORE switching the timelock on (delay was 0, so eta = now).
contract PolicyWalletQueuedBeforeTimelock is InvariantBase {
    function setUp() public { _setUp(true); }

    function invariant_queuedOwnerCallNeverRunsBeforeTheTimelockDelayInForce() public view {
        assertEq(h.queuedRanBeforeDelay(), 0, "finding g: a call queued while delay == 0 ran without waiting the delay now in force");
    }
}

/// The rolling-24 h ETH property again, with the sequence seeded instead of searched for: two sends at the limit one
/// second before 00:00 UTC, two more at 00:00. The random campaign rarely lines up four full-limit sends around one
/// midnight, so this fixed run makes the violation reproducible on every invocation.
contract PolicyWalletRollingWindowSeeded is InvariantBase {
    function setUp() public { _setUp(false); }

    function test_ethOutflowInAnyRolling24hWithinDailyLimit_midnightStraddle() public {
        h.warp(0, 0);                 // 23:59:59 UTC
        h.sk_sendEth(1, 0, 0);        // current key -> actors[0], exactly perTx (1 ETH)
        h.sk_sendEth(1, 0, 10);       // again: the day's dailyLimit (2 ETH) is now used
        h.warp(1, 0);                 // 00:00:00 UTC, one second later: a new day, a fresh budget
        h.sk_sendEth(1, 0, 20);
        h.sk_sendEth(1, 0, 30);
        assertEq(h.okCalls("sendEth"), 4, "setup: all four sends must succeed for the scenario to mean anything");
        assertEq(h.ethRollingOverDaily(), 0, "finding c: 4 ETH left within 2 seconds although dailyLimit is 2 ETH (fixed UTC-day window)");
    }
}

/// The same known-violated invariants under the spend-focused campaign (InvariantBase._setUpSpendFocus): with the
/// session kept alive, the random search has a chance to find the rolling-window ETH breach on its own.
contract PolicyWalletKnownViolationsSpendFocus is PolicyWalletKnownViolations {
    function setUp() public override { _setUpSpendFocus(); }
}
