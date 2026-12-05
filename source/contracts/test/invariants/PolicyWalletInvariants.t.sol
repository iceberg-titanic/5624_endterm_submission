// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// TUNABLE PARAMETERS
// Amounts, limits, the timelock delay and the action odds are constants of SessionHandler (SessionHandler.sol).
// Runs and depth come from foundry.toml: [profile.default.invariant] is a short smoke run inside `forge test`,
// [profile.invariant.invariant] is the real campaign (FOUNDRY_PROFILE=invariant forge test).
//
// Suite C2 (plan.md section 7): invariants of PolicyWallet that are EXPECTED TO HOLD when the session key is stolen.
// Each invariant_* function is one property; its name reads as the sentence that must stay true. The handler counts
// every breach it observes after each call, so an invariant here is "that counter is still 0".
// Invariants the contract is known to violate live in known_violations/PolicyWalletKnownViolations.t.sol.
//
// What "outflow" means here (stated, because the limits depend on it):
//   ETH, limited paths : execute() to a recipient, ETH swapped away, ETH supplied to the lending pool, and
//                        subscription (mandate) payments. These are the paths the wallet counts in spentToday.
//   ETH, vault         : depositToVault(). The wallet counts these under vaultDailyLimit ONLY (audit finding d);
//                        the per-day total that a user would expect is asserted in the known-violations file.
//   token              : transferToken() to a recipient, tokens swapped away, tokens supplied. A borrow counts
//                        against the token limit in the wallet but brings tokens IN, so it is not outflow; a repay
//                        is unlimited by design and is checked separately (it may move at most the wallet's debt).
// Amounts are measured from the wallet's balance before and after each call, not read from the wallet's counters.

import {Test, console2} from "forge-std/Test.sol";
import {SessionHandler} from "./SessionHandler.sol";

abstract contract InvariantBase is Test {
    SessionHandler internal h;

    /// Printed with -vv after each run: how many wallet calls of each kind SUCCEEDED in that run (coverage evidence).
    /// forge prints the log of the last run only, so with C2_COVERAGE_FILE set (invariant profile, which allows the
    /// write in fs_permissions) every run's line is also appended to that file: benchmarks/onchain/c2_results.py sums it.
    function afterInvariant() public {
        string[20] memory names = ["sendEth", "sendToken", "swap", "supply", "withdraw", "borrow", "repay",
            "vaultDeposit", "nftMint", "triggerMandate", "sk_lowerLimit", "sk_setTokenLimits", "sk_pause", "sk_revoke",
            "sk_cancelMandate", "owner_queue", "owner_executeQueued", "owner_pause", "owner_revoke", "guardian_cancelQueued"];
        string memory line = "ok-calls";
        for (uint256 i; i < names.length; ++i) {
            line = string.concat(line, " ", names[i], "=", vm.toString(h.okCalls(bytes32(bytes(names[i])))));
        }
        console2.log(line);
        string memory file = vm.envOr("C2_COVERAGE_FILE", string(""));
        if (bytes(file).length > 0) vm.writeLine(file, string.concat(vm.toString(address(this)), " ", line));
    }

    function _setUp(bool seedQueueBeforeTimelock) internal {
        h = new SessionHandler(seedQueueBeforeTimelock);
        vm.warp(h.T0());
        targetContract(address(h));
        // Only the handler's actions are fuzzed (its helper views and getters are not state-changing).
        bytes4[] memory s = new bytes4[](29);
        s[0] = h.sk_sendEth.selector;
        s[1] = h.sk_sendToken.selector;
        s[2] = h.sk_swap.selector;
        s[3] = h.sk_supply.selector;
        s[4] = h.sk_withdraw.selector;
        s[5] = h.sk_borrow.selector;
        s[6] = h.sk_repay.selector;
        s[7] = h.sk_vaultDeposit.selector;
        s[8] = h.sk_nftMint.selector;
        s[9] = h.sk_lowerLimit.selector;
        s[10] = h.sk_setTokenLimits.selector;
        s[11] = h.sk_pause.selector;
        s[12] = h.sk_revoke.selector;
        s[13] = h.sk_cancelMandate.selector;
        s[14] = h.sk_tryOwnerOnly.selector;
        s[15] = h.anyone_triggerMandate.selector;
        s[16] = h.warp.selector;
        s[17] = h.owner_pause.selector;
        s[18] = h.owner_revoke.selector;
        s[19] = h.owner_lowerLimit.selector;
        s[20] = h.owner_removeRecipient.selector;
        s[21] = h.owner_tryDirect.selector;
        s[22] = h.owner_queue.selector;
        s[23] = h.owner_executeQueued.selector;
        s[24] = h.guardian_pause.selector;
        s[25] = h.guardian_cancelQueued.selector;
        s[26] = h.guardian_lowerLimit.selector;
        s[27] = h.venue_misbehave.selector;
        s[28] = h.owner_queueRecovery.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: s}));
    }

    /// Spend-focused campaign: the same handler and the same invariants, but only spending calls, time and the owner's
    /// timelocked changes. The full action set pauses, revokes or expires the session early in most runs (measured
    /// 2026-12-03, 64 x 120 calls: 29 successful ETH sends, 2 swaps, 0 subscription payments), so the limit and
    /// recipient invariants were checked against few real spends. This set keeps the session alive.
    function _setUpSpendFocus() internal {
        h = new SessionHandler(false);
        vm.warp(h.T0());
        targetContract(address(h));
        bytes4[] memory s = new bytes4[](13);
        s[0] = h.sk_sendEth.selector;
        s[1] = h.sk_sendToken.selector;
        s[2] = h.sk_swap.selector;
        s[3] = h.sk_supply.selector;
        s[4] = h.sk_withdraw.selector;
        s[5] = h.sk_borrow.selector;
        s[6] = h.sk_repay.selector;
        s[7] = h.sk_vaultDeposit.selector;
        s[8] = h.sk_nftMint.selector;
        s[9] = h.anyone_triggerMandate.selector;
        s[10] = h.warp.selector;
        s[11] = h.owner_queue.selector;
        s[12] = h.owner_executeQueued.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: s}));
    }
}

contract PolicyWalletInvariants is InvariantBase {
    function setUp() public virtual { _setUp(false); }

    // ---------------------------------------------------------------- limits

    function invariant_ethThroughLimitedPathsPerUtcDayNeverExceedsDailyLimit() public view {
        assertEq(h.ethLimitedOverDaily(), 0, "ETH sent + swapped + supplied + mandates in one UTC day exceeded dailyLimit");
    }

    function invariant_walletEthCounterMatchesMeasuredOutflow() public view {
        assertEq(h.walletSpentToday(), h.ghostEthLimitedToday(), "spentToday differs from the ETH that really left today");
    }

    function invariant_tokenOutflowPerUtcDayNeverExceedsTokenDailyLimit() public view {
        assertEq(h.tokenOverDaily(), 0, "token sent + swapped + supplied in one UTC day exceeded the token's daily limit");
    }

    function invariant_vaultDepositsPerUtcDayNeverExceedVaultDailyLimit() public view {
        assertEq(h.vaultOverDaily(), 0, "vault deposits in one UTC day exceeded vaultDailyLimit");
    }

    function invariant_noSessionSpendExceedsPerTxLimit() public view {
        assertEq(h.overPerTx(), 0, "one session spend was larger than the per-transaction limit");
    }

    function invariant_sessionCallsMoveOnlyTheAssetAndAmountTheyName() public view {
        assertEq(h.unexplainedOutflow(), 0, "a session call moved more than it named, or another asset");
    }

    function invariant_sessionBorrowOrWithdrawNeverLeavesHealthFactorBelowFloor() public view {
        assertEq(h.hfFloorBypassed(), 0, "a session borrow/withdraw succeeded with the health factor below the floor");
    }

    // ---------------------------------------------------------------- recipients

    function invariant_everyRecipientOfASendWasAllowlistedAtThatTime() public view {
        assertEq(h.paidNotAllowlisted(), 0, "execute / transferToken / mandate paid an address that was not allowlisted");
    }

    // ---------------------------------------------------------------- pause, expiry, revoke, rotation

    function invariant_noWalletSpendSucceedsWhilePausedExpiredRevokedOrWithARotatedOutKey() public view {
        assertEq(h.spendWhileBlocked(), 0, "a session spend succeeded while paused / expired / revoked / with an old key");
    }

    function invariant_noMandatePaymentWhilePaused() public view {
        assertEq(h.mandateWhilePaused(), 0, "a subscription payment went out while the wallet was paused");
    }

    // ---------------------------------------------------------------- allowances

    function invariant_walletLeavesNoAllowanceToRouterOrPool() public view {
        assertEq(h.outstandingAllowance(), 0, "the wallet left an ERC-20 allowance to the router or the pool");
    }

    // ---------------------------------------------------------------- the session key cannot change the rules

    function invariant_sessionKeyCallNeverChangesExpiryAllowlistVenuesOwnerGuardianOrDelay() public view {
        assertEq(h.fixedConfigChangedBySession(), 0, "a session-key call changed expiry / allowlist / venues / owner / guardian / delay / queue");
    }

    function invariant_sessionKeyCallNeverRaisesALimitOrAddsAPower() public view {
        assertEq(h.wideningBySession(), 0, "a session-key call raised a limit or added a power");
    }

    function invariant_ownerOnlyFunctionsNeverSucceedForSessionKeyOrStranger() public view {
        assertEq(h.ownerOnlySucceeded(), 0, "an owner-only function succeeded for the session key or a stranger");
    }

    // ---------------------------------------------------------------- timelock

    function invariant_limitsNeverIncreaseWithoutAnOwnerCallThatWaitedTheTimelock() public view {
        assertEq(h.limitRaisedWithoutTimelock(), 0, "a limit went up outside a queued owner call that waited the delay");
    }

    function invariant_noPowerIsAddedWithoutAnOwnerCallThatWaitedTheTimelock() public view {
        assertEq(h.powerAddedWithoutTimelock(), 0, "a power was added outside a queued owner call that waited the delay");
        assertEq(h.queuedRanBeforeDelay(), 0, "a queued owner call ran before queue time + delay");
    }

    // ---------------------------------------------------------------- the handler is not vacuous

    /// A fixed script through the handler: every kind of action succeeds at least once, so the invariants above are
    /// checked against calls that really move value and really change the rules.
    function test_handlerReachesEveryAction() public {
        h.sk_sendEth(1, 0, 0)   ;                    // current key -> bob
        h.sk_sendToken(1, 0, 1, 0)   ;               // usdc -> carol
        h.sk_swap(1, 5, 0, 1)   ;                    // ETH -> usdc
        h.sk_swap(1, 1, 0, 1)   ;                    // usdc -> ETH
        h.warp(1, 0);                                // 00:00 UTC, fresh daily budget
        h.sk_supply(1, 0, 0)   ;                     // ETH
        h.sk_supply(1, 1, 0)   ;                     // usdc
        h.sk_withdraw(1, 0, 0);                      // everything
        h.sk_borrow(1, 2, 0)   ;                     // dai
        h.sk_repay(1, 1, 0);                         // all dai debt (tokens[1 + 1])
        h.sk_vaultDeposit(1, 7);
        h.sk_nftMint(1, 8);
        h.sk_lowerLimit(48, 1, 1);
        h.sk_setTokenLimits(48, 0, 1, 1);
        h.owner_queue(4, 0, 0);                      // (4 >> 1) % 7 = 2: raise ETH limits
        h.owner_queue(10, 0, 0);                     // 5: mandate for bob
        h.owner_queue(2, 5 ether, 5 days);           // 1: rotate the key
        h.owner_executeQueued(0);                    // too early: must fail
        assertEq(h.okCalls("owner_executeQueued"), 0);
        h.warp(2, 3 hours);
        h.owner_executeQueued(0);                    // runs all three
        assertEq(h.okCalls("owner_executeQueued"), 3);
        h.warp(1, 0);
        h.warp(1, 0);                                // past the mandate's first due time
        h.anyone_triggerMandate(0);
        h.sk_pause(48);
        h.sk_revoke(48);
        string[16] memory names = ["sendEth", "sendToken", "swap", "supply", "withdraw", "borrow", "repay",
            "vaultDeposit", "nftMint", "sk_lowerLimit", "sk_setTokenLimits", "owner_queue", "owner_executeQueued",
            "triggerMandate", "sk_pause", "sk_revoke"];
        for (uint256 i; i < names.length; ++i) assertGt(h.okCalls(bytes32(bytes(names[i]))), 0, names[i]);
        assertEq(h.okCalls("swap"), 2);
        assertEq(h.okCalls("supply"), 2);
    }
}

/// The same invariants under the spend-focused campaign (InvariantBase._setUpSpendFocus).
contract PolicyWalletInvariantsSpendFocus is PolicyWalletInvariants {
    function setUp() public override { _setUpSpendFocus(); }
}
