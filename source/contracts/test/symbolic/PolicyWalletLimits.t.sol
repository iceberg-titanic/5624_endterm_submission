// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// TUNABLE PARAMETERS
//   T0     - first timestamp of every scenario (a day start, 2026-01-01T00:00:00Z)
//   EXPIRY - session expiry, after every timestamp used here

// Suite C3 (plan.md section 7): Halmos symbolic checks of the PolicyWallet's daily-window and limit arithmetic ONLY
// (_recordEthSpend, _recordTokenSpend, remainingToday, tokenRemainingToday). Run with Halmos, not forge:
//     halmos --root contracts --match-contract PolicyWalletLimitsSymbolic
// The functions are named check_* so `forge test` compiles this file but runs nothing from it.
// Amounts and limits are symbolic (any uint256 / uint128). Timestamps are four concrete pairs, picked by a symbolic
// index: same UTC day, next day, across midnight 2 s apart, and the last second of a day then the first of the next.
// A fully symbolic timestamp (256-bit division by 1 days) had not finished after 8 minutes of solver time per query (yices), so the
// day-boundary cases are enumerated instead.
// check_knownViolation_rolling24h is EXPECTED to fail: it states the rolling-24h property the contract does not have
// (finding c in benchmarks/onchain/results/c2_summary.md: the window is the fixed UTC day). Halmos's counterexample
// is the proof of that finding; every other check is expected to pass.

import "forge-std/Test.sol";
import {PolicyWallet} from "../../src/PolicyWallet.sol";
import {MockToken, _noSwaps} from "../PolicyWalletTokens.t.sol";

contract PolicyWalletLimitsSymbolic is Test {
    uint256 constant T0 = 1_767_225_600;   // 2026-01-01T00:00:00Z
    uint64 constant EXPIRY = type(uint64).max;
    address constant OWNER = address(0xA11CE);
    address constant SESSION = address(0x5E55);
    address constant BOB = address(0xB0B);

    PolicyWallet wallet;
    MockToken token;

    function _wallet(uint128 perTx, uint128 daily, uint128 tokPerTx, uint128 tokDaily) internal {
        address[] memory r = new address[](1);
        r[0] = BOB;
        token = new MockToken(6);
        PolicyWallet.TokenInit[] memory t = new PolicyWallet.TokenInit[](1);
        t[0] = PolicyWallet.TokenInit(address(token), tokPerTx, tokDaily);
        wallet = new PolicyWallet(OWNER, SESSION, EXPIRY, perTx, daily, r, 0, address(0), 0, t, _noSwaps());
        vm.deal(address(wallet), type(uint128).max);
        token.mint(address(wallet), type(uint128).max);
    }

    /// (t1, t2) for scenario k: 0 same day, 1 next day, 2 across midnight 2 s apart, 3 last second then first second.
    function _times(uint8 k) internal pure returns (uint256 t1, uint256 t2) {
        if (k == 0) return (T0 + 1000, T0 + 50_000);
        if (k == 1) return (T0 + 1000, T0 + 1 days + 1000);
        if (k == 2) return (T0 + 1 days - 1, T0 + 1 days + 1);
        return (T0 + 1 days - 1, T0 + 1 days);
    }

    function _send(uint256 value) internal returns (bool ok) {
        vm.prank(SESSION);
        (ok,) = address(wallet).call(abi.encodeCall(PolicyWallet.execute, (BOB, value)));
    }

    function _sendToken(uint256 amount) internal returns (bool ok) {
        vm.prank(SESSION);
        (ok,) = address(wallet).call(abi.encodeCall(PolicyWallet.transferToken, (address(token), BOB, amount)));
    }

    /// Two session-key ETH sends: each is within the per-tx limit, and two on the same UTC day sum to at most the
    /// daily limit.
    function check_ethTwoSendsWithinLimits(uint128 perTx, uint128 daily, uint256 v1, uint256 v2, uint8 k) public {
        vm.assume(k < 4);
        (uint256 t1, uint256 t2) = _times(k);
        _wallet(perTx, daily, 1, 1);
        vm.warp(t1);
        bool ok1 = _send(v1);
        vm.warp(t2);
        bool ok2 = _send(v2);
        if (ok1) assert(v1 <= perTx && v1 <= daily);
        if (ok2) assert(v2 <= perTx && v2 <= daily);
        if (ok1 && ok2 && k == 0) assert(v1 + v2 <= daily);
    }

    /// A send that fits is never refused: on a fresh day, any value <= min(perTx, daily) goes through.
    function check_ethSendWithinLimitsSucceeds(uint128 perTx, uint128 daily, uint256 v) public {
        vm.assume(v > 0 && v <= perTx && v <= daily);
        _wallet(perTx, daily, 1, 1);
        vm.warp(T0 + 1000);
        assert(_send(v));
    }

    /// remainingToday() after one send: daily - v on the same UTC day, the whole daily limit from the next day on.
    function check_remainingTodayAfterOneSend(uint128 perTx, uint128 daily, uint256 v, uint8 k) public {
        vm.assume(k < 4);
        (uint256 t1, uint256 t2) = _times(k);
        _wallet(perTx, daily, 1, 1);
        vm.warp(t1);
        bool ok = _send(v);
        vm.warp(t2);
        uint256 rem = wallet.remainingToday();
        if (!ok || k != 0) assert(rem == daily);
        else assert(rem == daily - v);
    }

    /// Same as the ETH check, for an allowlisted ERC-20 and its per-token limits.
    ///      Amounts are uint128 here: with uint256 amounts and the remaining-today assertion in the same check, the
    ///      solver timed out (MockToken balance arithmetic). remaining-today is its own check below.
    function check_tokenTwoSendsWithinLimits(uint128 perTx, uint128 daily, uint128 a1, uint128 a2, uint8 k) public {
        vm.assume(perTx > 0 && perTx <= daily);   // the only token limits the contract accepts
        vm.assume(k < 4);
        (uint256 t1, uint256 t2) = _times(k);
        _wallet(1, 1, perTx, daily);
        vm.warp(t1);
        bool ok1 = _sendToken(a1);
        vm.warp(t2);
        bool ok2 = _sendToken(a2);
        if (ok1) assert(a1 <= perTx);
        if (ok2) assert(a2 <= perTx);
        if (ok1 && ok2 && k == 0) assert(uint256(a1) + a2 <= daily);
    }

    /// tokenRemainingToday() after one token send: daily - a on the same UTC day, the whole limit from the next day.
    function check_tokenRemainingTodayAfterOneSend(uint128 perTx, uint128 daily, uint128 a, uint8 k) public {
        vm.assume(perTx > 0 && perTx <= daily);
        vm.assume(k < 4);
        (uint256 t1, uint256 t2) = _times(k);
        _wallet(1, 1, perTx, daily);
        vm.warp(t1);
        bool ok = _sendToken(a);
        vm.warp(t2);
        uint256 rem = wallet.tokenRemainingToday(address(token));
        if (!ok || k != 0) assert(rem == daily);
        else assert(rem == daily - a);
    }

    /// EXPECTED TO FAIL (finding c): two sends less than 24 hours apart sum to at most the daily limit.
    ///      Scenarios 0, 2 and 3 are less than 24 hours apart.
    function check_knownViolation_rolling24h(uint128 perTx, uint128 daily, uint256 v1, uint256 v2, uint8 k) public {
        vm.assume(k == 0 || k == 2 || k == 3);
        (uint256 t1, uint256 t2) = _times(k);
        _wallet(perTx, daily, 1, 1);
        vm.warp(t1);
        bool ok1 = _send(v1);
        vm.warp(t2);
        bool ok2 = _send(v2);
        if (ok1 && ok2) assert(v1 + v2 <= daily);
    }
}
