// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IcebergPool} from "../src/IcebergPool.sol";
import {PoolFixture} from "./PoolFixture.sol";

/// The per-session fees: the minter fee (half to the mint signers, half to the settle signers, with a larger
/// part to the signer that sent each transaction) and the treasurer fee. Both are paid only on settle.
contract MinterFeeTest is PoolFixture {
    // --- TUNABLE PARAMETERS ---
    uint256 internal constant FEE = 10_000; // $0.01 to the minters
    uint256 internal constant TREASURER_FEE = 4_000; // $0.004 to the treasurer
    uint256 internal constant DEPOSIT = 10e6;
    uint256 internal constant CAP = 50_000; // $0.05
    uint256 internal constant USAGE = 7;
    uint256 internal constant NOTE_SECRET = 111;
    uint256 internal constant CHANGE_SECRET = 222;
    bytes32 internal constant DELIVERY_KEY = bytes32(uint256(0xD1));
    bytes32 internal constant KEY_HASH = keccak256("openrouter key hash");

    function setUp() public override {
        minterFee = FEE;
        treasurerFee = TREASURER_FEE;
        super.setUp();
    }

    function _minted() internal returns (bytes32 sessionId, uint64 expiresAt) {
        Note memory note = _deposit(NOTE_SECRET, DEPOSIT);
        (sessionId,) = _request(note, CAP, CHANGE_SECRET, 1, DELIVERY_KEY);
        expiresAt = uint64(block.timestamp + 30 minutes);
        _attest(sessionId, KEY_HASH, CAP, expiresAt); // signatures of minter 0 (first, the sender) and 2
    }

    /// Part of `half` that the sender gets, and what a plain co-signer gets, with two signers.
    function _shares(uint256 half) internal view returns (uint256 sender, uint256 other) {
        uint256 senderCut = half * pool.SENDER_SHARE_PCT() / 100;
        other = (half - senderCut) / 2;
        sender = half - other;
    }

    function test_FeesSplitAndSenderGetsMore() public {
        (bytes32 sessionId, uint64 expiresAt) = _minted();
        (uint8 mintSigners, uint8 mintSender) = pool.mintPayees(sessionId);
        assertEq(mintSigners, (1 << 0) | (1 << 2));
        assertEq(mintSender, 0);

        vm.warp(expiresAt + SETTLE_DELAY);
        // Settle sent by minter 1 (first signature) with minter 2.
        bytes[] memory sigs = _signatures(MINTER_KEY_1, MINTER_KEY_2, pool.usageDigest(sessionId, USAGE));
        pool.settle(sessionId, USAGE, sigs);

        (uint256 sender, uint256 other) = _shares(FEE / 2);
        assertGt(sender, other);
        assertEq(token.balanceOf(treasurer), USAGE + TREASURER_FEE);
        assertEq(token.balanceOf(vm.addr(MINTER_KEY_0)), sender); // sent the mint
        assertEq(token.balanceOf(vm.addr(MINTER_KEY_1)), sender); // sent the settle
        assertEq(token.balanceOf(vm.addr(MINTER_KEY_2)), 2 * other); // co-signed both
        // Everything leaving the cap adds up; the refund note (cap - fees - usage) stays in the pool.
        assertEq(token.balanceOf(address(pool)), DEPOSIT - USAGE - FEE - TREASURER_FEE);
    }

    function test_UsageIsClampedToCapMinusFees() public {
        (bytes32 sessionId, uint64 expiresAt) = _minted();
        vm.warp(expiresAt + SETTLE_DELAY);
        uint256 leavesBefore = pool.nextLeafIndex();
        uint256 budget = CAP - FEE - TREASURER_FEE;
        assertEq(pool.sessionFee(), FEE + TREASURER_FEE);
        vm.expectEmit(address(pool));
        emit IcebergPool.Settled(sessionId, budget, type(uint256).max);
        _settle(sessionId, CAP);
        assertEq(token.balanceOf(treasurer), budget + TREASURER_FEE);
        assertEq(pool.nextLeafIndex(), leavesBefore); // nothing left to refund
    }

    function test_CapMustExceedFees() public {
        Note memory note = _deposit(NOTE_SECRET, DEPOSIT);
        uint256 cap = FEE + TREASURER_FEE;
        Spend memory spend = _prove(note, cap, CHANGE_SECRET, _sessionExtDataHash(1, DELIVERY_KEY));
        vm.expectRevert(IcebergPool.CapOutOfRange.selector);
        pool.requestSession(spend.proof, spend.root, spend.nullifier, cap, spend.changeCommitment, 1, DELIVERY_KEY);
    }

    function test_NoFeesWhenSettleTimesOut() public {
        (bytes32 sessionId, uint64 expiresAt) = _minted();
        vm.warp(expiresAt + SETTLE_DEADLINE + 1);
        pool.settleTimeout(sessionId);
        assertEq(token.balanceOf(treasurer), CAP); // TREASURER_TAKES_ALL: the whole cap, no extra fee
        assertEq(token.balanceOf(vm.addr(MINTER_KEY_0)), 0);
        assertEq(token.balanceOf(vm.addr(MINTER_KEY_2)), 0);
    }

    function test_ConstructorRejectsFeesNotBelowMaxCap() public {
        minterFee = MAX_CAP - TREASURER_FEE;
        vm.expectRevert(IcebergPool.InvalidConfig.selector);
        _deployPool(IcebergPool.SettleTimeoutPolicy.TREASURER_TAKES_ALL);
    }
}
