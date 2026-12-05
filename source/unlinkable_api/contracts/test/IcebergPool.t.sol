// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {console} from "forge-std/console.sol";
import {IcebergPool} from "../src/IcebergPool.sol";
import {MerkleTree} from "../src/MerkleTree.sol";
import {MinterAttestations} from "../src/MinterAttestations.sol";
import {PoolFixture} from "./PoolFixture.sol";

contract IcebergPoolTest is PoolFixture {
    // --- TUNABLE PARAMETERS ---
    uint256 internal constant DEPOSIT = 10e6;
    uint256 internal constant CAP = 4e6;
    uint256 internal constant USAGE = 1_500_000;
    uint256 internal constant NOTE_SECRET = 111;
    uint256 internal constant CHANGE_SECRET = 222;
    uint256 internal constant REFUND_SECRET = 333;
    bytes32 internal constant DELIVERY_KEY = bytes32(uint256(0xD1));
    bytes32 internal constant KEY_HASH = keccak256("openrouter key hash");

    // ------------------------------------------------------------------
    // Compatibility with the circuit (V8)
    // ------------------------------------------------------------------

    function test_PoseidonMatchesCircuit() public {
        assertEq(poseidon.poseidon([uint256(1), uint256(2)]), _jsPoseidon(1, 2));
        uint256 big = FIELD_MODULUS - 1;
        assertEq(poseidon.poseidon([big, uint256(7)]), _jsPoseidon(big, 7));
    }

    function test_RootMatchesJsTree() public {
        assertEq(pool.currentRoot(), _jsRoot(), "empty root");
        _deposit(NOTE_SECRET, DEPOSIT);
        _deposit(NOTE_SECRET + 1, DEPOSIT);
        _deposit(NOTE_SECRET + 2, DEPOSIT);
        assertEq(pool.currentRoot(), _jsRoot(), "root after three inserts");
    }

    function test_InsertionGasAtDepth20() public {
        Note memory note = _note(NOTE_SECRET, DEPOSIT);
        token.mint(member, DEPOSIT);
        vm.startPrank(member);
        token.approve(address(pool), DEPOSIT);
        uint256 gasBefore = gasleft();
        pool.deposit(DEPOSIT, note.keyHash);
        uint256 gasUsed = gasBefore - gasleft();
        vm.stopPrank();
        console.log("deposit gas (1 commitment hash + depth-20 insertion):", gasUsed);
        assertLt(gasUsed, 1_500_000);
    }

    // ------------------------------------------------------------------
    // Happy path
    // ------------------------------------------------------------------

    function test_FullSessionThenSpendRefundAndWithdrawChange() public {
        Note memory note = _deposit(NOTE_SECRET, DEPOSIT);
        Note memory refund = _note(REFUND_SECRET, CAP - USAGE);

        (bytes32 sessionId, Note memory change) = _request(note, CAP, CHANGE_SECRET, refund.keyHash, DELIVERY_KEY);
        uint64 expiresAt = uint64(block.timestamp + 30 minutes);
        _attest(sessionId, KEY_HASH, CAP, expiresAt);

        bytes[] memory sigs = _twoSignatures(pool.usageDigest(sessionId, USAGE));
        vm.expectRevert(IcebergPool.SettleTooEarly.selector);
        pool.settle(sessionId, USAGE, sigs);

        vm.warp(expiresAt + SETTLE_DELAY);
        pool.settle(sessionId, USAGE, sigs);
        refund.leafIndex = _track(refund.commitment);
        assertEq(token.balanceOf(treasurer), USAGE);
        assertEq(token.balanceOf(address(pool)), DEPOSIT - USAGE);

        // The refund note funds a second session.
        (bytes32 secondSession,) = _request(refund, 1e6, 444, refund.keyHash, DELIVERY_KEY);
        (uint256 cap,,,,,, IcebergPool.SessionState state) = pool.sessions(secondSession);
        assertEq(cap, 1e6);
        assertEq(uint8(state), uint8(IcebergPool.SessionState.REQUESTED));

        // The change note of the first session is withdrawn in full.
        address recipient = makeAddr("recipient");
        Spend memory spend = _prove(change, change.value, 555, _withdrawExtDataHash(recipient));
        pool.withdraw(spend.proof, spend.root, spend.nullifier, change.value, spend.changeCommitment, recipient);
        assertEq(token.balanceOf(recipient), DEPOSIT - CAP);
    }

    function test_SettleClampsUsageToCapAndSkipsZeroRefund() public {
        Note memory note = _deposit(NOTE_SECRET, DEPOSIT);
        (bytes32 sessionId,) = _request(note, CAP, CHANGE_SECRET, 1, DELIVERY_KEY);
        uint64 expiresAt = uint64(block.timestamp + 30 minutes);
        _attest(sessionId, KEY_HASH, CAP, expiresAt);

        vm.warp(expiresAt + SETTLE_DELAY);
        uint256 leavesBefore = pool.nextLeafIndex();
        vm.expectEmit(address(pool));
        emit IcebergPool.Settled(sessionId, CAP, type(uint256).max);
        _settle(sessionId, CAP + 1);
        assertEq(token.balanceOf(treasurer), CAP);
        assertEq(pool.nextLeafIndex(), leavesBefore);

        // Signatures are built first: expectRevert applies to the next external call.
        bytes[] memory sigs = _twoSignatures(pool.usageDigest(sessionId, CAP + 1));
        vm.expectRevert(IcebergPool.WrongSessionState.selector);
        pool.settle(sessionId, CAP + 1, sigs);
    }

    // ------------------------------------------------------------------
    // Spend validation
    // ------------------------------------------------------------------

    function test_DepositRejectsNonDepositorAndBadKeyHash() public {
        vm.expectRevert(IcebergPool.NotDepositor.selector);
        pool.deposit(DEPOSIT, 1);
        vm.prank(member);
        vm.expectRevert(IcebergPool.KeyHashOutOfField.selector);
        pool.deposit(DEPOSIT, FIELD_MODULUS);
    }

    function test_ReusedNullifierReverts() public {
        Note memory note = _deposit(NOTE_SECRET, DEPOSIT);
        Spend memory spend = _prove(note, CAP, CHANGE_SECRET, _sessionExtDataHash(1, DELIVERY_KEY));
        pool.requestSession(spend.proof, spend.root, spend.nullifier, CAP, spend.changeCommitment, 1, DELIVERY_KEY);
        vm.expectRevert(IcebergPool.NullifierAlreadySpent.selector);
        pool.requestSession(spend.proof, spend.root, spend.nullifier, CAP, spend.changeCommitment, 1, DELIVERY_KEY);
    }

    function test_ProofIsBoundToExternalData() public {
        Note memory note = _deposit(NOTE_SECRET, DEPOSIT);
        Spend memory spend = _prove(note, CAP, CHANGE_SECRET, _sessionExtDataHash(1, DELIVERY_KEY));

        // Different refund key, delivery key, cap, or mode: all must fail.
        vm.expectRevert(IcebergPool.InvalidProof.selector);
        pool.requestSession(spend.proof, spend.root, spend.nullifier, CAP, spend.changeCommitment, 2, DELIVERY_KEY);
        vm.expectRevert(IcebergPool.InvalidProof.selector);
        pool.requestSession(spend.proof, spend.root, spend.nullifier, CAP, spend.changeCommitment, 1, bytes32(0));
        vm.expectRevert(IcebergPool.InvalidProof.selector);
        pool.requestSession(spend.proof, spend.root, spend.nullifier, CAP + 1, spend.changeCommitment, 1, DELIVERY_KEY);
        vm.expectRevert(IcebergPool.InvalidProof.selector);
        pool.withdraw(spend.proof, spend.root, spend.nullifier, CAP, spend.changeCommitment, member);
    }

    function test_RequestRejectsUnknownRootAndCapAboveMax() public {
        Note memory note = _deposit(NOTE_SECRET, 2 * MAX_CAP);
        Spend memory spend = _prove(note, CAP, CHANGE_SECRET, _sessionExtDataHash(1, DELIVERY_KEY));
        vm.expectRevert(IcebergPool.UnknownRoot.selector);
        pool.requestSession(spend.proof, spend.root + 1, spend.nullifier, CAP, spend.changeCommitment, 1, DELIVERY_KEY);
        vm.expectRevert(IcebergPool.CapOutOfRange.selector);
        pool.requestSession(
            spend.proof, spend.root, spend.nullifier, MAX_CAP + 1, spend.changeCommitment, 1, DELIVERY_KEY
        );
    }

    function test_WithdrawRejectsOtherRecipient() public {
        Note memory note = _deposit(NOTE_SECRET, DEPOSIT);
        Spend memory spend = _prove(note, DEPOSIT, CHANGE_SECRET, _withdrawExtDataHash(member));
        vm.expectRevert(IcebergPool.InvalidProof.selector);
        pool.withdraw(spend.proof, spend.root, spend.nullifier, DEPOSIT, spend.changeCommitment, relayer);
        pool.withdraw(spend.proof, spend.root, spend.nullifier, DEPOSIT, spend.changeCommitment, member);
        assertEq(token.balanceOf(member), DEPOSIT);
    }

    // ------------------------------------------------------------------
    // Attestations
    // ------------------------------------------------------------------

    function test_AttestRejectsBadSignerSets() public {
        Note memory note = _deposit(NOTE_SECRET, DEPOSIT);
        (bytes32 sessionId,) = _request(note, CAP, CHANGE_SECRET, 1, DELIVERY_KEY);
        uint64 expiresAt = uint64(block.timestamp + 30 minutes);
        bytes32 digest = pool.mintDigest(sessionId, KEY_HASH, CAP, expiresAt);

        vm.expectRevert(MinterAttestations.DuplicateSigner.selector);
        pool.attestMint(sessionId, KEY_HASH, expiresAt, _signatures(MINTER_KEY_0, MINTER_KEY_0, digest), "", "");

        vm.expectRevert(MinterAttestations.SignerNotMinter.selector);
        pool.attestMint(sessionId, KEY_HASH, expiresAt, _signatures(MINTER_KEY_0, OUTSIDER_KEY, digest), "", "");

        bytes[] memory single = new bytes[](1);
        single[0] = _sign(MINTER_KEY_0, digest);
        vm.expectRevert(MinterAttestations.NotEnoughSignatures.selector);
        pool.attestMint(sessionId, KEY_HASH, expiresAt, single, "", "");

        // Signatures over another cap do not recover to minters for the stored cap.
        bytes[] memory wrongCap = _twoSignatures(pool.mintDigest(sessionId, KEY_HASH, CAP + 1, expiresAt));
        vm.expectRevert(MinterAttestations.SignerNotMinter.selector);
        pool.attestMint(sessionId, KEY_HASH, expiresAt, wrongCap, "", "");

        uint64 tooLate = uint64(block.timestamp + MINT_DEADLINE + SESSION_LIFETIME + 1);
        vm.expectRevert(IcebergPool.ExpiryOutOfRange.selector);
        pool.attestMint(sessionId, KEY_HASH, tooLate, _twoSignatures(digest), "", "");
    }

    function test_AttestEmitsDeliveries() public {
        Note memory note = _deposit(NOTE_SECRET, DEPOSIT);
        (bytes32 sessionId,) = _request(note, CAP, CHANGE_SECRET, 1, DELIVERY_KEY);
        uint64 expiresAt = uint64(block.timestamp + 30 minutes);

        vm.expectEmit(address(pool));
        emit IcebergPool.Minted(sessionId, KEY_HASH);
        vm.expectEmit(address(pool));
        emit IcebergPool.Delivery(sessionId, 0, hex"aa");
        vm.expectEmit(address(pool));
        emit IcebergPool.Delivery(sessionId, 1, hex"bb");
        _attest(sessionId, KEY_HASH, CAP, expiresAt);
    }

    function test_SettleRejectsUsageSignedForOtherValue() public {
        Note memory note = _deposit(NOTE_SECRET, DEPOSIT);
        (bytes32 sessionId,) = _request(note, CAP, CHANGE_SECRET, 1, DELIVERY_KEY);
        uint64 expiresAt = uint64(block.timestamp + 30 minutes);
        _attest(sessionId, KEY_HASH, CAP, expiresAt);
        vm.warp(expiresAt + SETTLE_DELAY);

        bytes[] memory sigs = _twoSignatures(pool.usageDigest(sessionId, USAGE));
        vm.expectRevert(MinterAttestations.SignerNotMinter.selector);
        pool.settle(sessionId, USAGE - 1, sigs);
    }

    // ------------------------------------------------------------------
    // Failure paths
    // ------------------------------------------------------------------

    /// F1: no mint before the deadline.
    function test_CancelRefundsFullCapAfterMintDeadline() public {
        Note memory note = _deposit(NOTE_SECRET, DEPOSIT);
        Note memory refund = _note(REFUND_SECRET, CAP);
        (bytes32 sessionId,) = _request(note, CAP, CHANGE_SECRET, refund.keyHash, DELIVERY_KEY);

        vm.expectRevert(IcebergPool.MintDeadlineNotPassed.selector);
        pool.cancel(sessionId);

        vm.warp(block.timestamp + MINT_DEADLINE + 1);
        bytes32 digest = pool.mintDigest(sessionId, KEY_HASH, CAP, uint64(block.timestamp + 1));
        vm.expectRevert(IcebergPool.MintDeadlinePassed.selector);
        pool.attestMint(sessionId, KEY_HASH, uint64(block.timestamp + 1), _twoSignatures(digest), "", "");

        pool.cancel(sessionId);
        refund.leafIndex = _track(refund.commitment);
        vm.expectRevert(IcebergPool.WrongSessionState.selector);
        pool.cancel(sessionId);

        // The refund note is spendable.
        Spend memory spend = _prove(refund, CAP, 555, _withdrawExtDataHash(member));
        pool.withdraw(spend.proof, spend.root, spend.nullifier, CAP, spend.changeCommitment, member);
        assertEq(token.balanceOf(member), CAP);
    }

    /// F2, default policy: the treasurer takes the whole cap.
    function test_SettleTimeoutTreasurerTakesAll() public {
        Note memory note = _deposit(NOTE_SECRET, DEPOSIT);
        (bytes32 sessionId,) = _request(note, CAP, CHANGE_SECRET, 1, DELIVERY_KEY);
        uint64 expiresAt = uint64(block.timestamp + 30 minutes);
        _attest(sessionId, KEY_HASH, CAP, expiresAt);

        vm.warp(expiresAt + SETTLE_DEADLINE);
        vm.expectRevert(IcebergPool.SettleDeadlineNotPassed.selector);
        pool.settleTimeout(sessionId);

        vm.warp(expiresAt + SETTLE_DEADLINE + 1);
        uint256 leavesBefore = pool.nextLeafIndex();
        pool.settleTimeout(sessionId);
        assertEq(token.balanceOf(treasurer), CAP);
        assertEq(pool.nextLeafIndex(), leavesBefore);

        bytes[] memory sigs = _twoSignatures(pool.usageDigest(sessionId, USAGE));
        vm.expectRevert(IcebergPool.WrongSessionState.selector);
        pool.settle(sessionId, USAGE, sigs);
    }

    /// F2, alternative policy: the member gets the whole cap back as a note.
    function test_SettleTimeoutMemberRefunded() public {
        pool = _deployPool(IcebergPool.SettleTimeoutPolicy.MEMBER_REFUNDED);
        Note memory note = _deposit(NOTE_SECRET, DEPOSIT);
        Note memory refund = _note(REFUND_SECRET, CAP);
        (bytes32 sessionId,) = _request(note, CAP, CHANGE_SECRET, refund.keyHash, DELIVERY_KEY);
        uint64 expiresAt = uint64(block.timestamp + 30 minutes);
        _attest(sessionId, KEY_HASH, CAP, expiresAt);

        vm.warp(expiresAt + SETTLE_DEADLINE + 1);
        pool.settleTimeout(sessionId);
        refund.leafIndex = _track(refund.commitment);
        assertEq(token.balanceOf(treasurer), 0);
        assertEq(pool.currentRoot(), _jsRoot(), "refund note commitment");
    }
}
