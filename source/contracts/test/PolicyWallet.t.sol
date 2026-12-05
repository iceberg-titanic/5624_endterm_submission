// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {PolicyWallet} from "../src/PolicyWallet.sol";

/// No swap router and no pairs at deploy (the constructor's last argument).
function _noSwaps() pure returns (PolicyWallet.VenueInit memory s) {}

/// Recipient that tries to re-enter the wallet when it receives ETH.
contract ReentrantRecipient {
    PolicyWallet public wallet;
    constructor(PolicyWallet w) { wallet = w; }
    receive() external payable { wallet.execute(address(this), 1 ether); }
}

/// Recipient that refuses ETH.
contract RejectingRecipient {
    receive() external payable { revert("no"); }
}

contract PolicyWalletTest is Test {
    PolicyWallet wallet;
    address owner = makeAddr("owner");
    address sessionKey = makeAddr("sessionKey");
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    address attacker = makeAddr("attacker");

    uint64 expiry;

    function setUp() public {
        vm.warp(1_800_000_000); // a fixed, realistic timestamp
        wallet = new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());
        vm.deal(address(wallet), 100 ether);
        expiry = uint64(block.timestamp + 1 days);
        vm.startPrank(owner);
        wallet.setRecipient(alice, true);
        wallet.setRecipient(bob, true);
        wallet.setSession(sessionKey, expiry, 2 ether, 5 ether);
        vm.stopPrank();
    }

    // ------------------------------------------------------------ legitimate use

    function test_legit_sessionCanPayAllowlisted() public {
        vm.prank(sessionKey);
        wallet.execute(bob, 0.5 ether);
        assertEq(bob.balance, 0.5 ether);
        assertEq(wallet.spentToday(), 0.5 ether);
        assertEq(wallet.remainingToday(), 4.5 ether);
    }

    function test_legit_ownerIsUnrestricted() public {
        vm.prank(owner);
        wallet.execute(attacker, 50 ether); // owner may send anywhere, any amount
        assertEq(attacker.balance, 50 ether);
    }

    function test_legit_dailyLimitResetsNextDay() public {
        vm.startPrank(sessionKey);
        wallet.execute(bob, 2 ether);
        wallet.execute(bob, 2 ether);
        wallet.execute(alice, 1 ether); // exactly 5 ETH today
        vm.stopPrank();

        vm.warp(block.timestamp + 1 days); // next day, but session expired at +1 day
        vm.prank(owner);
        wallet.setSession(sessionKey, uint64(block.timestamp + 1 days), 2 ether, 5 ether);
        vm.prank(sessionKey);
        wallet.execute(bob, 2 ether); // allowed again
        assertEq(wallet.spentToday(), 2 ether);
    }

    // ------------------------------------------------------------ redirect attacks

    function test_attack_sessionCannotPayUnknownRecipient() public {
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.RecipientNotAllowed.selector, attacker));
        wallet.execute(attacker, 0.1 ether);
    }

    function test_attack_strangerCannotSpend() public {
        vm.prank(attacker);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.execute(attacker, 0.1 ether);
    }

    // ------------------------------------------------------------ amount attacks

    function test_attack_perTxLimit() public {
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.PerTxLimitExceeded.selector, 3 ether, 2 ether));
        wallet.execute(bob, 3 ether);
    }

    function test_attack_dailyLimitViaManySmallTxs() public {
        vm.startPrank(sessionKey);
        wallet.execute(bob, 2 ether);
        wallet.execute(bob, 2 ether);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.DailyLimitExceeded.selector, 6 ether, 5 ether));
        wallet.execute(bob, 2 ether);
        vm.stopPrank();
    }

    function test_attack_zeroValue() public {
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.ZeroValue.selector);
        wallet.execute(bob, 0);
    }

    // ------------------------------------------------------------ permission attacks

    function test_attack_expiredSession() public {
        vm.warp(expiry);
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.SessionExpired.selector);
        wallet.execute(bob, 0.1 ether);
    }

    function test_attack_revokedSession() public {
        vm.prank(owner);
        wallet.revokeSession();
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.execute(bob, 0.1 ether);
    }

    function test_sessionCanRevokeItself() public {
        vm.prank(sessionKey);
        wallet.revokeSession();
        (address key,,,) = wallet.session();
        assertEq(key, address(0));
    }

    function test_attack_sessionCannotGrantItselfMore() public {
        vm.startPrank(sessionKey);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setSession(sessionKey, type(uint64).max, type(uint128).max, type(uint128).max);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setRecipient(attacker, true);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.transferOwnership(attacker);
        vm.stopPrank();
    }

    function test_attack_strangerCannotRevokeOrConfigure() public {
        vm.startPrank(attacker);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.revokeSession();
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setRecipient(attacker, true);
        vm.stopPrank();
    }

    function test_attack_ownerCannotBeSessionKey() public {
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.setSession(owner, expiry, 1 ether, 1 ether);
    }

    // ------------------------------------------------------------ execution attacks

    function test_attack_reentrancyRevertsAndRecordsNothing() public {
        ReentrantRecipient evil = new ReentrantRecipient(wallet);
        vm.prank(owner);
        wallet.setRecipient(address(evil), true);
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.TransferFailed.selector);
        wallet.execute(address(evil), 1 ether);
        assertEq(wallet.spentToday(), 0); // the whole call reverted, nothing was counted
        assertEq(address(evil).balance, 0);
    }

    function test_failedTransferDoesNotCountTowardLimit() public {
        RejectingRecipient r = new RejectingRecipient();
        vm.prank(owner);
        wallet.setRecipient(address(r), true);
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.TransferFailed.selector);
        wallet.execute(address(r), 1 ether);
        assertEq(wallet.spentToday(), 0);
    }

    // ------------------------------------------------------------ fuzz: limits always hold

    function testFuzz_sessionNeverExceedsLimits(uint96[6] memory amounts) public {
        uint256 total;
        for (uint256 i = 0; i < amounts.length; i++) {
            uint256 v = bound(amounts[i], 0, 3 ether); // mostly near the limits, where bugs hide
            vm.prank(sessionKey);
            try wallet.execute(bob, v) {
                total += v;
                assertLe(v, 2 ether, "per-tx limit broken");
            } catch {}
        }
        assertLe(total, 5 ether, "daily limit broken");
        assertEq(bob.balance, total);
        assertEq(address(wallet).balance, 100 ether - total);
    }
}

// ============================================================================
// Private payments: PolicyWallet.depositToVault
// ============================================================================

/// Records deposits; stands in for the real PrivateVault in these unit tests.
contract MockVault {
    uint256 public denomination;
    uint256 public deposits;
    uint256 public lastCommitment;
    constructor(uint256 d) { denomination = d; }
    function deposit(uint256 commitment, bytes calldata) external payable {
        require(msg.value == denomination, "wrong amount");
        deposits++;
        lastCommitment = commitment;
    }
}

contract PolicyWalletVaultTest is Test {
    PolicyWallet wallet;
    MockVault vault;
    address owner = makeAddr("owner");
    address sessionKey = makeAddr("sessionKey");
    address attacker = makeAddr("attacker");
    bytes note = new bytes(136);

    function setUp() public {
        vm.warp(1_800_000_000);
        wallet = new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());
        vm.deal(address(wallet), 100 ether);
        vault = new MockVault(0.01 ether);
        vm.startPrank(owner);
        wallet.setSession(sessionKey, uint64(block.timestamp + 1 days), 2 ether, 5 ether);
        wallet.setPrivateVault(address(vault), 0.03 ether); // 3 notes per day
        vm.stopPrank();
    }

    function test_vault_sessionCanDepositWithinLimit() public {
        vm.prank(sessionKey);
        wallet.depositToVault(123, note);
        assertEq(vault.deposits(), 1);
        assertEq(vault.lastCommitment(), 123);
        assertEq(address(vault).balance, 0.01 ether);
        assertEq(wallet.vaultRemainingToday(), 0.02 ether);
    }

    function test_vault_dailyLimitStopsTheFourthNote() public {
        vm.startPrank(sessionKey);
        wallet.depositToVault(1, note);
        wallet.depositToVault(2, note);
        wallet.depositToVault(3, note);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.VaultDailyLimitExceeded.selector, 0.04 ether, 0.03 ether));
        wallet.depositToVault(4, note);
        vm.stopPrank();
    }

    function test_vault_limitIsSeparateFromNormalPayments() public {
        // Using up the private limit does not touch the normal daily limit, and vice versa.
        vm.startPrank(sessionKey);
        wallet.depositToVault(1, note);
        wallet.depositToVault(2, note);
        wallet.depositToVault(3, note);
        vm.stopPrank();
        assertEq(wallet.remainingToday(), 5 ether);
    }

    function test_vault_resetsNextDay() public {
        vm.startPrank(sessionKey);
        wallet.depositToVault(1, note);
        wallet.depositToVault(2, note);
        wallet.depositToVault(3, note);
        vm.stopPrank();
        vm.warp(block.timestamp + 1 days);
        vm.prank(owner);
        wallet.setSession(sessionKey, uint64(block.timestamp + 1 days), 2 ether, 5 ether);
        vm.prank(sessionKey);
        wallet.depositToVault(4, note);
        assertEq(vault.deposits(), 4);
    }

    function test_vault_strangerCannotDeposit() public {
        vm.prank(attacker);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.depositToVault(1, note);
    }

    function test_vault_expiredSessionCannotDeposit() public {
        vm.warp(block.timestamp + 1 days);
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.SessionExpired.selector);
        wallet.depositToVault(1, note);
    }

    function test_vault_revokedSessionCannotDeposit() public {
        vm.prank(owner);
        wallet.revokeSession();
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.depositToVault(1, note);
    }

    function test_vault_disabledWhenNotSet() public {
        vm.prank(owner);
        wallet.setPrivateVault(address(0), 0);
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.VaultNotSet.selector);
        wallet.depositToVault(1, note);
    }

    function test_vault_sessionCannotChangeVaultOrLimit() public {
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setPrivateVault(attacker, type(uint128).max);
    }

    function test_vault_ownerIsUnrestricted() public {
        vm.startPrank(owner);
        for (uint256 i = 0; i < 10; i++) wallet.depositToVault(i + 1, note);
        vm.stopPrank();
        assertEq(vault.deposits(), 10);
    }
}

// ============================================================================
// Emergency freeze
// ============================================================================
contract PolicyWalletFreezeTest is Test {
    PolicyWallet wallet;
    MockVault vault;
    address owner = makeAddr("owner");
    address sessionKey = makeAddr("sessionKey");
    address guardian = makeAddr("guardian");
    address attacker = makeAddr("attacker");
    address bob = makeAddr("bob");
    bytes note = new bytes(136);

    function setUp() public {
        vm.warp(1_800_000_000);
        wallet = new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());
        vm.deal(address(wallet), 100 ether);
        vault = new MockVault(0.01 ether);
        vm.startPrank(owner);
        wallet.setRecipient(bob, true);
        wallet.setSession(sessionKey, uint64(block.timestamp + 1 days), 2 ether, 5 ether);
        wallet.setPrivateVault(address(vault), 0.03 ether);
        wallet.setGuardian(guardian);
        vm.stopPrank();
    }

    function test_freeze_sessionKeyCanFreeze_thenCannotSpend() public {
        vm.prank(sessionKey);
        wallet.pause();
        assertTrue(wallet.paused());
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.WalletPaused.selector);
        wallet.execute(bob, 0.1 ether);
    }

    function test_freeze_blocksPrivateDeposits() public {
        vm.prank(sessionKey);
        wallet.pause();
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.WalletPaused.selector);
        wallet.depositToVault(1, note);
    }

    function test_freeze_guardianCanFreeze() public {
        vm.prank(guardian);
        wallet.pause();
        assertTrue(wallet.paused());
    }

    function test_freeze_guardianCannotSpendOrUnfreezeOrReconfigure() public {
        vm.startPrank(guardian);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.execute(guardian, 1 ether);
        wallet.pause();
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.unpause();
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setGuardian(attacker);
        vm.stopPrank();
    }

    function test_freeze_strangerCannotFreeze() public {
        vm.prank(attacker);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.pause();
    }

    function test_freeze_stolenSessionKeyCannotUnfreeze() public {
        vm.prank(guardian);
        wallet.pause();
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.unpause();
    }

    function test_freeze_ownerCanStillRescueFunds() public {
        vm.prank(sessionKey);
        wallet.pause();
        vm.prank(owner);
        wallet.execute(owner, 50 ether);
        assertEq(owner.balance, 50 ether);
    }

    function test_freeze_ownerUnfreeze_restoresPayments() public {
        vm.prank(sessionKey);
        wallet.pause();
        vm.prank(owner);
        wallet.unpause();
        vm.prank(sessionKey);
        wallet.execute(bob, 0.1 ether);
        assertEq(bob.balance, 0.1 ether);
    }

    function test_freeze_limitsReadZeroWhileFrozen() public {
        vm.prank(sessionKey);
        wallet.pause();
        assertEq(wallet.remainingToday(), 0);
        assertEq(wallet.vaultRemainingToday(), 0);
    }

    function test_freeze_revokedSessionKeyCannotFreeze() public {
        vm.prank(owner);
        wallet.revokeSession();
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.pause();
    }
}

// ============================================================================
// Recurring payments (subscriptions)
// ============================================================================
contract PolicyWalletMandateTest is Test {
    PolicyWallet wallet;
    address owner = makeAddr("owner");
    address sessionKey = makeAddr("sessionKey");
    address guardian = makeAddr("guardian");
    address attacker = makeAddr("attacker");
    address bob = makeAddr("bob");
    address alice = makeAddr("alice");

    uint128 constant AMOUNT = 0.005 ether;
    uint64 constant WEEK = 7 days;
    uint64 firstDue;

    function setUp() public {
        vm.warp(1_800_000_000);
        wallet = new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());
        vm.deal(address(wallet), 100 ether);
        firstDue = uint64(block.timestamp + 2 days);
        vm.startPrank(owner);
        wallet.setRecipient(bob, true);
        wallet.setRecipient(alice, true);
        wallet.setSession(sessionKey, uint64(block.timestamp + 365 days), 2 ether, 5 ether);
        wallet.setGuardian(guardian);
        vm.stopPrank();
    }

    function _create() internal returns (uint256) {
        vm.prank(owner);
        return wallet.createMandate(bob, AMOUNT, WEEK, 4, firstDue);
    }

    // ---------------------------------------------------------------- legitimate use
    function test_mandate_ownerCreatesAndAnyoneTriggersWhenDue() public {
        uint256 id = _create();
        assertFalse(wallet.mandateDue(id), "not due during cooling-off");
        vm.warp(firstDue);
        assertTrue(wallet.mandateDue(id));
        vm.prank(attacker); // ANY address may trigger: the contract enforces the rules
        wallet.triggerMandate(id);
        assertEq(bob.balance, AMOUNT);
        (,,, uint32 total, uint32 paid, uint64 nextDue,) = wallet.mandates(id);
        assertEq(paid, 1);
        assertEq(total, 4);
        assertEq(nextDue, uint64(block.timestamp) + WEEK);
    }

    function test_mandate_runsToCompletionThenStops() public {
        uint256 id = _create();
        vm.warp(firstDue);
        for (uint256 i = 0; i < 4; i++) {
            wallet.triggerMandate(id);
            vm.warp(block.timestamp + WEEK);
        }
        assertEq(bob.balance, uint256(AMOUNT) * 4);
        assertEq(wallet.activeMandates(), 0);
        vm.expectRevert(PolicyWallet.MandateIsCancelled.selector);
        wallet.triggerMandate(id);
    }

    // ---------------------------------------------------------------- schedule attacks
    function test_mandate_cannotPayEarly() public {
        uint256 id = _create();
        vm.warp(firstDue);
        wallet.triggerMandate(id);
        vm.warp(block.timestamp + WEEK - 1);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.NotDueYet.selector, uint64(firstDue + WEEK)));
        wallet.triggerMandate(id);
    }

    function test_mandate_cannotPayTwiceInOnePeriod() public {
        uint256 id = _create();
        vm.warp(firstDue);
        wallet.triggerMandate(id);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.NotDueYet.selector, uint64(firstDue + WEEK)));
        wallet.triggerMandate(id);
        assertEq(bob.balance, AMOUNT);
    }

    function test_mandate_missedPaymentsDoNotBurst() public {
        // Nobody triggers for 10 weeks: only ONE payment can be made when it resumes.
        uint256 id = _create();
        vm.warp(firstDue + 10 * WEEK);
        wallet.triggerMandate(id);
        assertEq(bob.balance, AMOUNT, "only one instalment");
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.NotDueYet.selector, uint64(block.timestamp + WEEK)));
        wallet.triggerMandate(id);
    }

    // ---------------------------------------------------------------- authority attacks
    function test_mandate_sessionKeyCannotCreate() public {
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.createMandate(sessionKey, AMOUNT, WEEK, 4, firstDue);
    }

    function test_mandate_strangerCannotCreate() public {
        vm.prank(attacker);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.createMandate(attacker, AMOUNT, WEEK, 4, firstDue);
    }

    function test_mandate_recipientMustBeAllowlisted() public {
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.RecipientNotAllowed.selector, attacker));
        wallet.createMandate(attacker, AMOUNT, WEEK, 4, firstDue);
    }

    function test_mandate_cannotExceedPerTxLimit() public {
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.BadMandate.selector);
        wallet.createMandate(bob, 3 ether, WEEK, 4, firstDue); // perTxLimit is 2 ether
    }

    function test_mandate_boundsAreEnforced() public {
        vm.startPrank(owner);
        vm.expectRevert(PolicyWallet.BadMandate.selector);
        wallet.createMandate(bob, AMOUNT, 30 minutes, 4, firstDue);            // period too short
        vm.expectRevert(PolicyWallet.BadMandate.selector);
        wallet.createMandate(bob, AMOUNT, 200 days, 4, firstDue);              // period too long
        vm.expectRevert(PolicyWallet.BadMandate.selector);
        wallet.createMandate(bob, AMOUNT, WEEK, 50, firstDue);                 // too many payments
        vm.expectRevert(PolicyWallet.BadMandate.selector);
        wallet.createMandate(bob, AMOUNT, WEEK, 4, uint64(block.timestamp));   // no cooling-off
        vm.expectRevert(PolicyWallet.BadMandate.selector);
        wallet.createMandate(bob, 0, WEEK, 4, firstDue);                       // zero amount
        vm.stopPrank();
    }

    function test_mandate_cannotStackMoreThanThree() public {
        vm.startPrank(owner);
        wallet.createMandate(bob, AMOUNT, WEEK, 2, firstDue);
        wallet.createMandate(bob, AMOUNT, WEEK, 2, firstDue);
        wallet.createMandate(alice, AMOUNT, WEEK, 2, firstDue);
        vm.expectRevert(PolicyWallet.TooManyMandates.selector);
        wallet.createMandate(alice, AMOUNT, WEEK, 2, firstDue);
        vm.stopPrank();
    }

    // ---------------------------------------------------------------- cancelling
    function test_mandate_sessionKeyAndGuardianCanCancel() public {
        uint256 a = _create();
        uint256 b = _create();
        vm.prank(sessionKey);
        wallet.cancelMandate(a);
        vm.prank(guardian);
        wallet.cancelMandate(b);
        vm.warp(firstDue);
        vm.expectRevert(PolicyWallet.MandateIsCancelled.selector);
        wallet.triggerMandate(a);
        vm.expectRevert(PolicyWallet.MandateIsCancelled.selector);
        wallet.triggerMandate(b);
        assertEq(wallet.activeMandates(), 0);
    }

    function test_mandate_strangerCannotCancel() public {
        uint256 id = _create();
        vm.prank(attacker);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.cancelMandate(id);
    }

    function test_mandate_cancelDuringCoolingOffMeansNoMoneyEverMoves() public {
        uint256 id = _create();
        vm.prank(owner);
        wallet.cancelMandate(id);
        vm.warp(firstDue + 100 days);
        vm.expectRevert(PolicyWallet.MandateIsCancelled.selector);
        wallet.triggerMandate(id);
        assertEq(bob.balance, 0);
        assertEq(wallet.activeMandates(), 0);
    }

    // ---------------------------------------------------------------- interaction with other rules
    function test_mandate_frozenWalletStopsSubscriptions() public {
        uint256 id = _create();
        vm.warp(firstDue);
        vm.prank(sessionKey);
        wallet.pause();
        assertFalse(wallet.mandateDue(id));
        vm.expectRevert(PolicyWallet.WalletPaused.selector);
        wallet.triggerMandate(id);
    }

    function test_mandate_countsAgainstTheDailyLimit() public {
        // Daily limit 5 ETH. Spend 4.999 with the session key, then the 0.005 instalment must fail.
        vm.prank(owner);
        wallet.setSession(sessionKey, uint64(block.timestamp + 365 days), 2 ether, 0.006 ether);
        uint256 id = _create();
        vm.warp(firstDue);
        vm.prank(sessionKey);
        wallet.execute(bob, 0.004 ether);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.DailyLimitExceeded.selector, 0.009 ether, 0.006 ether));
        wallet.triggerMandate(id);
    }

    function test_mandate_removingTheContactStopsIt() public {
        uint256 id = _create();
        vm.warp(firstDue);
        vm.prank(owner);
        wallet.setRecipient(bob, false);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.RecipientNotAllowed.selector, bob));
        wallet.triggerMandate(id);
    }

    function test_mandate_unknownIdReverts() public {
        vm.expectRevert(PolicyWallet.NoSuchMandate.selector);
        wallet.triggerMandate(99);
    }
}

contract PolicyWalletMandateExpiryTest is Test {
    PolicyWallet wallet;
    address owner = makeAddr("owner");
    address sessionKey = makeAddr("sessionKey");
    address bob = makeAddr("bob");

    function setUp() public {
        vm.warp(1_800_000_000);
        wallet = new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());
        vm.deal(address(wallet), 100 ether);
        vm.startPrank(owner);
        wallet.setRecipient(bob, true);
        wallet.setSession(sessionKey, uint64(block.timestamp + 2 days), 2 ether, 5 ether);
        wallet.createMandate(bob, 0.005 ether, 7 days, 4, uint64(block.timestamp + 2 days));
        vm.stopPrank();
    }

    function test_mandate_keepsRunningAfterTheSessionKeyExpires() public {
        // The OWNER fixed the recipient and amount, so an expired session key does not stop it.
        vm.warp(block.timestamp + 10 days);
        vm.expectRevert(PolicyWallet.SessionExpired.selector);
        vm.prank(sessionKey);
        wallet.execute(bob, 0.001 ether); // ordinary spending IS stopped
        wallet.triggerMandate(0);          // the subscription still pays
        assertEq(bob.balance, 0.005 ether);
    }

    function test_mandate_stillRespectsLimitsAfterExpiry() public {
        vm.warp(block.timestamp + 10 days);
        vm.prank(owner);
        wallet.setRecipient(bob, false);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.RecipientNotAllowed.selector, bob));
        wallet.triggerMandate(0);
    }
}

/// One-transaction setup: everything the admin used to do in five owner transactions happens in the constructor.
contract PolicyWalletSetupTest is Test {
    address owner = makeAddr("owner");
    address sessionKey = makeAddr("sessionKey");
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");

    event RecipientSet(address indexed recipient, bool allowed);
    event SessionSet(address indexed key, uint64 expiry, uint128 perTxLimit, uint128 dailyLimit);

    function setUp() public {
        vm.warp(1_800_000_000);
        vm.deal(address(this), 100 ether);
    }

    function _two() internal view returns (address[] memory r) {
        r = new address[](2);
        r[0] = alice;
        r[1] = bob;
    }

    function test_setup_allInOneTransaction() public {
        uint64 exp = uint64(block.timestamp + 30 days);
        vm.expectEmit(true, false, false, true);
        emit RecipientSet(alice, true);
        vm.expectEmit(true, false, false, true);
        emit RecipientSet(bob, true);
        vm.expectEmit(true, false, false, true);
        emit SessionSet(sessionKey, exp, 1 ether, 2 ether);
        PolicyWallet w = new PolicyWallet{value: 3 ether}(owner, sessionKey, exp, 1 ether, 2 ether, _two(), 0.5 ether, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());

        assertEq(w.owner(), owner);
        assertTrue(w.isAllowedRecipient(alice));
        assertTrue(w.isAllowedRecipient(bob));
        (address key, uint64 e, uint128 per, uint128 day) = w.session();
        assertEq(key, sessionKey);
        assertEq(e, exp);
        assertEq(per, 1 ether);
        assertEq(day, 2 ether);
        assertEq(address(w).balance, 2.5 ether);   // funded with the rest
        assertEq(sessionKey.balance, 0.5 ether);   // gas went to the session key

        vm.prank(sessionKey);
        w.execute(alice, 1 ether);                 // usable at once
        assertEq(alice.balance, 1 ether);
    }

    function test_setup_bareDeployStillWorks() public {
        PolicyWallet w = new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());
        (address key, , , ) = w.session();
        assertEq(key, address(0));
        assertEq(address(w).balance, 0);
    }

    function test_setup_gasAboveValueReverts() public {
        vm.expectRevert(PolicyWallet.BadSetup.selector);
        new PolicyWallet{value: 1 ether}(owner, sessionKey, uint64(block.timestamp + 1 days), 1, 1, new address[](0), 2 ether, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());
    }

    function test_setup_gasWithoutSessionReverts() public {
        vm.expectRevert(PolicyWallet.BadSetup.selector);
        new PolicyWallet{value: 1 ether}(owner, address(0), 0, 0, 0, new address[](0), 1 ether, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());
    }

    function test_setup_sessionKeyCannotBeOwner() public {
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        new PolicyWallet(owner, owner, uint64(block.timestamp + 1 days), 1, 1, new address[](0), 0, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());
    }

    function test_setup_zeroRecipientReverts() public {
        address[] memory r = new address[](1);
        vm.expectRevert(PolicyWallet.ZeroAddress.selector);
        new PolicyWallet(owner, sessionKey, uint64(block.timestamp + 1 days), 1, 1, r, 0, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());
    }

    function test_setup_gasToRejectingKeyReverts() public {
        RejectingRecipient k = new RejectingRecipient();
        vm.expectRevert(PolicyWallet.TransferFailed.selector);
        new PolicyWallet{value: 1 ether}(owner, address(k), uint64(block.timestamp + 1 days), 1, 1, new address[](0), 1 ether, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());
    }
}

// ============================================================================
// Spending limits: lowering is easy, raising is owner-only
// ============================================================================
contract PolicyWalletLimitsTest is Test {
    PolicyWallet wallet;
    address owner = makeAddr("owner");
    address sessionKey = makeAddr("sessionKey");
    address guardian = makeAddr("guardian");
    address attacker = makeAddr("attacker");
    address bob = makeAddr("bob");

    function setUp() public {
        vm.warp(1_800_000_000);
        wallet = new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());
        vm.deal(address(wallet), 100 ether);
        vm.startPrank(owner);
        wallet.setRecipient(bob, true);
        wallet.setSession(sessionKey, uint64(block.timestamp + 30 days), 2 ether, 5 ether);
        wallet.setGuardian(guardian);
        vm.stopPrank();
    }

    function _limits() internal view returns (uint128 perTx, uint128 daily) {
        (, , uint128 p, uint128 d) = wallet.session();
        return (p, d);
    }

    // ---------------------------------------------------------------- lowering
    function test_limits_sessionKeyCanLower() public {
        vm.prank(sessionKey);
        wallet.lowerLimit(0.5 ether, 1 ether);
        (uint128 p, uint128 d) = _limits();
        assertEq(p, 0.5 ether);
        assertEq(d, 1 ether);
    }

    function test_limits_loweringTakesEffectImmediately() public {
        vm.prank(sessionKey);
        wallet.lowerLimit(0.01 ether, 0.02 ether);
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.PerTxLimitExceeded.selector, 0.05 ether, 0.01 ether));
        wallet.execute(bob, 0.05 ether);
    }

    function test_limits_guardianCanLower() public {
        vm.prank(guardian);
        wallet.lowerLimit(1 ether, 2 ether);
        (uint128 p,) = _limits();
        assertEq(p, 1 ether);
    }

    function test_limits_loweringBelowTodaysSpendStopsFurtherSpending() public {
        vm.prank(sessionKey);
        wallet.execute(bob, 1 ether);                 // 1 ETH spent today
        vm.prank(sessionKey);
        wallet.lowerLimit(0.5 ether, 0.5 ether);      // cap now below what is already spent
        assertEq(wallet.remainingToday(), 0);
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.DailyLimitExceeded.selector, 1.1 ether, 0.5 ether));
        wallet.execute(bob, 0.1 ether);
        assertEq(bob.balance, 1 ether, "money already sent is not clawed back");
    }

    // ---------------------------------------------------------------- raising
    function test_limits_sessionKeyCannotRaiseEither() public {
        vm.startPrank(sessionKey);
        vm.expectRevert(PolicyWallet.NotLower.selector);
        wallet.lowerLimit(3 ether, 5 ether);                 // per-tx raised
        vm.expectRevert(PolicyWallet.NotLower.selector);
        wallet.lowerLimit(2 ether, 10 ether);                // daily raised
        vm.expectRevert(PolicyWallet.NotLower.selector);
        wallet.lowerLimit(0.5 ether, 10 ether);              // one lowered, one raised
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setLimits(100 ether, 100 ether);              // owner-only function
        vm.stopPrank();
        (uint128 p, uint128 d) = _limits();
        assertEq(p, 2 ether);
        assertEq(d, 5 ether);
    }

    function test_limits_ownerCanRaise() public {
        vm.prank(owner);
        wallet.setLimits(10 ether, 20 ether);
        (uint128 p, uint128 d) = _limits();
        assertEq(p, 10 ether);
        assertEq(d, 20 ether);
    }

    function test_limits_ownerCanAlsoLower() public {
        vm.prank(owner);
        wallet.setLimits(0.1 ether, 0.2 ether);
        (uint128 p,) = _limits();
        assertEq(p, 0.1 ether);
    }

    function test_limits_strangerCannotChangeAnything() public {
        vm.startPrank(attacker);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.lowerLimit(0.1 ether, 0.1 ether);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setLimits(100 ether, 100 ether);
        vm.stopPrank();
    }

    function test_limits_noChangeIsRejected() public {
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.NotLower.selector);
        wallet.lowerLimit(2 ether, 5 ether);
    }

    function test_limits_cannotLowerToZero() public {
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.BadMandate.selector);
        wallet.lowerLimit(0, 1 ether);
    }

    function test_limits_needAnActiveSession() public {
        vm.prank(owner);
        wallet.revokeSession();
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.NoSession.selector);
        wallet.setLimits(1 ether, 1 ether);
    }

    // ---------------------------------------------------------------- session rotation
    function test_limits_ownerRotatesToANewSessionKey() public {
        address newKey = makeAddr("newSessionKey");
        vm.prank(sessionKey);
        wallet.execute(bob, 0.1 ether);
        vm.prank(owner);
        wallet.setSession(newKey, uint64(block.timestamp + 30 days), 1 ether, 2 ether);
        vm.prank(sessionKey);                                  // the old key is dead
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.execute(bob, 0.1 ether);
        vm.prank(newKey);                                      // the new key works
        wallet.execute(bob, 0.1 ether);
        assertEq(bob.balance, 0.2 ether);
    }

    function test_limits_expiredSessionKeyCannotSpendOrLower() public {
        vm.warp(block.timestamp + 31 days);
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.SessionExpired.selector);
        wallet.execute(bob, 0.1 ether);
        // Lowering is still allowed with an expired key: it only makes things safer.
        vm.prank(sessionKey);
        wallet.lowerLimit(0.1 ether, 0.1 ether);
        (uint128 p,) = _limits();
        assertEq(p, 0.1 ether);
    }
}

// ============================================================================
// Owner timelock + guardian veto (owner key and guardian key on different devices)
// ============================================================================
contract PolicyWalletTimelockTest is Test {
    PolicyWallet wallet;
    address owner = makeAddr("owner");          // MetaMask (on the PC)
    address sessionKey = makeAddr("sessionKey"); // session key
    address guardian = makeAddr("guardian");     // on the phone
    address attacker = makeAddr("attacker");
    address bob = makeAddr("bob");
    address safe = makeAddr("safeAddress");
    uint64 constant DELAY = 48 hours;

    function setUp() public {
        vm.warp(1_800_000_000);
        wallet = new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());
        vm.deal(address(wallet), 100 ether);
        vm.startPrank(owner);                    // first setup: no timelock yet
        wallet.setRecipient(bob, true);
        wallet.setSession(sessionKey, uint64(block.timestamp + 30 days), 1 ether, 2 ether);
        wallet.setGuardian(guardian);
        wallet.setDelay(DELAY);                  // then switch the timelock on
        vm.stopPrank();
    }

    function _enc(bytes memory c) internal pure returns (bytes memory) { return c; }

    // ---------------------------------------------------------------- power-adding actions must queue
    function test_tl_directOwnerActionsAreRefused() public {
        vm.startPrank(owner);
        vm.expectRevert(PolicyWallet.MustQueue.selector); wallet.execute(attacker, 1 ether);
        vm.expectRevert(PolicyWallet.MustQueue.selector); wallet.setRecipient(attacker, true);
        vm.expectRevert(PolicyWallet.MustQueue.selector); wallet.setLimits(100 ether, 100 ether);
        vm.expectRevert(PolicyWallet.MustQueue.selector); wallet.setSession(attacker, uint64(block.timestamp + 1 days), 9 ether, 9 ether);
        vm.expectRevert(PolicyWallet.MustQueue.selector); wallet.setGuardian(attacker);
        vm.expectRevert(PolicyWallet.MustQueue.selector); wallet.transferOwnership(attacker);
        vm.expectRevert(PolicyWallet.MustQueue.selector); wallet.unpause();
        vm.expectRevert(PolicyWallet.MustQueue.selector); wallet.setDelay(0);
        vm.expectRevert(PolicyWallet.MustQueue.selector); wallet.createMandate(bob, 0.1 ether, 7 days, 2, uint64(block.timestamp + 2 days));
        vm.stopPrank();
    }

    function test_tl_safeOwnerActionsStayInstant() public {
        vm.startPrank(owner);
        wallet.pause();
        wallet.setRecipient(bob, false);          // removing a contact
        wallet.lowerLimit(0.5 ether, 1 ether);
        wallet.setDelay(DELAY * 2);               // a LONGER delay
        wallet.revokeSession();
        vm.stopPrank();
        assertTrue(wallet.paused());
        assertFalse(wallet.isAllowedRecipient(bob));
        assertEq(wallet.delay(), DELAY * 2);
    }

    // ---------------------------------------------------------------- the queue
    function test_tl_queuedActionRunsOnlyAfterTheDelay() public {
        bytes memory data = abi.encodeCall(PolicyWallet.setRecipient, (safe, true));
        vm.prank(owner);
        uint256 id = wallet.queueCall(data, false);
        vm.warp(block.timestamp + DELAY - 1);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.NotReady.selector, uint64(1_800_000_000 + DELAY)));
        wallet.executeQueued(id, data);
        vm.warp(block.timestamp + 1);
        vm.prank(owner);
        wallet.executeQueued(id, data);
        assertTrue(wallet.isAllowedRecipient(safe));
    }

    function test_tl_cannotExecuteDifferentDataOrTwice() public {
        bytes memory data = abi.encodeCall(PolicyWallet.setRecipient, (safe, true));
        vm.prank(owner);
        uint256 id = wallet.queueCall(data, false);
        vm.warp(block.timestamp + DELAY);
        vm.startPrank(owner);
        vm.expectRevert(PolicyWallet.DataMismatch.selector);
        wallet.executeQueued(id, abi.encodeCall(PolicyWallet.setRecipient, (attacker, true)));
        wallet.executeQueued(id, data);
        vm.expectRevert(PolicyWallet.AlreadyDone.selector);
        wallet.executeQueued(id, data);
        vm.stopPrank();
    }

    function test_tl_queuedRescueMovesFundsAfterDelay() public {
        bytes memory data = abi.encodeCall(PolicyWallet.execute, (safe, 60 ether));
        vm.prank(owner);
        uint256 id = wallet.queueCall(data, false);
        vm.warp(block.timestamp + DELAY);
        vm.prank(owner);
        wallet.executeQueued(id, data);
        assertEq(safe.balance, 60 ether);
    }

    function test_tl_failingQueuedCallBubblesTheRealError() public {
        bytes memory data = abi.encodeCall(PolicyWallet.execute, (safe, 1000 ether)); // more than the balance
        vm.prank(owner);
        uint256 id = wallet.queueCall(data, false);
        vm.warp(block.timestamp + DELAY);
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.TransferFailed.selector);
        wallet.executeQueued(id, data);
    }

    function test_tl_onlyOwnerQueuesAndExecutes() public {
        bytes memory data = abi.encodeCall(PolicyWallet.setRecipient, (attacker, true));
        vm.prank(attacker); vm.expectRevert(PolicyWallet.NotOwner.selector); wallet.queueCall(data, false);
        vm.prank(sessionKey); vm.expectRevert(PolicyWallet.NotOwner.selector); wallet.queueCall(data, false);
        vm.prank(guardian); vm.expectRevert(PolicyWallet.NotOwner.selector); wallet.queueCall(data, false);
    }

    // ---------------------------------------------------------------- OWNER KEY STOLEN (PC compromised)
    function test_tl_ownerKeyStolen_guardianCancelsTheAttack() public {
        bytes memory steal = abi.encodeCall(PolicyWallet.execute, (attacker, 100 ether));
        bytes memory addMe = abi.encodeCall(PolicyWallet.setRecipient, (attacker, true));
        bytes memory dropGuard = abi.encodeCall(PolicyWallet.setGuardian, (attacker));
        vm.startPrank(owner); // = the attacker, holding the stolen owner key
        uint256 a = wallet.queueCall(steal, false);
        uint256 b = wallet.queueCall(addMe, false);
        uint256 c = wallet.queueCall(dropGuard, false);
        vm.stopPrank();
        vm.startPrank(guardian); // the real user, on the phone, sees the alerts
        wallet.cancelQueued(a); wallet.cancelQueued(b); wallet.cancelQueued(c);
        vm.stopPrank();
        vm.warp(block.timestamp + DELAY);
        vm.startPrank(owner);
        vm.expectRevert(PolicyWallet.AlreadyDone.selector); wallet.executeQueued(a, steal);
        vm.expectRevert(PolicyWallet.AlreadyDone.selector); wallet.executeQueued(b, addMe);
        vm.expectRevert(PolicyWallet.AlreadyDone.selector); wallet.executeQueued(c, dropGuard);
        vm.stopPrank();
        assertEq(attacker.balance, 0);
        assertEq(address(wallet).balance, 100 ether);
    }

    function test_tl_ownerKeyStolen_attackerCannotCancelTheRealOwnersRescue() public {
        // The real owner (recovery phrase on a clean device) queues a rescue at normal speed.
        bytes memory rescue = abi.encodeCall(PolicyWallet.execute, (safe, 100 ether));
        vm.prank(owner);
        uint256 id = wallet.queueCall(rescue, false);
        // The attacker also holds the owner key: the owner cannot cancel while a guardian exists.
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.cancelQueued(id);
        vm.warp(block.timestamp + DELAY);
        vm.prank(owner);
        wallet.executeQueued(id, rescue);
        assertEq(safe.balance, 100 ether);
    }

    function test_tl_ownerKeyStolen_slowPathLosesTheRace() public {
        // The attacker uses the uncancellable slow path: 7 x 48h = 14 days.
        bytes memory steal = abi.encodeCall(PolicyWallet.execute, (attacker, 100 ether));
        vm.prank(owner);
        uint256 atk = wallet.queueCall(steal, true);
        vm.prank(guardian);
        vm.expectRevert(PolicyWallet.CannotCancel.selector);
        wallet.cancelQueued(atk);
        // The real owner's normal-speed rescue finishes after 48h...
        bytes memory rescue = abi.encodeCall(PolicyWallet.execute, (safe, 100 ether));
        vm.prank(owner);
        uint256 res = wallet.queueCall(rescue, false);
        vm.warp(block.timestamp + DELAY);
        vm.prank(owner);
        wallet.executeQueued(res, rescue);
        // ...so when the attacker's slow action matures 12 days later, nothing is left.
        vm.warp(block.timestamp + DELAY * 6);
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.TransferFailed.selector);
        wallet.executeQueued(atk, steal);
        assertEq(safe.balance, 100 ether);
        assertEq(attacker.balance, 0);
    }

    function test_tl_ownerKeyStolen_cannotInstallOwnSessionKeyFast() public {
        bytes memory evilSession = abi.encodeCall(PolicyWallet.setSession, (attacker, uint64(block.timestamp + 365 days), 100 ether, 100 ether));
        vm.prank(owner);
        uint256 id = wallet.queueCall(evilSession, false);
        vm.prank(guardian);
        wallet.cancelQueued(id);
        vm.prank(attacker);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.execute(attacker, 1 ether);
    }

    function test_tl_ownerKeyStolen_cannotUndoTheGuardiansFreeze() public {
        vm.prank(guardian);
        wallet.pause();
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.unpause();
        vm.prank(sessionKey); // the stolen session key is stopped too
        vm.expectRevert(PolicyWallet.WalletPaused.selector);
        wallet.execute(bob, 0.1 ether);
    }

    // ---------------------------------------------------------------- GUARDIAN KEY STOLEN (phone compromised)
    function test_tl_guardianKeyStolen_guardianCanOnlyFreezeAndCancel() public {
        vm.startPrank(guardian);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector); wallet.execute(guardian, 1 ether);
        vm.expectRevert(PolicyWallet.NotOwner.selector); wallet.queueCall(abi.encodeCall(PolicyWallet.setRecipient, (guardian, true)), false);
        vm.expectRevert(PolicyWallet.NotOwner.selector); wallet.executeQueued(0, "");
        vm.stopPrank();
        assertEq(guardian.balance, 0);
    }

    function test_tl_guardianKeyStolen_ownerReplacesGuardianViaSlowPath() public {
        address newGuardian = makeAddr("newGuardian");
        bytes memory data = abi.encodeCall(PolicyWallet.setGuardian, (newGuardian));
        vm.prank(owner);
        uint256 id = wallet.queueCall(data, true);
        vm.prank(guardian); // the stolen guardian tries to block it
        vm.expectRevert(PolicyWallet.CannotCancel.selector);
        wallet.cancelQueued(id);
        vm.warp(block.timestamp + DELAY * 7);
        vm.prank(owner);
        wallet.executeQueued(id, data);
        assertEq(wallet.guardian(), newGuardian);
    }

    // ---------------------------------------------------------------- misc
    function test_tl_strangerAndSessionCannotCancel() public {
        vm.prank(owner);
        uint256 id = wallet.queueCall(abi.encodeCall(PolicyWallet.setRecipient, (safe, true)), false);
        vm.prank(attacker); vm.expectRevert(PolicyWallet.NotAuthorized.selector); wallet.cancelQueued(id);
        vm.prank(sessionKey); vm.expectRevert(PolicyWallet.NotAuthorized.selector); wallet.cancelQueued(id);
    }

    function test_tl_withoutGuardianTheOwnerCanCancel() public {
        bytes memory rm = abi.encodeCall(PolicyWallet.setGuardian, (address(0)));
        vm.prank(owner);
        uint256 g = wallet.queueCall(rm, false);
        vm.warp(block.timestamp + DELAY);
        vm.prank(owner);
        wallet.executeQueued(g, rm);
        vm.prank(owner);
        uint256 id = wallet.queueCall(abi.encodeCall(PolicyWallet.setRecipient, (safe, true)), false);
        vm.prank(owner);
        wallet.cancelQueued(id);
    }

    function test_tl_delayIsCapped() public {
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.DelayTooLong.selector);
        wallet.setDelay(31 days);
    }

    function test_tl_sessionKeyStillWorksWithinLimits() public {
        vm.prank(sessionKey);
        wallet.execute(bob, 0.5 ether);
        assertEq(bob.balance, 0.5 ether);
    }
}

/// One-transaction setup followed by switching the timelock on: the constructor's session and
/// recipients must behave exactly like ones set by hand, and later owner changes must queue.
contract PolicyWalletSetupThenTimelockTest is Test {
    address owner = makeAddr("owner");
    address sessionKey = makeAddr("sessionKey");
    address guardian = makeAddr("guardian");
    address bob = makeAddr("bob");
    address carol = makeAddr("carol");
    PolicyWallet wallet;

    function setUp() public {
        vm.warp(1_800_000_000);
        vm.deal(address(this), 10 ether);
        address[] memory r = new address[](1);
        r[0] = bob;
        wallet = new PolicyWallet{value: 5 ether}(owner, sessionKey, uint64(block.timestamp + 30 days), 1 ether, 2 ether, r, 0, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());
        vm.startPrank(owner);
        wallet.setGuardian(guardian);
        wallet.setDelay(48 hours);
        vm.stopPrank();
    }

    function test_setupTl_delayStartsAtZeroUntilSet() public {
        address[] memory none = new address[](0);
        PolicyWallet w = new PolicyWallet(owner, address(0), 0, 0, 0, none, 0, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());
        assertEq(w.delay(), 0);
        assertEq(w.queuedCount(), 0);
    }

    function test_setupTl_sessionFromConstructorPaysAndOwnerMustQueue() public {
        vm.prank(sessionKey);
        wallet.execute(bob, 0.5 ether);
        assertEq(bob.balance, 0.5 ether);

        vm.startPrank(owner);
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.setRecipient(carol, true);
        bytes memory data = abi.encodeCall(PolicyWallet.setRecipient, (carol, true));
        uint256 id = wallet.queueCall(data, false);
        vm.warp(block.timestamp + 48 hours);
        wallet.executeQueued(id, data);
        vm.stopPrank();
        assertTrue(wallet.isAllowedRecipient(carol));
    }
}

/// Guardian set and funded by the one-transaction setup.
contract PolicyWalletSetupGuardianTest is Test {
    address owner = makeAddr("owner");
    address sessionKey = makeAddr("sessionKey");
    address guardian = makeAddr("guardian");

    function setUp() public {
        vm.warp(1_800_000_000);
        vm.deal(address(this), 100 ether);
    }

    function test_setupGuardian_setAndFunded() public {
        PolicyWallet w = new PolicyWallet{value: 3 ether}(
            owner, sessionKey, uint64(block.timestamp + 1 days), 1 ether, 2 ether, new address[](0), 0.5 ether, guardian, 0.25 ether, new PolicyWallet.TokenInit[](0), _noSwaps());
        assertEq(w.guardian(), guardian);
        assertEq(guardian.balance, 0.25 ether);
        assertEq(sessionKey.balance, 0.5 ether);
        assertEq(address(w).balance, 2.25 ether);
        vm.prank(guardian);
        w.pause();
        assertTrue(w.paused());
    }

    function test_setupGuardian_gasWithoutGuardianReverts() public {
        vm.expectRevert(PolicyWallet.BadSetup.selector);
        new PolicyWallet{value: 1 ether}(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 1, new PolicyWallet.TokenInit[](0), _noSwaps());
    }

    function test_setupGuardian_gasAboveValueReverts() public {
        vm.expectRevert(PolicyWallet.BadSetup.selector);
        new PolicyWallet{value: 1 ether}(
            owner, sessionKey, uint64(block.timestamp + 1 days), 1, 1, new address[](0), 0.6 ether, guardian, 0.5 ether, new PolicyWallet.TokenInit[](0), _noSwaps());
    }
}
