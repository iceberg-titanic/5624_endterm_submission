// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// TUNABLE PARAMETERS
// Test amounts are constants of PolicyWalletLendingTest: ETH session limits (ETH_PER_TX, ETH_DAILY), token limits
// (TOK_PER_TX, TOK_DAILY, 6 decimals like USDC), FLOOR (the wallet's health-factor floor) and DELAY (owner timelock).

import {Test} from "forge-std/Test.sol";
import {PolicyWallet} from "../src/PolicyWallet.sol";
import {MockToken, MockWETH, NoReturnToken} from "./PolicyWalletTokens.t.sol";

function _noVenues() pure returns (PolicyWallet.VenueInit memory s) {}

/// Aave V3 Pool-shaped: holds what is supplied, lends from its own stock, and reports a health factor the test sets.
contract MockAavePool {
    enum Mode { Honest, Reenter, LeaveAllowance }
    mapping(address => mapping(address => uint256)) public supplied;   // user -> asset -> amount
    mapping(address => mapping(address => uint256)) public debt;       // user -> asset -> amount
    uint256 public healthFactor = type(uint256).max;
    Mode public mode;
    address public lastOnBehalfOf;
    address public lastTo;
    uint256 public lastRateMode;

    function setHealthFactor(uint256 hf) external { healthFactor = hf; }
    function setMode(Mode m) external { mode = m; }

    function supply(address asset, uint256 amount, address onBehalfOf, uint16) external {
        lastOnBehalfOf = onBehalfOf;
        if (mode == Mode.Reenter) PolicyWallet(payable(msg.sender)).supply(asset, 1);
        uint256 pulled = mode == Mode.LeaveAllowance ? amount / 2 : amount;
        _pull(asset, msg.sender, pulled);
        supplied[onBehalfOf][asset] += pulled;
    }

    function withdraw(address asset, uint256 amount, address to) external returns (uint256) {
        lastTo = to;
        uint256 have = supplied[msg.sender][asset];
        uint256 a = amount == type(uint256).max ? have : amount;
        require(a <= have, "32");                                     // Aave: NOT_ENOUGH_AVAILABLE_USER_BALANCE
        supplied[msg.sender][asset] = have - a;
        MockToken(asset).transfer(to, a);
        return a;
    }

    function borrow(address asset, uint256 amount, uint256 rateMode, uint16, address onBehalfOf) external {
        lastOnBehalfOf = onBehalfOf;
        lastRateMode = rateMode;
        debt[onBehalfOf][asset] += amount;
        MockToken(asset).transfer(msg.sender, amount);
    }

    function repay(address asset, uint256 amount, uint256 rateMode, address onBehalfOf) external returns (uint256) {
        lastOnBehalfOf = onBehalfOf;
        lastRateMode = rateMode;
        uint256 owed = debt[onBehalfOf][asset];
        uint256 a = amount < owed ? amount : owed;
        _pull(asset, msg.sender, a);
        debt[onBehalfOf][asset] = owed - a;
        return a;
    }

    function getUserAccountData(address) external view returns (uint256, uint256, uint256, uint256, uint256, uint256) {
        return (0, 0, 0, 0, 0, healthFactor);
    }

    function _pull(address asset, address from, uint256 a) private {
        (bool ok,) = asset.call(abi.encodeWithSignature("transferFrom(address,address,uint256)", from, address(this), a));
        require(ok, "pull");
    }
}

contract PolicyWalletLendingTest is Test {
    uint128 constant ETH_PER_TX = 1 ether;
    uint128 constant ETH_DAILY = 2 ether;
    uint128 constant TOK_PER_TX = 100e6;
    uint128 constant TOK_DAILY = 250e6;
    uint96 constant FLOOR = 1.5e18;
    uint64 constant DELAY = 2 days;

    PolicyWallet wallet;
    MockToken usdc;
    MockToken dai;
    MockWETH weth;
    MockAavePool pool;
    address owner = makeAddr("owner");
    address sessionKey = makeAddr("sessionKey");
    address guardian = makeAddr("guardian");
    address attacker = makeAddr("attacker");
    uint64 expiry;

    function setUp() public {
        vm.warp(1_800_000_000);
        usdc = new MockToken(6);
        dai = new MockToken(18);
        weth = new MockWETH();
        pool = new MockAavePool();
        expiry = uint64(block.timestamp + 1 days);
        PolicyWallet.TokenInit[] memory toks = new PolicyWallet.TokenInit[](1);
        toks[0] = PolicyWallet.TokenInit(address(usdc), TOK_PER_TX, TOK_DAILY);
        PolicyWallet.VenueInit memory v = _noVenues();
        v.lendingPool = address(pool);
        v.lendingWeth = address(weth);
        v.minHealthFactor = FLOOR;
        wallet = new PolicyWallet(owner, sessionKey, expiry, ETH_PER_TX, ETH_DAILY, new address[](0), 0, address(0), 0, toks, v);
        vm.prank(owner);
        wallet.setGuardian(guardian);
        vm.deal(address(wallet), 10 ether);
        usdc.mint(address(pool), 1_000_000e6);
        vm.deal(address(weth), 1_000 ether);
    }

    // ------------------------------------------------------------ setup

    function test_constructorSetsLending() public view {
        assertEq(wallet.lendingPool(), address(pool));
        assertEq(wallet.lendingWeth(), address(weth));
        assertEq(wallet.minHealthFactor(), FLOOR);
    }

    function test_constructorRefusesLendingWithoutAFloorOrWeth() public {
        PolicyWallet.VenueInit memory v = _noVenues();
        v.lendingPool = address(pool);
        v.lendingWeth = address(weth);
        v.minHealthFactor = 0.9e18;                                  // below 1.0
        vm.expectRevert(PolicyWallet.BadSetup.selector);
        new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0, new PolicyWallet.TokenInit[](0), v);
        v.minHealthFactor = FLOOR;
        v.lendingWeth = address(0);
        vm.expectRevert(PolicyWallet.ZeroAddress.selector);
        new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0, new PolicyWallet.TokenInit[](0), v);
    }

    function test_noPoolMeansLendingDisabled() public {
        PolicyWallet w = new PolicyWallet(owner, sessionKey, expiry, ETH_PER_TX, ETH_DAILY, new address[](0), 0, address(0), 0,
                                          new PolicyWallet.TokenInit[](0), _noVenues());
        vm.deal(address(w), 1 ether);
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.LendingDisabled.selector);
        w.supply(address(0), 0.1 ether);
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.BadSetup.selector);             // a pool needs a floor first
        w.setLendingPool(address(pool), address(weth));
        vm.startPrank(owner);
        w.setMinHealthFactor(FLOOR);
        w.setLendingPool(address(pool), address(weth));
        vm.stopPrank();
        vm.prank(sessionKey);
        w.supply(address(0), 0.1 ether);
    }

    // ------------------------------------------------------------ supply

    function test_sessionSuppliesEth_wrapsAndCountsAgainstEthLimits() public {
        vm.prank(sessionKey);
        uint256 done = wallet.supply(address(0), 0.5 ether);
        assertEq(done, 0.5 ether);
        assertEq(address(wallet).balance, 9.5 ether);
        assertEq(pool.supplied(address(wallet), address(weth)), 0.5 ether);
        assertEq(pool.lastOnBehalfOf(), address(wallet));
        assertEq(wallet.spentToday(), 0.5 ether);                  // shared with sends and swaps
        assertEq(weth.allowance(address(wallet), address(pool)), 0);
        assertEq(weth.balanceOf(address(wallet)), 0);
    }

    function test_supplyEthLimitsApply() public {
        vm.startPrank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.PerTxLimitExceeded.selector, 1.5 ether, ETH_PER_TX));
        wallet.supply(address(0), 1.5 ether);
        wallet.supply(address(0), 1 ether);
        wallet.supply(address(0), 1 ether);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.DailyLimitExceeded.selector, 2 ether + 1, ETH_DAILY));
        wallet.supply(address(0), 1);
        vm.stopPrank();
    }

    function test_sessionSuppliesAllowedToken_onlyAllowedTokens() public {
        usdc.mint(address(wallet), 500e6);
        dai.mint(address(wallet), 5e18);
        vm.startPrank(sessionKey);
        wallet.supply(address(usdc), 60e6);
        assertEq(wallet.tokenRemainingToday(address(usdc)), TOK_DAILY - 60e6);
        assertEq(pool.supplied(address(wallet), address(usdc)), 60e6);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.TokenNotAllowed.selector, address(dai)));
        wallet.supply(address(dai), 1e18);
        vm.stopPrank();
    }

    function test_supplyAllowanceIsResetEvenIfThePoolPullsLess() public {
        usdc.mint(address(wallet), 500e6);
        pool.setMode(MockAavePool.Mode.LeaveAllowance);
        vm.prank(sessionKey);
        wallet.supply(address(usdc), 100e6);
        assertEq(usdc.allowance(address(wallet), address(pool)), 0);
    }

    function test_supplyWithUsdtStyleToken() public {
        NoReturnToken t = new NoReturnToken();
        t.mint(address(wallet), 1_000);
        vm.prank(owner);
        wallet.setTokenLimits(address(t), 100, 1_000);
        vm.startPrank(sessionKey);
        wallet.supply(address(t), 100);
        wallet.supply(address(t), 100);                              // works only if the approval went back to 0
        vm.stopPrank();
        assertEq(t.balanceOf(address(wallet)), 800);
    }

    function test_poolReentryIsBlocked() public {
        pool.setMode(MockAavePool.Mode.Reenter);
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.Reentrancy.selector);
        wallet.supply(address(0), 0.1 ether);
    }

    // ------------------------------------------------------------ borrow

    function test_sessionBorrowsToken_countsAgainstTokenLimits_paidToTheWallet() public {
        vm.prank(sessionKey);
        wallet.borrow(address(usdc), 50e6);
        assertEq(usdc.balanceOf(address(wallet)), 50e6);
        assertEq(pool.debt(address(wallet), address(usdc)), 50e6);
        assertEq(pool.lastOnBehalfOf(), address(wallet));
        assertEq(pool.lastRateMode(), 2);
        assertEq(wallet.tokenRemainingToday(address(usdc)), TOK_DAILY - 50e6);
        assertEq(wallet.spentToday(), 0);
    }

    function test_borrowTokenLimitsApply_andOnlyAllowedTokens() public {
        dai.mint(address(pool), 100e18);
        vm.startPrank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.TokenPerTxLimitExceeded.selector, address(usdc), 101e6, TOK_PER_TX));
        wallet.borrow(address(usdc), 101e6);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.TokenNotAllowed.selector, address(dai)));
        wallet.borrow(address(dai), 1e18);
        vm.stopPrank();
    }

    function test_borrowBelowTheFloorIsRefused_atTheFloorAllowed() public {
        pool.setHealthFactor(FLOOR - 1);
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.HealthFactorTooLow.selector, FLOOR - 1, FLOOR));
        wallet.borrow(address(usdc), 10e6);
        assertEq(wallet.tokenRemainingToday(address(usdc)), TOK_DAILY);   // rolled back with it
        pool.setHealthFactor(FLOOR);
        vm.prank(sessionKey);
        wallet.borrow(address(usdc), 10e6);
    }

    function test_ethCannotBeBorrowedOrRepaid() public {
        vm.startPrank(sessionKey);
        vm.expectRevert(PolicyWallet.ZeroAddress.selector);
        wallet.borrow(address(0), 1 ether);
        vm.expectRevert(PolicyWallet.ZeroAddress.selector);
        wallet.repay(address(0), 1 ether);
        vm.stopPrank();
    }

    // ------------------------------------------------------------ withdraw and repay

    function test_sessionWithdrawsEth_unwrapsAndNeedsNoLimit() public {
        vm.prank(sessionKey);
        wallet.supply(address(0), 1 ether);
        vm.prank(sessionKey);
        uint256 got = wallet.withdraw(address(0), 0.4 ether);
        assertEq(got, 0.4 ether);
        assertEq(address(wallet).balance, 9.4 ether);
        assertEq(pool.lastTo(), address(wallet));
        assertEq(weth.balanceOf(address(wallet)), 0);
        assertEq(wallet.spentToday(), 1 ether);                    // the withdrawal did not add to it
        vm.prank(sessionKey);
        got = wallet.withdraw(address(0), type(uint256).max);        // all
        assertEq(got, 0.6 ether);
        assertEq(address(wallet).balance, 10 ether);
    }

    function test_withdrawBelowTheFloorIsRefused() public {
        vm.prank(sessionKey);
        wallet.supply(address(0), 1 ether);
        pool.setHealthFactor(1.2e18);
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.HealthFactorTooLow.selector, 1.2e18, FLOOR));
        wallet.withdraw(address(0), 0.5 ether);
    }

    function test_repayExact_andAll_resetsTheAllowance_noLimit() public {
        vm.prank(sessionKey);
        wallet.borrow(address(usdc), 100e6);
        vm.prank(sessionKey);
        uint256 paid = wallet.repay(address(usdc), 30e6);
        assertEq(paid, 30e6);
        assertEq(pool.debt(address(wallet), address(usdc)), 70e6);
        assertEq(usdc.allowance(address(wallet), address(pool)), 0);
        assertEq(wallet.tokenRemainingToday(address(usdc)), TOK_DAILY - 100e6);   // repaying used no limit
        vm.prank(sessionKey);
        paid = wallet.repay(address(usdc), type(uint256).max);
        assertEq(paid, 70e6);
        assertEq(pool.debt(address(wallet), address(usdc)), 0);
        assertEq(usdc.allowance(address(wallet), address(pool)), 0);
        assertEq(usdc.balanceOf(address(wallet)), 0);
    }

    // ------------------------------------------------------------ who may lend

    function test_lendingBlockedWhenPausedExpiredStrangerOrDisabled() public {
        vm.prank(attacker);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.supply(address(0), 0.1 ether);
        vm.prank(guardian);
        wallet.pause();
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.WalletPaused.selector);
        wallet.borrow(address(usdc), 1e6);
        vm.prank(owner);
        wallet.unpause();
        vm.prank(guardian);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setLendingPool(address(0), address(0));               // the guardian only freezes
        vm.prank(owner);
        wallet.setLendingPool(address(0), address(0));               // off, instantly
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.LendingDisabled.selector);
        wallet.repay(address(usdc), 1e6);
        vm.warp(expiry);
        vm.startPrank(owner);
        wallet.setLendingPool(address(pool), address(weth));
        vm.stopPrank();
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.SessionExpired.selector);
        wallet.supply(address(0), 0.1 ether);
    }

    function test_ownerIsUnlimited_ignoresTheFloor_butTimelocked() public {
        pool.setHealthFactor(1.1e18);
        vm.startPrank(owner);
        wallet.supply(address(0), 5 ether);                          // above session limits
        wallet.borrow(address(usdc), 500e6);                         // below the session floor: owner's call
        vm.stopPrank();
        assertEq(wallet.spentToday(), 0);
        assertEq(wallet.tokenRemainingToday(address(usdc)), TOK_DAILY);
        vm.prank(owner);
        wallet.setDelay(DELAY);
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.withdraw(address(0), 1 ether);
    }

    function test_zeroAmountRefused() public {
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.ZeroValue.selector);
        wallet.supply(address(0), 0);
    }

    // ------------------------------------------------------------ owner settings

    function test_poolIsOwnerOnly_timelockedToSet_instantToRemove() public {
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setLendingPool(attacker, address(weth));
        vm.prank(owner);
        wallet.setDelay(DELAY);
        vm.startPrank(owner);
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.setLendingPool(attacker, address(weth));
        wallet.setLendingPool(address(0), address(0));
        vm.stopPrank();
        assertEq(wallet.lendingPool(), address(0));
    }

    function test_floorRaisedInstantly_loweredOnlyThroughTheTimelock_neverBelowOne() public {
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.BadSetup.selector);
        wallet.setMinHealthFactor(0.99e18);
        vm.prank(owner);
        wallet.setDelay(DELAY);
        vm.startPrank(owner);
        wallet.setMinHealthFactor(2e18);                             // safer: instant
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.setMinHealthFactor(1.2e18);                           // riskier: queue
        vm.stopPrank();
        assertEq(wallet.minHealthFactor(), 2e18);
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setMinHealthFactor(3e18);
    }

    function test_multicallSetsFloorThenPool() public {
        PolicyWallet w = new PolicyWallet(owner, sessionKey, expiry, ETH_PER_TX, ETH_DAILY, new address[](0), 0, address(0), 0,
                                          new PolicyWallet.TokenInit[](0), _noVenues());
        bytes[] memory calls = new bytes[](2);
        calls[0] = abi.encodeCall(PolicyWallet.setMinHealthFactor, (FLOOR));
        calls[1] = abi.encodeCall(PolicyWallet.setLendingPool, (address(pool), address(weth)));
        vm.prank(owner);
        w.multicall(calls);
        assertEq(w.lendingPool(), address(pool));
        assertEq(w.minHealthFactor(), FLOOR);
    }

    // ------------------------------------------------------------ fuzz

    /// Whatever mix of supplies and borrows the session key tries in one day, it never exceeds the daily limits.
    function testFuzz_lendingNeverExceedsDaily(uint64[8] calldata amounts, bool[8] calldata useBorrow) public {
        uint256 eth;
        uint256 tok;
        for (uint256 i; i < 8; ++i) {
            vm.prank(sessionKey);
            bool ok;
            if (useBorrow[i]) {
                uint256 a = bound(amounts[i], 1, TOK_PER_TX);
                (ok,) = address(wallet).call(abi.encodeCall(PolicyWallet.borrow, (address(usdc), a)));
                if (ok) tok += a;
            } else {
                uint256 a = bound(amounts[i], 1, ETH_PER_TX);
                (ok,) = address(wallet).call(abi.encodeCall(PolicyWallet.supply, (address(0), a)));
                if (ok) eth += a;
            }
        }
        assertLe(eth, ETH_DAILY);
        assertLe(tok, TOK_DAILY);
        assertEq(address(wallet).balance, 10 ether - eth);
    }
}
