// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// TUNABLE PARAMETERS
// Test amounts are constants of PolicyWalletTokensTest: ETH session limits (ETH_PER_TX, ETH_DAILY),
// token limits (TOK_PER_TX, TOK_DAILY, 6 decimals like USDC), the mock pool price (PRICE: token units per
// 1 ETH) and FEE (the pinned pool fee tier). DELAY is the owner timelock used by the timelock tests.

import {Test} from "forge-std/Test.sol";
import {PolicyWallet} from "../src/PolicyWallet.sol";

/// No swap router and no pairs at deploy (the constructor's last argument).
function _noSwaps() pure returns (PolicyWallet.VenueInit memory s) {}

// ------------------------------------------------------------------ mocks

/// Standard ERC-20 (returns bool).
contract MockToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint8 public decimals;
    constructor(uint8 d) { decimals = d; }

    function mint(address to, uint256 a) external { balanceOf[to] += a; }

    function transfer(address to, uint256 a) public virtual returns (bool) {
        _move(msg.sender, to, a);
        return true;
    }

    function approve(address s, uint256 a) public virtual returns (bool) {
        allowance[msg.sender][s] = a;
        return true;
    }

    function transferFrom(address f, address to, uint256 a) public virtual returns (bool) {
        require(allowance[f][msg.sender] >= a, "allowance");
        allowance[f][msg.sender] -= a;
        _move(f, to, a);
        return true;
    }

    function _move(address f, address to, uint256 a) internal {
        require(balanceOf[f] >= a, "balance");
        balanceOf[f] -= a;
        balanceOf[to] += a;
    }
}

/// USDT-style: no return values, and approve must go through 0 (non-zero -> non-zero is refused).
contract NoReturnToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    function mint(address to, uint256 a) external { balanceOf[to] += a; }
    function transfer(address to, uint256 a) external {
        require(balanceOf[msg.sender] >= a);
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
    }
    function approve(address s, uint256 a) external {
        require(a == 0 || allowance[msg.sender][s] == 0, "approve from 0");
        allowance[msg.sender][s] = a;
    }
    function transferFrom(address f, address to, uint256 a) external {
        require(allowance[f][msg.sender] >= a && balanceOf[f] >= a);
        allowance[f][msg.sender] -= a;
        balanceOf[f] -= a;
        balanceOf[to] += a;
    }
}

/// Returns false instead of reverting.
contract FalseToken is MockToken(18) {
    function transfer(address, uint256) public pure override returns (bool) { return false; }
}

/// Calls back into the wallet when it is transferred.
contract ReentrantToken is MockToken(18) {
    PolicyWallet public wallet;
    function setWallet(PolicyWallet w) external { wallet = w; }
    function transfer(address to, uint256 a) public override returns (bool) {
        wallet.transferToken(address(this), to, a);
        return super.transfer(to, a);
    }
}

contract MockWETH is MockToken(18) {
    function deposit() external payable { balanceOf[msg.sender] += msg.value; }
    function withdraw(uint256 a) external {
        _move(msg.sender, address(this), a);
        balanceOf[address(this)] -= a;
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok, "eth");
    }
    receive() external payable {}
}

/// SwapRouter02-shaped: pulls amountIn, pays amountIn * num / den of tokenOut from its own stock.
contract MockRouter {
    enum Mode { Honest, ShortChange, WrongRecipient, Reenter, LeaveAllowance }
    struct ExactInputSingleParams {
        address tokenIn; address tokenOut; uint24 fee; address recipient;
        uint256 amountIn; uint256 amountOutMinimum; uint160 sqrtPriceLimitX96;
    }
    mapping(address => mapping(address => uint256)) public num;   // tokenIn -> tokenOut -> numerator
    mapping(address => mapping(address => uint256)) public den;
    Mode public mode;
    address public thief = address(0xBAD);
    ExactInputSingleParams public last;

    function setRate(address i, address o, uint256 n, uint256 d) external { num[i][o] = n; den[i][o] = d; }
    function setMode(Mode m) external { mode = m; }

    function exactInputSingle(ExactInputSingleParams calldata p) external payable returns (uint256 out) {
        last = p;
        uint256 pulled = mode == Mode.LeaveAllowance ? p.amountIn / 2 : p.amountIn;
        (bool ok,) = p.tokenIn.call(abi.encodeWithSignature("transferFrom(address,address,uint256)", msg.sender, address(this), pulled));
        require(ok, "pull");
        out = pulled * num[p.tokenIn][p.tokenOut] / den[p.tokenIn][p.tokenOut];
        if (mode == Mode.ShortChange) out = p.amountOutMinimum - 1;          // ignores the minimum
        else require(out >= p.amountOutMinimum, "Too little received");
        if (mode == Mode.Reenter) PolicyWallet(payable(msg.sender)).swap(p.tokenIn, p.tokenOut, 1, 1, block.timestamp);
        address to = mode == Mode.WrongRecipient ? thief : p.recipient;
        MockToken(p.tokenOut).transfer(to, out);
    }
}

/// QuoterV2-shaped quote from MockRouter's rates (used by the Python signer tests on anvil).
contract MockQuoter {
    struct QuoteExactInputSingleParams {
        address tokenIn; address tokenOut; uint256 amountIn; uint24 fee; uint160 sqrtPriceLimitX96;
    }
    MockRouter public router;
    constructor(MockRouter r) { router = r; }

    function quoteExactInputSingle(QuoteExactInputSingleParams memory p)
        external view returns (uint256 amountOut, uint160, uint32, uint256)
    {
        amountOut = p.amountIn * router.num(p.tokenIn, p.tokenOut) / router.den(p.tokenIn, p.tokenOut);
        return (amountOut, 0, 0, 0);
    }
}

// ------------------------------------------------------------------ tests

contract PolicyWalletTokensTest is Test {
    uint128 constant ETH_PER_TX = 1 ether;
    uint128 constant ETH_DAILY = 2 ether;
    uint128 constant TOK_PER_TX = 100e6;
    uint128 constant TOK_DAILY = 250e6;
    uint256 constant PRICE = 3000e6;     // 3000 USD (6 decimals) per 1 ETH
    uint24 constant FEE = 3000;
    uint64 constant DELAY = 2 days;

    PolicyWallet wallet;
    MockToken usdc;
    MockToken dai;
    MockWETH weth;
    MockRouter router;
    address owner = makeAddr("owner");
    address sessionKey = makeAddr("sessionKey");
    address guardian = makeAddr("guardian");
    address bob = makeAddr("bob");
    address attacker = makeAddr("attacker");
    uint64 expiry;

    function setUp() public {
        vm.warp(1_800_000_000);
        usdc = new MockToken(6);
        dai = new MockToken(18);
        weth = new MockWETH();
        router = new MockRouter();
        wallet = new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0, new PolicyWallet.TokenInit[](0), _noSwaps());
        vm.deal(address(wallet), 10 ether);
        usdc.mint(address(wallet), 1_000e6);
        expiry = uint64(block.timestamp + 1 days);

        vm.startPrank(owner);
        wallet.setRecipient(bob, true);
        wallet.setSession(sessionKey, expiry, ETH_PER_TX, ETH_DAILY);
        wallet.setGuardian(guardian);
        wallet.setTokenLimits(address(usdc), TOK_PER_TX, TOK_DAILY);
        wallet.setSwapRouter(address(router), address(weth));
        wallet.setSwapPair(address(weth), address(usdc), FEE);
        vm.stopPrank();

        // the mock pool: 1 ETH = 3000 USDC, both ways
        router.setRate(address(weth), address(usdc), PRICE, 1 ether);
        router.setRate(address(usdc), address(weth), 1 ether, PRICE);
        usdc.mint(address(router), 1_000_000e6);
        weth.mint(address(router), 0);
        vm.deal(address(this), 1_000 ether);
        weth.deposit{value: 1_000 ether}();
        weth.transfer(address(router), 1_000 ether);
        vm.deal(address(weth), 1_000 ether);
    }

    function _deadline() internal view returns (uint256) { return block.timestamp + 10 minutes; }

    // ------------------------------------------------------------ token transfers

    function test_sessionSendsAllowlistedTokenWithinLimits() public {
        vm.prank(sessionKey);
        wallet.transferToken(address(usdc), bob, 60e6);
        assertEq(usdc.balanceOf(bob), 60e6);
        assertEq(wallet.tokenRemainingToday(address(usdc)), TOK_DAILY - 60e6);
        assertEq(wallet.remainingToday(), ETH_DAILY);               // ETH limits untouched
    }

    function test_sessionCannotSendTokenNotAllowlisted() public {
        dai.mint(address(wallet), 1e18);
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.TokenNotAllowed.selector, address(dai)));
        wallet.transferToken(address(dai), bob, 1);
    }

    function test_sessionCannotSendTokenToUnknownRecipient() public {
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.RecipientNotAllowed.selector, attacker));
        wallet.transferToken(address(usdc), attacker, 1e6);
    }

    function test_tokenPerTxAndDailyLimits() public {
        vm.startPrank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.TokenPerTxLimitExceeded.selector, address(usdc), 101e6, TOK_PER_TX));
        wallet.transferToken(address(usdc), bob, 101e6);
        wallet.transferToken(address(usdc), bob, 100e6);
        wallet.transferToken(address(usdc), bob, 100e6);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.TokenDailyLimitExceeded.selector, address(usdc), 251e6, TOK_DAILY));
        wallet.transferToken(address(usdc), bob, 51e6);
        wallet.transferToken(address(usdc), bob, 50e6);              // exactly the daily limit
        vm.stopPrank();

        vm.warp((block.timestamp / 1 days + 1) * 1 days);            // start of the next UTC day, session still valid
        assertLt(block.timestamp, expiry);
        vm.prank(sessionKey);
        wallet.transferToken(address(usdc), bob, 100e6);
    }

    function test_sessionTokenSendBlockedWhenPausedExpiredOrStranger() public {
        vm.prank(attacker);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.transferToken(address(usdc), bob, 1e6);

        vm.prank(guardian);
        wallet.pause();
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.WalletPaused.selector);
        wallet.transferToken(address(usdc), bob, 1e6);
        vm.prank(owner);
        wallet.unpause();

        vm.warp(expiry);
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.SessionExpired.selector);
        wallet.transferToken(address(usdc), bob, 1e6);
    }

    function test_ownerRescuesAnyTokenButThroughTheTimelock() public {
        dai.mint(address(wallet), 5e18);
        vm.prank(owner);
        wallet.transferToken(address(dai), attacker, 5e18);         // not allowlisted, no limits: owner only
        assertEq(dai.balanceOf(attacker), 5e18);

        vm.prank(owner);
        wallet.setDelay(DELAY);
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.transferToken(address(usdc), owner, 500e6);

        bytes memory data = abi.encodeCall(PolicyWallet.transferToken, (address(usdc), owner, 500e6));
        vm.prank(owner);
        uint256 id = wallet.queueCall(data, false);
        vm.warp(block.timestamp + DELAY);
        vm.prank(owner);
        wallet.executeQueued(id, data);
        assertEq(usdc.balanceOf(owner), 500e6);
    }

    function test_tokenWithoutReturnValueWorks_andFalseReturnIsRefused() public {
        NoReturnToken t = new NoReturnToken();
        FalseToken f = new FalseToken();
        t.mint(address(wallet), 10);
        f.mint(address(wallet), 10);
        vm.startPrank(owner);
        wallet.setTokenLimits(address(t), 5, 10);
        wallet.setTokenLimits(address(f), 5, 10);
        vm.stopPrank();

        vm.startPrank(sessionKey);
        wallet.transferToken(address(t), bob, 5);
        assertEq(t.balanceOf(bob), 5);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.TokenCallFailed.selector, address(f)));
        wallet.transferToken(address(f), bob, 5);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.TokenCallFailed.selector, address(0xC0DE)));
        vm.stopPrank();
        vm.prank(owner);
        wallet.transferToken(address(0xC0DE), bob, 1);              // no code at the address
    }

    function test_reentrantTokenCannotReenter() public {
        ReentrantToken r = new ReentrantToken();
        r.setWallet(wallet);
        r.mint(address(wallet), 10);
        vm.prank(owner);
        wallet.setTokenLimits(address(r), 5, 10);
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.TokenCallFailed.selector, address(r)));
        wallet.transferToken(address(r), bob, 5);                   // the inner call hit Reentrancy
        assertEq(r.balanceOf(bob), 0);
    }

    // ------------------------------------------------------------ token limits: who may change them

    function test_onlyOwnerAddsOrRaisesTokenLimits_andTheTimelockApplies() public {
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setTokenLimits(address(usdc), TOK_PER_TX + 1, TOK_DAILY);
        vm.prank(guardian);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setTokenLimits(address(dai), 1, 1);                  // adding a token = raising from 0

        vm.prank(owner);
        wallet.setDelay(DELAY);
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.setTokenLimits(address(usdc), TOK_PER_TX, TOK_DAILY + 1);
    }

    function test_anyoneSafeMayLowerOrDisallowATokenInstantly() public {
        vm.prank(owner);
        wallet.setDelay(DELAY);                                     // lowering does not wait
        vm.prank(sessionKey);
        wallet.setTokenLimits(address(usdc), 10e6, 20e6);
        vm.prank(guardian);
        wallet.setTokenLimits(address(usdc), 0, 0);
        (uint128 perTx, uint128 daily,,) = wallet.tokenLimits(address(usdc));
        assertEq(perTx, 0);
        assertEq(daily, 0);
        vm.prank(attacker);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.setTokenLimits(address(usdc), 0, 0);
    }

    function test_constructorSetsTokenLimitsInTheDeployTransaction() public {
        PolicyWallet.TokenInit[] memory t = new PolicyWallet.TokenInit[](1);
        t[0] = PolicyWallet.TokenInit(address(usdc), TOK_PER_TX, TOK_DAILY);
        PolicyWallet w = new PolicyWallet(owner, sessionKey, expiry, ETH_PER_TX, ETH_DAILY, new address[](0), 0, address(0), 0, t, _noSwaps());
        (uint128 perTx, uint128 daily,,) = w.tokenLimits(address(usdc));
        assertEq(perTx, TOK_PER_TX);
        assertEq(daily, TOK_DAILY);
        (perTx, daily,,) = w.tokenLimits(address(dai));      // not listed: still off
        assertEq(perTx, 0);
        assertEq(daily, 0);
    }

    function test_constructorRefusesBadTokenLimits() public {
        PolicyWallet.TokenInit[] memory t = new PolicyWallet.TokenInit[](1);
        t[0] = PolicyWallet.TokenInit(address(usdc), 2, 1);   // per payment above daily
        vm.expectRevert(PolicyWallet.BadSetup.selector);
        new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0, t, _noSwaps());
        t[0] = PolicyWallet.TokenInit(address(0), 1, 1);
        vm.expectRevert(PolicyWallet.ZeroAddress.selector);
        new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0, t, _noSwaps());
    }

    function test_constructorTurnsSwapsOnAndAllowsPairs() public {
        PolicyWallet.PairInit[] memory pairs = new PolicyWallet.PairInit[](1);
        pairs[0] = PolicyWallet.PairInit(address(usdc), address(weth), FEE);
        PolicyWallet.VenueInit memory s = PolicyWallet.VenueInit(address(router), address(weth), pairs, address(0), address(0), 0);
        PolicyWallet w = new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0,
                                          new PolicyWallet.TokenInit[](0), s);
        assertEq(w.swapRouter(), address(router));
        assertEq(w.weth(), address(weth));
        assertEq(w.swapFee(address(weth), address(usdc)), FEE);
        assertEq(w.swapFee(address(dai), address(usdc)), 0);
        pairs[0] = PolicyWallet.PairInit(address(usdc), address(weth), 0);   // fee 0 is not a pair
        vm.expectRevert(PolicyWallet.BadSwap.selector);
        new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0, new PolicyWallet.TokenInit[](0), s);
        s = PolicyWallet.VenueInit(address(router), address(0), new PolicyWallet.PairInit[](0), address(0), address(0), 0);   // router without WETH
        vm.expectRevert(PolicyWallet.ZeroAddress.selector);
        new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0, new PolicyWallet.TokenInit[](0), s);
    }

    function test_multicallAppliesEveryChangeInOneTransaction() public {
        bytes[] memory calls = new bytes[](3);
        calls[0] = abi.encodeCall(PolicyWallet.setTokenLimits, (address(dai), 5e18, 10e18));
        calls[1] = abi.encodeCall(PolicyWallet.setSwapPair, (address(dai), address(usdc), FEE));
        calls[2] = abi.encodeCall(PolicyWallet.setLimits, (ETH_PER_TX / 2, ETH_DAILY / 2));
        vm.prank(owner);
        wallet.multicall(calls);
        (uint128 perTx, uint128 daily,,) = wallet.tokenLimits(address(dai));
        assertEq(perTx, 5e18);
        assertEq(daily, 10e18);
        assertEq(wallet.swapFee(address(dai), address(usdc)), FEE);
        (,, uint128 ethPer, uint128 ethDay) = wallet.session();
        assertEq(ethPer, ETH_PER_TX / 2);
        assertEq(ethDay, ETH_DAILY / 2);
    }

    function test_multicallIsOwnerOnlyAllOrNothingAndKeepsTheTimelock() public {
        bytes[] memory calls = new bytes[](2);
        calls[0] = abi.encodeCall(PolicyWallet.setTokenLimits, (address(dai), 5e18, 10e18));
        calls[1] = abi.encodeCall(PolicyWallet.setTokenLimits, (address(dai), 0, 1));   // invalid
        vm.prank(attacker);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.multicall(calls);
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.BadSetup.selector);
        wallet.multicall(calls);
        (uint128 perTx,,,) = wallet.tokenLimits(address(dai));
        assertEq(perTx, 0);                                    // the first call was rolled back too
        vm.prank(owner);
        wallet.setDelay(DELAY);
        bytes[] memory raise = new bytes[](1);
        raise[0] = abi.encodeCall(PolicyWallet.setTokenLimits, (address(dai), 5e18, 10e18));
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.MustQueue.selector);      // a batch cannot skip the timelock
        wallet.multicall(raise);
        bytes[] memory lower = new bytes[](1);
        lower[0] = abi.encodeCall(PolicyWallet.setTokenLimits, (address(usdc), 0, 0));
        vm.prank(owner);
        wallet.multicall(lower);                               // lowering stays instant
        (perTx,,,) = wallet.tokenLimits(address(usdc));
        assertEq(perTx, 0);
    }

    function test_badTokenLimitsAreRefused() public {
        vm.startPrank(owner);
        vm.expectRevert(PolicyWallet.BadSetup.selector);
        wallet.setTokenLimits(address(dai), 0, 1);
        vm.expectRevert(PolicyWallet.BadSetup.selector);
        wallet.setTokenLimits(address(dai), 2, 1);
        vm.expectRevert(PolicyWallet.ZeroAddress.selector);
        wallet.setTokenLimits(address(0), 1, 1);
        vm.stopPrank();
    }

    // ------------------------------------------------------------ swaps

    function test_swapEthForToken_countsAgainstEthLimits() public {
        uint256 ethBefore = address(wallet).balance;
        vm.prank(sessionKey);
        uint256 out = wallet.swap(address(0), address(usdc), 0.5 ether, 1_400e6, _deadline());
        assertEq(out, 1_500e6);
        assertEq(usdc.balanceOf(address(wallet)), 1_000e6 + 1_500e6);
        assertEq(address(wallet).balance, ethBefore - 0.5 ether);
        assertEq(wallet.spentToday(), 0.5 ether);                   // shared with ETH sends
        assertEq(wallet.tokenRemainingToday(address(usdc)), TOK_DAILY); // output does not use the token limit
        assertEq(weth.allowance(address(wallet), address(router)), 0);
        assertEq(weth.balanceOf(address(wallet)), 0);
        (,, uint24 fee, address recipient,,,) = router.last();
        assertEq(fee, FEE);
        assertEq(recipient, address(wallet));
    }

    function test_swapTokenForEth_countsAgainstTokenLimits_andUnwraps() public {
        uint256 ethBefore = address(wallet).balance;
        vm.prank(sessionKey);
        uint256 out = wallet.swap(address(usdc), address(0), 90e6, 0.029 ether, _deadline());
        assertEq(out, 0.03 ether);
        assertEq(address(wallet).balance, ethBefore + 0.03 ether);  // ETH, not WETH, comes back
        assertEq(weth.balanceOf(address(wallet)), 0);
        assertEq(wallet.tokenRemainingToday(address(usdc)), TOK_DAILY - 90e6);
        assertEq(wallet.spentToday(), 0);
        assertEq(usdc.allowance(address(wallet), address(router)), 0);
    }

    function test_swapTokenForToken() public {
        vm.prank(owner);
        wallet.setSwapPair(address(dai), address(usdc), 500);
        router.setRate(address(usdc), address(dai), 1e18, 1e6);
        dai.mint(address(router), 1_000e18);
        vm.prank(sessionKey);
        wallet.swap(address(usdc), address(dai), 50e6, 49e18, _deadline());
        assertEq(dai.balanceOf(address(wallet)), 50e18);
        (,, uint24 fee,,,,) = router.last();
        assertEq(fee, 500);                                         // the pinned tier, not the caller's
    }

    function test_swapEthLimitsAreSharedWithSends() public {
        vm.startPrank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.PerTxLimitExceeded.selector, 1.5 ether, ETH_PER_TX));
        wallet.swap(address(0), address(usdc), 1.5 ether, 1, _deadline());
        wallet.execute(bob, 1 ether);
        wallet.swap(address(0), address(usdc), 1 ether, 1, _deadline());
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.DailyLimitExceeded.selector, 2.1 ether, ETH_DAILY));
        wallet.swap(address(0), address(usdc), 0.1 ether, 1, _deadline());
        vm.stopPrank();
    }

    function test_swapTokenLimitsApply() public {
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.TokenPerTxLimitExceeded.selector, address(usdc), 101e6, TOK_PER_TX));
        wallet.swap(address(usdc), address(0), 101e6, 1, _deadline());
    }

    function test_swapOutputBelowMinIsRefused_evenIfTheRouterIgnoresIt() public {
        vm.prank(sessionKey);
        vm.expectRevert(bytes("Too little received"));
        wallet.swap(address(0), address(usdc), 0.1 ether, 301e6, _deadline());

        router.setMode(MockRouter.Mode.ShortChange);
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.InsufficientOutput.selector, 300e6 - 1, 300e6));
        wallet.swap(address(0), address(usdc), 0.1 ether, 300e6, _deadline());
    }

    function test_swapOutputSentElsewhereIsRefused() public {
        router.setMode(MockRouter.Mode.WrongRecipient);
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.InsufficientOutput.selector, 0, 1));
        wallet.swap(address(0), address(usdc), 0.1 ether, 1, _deadline());
    }

    function test_unusedAllowanceIsResetToZero() public {
        router.setMode(MockRouter.Mode.LeaveAllowance);               // pulls only half
        vm.prank(sessionKey);
        wallet.swap(address(usdc), address(0), 100e6, 1, _deadline());
        assertEq(usdc.allowance(address(wallet), address(router)), 0);
    }

    function test_swapWithUsdtStyleTokenTwice() public {
        NoReturnToken t = new NoReturnToken();
        t.mint(address(wallet), 1_000);
        vm.startPrank(owner);
        wallet.setTokenLimits(address(t), 100, 1_000);
        wallet.setSwapPair(address(t), address(weth), FEE);
        vm.stopPrank();
        router.setRate(address(t), address(weth), 1, 1);
        vm.startPrank(sessionKey);
        wallet.swap(address(t), address(0), 100, 1, _deadline());
        wallet.swap(address(t), address(0), 100, 1, _deadline());   // works only if the approval went back to 0
        vm.stopPrank();
        assertEq(t.balanceOf(address(wallet)), 800);
    }

    function test_swapReentryFromTheRouterIsBlocked() public {
        router.setMode(MockRouter.Mode.Reenter);
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.Reentrancy.selector);
        wallet.swap(address(0), address(usdc), 0.1 ether, 1, _deadline());
    }

    function test_badSwapsAreRefused() public {
        vm.startPrank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.DeadlinePassed.selector, block.timestamp - 1));
        wallet.swap(address(0), address(usdc), 0.1 ether, 1, block.timestamp - 1);
        vm.expectRevert(PolicyWallet.BadSwap.selector);
        wallet.swap(address(0), address(usdc), 0.1 ether, 0, _deadline());          // minOut 0 = no protection
        vm.expectRevert(PolicyWallet.BadSwap.selector);
        wallet.swap(address(0), address(weth), 0.1 ether, 1, _deadline());          // ETH -> WETH is not a swap
        vm.expectRevert(PolicyWallet.ZeroValue.selector);
        wallet.swap(address(0), address(usdc), 0, 1, _deadline());
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.PairNotAllowed.selector, address(weth), address(dai)));
        wallet.swap(address(0), address(dai), 0.1 ether, 1, _deadline());
        vm.stopPrank();
    }

    function test_swapBlockedWhenPausedExpiredStrangerOrDisabled() public {
        vm.prank(attacker);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.swap(address(0), address(usdc), 0.1 ether, 1, _deadline());

        vm.prank(sessionKey);
        wallet.pause();
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.WalletPaused.selector);
        wallet.swap(address(0), address(usdc), 0.1 ether, 1, _deadline());
        vm.prank(owner);
        wallet.unpause();

        vm.prank(guardian);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setSwapRouter(address(0), address(0));               // the guardian only freezes
        vm.prank(owner);
        wallet.setSwapRouter(address(0), address(0));
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.SwapsDisabled.selector);
        wallet.swap(address(0), address(usdc), 0.1 ether, 1, _deadline());
    }

    function test_swapExpiredSession() public {
        vm.warp(expiry);
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.SessionExpired.selector);
        wallet.swap(address(0), address(usdc), 0.1 ether, 1, block.timestamp + 1);
    }

    function test_routerAndPairsAreOwnerOnly_timelockedToAdd_instantToRemove() public {
        vm.startPrank(sessionKey);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setSwapRouter(attacker, address(weth));
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setSwapPair(address(weth), address(dai), 10000);
        vm.stopPrank();

        vm.prank(owner);
        wallet.setDelay(DELAY);
        vm.startPrank(owner);
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.setSwapRouter(attacker, address(weth));
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.setSwapPair(address(weth), address(usdc), 10000);   // changing the tier is adding power
        wallet.setSwapPair(address(usdc), address(weth), 0);       // removal, either order: instant
        vm.stopPrank();
        assertEq(wallet.swapFee(address(weth), address(usdc)), 0);
    }

    function test_ownerSwapIsUnlimitedButTimelocked() public {
        vm.prank(owner);
        uint256 out = wallet.swap(address(0), address(usdc), 5 ether, 1, _deadline()); // above session limits
        assertEq(out, 15_000e6);
        assertEq(wallet.spentToday(), 0);
        vm.prank(owner);
        wallet.setDelay(DELAY);
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.swap(address(0), address(usdc), 1 ether, 1, _deadline());
    }

    // ------------------------------------------------------------ wrap / unwrap

    function test_sessionWrapsAndUnwraps_withoutUsingAnyLimit() public {
        uint256 ethBefore = address(wallet).balance;
        vm.expectEmit(true, false, false, true, address(wallet));
        emit PolicyWallet.Wrapped(sessionKey, 3 ether, true);
        vm.prank(sessionKey);
        wallet.wrap(3 ether);                                       // above ETH_PER_TX and ETH_DAILY: not a spend
        assertEq(address(wallet).balance, ethBefore - 3 ether);
        assertEq(weth.balanceOf(address(wallet)), 3 ether);
        assertEq(wallet.spentToday(), 0);
        assertEq(wallet.remainingToday(), ETH_DAILY);

        vm.expectEmit(true, false, false, true, address(wallet));
        emit PolicyWallet.Unwrapped(sessionKey, 1 ether, true);
        vm.prank(sessionKey);
        wallet.unwrap(1 ether);
        assertEq(address(wallet).balance, ethBefore - 2 ether);    // ETH, back in this wallet
        assertEq(weth.balanceOf(address(wallet)), 2 ether);
        assertEq(wallet.spentToday(), 0);
    }

    function test_wrappedWethIsStillHeldToItsTokenLimits() public {
        vm.prank(sessionKey);
        wallet.wrap(1 ether);
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.TokenNotAllowed.selector, address(weth)));
        wallet.transferToken(address(weth), bob, 0.1 ether);        // no WETH limits set: it cannot leave
        vm.prank(owner);
        wallet.setTokenLimits(address(weth), 0.2 ether, 0.3 ether);
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.TokenPerTxLimitExceeded.selector, address(weth), 0.5 ether, 0.2 ether));
        wallet.transferToken(address(weth), bob, 0.5 ether);
    }

    function test_wrapBlockedWhenPausedExpiredStrangerZeroOrDisabled() public {
        vm.prank(attacker);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.wrap(1 ether);
        vm.prank(attacker);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.unwrap(1 ether);

        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.ZeroValue.selector);
        wallet.wrap(0);

        vm.prank(guardian);
        wallet.pause();
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.WalletPaused.selector);
        wallet.wrap(1 ether);
        vm.prank(owner);
        wallet.unpause();

        vm.warp(expiry);
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.SessionExpired.selector);
        wallet.unwrap(1 ether);

        vm.prank(owner);
        wallet.setSwapRouter(address(0), address(0));               // no WETH configured
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.WrapDisabled.selector);
        wallet.wrap(1 ether);
    }

    function test_wrapMoreThanTheBalanceReverts() public {
        vm.prank(sessionKey);
        vm.expectRevert();
        wallet.wrap(address(wallet).balance + 1);
        vm.prank(sessionKey);
        vm.expectRevert();
        wallet.unwrap(1);                                           // holds no WETH
    }

    function test_ownerWrapIsTimelocked() public {
        vm.prank(owner);
        wallet.wrap(1 ether);
        assertEq(weth.balanceOf(address(wallet)), 1 ether);
        vm.prank(owner);
        wallet.setDelay(DELAY);
        vm.prank(owner);
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.unwrap(1 ether);
    }

    // ------------------------------------------------------------ fuzz

    /// Whatever mix of sends and swaps the session key tries in one day, the token spent never exceeds the daily limit.
    function testFuzz_tokenSpendNeverExceedsDaily(uint64[8] calldata amounts, bool[8] calldata useSwap) public {
        uint256 spent;
        for (uint256 i; i < 8; ++i) {
            uint256 a = bound(amounts[i], 1, TOK_PER_TX);
            vm.prank(sessionKey);
            bool ok;
            if (useSwap[i]) {
                (ok,) = address(wallet).call(abi.encodeCall(PolicyWallet.swap, (address(usdc), address(0), a, 1, _deadline())));
            } else {
                (ok,) = address(wallet).call(abi.encodeCall(PolicyWallet.transferToken, (address(usdc), bob, a)));
            }
            if (ok) spent += a;
        }
        assertLe(spent, TOK_DAILY);
        assertEq(usdc.balanceOf(address(wallet)), 1_000e6 - spent);
    }
}
