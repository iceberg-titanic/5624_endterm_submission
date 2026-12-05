// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// TUNABLE PARAMETERS
// Test amounts are constants of AuditWalletTest: D_PER_TX / D (ETH session limits), U_PER_TX / U (token limits,
// 6 decimals), V (vault daily limit), NOTE (vault denomination), FEE (pinned pool fee tier), FLOOR (health-factor
// floor), T0 (start time) and MIDNIGHT (the next UTC day start after T0).
//
// Suite C1 (plan.md section 7): adversarial audit tests. Threat model: the session key is stolen.
// Naming: test_HELD_*    passes because the attack is BLOCKED by the contract.
//         test_FINDING_* passes because the described WEAKNESS really happens (a confirmed finding, kept as a
//                        regression marker: when the contract is fixed the test must be flipped, not deleted).
//         test_NOTE_*    passes because the described behaviour happens; a caveat, not a loss beyond the limits.
//
// FINDINGS (one line each; the matching invariant in test/invariants/ is named in brackets):
//   c  ETH daily limit: the window is the fixed UTC day, so 2 x dailyLimit can leave within 1 second around
//      00:00 UTC.                                                    [invariant_ethOutflowInAnyRolling24hWithinDailyLimit]
//   c  Token and vault daily limits: same fixed UTC-day window, 2 x the limit around midnight.
//                                                                  [invariant_tokenOutflowInAnyRolling24hWithinDailyLimit]
//   d  Vault deposits bypass the recipient allowlist and are NOT counted in the ETH daily limit: a stolen key
//      moves dailyLimit + vaultDailyLimit of ETH per day, the vault part to a note only the attacker can spend.
//             [invariant_totalSessionEthOutflowPerUtcDayWithinDailyLimit, invariant_everyEthRecipientWasAllowlisted]
//   g  Timelock queue: an item queued while delay == 0 runs with no wait after the timelock is switched on, has no
//      expiry, and the owner cannot cancel it once a guardian exists.
//   j  NFT mint: the collection's `minter` permission survives the wallet's pause, session expiry and
//      revokeSession(); the guardian cannot stop it.      [invariant_noNftMintWhilePausedExpiredOrRevoked]
//   j  NFT daily mint cap: fixed UTC-day window, 2 x the cap around midnight.
// NOTES: b partial fill leaves WETH in the wallet; d mandates share the daily limit, survive expiry, die on revoke;
//   d borrow-then-dump at minOut 1 creates debt for nothing; f an expired session key can still pause / lower
//   limits / cancel mandates; g raising the delay does not extend already-queued items; k zero commitment accepted.

import {Test} from "forge-std/Test.sol";
import {PolicyWallet} from "../src/PolicyWallet.sol";
import {PrivateVault, IHasher, IVerifier} from "../src/PrivateVault.sol";
import {IcebergNFT} from "../src/IcebergNFT.sol";
import {MockToken, MockWETH, MockRouter} from "./PolicyWalletTokens.t.sol";
import {MockAavePool} from "./PolicyWalletLending.t.sol";

// ------------------------------------------------------------------ mocks

contract AVault {
    uint256 public denomination;
    uint256 public deposits;
    constructor(uint256 d) { denomination = d; }
    function deposit(uint256, bytes calldata) external payable {
        require(msg.value == denomination, "wrong amount");
        deposits++;
    }
}

/// A session key that is a CONTRACT (so re-entered calls are authorised and only the guard can stop them).
contract EvilSession {
    address payable public wallet;
    bytes[] internal calls;
    uint256 public okMask;
    uint256 public fired;

    function arm(address payable w, bytes[] memory c) external {
        wallet = w;
        delete calls;
        for (uint256 i; i < c.length; ++i) calls.push(c[i]);
    }
    function reset() external { okMask = 0; fired = 0; }
    function go(bytes calldata d) external {
        (bool ok, bytes memory r) = wallet.call(d);
        if (!ok) assembly { revert(add(r, 32), mload(r)) }
    }
    function fire() public {
        fired++;
        for (uint256 i; i < calls.length; ++i) {
            (bool ok,) = wallet.call(calls[i]);
            if (ok) okMask |= (1 << i);
        }
    }
    receive() external payable { if (calls.length != 0) fire(); }
}

contract EvilRouter {
    struct P { address tokenIn; address tokenOut; uint24 fee; address recipient; uint256 amountIn; uint256 amountOutMinimum; uint160 sqrtPriceLimitX96; }
    EvilSession public sk;
    constructor(EvilSession s) { sk = s; }
    function exactInputSingle(P calldata p) external payable returns (uint256 out) {
        MockToken(p.tokenIn).transferFrom(msg.sender, address(this), p.amountIn);
        sk.fire();                                   // re-enter as the session key, mid-swap
        out = p.amountOutMinimum;
        MockToken(p.tokenOut).transfer(p.recipient, out);
    }
}

contract EvilPool {
    EvilSession public sk;
    constructor(EvilSession s) { sk = s; }
    function supply(address asset, uint256 amount, address, uint16) external {
        MockToken(asset).transferFrom(msg.sender, address(this), amount);
        sk.fire();                                   // re-enter as the session key, mid-supply
    }
    function getUserAccountData(address) external pure returns (uint256, uint256, uint256, uint256, uint256, uint256) {
        return (0, 0, 0, 0, 0, type(uint256).max);
    }
}

/// 1% fee on every transfer.
contract FeeToken is MockToken(18) {
    function transfer(address to, uint256 a) public override returns (bool) {
        _move(msg.sender, address(0xFEE), a / 100);
        _move(msg.sender, to, a - a / 100);
        return true;
    }
}

contract RejectEth { receive() external payable { revert("no"); } }

contract MockHasher {
    uint256 constant F = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    function poseidon(uint256[2] calldata i) external pure returns (uint256) {
        return uint256(keccak256(abi.encode(i[0], i[1]))) % F;
    }
}

/// Accepts exactly one tuple of public signals (stands in for "a valid proof for these signals").
contract BindingVerifier {
    bytes32 public expected;
    function expect(uint256[4] calldata s) external { expected = keccak256(abi.encode(s)); }
    function verifyProof(uint256[2] calldata, uint256[2][2] calldata, uint256[2] calldata, uint256[4] calldata s)
        external view returns (bool) { return keccak256(abi.encode(s)) == expected; }
}

contract ReentrantVaultRecipient {
    PrivateVault public vault;
    uint256 public root; uint256 public nullifier;
    bool public reentryOk; uint256 public got;
    function set(PrivateVault v, uint256 r, uint256 n) external { vault = v; root = r; nullifier = n; }
    receive() external payable {
        got++;
        uint256[2] memory a; uint256[2][2] memory b; uint256[2] memory c;
        try vault.withdraw(a, b, c, root, nullifier, payable(address(this))) { reentryOk = true; } catch {}
    }
}

// ------------------------------------------------------------------ PolicyWallet

contract AuditWalletTest is Test {
    uint128 constant D_PER_TX = 1 ether;
    uint128 constant D = 2 ether;            // ETH daily
    uint128 constant U_PER_TX = 100e6;
    uint128 constant U = 250e6;              // token daily
    uint128 constant V = 1 ether;            // vault daily
    uint256 constant NOTE = 0.5 ether;
    uint24 constant FEE = 3000;
    uint96 constant FLOOR = 1.5e18;
    uint256 constant T0 = 1_800_000_000;
    uint256 constant MIDNIGHT = 1_800_057_600;   // next UTC day start after T0

    PolicyWallet wallet;
    MockToken usdc;
    MockWETH weth;
    MockRouter router;
    MockAavePool pool;
    AVault vault;
    address owner = makeAddr("owner");
    address sessionKey = makeAddr("sessionKey");
    address guardian = makeAddr("guardian");
    address bob = makeAddr("bob");
    address attacker = makeAddr("attacker");
    uint64 expiry;
    bytes note = new bytes(136);

    function setUp() public {
        vm.warp(T0);
        usdc = new MockToken(6);
        weth = new MockWETH();
        router = new MockRouter();
        pool = new MockAavePool();
        vault = new AVault(NOTE);
        expiry = uint64(T0 + 3 days);
        wallet = _deploy(sessionKey, address(router), address(pool));
        vm.startPrank(owner);
        wallet.setPrivateVault(address(vault), V);
        vm.stopPrank();
        router.setRate(address(weth), address(usdc), 3000e6, 1 ether);
        router.setRate(address(usdc), address(weth), 1 ether, 3000e6);
        usdc.mint(address(router), 1_000_000e6);
        usdc.mint(address(pool), 1_000_000e6);
        vm.deal(address(this), 2_000 ether);
        weth.deposit{value: 1_000 ether}();
        weth.transfer(address(router), 1_000 ether);
    }

    function _deploy(address sk, address r, address p) internal returns (PolicyWallet w) {
        address[] memory rec = new address[](1);
        rec[0] = bob;
        PolicyWallet.TokenInit[] memory toks = new PolicyWallet.TokenInit[](1);
        toks[0] = PolicyWallet.TokenInit(address(usdc), U_PER_TX, U);
        PolicyWallet.VenueInit memory v;
        v.router = r;
        v.weth = address(weth);
        v.pairs = new PolicyWallet.PairInit[](1);
        v.pairs[0] = PolicyWallet.PairInit(address(weth), address(usdc), FEE);
        v.lendingPool = p;
        v.lendingWeth = address(weth);
        v.minHealthFactor = FLOOR;
        w = new PolicyWallet(owner, sk, expiry, D_PER_TX, D, rec, 0, guardian, 0, toks, v);
        vm.deal(address(w), 100 ether);
        usdc.mint(address(w), 10_000e6);
    }

    function _fails(address who, bytes memory data) internal returns (bool) {
        vm.prank(who);
        (bool ok,) = address(wallet).call(data);
        return !ok;
    }

    function _ownerOnlyCalls() internal view returns (bytes[] memory c) {
        c = new bytes[](24);
        bytes[] memory inner = new bytes[](1);
        inner[0] = abi.encodeCall(PolicyWallet.setLimits, (type(uint128).max, type(uint128).max));
        c[0] = abi.encodeCall(PolicyWallet.multicall, (inner));
        c[1] = abi.encodeCall(PolicyWallet.queueCall, (inner[0], false));
        c[2] = abi.encodeCall(PolicyWallet.executeQueued, (0, inner[0]));
        c[3] = abi.encodeCall(PolicyWallet.setRecipient, (attacker, true));
        c[4] = abi.encodeCall(PolicyWallet.setRecipient, (bob, false));
        c[5] = abi.encodeCall(PolicyWallet.setLimits, (10 ether, 10 ether));
        c[6] = abi.encodeCall(PolicyWallet.setSession, (attacker, type(uint64).max, 10 ether, 10 ether));
        c[7] = abi.encodeCall(PolicyWallet.unpause, ());
        c[8] = abi.encodeCall(PolicyWallet.setGuardian, (attacker));
        c[9] = abi.encodeCall(PolicyWallet.transferOwnership, (attacker));
        c[10] = abi.encodeCall(PolicyWallet.setPrivateVault, (attacker, 100 ether));
        c[11] = abi.encodeCall(PolicyWallet.setPrivateVault, (address(0), 0));
        c[12] = abi.encodeCall(PolicyWallet.setSwapRouter, (attacker, attacker));
        c[13] = abi.encodeCall(PolicyWallet.setSwapRouter, (address(0), address(0)));
        c[14] = abi.encodeCall(PolicyWallet.setSwapPair, (address(usdc), attacker, 500));
        c[15] = abi.encodeCall(PolicyWallet.setSwapPair, (address(usdc), address(weth), 0));
        c[16] = abi.encodeCall(PolicyWallet.setLendingPool, (attacker, attacker));
        c[17] = abi.encodeCall(PolicyWallet.setLendingPool, (address(0), address(0)));
        c[18] = abi.encodeCall(PolicyWallet.setMinHealthFactor, (1e18));
        c[19] = abi.encodeCall(PolicyWallet.setMinHealthFactor, (2e18));
        c[20] = abi.encodeCall(PolicyWallet.createMandate, (bob, 1, 1 hours, 1, uint64(block.timestamp + 2 days)));
        c[21] = abi.encodeCall(PolicyWallet.setDelay, (1 days));
        c[22] = abi.encodeCall(PolicyWallet.setTokenLimits, (address(usdc), U_PER_TX + 1, U + 1));
        c[23] = abi.encodeCall(PolicyWallet.setTokenLimits, (attacker, 1, 1));
    }

    // ============================================================ a. session key vs owner functions

    function test_HELD_a_sessionKeyAndStrangerCannotCallAnyOwnerFunction() public {
        bytes[] memory c = _ownerOnlyCalls();
        for (uint256 i; i < c.length; ++i) {
            assertTrue(_fails(sessionKey, c[i]), "session key reached an owner function");
            assertTrue(_fails(attacker, c[i]), "stranger reached an owner function");
        }
        // no fallback: an unknown selector cannot be routed anywhere
        assertTrue(_fails(sessionKey, abi.encodeWithSignature("approve(address,uint256)", attacker, 1)));
        assertTrue(_fails(sessionKey, abi.encodeWithSignature("execute(address,uint256,bytes)", bob, 1, "")));
    }

    function test_HELD_a_guardianHasOnlyPowerReducingCalls() public {
        bytes[] memory c = _ownerOnlyCalls();
        for (uint256 i; i < c.length; ++i) assertTrue(_fails(guardian, c[i]), "guardian reached an owner function");
        assertTrue(_fails(guardian, abi.encodeCall(PolicyWallet.execute, (bob, 1))));
        assertTrue(_fails(guardian, abi.encodeCall(PolicyWallet.transferToken, (address(usdc), bob, 1))));
        assertTrue(_fails(guardian, abi.encodeCall(PolicyWallet.depositToVault, (1, note))));
        assertTrue(_fails(guardian, abi.encodeCall(PolicyWallet.revokeSession, ())));
        // what it CAN do
        vm.startPrank(guardian);
        wallet.lowerLimit(1, 1);
        wallet.setTokenLimits(address(usdc), 0, 0);
        wallet.pause();
        vm.stopPrank();
    }

    // ============================================================ b. allowances and venue re-entry

    function test_HELD_b_noAllowanceLeftAfterSwapSupplyRepay() public {
        vm.startPrank(sessionKey);
        wallet.swap(address(0), address(usdc), 0.5 ether, 1, block.timestamp);
        assertEq(weth.allowance(address(wallet), address(router)), 0);
        wallet.supply(address(0), 0.5 ether);
        assertEq(weth.allowance(address(wallet), address(pool)), 0);
        wallet.borrow(address(usdc), 50e6);
        uint256 before = usdc.balanceOf(address(wallet));
        wallet.repay(address(usdc), type(uint256).max);       // approves the WHOLE usdc balance, pool pulls only the debt
        assertEq(usdc.allowance(address(wallet), address(pool)), 0, "allowance left to pool after repay(max)");
        assertEq(before - usdc.balanceOf(address(wallet)), 50e6);
        vm.stopPrank();
        // venue pulls less than approved
        router.setMode(MockRouter.Mode.LeaveAllowance);
        pool.setMode(MockAavePool.Mode.LeaveAllowance);
        vm.startPrank(sessionKey);
        wallet.swap(address(0), address(usdc), 0.5 ether, 1, block.timestamp);
        assertEq(weth.allowance(address(wallet), address(router)), 0);
        wallet.supply(address(0), 0.5 ether);
        assertEq(weth.allowance(address(wallet), address(pool)), 0);
        vm.stopPrank();
    }

    /// Info: a router/pool that takes less than amountIn leaves the rest in the wallet as WETH (not ETH), and the
    /// whole amountIn still counted against the ETH limit. Real exactInputSingle with sqrtPriceLimit 0 takes all.
    function test_NOTE_b_partialFillLeavesWethInWallet() public {
        router.setMode(MockRouter.Mode.LeaveAllowance);
        vm.prank(sessionKey);
        wallet.swap(address(0), address(usdc), 1 ether, 1, block.timestamp);
        assertEq(weth.balanceOf(address(wallet)), 0.5 ether);
        assertEq(wallet.spentToday(), 1 ether);
    }

    function _evil() internal returns (PolicyWallet w, EvilSession sk) {
        sk = new EvilSession();
        EvilRouter r = new EvilRouter(sk);
        EvilPool p = new EvilPool(sk);
        usdc.mint(address(r), 1_000e6);
        w = _deploy(address(sk), address(r), address(p));
        AVault v2 = new AVault(NOTE);
        vm.startPrank(owner);
        w.setPrivateVault(address(v2), V);
        w.setRecipient(address(sk), true);
        w.createMandate(address(sk), 0.1 ether, 1 hours, 2, uint64(block.timestamp + 1 days));
        vm.stopPrank();
        bytes[] memory c = new bytes[](9);
        c[0] = abi.encodeCall(PolicyWallet.execute, (bob, 0.1 ether));
        c[1] = abi.encodeCall(PolicyWallet.transferToken, (address(usdc), bob, 1e6));
        c[2] = abi.encodeCall(PolicyWallet.swap, (address(0), address(usdc), 0.1 ether, 1, type(uint256).max));
        c[3] = abi.encodeCall(PolicyWallet.supply, (address(0), 0.1 ether));
        c[4] = abi.encodeCall(PolicyWallet.withdraw, (address(0), 1));
        c[5] = abi.encodeCall(PolicyWallet.borrow, (address(usdc), 1e6));
        c[6] = abi.encodeCall(PolicyWallet.repay, (address(usdc), 1e6));
        c[7] = abi.encodeCall(PolicyWallet.depositToVault, (123, note));
        c[8] = abi.encodeCall(PolicyWallet.triggerMandate, (0));
        sk.arm(payable(address(w)), c);
    }

    /// The session key is a contract, so every re-entered call is authorised: only the guard stops them.
    function test_HELD_bh_reentryAsSessionKeyFromRouterPoolRecipientMandate() public {
        (PolicyWallet w, EvilSession sk) = _evil();
        vm.warp(block.timestamp + 1 days);            // mandate due; session still valid (expiry T0 + 3 days)
        uint256 bobBefore = bob.balance;

        sk.go(abi.encodeCall(PolicyWallet.swap, (address(0), address(usdc), 0.2 ether, 1, type(uint256).max)));
        assertEq(sk.fired(), 1); assertEq(sk.okMask(), 0, "re-entry from the router succeeded");
        sk.go(abi.encodeCall(PolicyWallet.supply, (address(0), 0.2 ether)));
        assertEq(sk.fired(), 2); assertEq(sk.okMask(), 0, "re-entry from the pool succeeded");
        sk.go(abi.encodeCall(PolicyWallet.execute, (address(sk), 0.2 ether)));
        assertEq(sk.fired(), 3); assertEq(sk.okMask(), 0, "re-entry from the ETH recipient succeeded");
        vm.prank(attacker);
        w.triggerMandate(0);
        assertEq(sk.fired(), 4); assertEq(sk.okMask(), 0, "re-entry from a mandate payment succeeded");

        assertEq(w.spentToday(), 0.7 ether);          // 0.2 + 0.2 + 0.2 + 0.1, nothing extra
        assertEq(bob.balance, bobBefore);
        // the same list is live when NOT nested (so the zeros above are the guard, not dead calls)
        sk.fire();
        assertTrue(sk.okMask() & 1 == 1, "control: execute works outside re-entry");
    }

    // ============================================================ c. daily window

    function test_FINDING_c_ethDailyLimitTwiceWithinOneSecondAtUtcMidnight() public {
        vm.warp(MIDNIGHT - 1);
        vm.startPrank(sessionKey);
        wallet.execute(bob, 1 ether); wallet.execute(bob, 1 ether);
        vm.expectRevert();
        wallet.execute(bob, 1);
        vm.warp(MIDNIGHT);
        wallet.execute(bob, 1 ether); wallet.execute(bob, 1 ether);
        vm.stopPrank();
        assertEq(bob.balance, 2 * uint256(D), "2 x dailyLimit left in 1 second");
    }

    function test_FINDING_c_tokenAndVaultDailyLimitTwiceAtUtcMidnight() public {
        vm.warp(MIDNIGHT - 1);
        vm.startPrank(sessionKey);
        wallet.transferToken(address(usdc), bob, 100e6); wallet.transferToken(address(usdc), bob, 100e6);
        wallet.transferToken(address(usdc), bob, 50e6);
        wallet.depositToVault(1, note); wallet.depositToVault(2, note);
        vm.warp(MIDNIGHT);
        wallet.transferToken(address(usdc), bob, 100e6); wallet.transferToken(address(usdc), bob, 100e6);
        wallet.transferToken(address(usdc), bob, 50e6);
        wallet.depositToVault(3, note); wallet.depositToVault(4, note);
        vm.stopPrank();
        assertEq(usdc.balanceOf(bob), 2 * uint256(U));
        assertEq(address(vault).balance, 2 * uint256(V));
    }

    function test_HELD_c_keyRotationAndLimitChangesKeepTodaysSpend() public {
        vm.startPrank(sessionKey);
        wallet.execute(bob, 1 ether); wallet.execute(bob, 0.5 ether);
        vm.stopPrank();
        address key2 = makeAddr("key2");
        vm.prank(owner);
        wallet.setSession(key2, expiry, D_PER_TX, D);              // rotation does not reset spentToday
        assertEq(wallet.spentToday(), 1.5 ether);
        vm.prank(key2);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.DailyLimitExceeded.selector, 2.5 ether, 2 ether));
        wallet.execute(bob, 1 ether);
        vm.prank(owner);
        wallet.revokeSession();                                    // revoke + re-install does not reset it either
        vm.prank(owner);
        wallet.setSession(key2, expiry, D_PER_TX, D);
        assertEq(wallet.remainingToday(), 0.5 ether);
        vm.prank(key2);
        wallet.lowerLimit(1 ether, 1 ether);                       // lowered below today's spend: nothing more today
        vm.prank(key2);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.DailyLimitExceeded.selector, 1.5 ether + 1, 1 ether));
        wallet.execute(bob, 1);
        assertEq(wallet.remainingToday(), 0);
    }

    function test_HELD_c_noUint128TruncationOnHugeValue() public {
        vm.startPrank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.PerTxLimitExceeded.selector, uint256(type(uint128).max) + 2, D_PER_TX));
        wallet.execute(bob, uint256(type(uint128).max) + 2);       // would truncate to 1 if cast before the check
        vm.expectRevert();
        wallet.transferToken(address(usdc), bob, uint256(type(uint128).max) + 2);
        vm.stopPrank();
    }

    // ============================================================ d. stacking

    /// One UTC day, stolen session key: D to allowlisted + V into the vault (any commitment) + U tokens to allowlisted.
    function test_FINDING_d_vaultDepositIgnoresAllowlistAndEthLimits_totalIsDplusV() public {
        uint256 before = address(wallet).balance;
        vm.startPrank(sessionKey);
        wallet.execute(bob, 1 ether); wallet.execute(bob, 1 ether);            // D exhausted
        vm.stopPrank();
        vm.prank(owner);
        wallet.setRecipient(bob, false);                                        // NO allowlisted recipient left
        vm.prank(guardian);
        wallet.lowerLimit(1, 1);                                                // ETH limits down to 1 wei
        vm.startPrank(sessionKey);
        wallet.depositToVault(uint256(keccak256("attacker's own note 1")), note);
        wallet.depositToVault(uint256(keccak256("attacker's own note 2")), note);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.VaultDailyLimitExceeded.selector, 1.5 ether, 1 ether));
        wallet.depositToVault(3, note);
        vm.stopPrank();
        assertEq(address(vault).balance, V);
        assertEq(before - address(wallet).balance, uint256(D) + uint256(V));
        assertEq(wallet.spentToday(), D, "vault deposits are not in the ETH daily total");
    }

    function test_NOTE_d_mandateSharesDailyLimit_survivesExpiry_diesOnRevoke() public {
        vm.prank(owner);
        wallet.createMandate(bob, 1 ether, 1 days, 4, uint64(T0 + 1 days));
        vm.warp(T0 + 1 days + 1);
        vm.startPrank(sessionKey);
        wallet.execute(bob, 1 ether); wallet.execute(bob, 1 ether);
        vm.stopPrank();
        vm.prank(attacker);                                                     // shares D: no stacking
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.DailyLimitExceeded.selector, 3 ether, 2 ether));
        wallet.triggerMandate(0);
        vm.warp(T0 + 2 days + 2);
        vm.prank(attacker);
        wallet.triggerMandate(0);                                               // anyone may trigger
        vm.warp(T0 + 4 days);                                                   // session expired at T0 + 3 days
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.SessionExpired.selector);
        wallet.execute(bob, 1);
        vm.prank(attacker);
        wallet.triggerMandate(0);                                               // ongoing permission outlives the session expiry
        assertEq(bob.balance, 4 ether);
        vm.prank(owner);
        wallet.revokeSession();                                                 // limits become 0
        vm.warp(T0 + 5 days + 1);
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.PerTxLimitExceeded.selector, 1 ether, 0));
        wallet.triggerMandate(0);                                               // revoke silently stops subscriptions too
    }

    function test_HELD_d_supplyWithdrawLoopBurnsLimitNeverBypasses() public {
        vm.startPrank(sessionKey);
        wallet.supply(address(0), 1 ether); wallet.withdraw(address(0), 1 ether);
        wallet.supply(address(0), 1 ether); wallet.withdraw(address(0), 1 ether);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.DailyLimitExceeded.selector, 3 ether, 2 ether));
        wallet.supply(address(0), 1 ether);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.DailyLimitExceeded.selector, 2 ether + 1, 2 ether));
        wallet.execute(bob, 1);                                                 // griefing: the day's limit is burned
        vm.stopPrank();
        assertEq(address(wallet).balance, 100 ether);
    }

    function test_HELD_d_borrowThenSendCountsTwice() public {
        vm.startPrank(sessionKey);
        wallet.borrow(address(usdc), 100e6);
        wallet.transferToken(address(usdc), bob, 100e6);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.TokenDailyLimitExceeded.selector, address(usdc), 300e6, 250e6));
        wallet.borrow(address(usdc), 100e6);
        vm.stopPrank();
    }

    /// Known minOut = 1, quantified: besides held balances it also reaches NEW DEBT. Per day: borrow x, dump x, 2x <= U.
    function test_NOTE_d_borrowThenDumpAtMinOut1_createsDebtForNothing() public {
        router.setRate(address(usdc), address(weth), 1, 100e6);                // manipulated pool: 100 USDC -> 1 wei
        uint256 ethBefore = address(wallet).balance;
        uint256 usdcBefore = usdc.balanceOf(address(wallet));
        vm.startPrank(sessionKey);
        wallet.borrow(address(usdc), 100e6);
        wallet.swap(address(usdc), address(0), 100e6, 1, type(uint256).max);
        vm.stopPrank();
        assertEq(pool.debt(address(wallet), address(usdc)), 100e6);
        assertEq(usdc.balanceOf(address(wallet)), usdcBefore);
        assertEq(address(wallet).balance - ethBefore, 1);
    }

    // ============================================================ e. swap edge cases

    function test_HELD_e_swapAliasingPairAndFeeOnTransfer() public {
        vm.startPrank(sessionKey);
        vm.expectRevert(PolicyWallet.BadSwap.selector);
        wallet.swap(address(0), address(weth), 1 ether, 1, block.timestamp);     // ETH -> WETH
        vm.expectRevert(PolicyWallet.BadSwap.selector);
        wallet.swap(address(weth), address(0), 1 ether, 1, block.timestamp);     // WETH -> ETH
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.TokenNotAllowed.selector, address(weth)));
        wallet.swap(address(weth), address(usdc), 1 ether, 1, block.timestamp);  // WETH as a token: needs its own limit
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.PairNotAllowed.selector, address(usdc), attacker));
        wallet.swap(address(usdc), attacker, 1e6, 1, block.timestamp);
        vm.expectRevert(PolicyWallet.BadSwap.selector);
        wallet.swap(address(0), address(usdc), 1 ether, 0, block.timestamp);     // minOut 0
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.DeadlinePassed.selector, block.timestamp - 1));
        wallet.swap(address(0), address(usdc), 1 ether, 1, block.timestamp - 1);
        vm.stopPrank();

        FeeToken fot = new FeeToken();
        fot.mint(address(router), 1_000 ether);
        router.setRate(address(weth), address(fot), 1, 1);
        vm.prank(owner);
        wallet.setSwapPair(address(weth), address(fot), FEE);
        vm.prank(sessionKey);                                                     // router pays 1 ether, 0.99 arrives
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.InsufficientOutput.selector, 0.99 ether, 1 ether));
        wallet.swap(address(0), address(fot), 1 ether, 1 ether, block.timestamp);
    }

    function test_HELD_e_separateSwapWethAndLendingWeth() public {
        MockWETH weth2 = new MockWETH();
        vm.prank(owner);
        wallet.setLendingPool(address(pool), address(weth2));
        vm.startPrank(sessionKey);
        wallet.supply(address(0), 0.5 ether);
        wallet.swap(address(0), address(usdc), 0.5 ether, 1, block.timestamp);
        vm.stopPrank();
        assertEq(weth2.balanceOf(address(pool)), 0.5 ether);
        assertEq(weth.balanceOf(address(wallet)), 0);
        assertEq(wallet.spentToday(), 1 ether);
    }

    // ============================================================ f. pause / griefing

    function test_HELD_f_pauseStopsEverySessionSpendAndMandates_ownerStillActs() public {
        vm.prank(owner);
        wallet.createMandate(bob, 1 ether, 1 hours, 2, uint64(T0 + 1 days));
        vm.startPrank(sessionKey);
        wallet.supply(address(0), 0.5 ether);
        wallet.borrow(address(usdc), 10e6);
        vm.stopPrank();
        vm.warp(T0 + 1 days);
        vm.prank(guardian);
        wallet.pause();
        bytes4 P = PolicyWallet.WalletPaused.selector;
        vm.startPrank(sessionKey);
        vm.expectRevert(P); wallet.execute(bob, 1);
        vm.expectRevert(P); wallet.transferToken(address(usdc), bob, 1);
        vm.expectRevert(P); wallet.swap(address(0), address(usdc), 1, 1, block.timestamp);
        vm.expectRevert(P); wallet.supply(address(0), 1);
        vm.expectRevert(P); wallet.withdraw(address(0), 1);
        vm.expectRevert(P); wallet.borrow(address(usdc), 1);
        vm.expectRevert(P); wallet.repay(address(usdc), 1);
        vm.expectRevert(P); wallet.depositToVault(1, note);
        vm.stopPrank();
        vm.prank(attacker);
        vm.expectRevert(P); wallet.triggerMandate(0);
        assertEq(wallet.remainingToday(), 0);
        vm.prank(guardian);
        vm.expectRevert(PolicyWallet.NotOwner.selector); wallet.unpause();
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.NotOwner.selector); wallet.unpause();
        vm.prank(owner);
        wallet.execute(attacker, 1 ether);                                       // owner rescue path (no timelock set)
    }

    /// Griefing only: an EXPIRED (or stolen) session key keeps every power-reducing call until the owner revokes it.
    function test_NOTE_f_expiredSessionKeyCanStillGrief() public {
        vm.prank(owner);
        wallet.createMandate(bob, 1 ether, 1 hours, 2, uint64(T0 + 1 days));
        vm.warp(expiry + 1);
        vm.startPrank(sessionKey);
        vm.expectRevert(PolicyWallet.SessionExpired.selector);
        wallet.execute(bob, 1);
        wallet.lowerLimit(1, 1);
        wallet.setTokenLimits(address(usdc), 0, 0);
        wallet.cancelMandate(0);
        wallet.pause();
        wallet.revokeSession();
        vm.stopPrank();
        assertTrue(wallet.paused());
        assertEq(wallet.activeMandates(), 0);
    }

    // ============================================================ g. timelock

    function test_HELD_g_multicallAndQueuedMulticallCannotBypassTimelock() public {
        vm.startPrank(owner);
        wallet.setDelay(2 days);
        bytes[] memory inner = new bytes[](1);
        inner[0] = abi.encodeCall(PolicyWallet.execute, (attacker, 1 ether));
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.multicall(inner);
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.execute(attacker, 1 ether);
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.setDelay(0);
        bytes memory mc = abi.encodeCall(PolicyWallet.multicall, (inner));
        uint256 id = wallet.queueCall(mc, false);
        bytes memory ex = abi.encodeCall(PolicyWallet.execute, (attacker, 1 ether));
        uint256 id2 = wallet.queueCall(ex, false);
        vm.expectRevert();                                                       // NotReady
        wallet.executeQueued(id2, ex);
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(PolicyWallet.NotOwner.selector);                         // a queued multicall can never run
        wallet.executeQueued(id, mc);
        vm.expectRevert(PolicyWallet.DataMismatch.selector);
        wallet.executeQueued(id2, abi.encodeCall(PolicyWallet.execute, (attacker, 2 ether)));
        wallet.executeQueued(id2, ex);
        vm.expectRevert(PolicyWallet.AlreadyDone.selector);                      // no replay
        wallet.executeQueued(id2, ex);
        // executeQueued cannot be nested through the queue either
        bytes memory nested = abi.encodeCall(PolicyWallet.executeQueued, (id2, ex));
        uint256 id3 = wallet.queueCall(nested, false);
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.executeQueued(id3, nested);
        vm.stopPrank();
        assertEq(attacker.balance, 1 ether);
    }

    /// Queued while delay == 0 -> eta = now. After the timelock is switched on it still runs with NO wait, at any
    /// later time (no expiry), and the owner cannot cancel it once a guardian exists.
    function test_FINDING_g_itemQueuedBeforeTimelockRunsInstantlyAfterTimelockIsOn() public {
        bytes memory drain = abi.encodeCall(PolicyWallet.execute, (attacker, 50 ether));
        vm.startPrank(owner);
        uint256 id = wallet.queueCall(drain, false);                             // delay is 0 here
        wallet.setDelay(2 days);                                                 // "timelock on"
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.execute(attacker, 50 ether);                                      // the direct call is timelocked ...
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.cancelQueued(id);                                                 // ... the owner cannot retract the old item ...
        vm.warp(block.timestamp + 300 days);
        wallet.executeQueued(id, drain);                                         // ... and it runs with zero wait, 300 days later
        vm.stopPrank();
        assertEq(attacker.balance, 50 ether);
    }

    function test_NOTE_g_raisingDelayDoesNotExtendAlreadyQueuedItems_andIsInstant() public {
        bytes memory drain = abi.encodeCall(PolicyWallet.execute, (attacker, 50 ether));
        vm.startPrank(owner);
        wallet.setDelay(1 hours);
        uint256 id = wallet.queueCall(drain, false);
        wallet.setDelay(30 days);                                                // instant, even with a timelock on
        vm.warp(block.timestamp + 1 hours);
        wallet.executeQueued(id, drain);                                         // still only the old 1 hour
        // from now on every owner action (incl. a rescue) waits 30 days; slow path 210 days
        uint256 id2 = wallet.queueCall(drain, false);
        uint256 id3 = wallet.queueCall(drain, true);
        vm.stopPrank();
        (, uint64 eta2,,,) = wallet.queued(id2);
        (, uint64 eta3,,,) = wallet.queued(id3);
        assertEq(eta2, block.timestamp + 30 days);
        assertEq(eta3, block.timestamp + 210 days);
        vm.prank(guardian);
        vm.expectRevert(PolicyWallet.CannotCancel.selector);
        wallet.cancelQueued(id3);                                                // slow path: nobody can cancel
        vm.prank(guardian);
        wallet.cancelQueued(id2);
    }

    function test_HELD_g_queuedItemAfterOwnershipTransferOnlyNewOwnerCanRun() public {
        address newOwner = makeAddr("newOwner");
        bytes memory drain = abi.encodeCall(PolicyWallet.execute, (attacker, 50 ether));
        vm.startPrank(owner);
        wallet.setDelay(1 days);
        uint256 id = wallet.queueCall(drain, true);                              // stolen-key style slow item (7 days)
        bytes memory xfer = abi.encodeCall(PolicyWallet.transferOwnership, (newOwner));
        uint256 id2 = wallet.queueCall(xfer, false);
        vm.warp(block.timestamp + 1 days);
        wallet.executeQueued(id2, xfer);                                         // real owner's rescue lands first
        vm.warp(block.timestamp + 7 days);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.executeQueued(id, drain);                                         // old key can no longer run its item
        vm.stopPrank();
        assertEq(attacker.balance, 0);
    }

    // ============================================================ i. constructor

    function test_HELD_i_constructorChecks() public {
        address[] memory none = new address[](0);
        PolicyWallet.TokenInit[] memory t = new PolicyWallet.TokenInit[](0);
        PolicyWallet.VenueInit memory v;
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);                    // session key == owner
        new PolicyWallet(owner, owner, expiry, 1, 1, none, 0, address(0), 0, t, v);
        vm.expectRevert(PolicyWallet.BadSetup.selector);                         // gas > msg.value
        new PolicyWallet{value: 1 ether}(owner, sessionKey, expiry, 1, 1, none, 2 ether, address(0), 0, t, v);
        vm.expectRevert(PolicyWallet.BadSetup.selector);                         // sum > msg.value (no underflow panic)
        new PolicyWallet{value: 1 ether}(owner, sessionKey, expiry, 1, 1, none, 0.6 ether, guardian, 0.6 ether, t, v);
        vm.expectRevert(PolicyWallet.BadSetup.selector);                         // gas for a key that is not set
        new PolicyWallet{value: 1 ether}(owner, address(0), 0, 0, 0, none, 0.1 ether, address(0), 0, t, v);
        address bad = address(new RejectEth());
        vm.expectRevert(PolicyWallet.TransferFailed.selector);                   // guardian refuses ETH: whole deploy reverts
        new PolicyWallet{value: 1 ether}(owner, sessionKey, expiry, 1, 1, none, 0, bad, 0.1 ether, t, v);
        PolicyWallet w = new PolicyWallet{value: 1 ether}(owner, sessionKey, expiry, 1, 1, none, 0.3 ether, guardian, 0.2 ether, t, v);
        assertEq(address(w).balance, 0.5 ether);
    }

    // ============================================================ j. NFT permission is outside the wallet's controls

    /// The collection's `minter` is a second, independent permission of the same session key. Pausing the wallet,
    /// the session expiry and revokeSession() do not touch it; the guardian cannot stop it.
    function test_FINDING_j_nftMintSurvivesPauseExpiryAndRevoke() public {
        IcebergNFT nft = new IcebergNFT(owner, sessionKey, "Iceberg", "ICE", 3);
        vm.prank(guardian);
        wallet.pause();
        vm.prank(owner);
        wallet.revokeSession();
        vm.warp(expiry + 30 days);
        (address key,,,) = wallet.session();
        assertEq(key, address(0));
        assertTrue(wallet.paused());
        bytes memory uri = new bytes(24_000);                                    // attacker-chosen 24 KB, public and permanent
        vm.startPrank(sessionKey);
        nft.mint(uri); nft.mint(uri); nft.mint(uri);
        vm.expectRevert(IcebergNFT.DailyCapReached.selector);
        nft.mint(uri);
        vm.warp(block.timestamp + 1 days);
        nft.mint(uri);                                                           // and again every day
        vm.stopPrank();
        assertEq(nft.balanceOf(owner), 4);
        vm.prank(guardian);
        vm.expectRevert(IcebergNFT.NotOwner.selector);
        nft.setMinter(address(0));                                               // only the owner key can stop it
    }
}

// ------------------------------------------------------------------ IcebergNFT

contract AuditNftTest is Test {
    address owner = makeAddr("owner");
    address session = makeAddr("session");
    address thief = makeAddr("thief");
    IcebergNFT nft;
    uint256 constant MIDNIGHT = 1_800_057_600;

    function setUp() public {
        vm.warp(1_800_000_000);
        nft = new IcebergNFT(owner, session, "Iceberg", "ICE", 3);
    }

    function test_FINDING_j_mintCapTwiceAtUtcMidnight() public {
        vm.warp(MIDNIGHT - 1);
        vm.startPrank(session);
        nft.mint("a"); nft.mint("a"); nft.mint("a");
        vm.expectRevert(IcebergNFT.DailyCapReached.selector);
        nft.mint("a");
        vm.warp(MIDNIGHT);
        nft.mint("a"); nft.mint("a"); nft.mint("a");
        vm.stopPrank();
        assertEq(nft.totalSupply(), 6);
    }

    function test_HELD_j_minterOwnerCapsAndRecipient() public {
        vm.prank(thief);
        vm.expectRevert(IcebergNFT.NotMinter.selector);
        nft.mint("a");
        vm.prank(thief);
        vm.expectRevert(IcebergNFT.NotOwner.selector);
        nft.setMaxMintsPerDay(1000);
        vm.prank(session);
        vm.expectRevert(IcebergNFT.NotOwner.selector);
        nft.setMaxMintsPerDay(1000);
        vm.prank(session);
        vm.expectRevert(IcebergNFT.NotOwner.selector);
        nft.setMinter(thief);
        vm.prank(session);
        vm.expectRevert(IcebergNFT.BadUri.selector);
        nft.mint(new bytes(24_001));
        vm.prank(session);
        vm.expectRevert(IcebergNFT.BadUri.selector);
        nft.mint("");
        vm.prank(session);
        uint256 id = nft.mint("a");
        assertEq(nft.ownerOf(id), owner);
        vm.prank(session);                                                       // the minter cannot move what it minted
        vm.expectRevert(IcebergNFT.NotAllowed.selector);
        nft.transferFrom(owner, thief, id);
        vm.prank(session);
        vm.expectRevert(IcebergNFT.NotAllowed.selector);
        nft.approve(thief, id);
        vm.prank(owner);
        nft.setMinter(address(0));                                               // minting off
        vm.prank(address(0));
        vm.expectRevert(IcebergNFT.NotMinter.selector);
        nft.mint("a");
        vm.prank(session);
        vm.expectRevert(IcebergNFT.NotMinter.selector);
        nft.mint("a");
    }

    /// mintedToday (slot packing unknown here) cannot wrap: it is only incremented while < maxMintsPerDay <= 2^32-1.
    function test_HELD_j_capAtUint32MaxDoesNotWrapWithinReach() public {
        vm.prank(owner);
        nft.setMaxMintsPerDay(type(uint32).max);
        assertEq(nft.mintsLeftToday(), type(uint32).max);
        vm.prank(session);
        nft.mint("a");
        assertEq(nft.mintsLeftToday(), type(uint32).max - 1);
        vm.prank(owner);
        nft.setMaxMintsPerDay(0);                                                // lowering below today's count: 0 left, no underflow
        assertEq(nft.mintsLeftToday(), 0);
        vm.prank(session);
        vm.expectRevert(IcebergNFT.DailyCapReached.selector);
        nft.mint("a");
    }
}

// ------------------------------------------------------------------ PrivateVault (mock hasher + binding verifier)

contract AuditVaultTest is Test {
    uint256 constant DENOM = 0.1 ether;
    PrivateVault vault;
    BindingVerifier verifier;
    address payable alice = payable(makeAddr("alice"));
    address payable mallory = payable(makeAddr("mallory"));
    bytes ct = new bytes(136);
    uint256[2] a; uint256[2][2] b; uint256[2] c;

    function setUp() public {
        verifier = new BindingVerifier();
        vault = new PrivateVault(IHasher(address(new MockHasher())), IVerifier(address(verifier)), DENOM);
        vm.deal(address(this), 100 ether);
    }

    function _deposit(uint256 commitment) internal returns (uint256 root) {
        vault.deposit{value: DENOM}(commitment, ct);
        return vault.getLastRoot();
    }

    function test_HELD_k_depositChecks() public {
        vm.expectRevert(PrivateVault.WrongAmount.selector);
        vault.deposit{value: DENOM - 1}(1, ct);
        vm.expectRevert(PrivateVault.WrongAmount.selector);
        vault.deposit{value: DENOM * 2}(1, ct);
        vm.expectRevert(PrivateVault.BadCiphertext.selector);
        vault.deposit{value: DENOM}(1, new bytes(135));
        uint256 f = vault.FIELD_SIZE();
        vm.expectRevert(PrivateVault.OutOfField.selector);
        vault.deposit{value: DENOM}(f, ct);
        _deposit(1);
        vm.expectRevert(PrivateVault.CommitmentExists.selector);
        vault.deposit{value: DENOM}(1, ct);
    }

    /// publicSignals = [root, nullifier, recipient, denomination]: a proof for alice cannot pay anyone else, a copied
    /// (front-run) transaction still pays alice, and the nullifier works once.
    function test_HELD_k_recipientBindingFrontRunAndNullifierReuse() public {
        uint256 root = _deposit(11);
        uint256 nullifier = 777;
        verifier.expect([root, nullifier, uint256(uint160(address(alice))), DENOM]);
        vm.prank(mallory);
        vm.expectRevert(PrivateVault.InvalidProof.selector);
        vault.withdraw(a, b, c, root, nullifier, mallory);                       // redirect
        vm.expectRevert(PrivateVault.InvalidProof.selector);
        vault.withdraw(a, b, c, root, nullifier + 1, alice);                     // other nullifier
        vm.prank(mallory);
        vault.withdraw(a, b, c, root, nullifier, alice);                         // front-run copy: alice is paid
        assertEq(alice.balance, DENOM);
        assertEq(mallory.balance, 0);
        _deposit(12);                                                            // refill, same signals stay "valid"
        vm.expectRevert(PrivateVault.NullifierUsed.selector);
        vault.withdraw(a, b, c, root, nullifier, alice);
    }

    function test_HELD_k_rootChecks_andStaleAfter30Deposits() public {
        uint256 root = _deposit(21);
        vm.expectRevert(PrivateVault.UnknownRoot.selector);
        vault.withdraw(a, b, c, 0, 1, alice);
        vm.expectRevert(PrivateVault.UnknownRoot.selector);
        vault.withdraw(a, b, c, 12345, 1, alice);
        uint256 f = vault.FIELD_SIZE();
        vm.expectRevert(PrivateVault.OutOfField.selector);
        vault.withdraw(a, b, c, f, 1, alice);
        vm.expectRevert(PrivateVault.OutOfField.selector);
        vault.withdraw(a, b, c, root, f, alice);
        vm.expectRevert(PrivateVault.ZeroRecipient.selector);
        vault.withdraw(a, b, c, root, 1, payable(address(0)));
        for (uint256 i; i < 29; ++i) _deposit(100 + i);
        assertTrue(vault.isKnownRoot(root));
        _deposit(999);                                                           // the 30th later deposit evicts it
        assertFalse(vault.isKnownRoot(root));
        verifier.expect([root, 5, uint256(uint160(address(alice))), DENOM]);
        vm.expectRevert(PrivateVault.UnknownRoot.selector);                      // liveness: must re-prove on a fresh root
        vault.withdraw(a, b, c, root, 5, alice);
    }

    function test_HELD_k_reentrantRecipientGetsOneNote() public {
        ReentrantVaultRecipient r = new ReentrantVaultRecipient();
        uint256 root = _deposit(31);
        _deposit(32);
        r.set(vault, root, 9);
        verifier.expect([root, 9, uint256(uint160(address(r))), DENOM]);
        vault.withdraw(a, b, c, root, 9, payable(address(r)));
        assertEq(r.got(), 1);
        assertFalse(r.reentryOk());
        assertEq(address(r).balance, DENOM);
    }

    /// Info: commitment 0 (the empty-leaf value) is accepted; the deposit is unspendable unless a preimage of 0 exists.
    function test_NOTE_k_zeroCommitmentAccepted() public {
        _deposit(0);
        assertTrue(vault.commitmentUsed(0));
    }
}
