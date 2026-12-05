// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// TUNABLE PARAMETERS
// Sepolia Aave V3 addresses (POOL, AAVE_WETH, AAVE_USDC, A_WETH, FAUCET) and the amounts of the cycle (SUPPLY_ETH,
// BORROW_USDC, FLOOR). Runs only when SEPOLIA_FORK_URL is set, e.g. the app's local RPC Handler:
//   SEPOLIA_FORK_URL=http://127.0.0.1:8000 forge test --match-contract PolicyWalletLendingForkTest
// EXTERNAL: forking reads Sepolia state through that RPC URL.

import {Test} from "forge-std/Test.sol";
import {PolicyWallet} from "../src/PolicyWallet.sol";

interface IERC20View {
    function balanceOf(address) external view returns (uint256);
    function allowance(address, address) external view returns (uint256);
}

interface IFaucet {
    function mint(address token, address to, uint256 amount) external returns (uint256);
}

interface IPoolView {
    function getUserAccountData(address user) external view returns (uint256, uint256, uint256, uint256, uint256, uint256);
}

contract PolicyWalletLendingForkTest is Test {
    address constant POOL = 0x6Ae43d3271ff6888e7Fc43Fd7321a503ff738951;
    address constant AAVE_WETH = 0xC558DBdd856501FCd9aaF1E62eae57A9F0629a3c;
    address constant AAVE_USDC = 0x94a9D9AC8a22534E3FaCa9F4e7F2E2cf85d5E4C8;
    address constant A_WETH = 0x5b071b590a59395fE4025A0Ccc1FcC931AAc1830;
    address constant FAUCET = 0xC959483DBa39aa9E78757139af0e9a2EDEb3f42D;
    uint256 constant SUPPLY_ETH = 0.1 ether;
    uint256 constant BORROW_USDC = 20e6;
    uint96 constant FLOOR = 1.5e18;

    PolicyWallet wallet;
    address owner = makeAddr("owner");
    address sessionKey = makeAddr("sessionKey");

    function setUp() public {
        string memory url = vm.envOr("SEPOLIA_FORK_URL", string(""));
        if (bytes(url).length == 0) {
            vm.skip(true);
            return;
        }
        vm.createSelectFork(url);
        PolicyWallet.TokenInit[] memory toks = new PolicyWallet.TokenInit[](1);
        toks[0] = PolicyWallet.TokenInit(AAVE_USDC, 1_000e6, 2_000e6);   // high, so the floor (not a limit) is what refuses
        PolicyWallet.VenueInit memory v;
        v.lendingPool = POOL;
        v.lendingWeth = AAVE_WETH;
        v.minHealthFactor = FLOOR;
        wallet = new PolicyWallet(owner, sessionKey, uint64(block.timestamp + 7 days), 1 ether, 2 ether,
                                  new address[](0), 0, address(0), 0, toks, v);
        vm.deal(address(wallet), 1 ether);
    }

    function test_fork_fullCycle_supplyEth_borrowUsdc_repayAll_withdrawAll() public {
        vm.prank(sessionKey);
        wallet.supply(address(0), SUPPLY_ETH);
        assertApproxEqAbs(IERC20View(A_WETH).balanceOf(address(wallet)), SUPPLY_ETH, 2);
        assertEq(IERC20View(AAVE_WETH).allowance(address(wallet), POOL), 0);
        assertEq(address(wallet).balance, 1 ether - SUPPLY_ETH);

        vm.prank(sessionKey);
        wallet.borrow(AAVE_USDC, BORROW_USDC);
        assertEq(IERC20View(AAVE_USDC).balanceOf(address(wallet)), BORROW_USDC);
        (,,,,, uint256 hf) = IPoolView(POOL).getUserAccountData(address(wallet));
        assertGe(hf, FLOOR);
        emit log_named_decimal_uint("health factor after borrow", hf, 18);

        // 90% of what Aave still lends leaves a health factor near LT/LTV (~1.1): Aave allows it, the wallet's floor
        // does not. availableBorrowsBase is USD with 8 decimals; Aave's test USDC is priced at $1 (6 decimals).
        (,, uint256 availableBase,,,) = IPoolView(POOL).getUserAccountData(address(wallet));
        uint256 tooMuch = availableBase * 9 / 10 / 100;
        assertLe(tooMuch, 1_000e6);
        vm.prank(sessionKey);
        (bool ok, bytes memory err) = address(wallet).call(abi.encodeCall(PolicyWallet.borrow, (AAVE_USDC, tooMuch)));
        assertFalse(ok);
        assertEq(bytes4(err), PolicyWallet.HealthFactorTooLow.selector);

        // Interest accrues; the faucet tops the wallet up so repay-all covers it.
        vm.warp(block.timestamp + 1 days);
        IFaucet(FAUCET).mint(AAVE_USDC, address(wallet), 5e6);
        vm.prank(sessionKey);
        uint256 paid = wallet.repay(AAVE_USDC, type(uint256).max);
        assertGt(paid, BORROW_USDC);                                  // principal + a day's interest
        assertEq(IERC20View(AAVE_USDC).allowance(address(wallet), POOL), 0);
        (, uint256 debtBase,,,,) = IPoolView(POOL).getUserAccountData(address(wallet));
        assertEq(debtBase, 0);

        uint256 before = address(wallet).balance;
        vm.prank(sessionKey);
        uint256 got = wallet.withdraw(address(0), type(uint256).max);
        assertGe(got, SUPPLY_ETH);                                    // plus the day's supply interest
        assertEq(address(wallet).balance, before + got);              // unwrapped to ETH
        assertEq(IERC20View(A_WETH).balanceOf(address(wallet)), 0);
    }
}
