// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script} from "forge-std/Script.sol";
import {IcebergPool} from "../src/IcebergPool.sol";
import {IERC20} from "../src/interfaces/IERC20.sol";
import {IPoseidonT3} from "../src/interfaces/IPoseidonT3.sol";
import {ISpendVerifier} from "../src/interfaces/ISpendVerifier.sol";
import {MockUSD} from "../src/mocks/MockUSD.sol";
import {Groth16Verifier} from "../src/generated/Groth16Verifier.sol";

/// Deploys Poseidon, the Groth16 verifier, (optionally) MockUSD and the pool.
///
/// TEST-ONLY: the verifier comes from a single-party trusted setup.
///
/// Required environment: TREASURER, MINTER_0, MINTER_1, MINTER_2, DEPOSITORS (comma separated).
/// Optional environment overrides the defaults below; TOKEN unset deploys MockUSD. DEPLOYER_KEY (0x-hex) signs the
/// deployment, so callers need not put the key on forge's command line; unset, forge's own wallet flags are used.
/// Writes the addresses to deployments/<chainId>.json.
contract Deploy is Script {
    // --- TUNABLE PARAMETERS (defaults; each has an environment override of the same name) ---
    uint256 internal constant THRESHOLD = 2;
    uint256 internal constant TREE_DEPTH = 20;
    uint256 internal constant MAX_CAP = 100e6; // 100 USD
    /// Micro-USD per settled session paid to the minters (gas + profit); 0 keeps the older e2e amounts exact.
    uint256 internal constant MINTER_FEE = 0;
    uint256 internal constant TREASURER_FEE = 0;
    uint256 internal constant MINT_DEADLINE_SECONDS = 10 minutes;
    uint256 internal constant SESSION_LIFETIME_SECONDS = 1 days;
    uint256 internal constant SETTLE_DELAY_SECONDS = 10 minutes;
    uint256 internal constant SETTLE_DEADLINE_SECONDS = 7 days;
    /// 0 = TREASURER_TAKES_ALL, 1 = MEMBER_REFUNDED.
    uint256 internal constant SETTLE_TIMEOUT_POLICY = 0;
    string internal constant POSEIDON_BYTECODE_FILE = "src/generated/PoseidonT3.hex";

    function run() external returns (IcebergPool pool) {
        bytes memory poseidonCode = vm.parseBytes(vm.trim(vm.readFile(POSEIDON_BYTECODE_FILE)));
        address token = vm.envOr("TOKEN", address(0));

        uint256 deployerKey = vm.envOr("DEPLOYER_KEY", uint256(0));
        if (deployerKey != 0) vm.startBroadcast(deployerKey);
        else vm.startBroadcast();
        address poseidon;
        assembly {
            poseidon := create(0, add(poseidonCode, 0x20), mload(poseidonCode))
        }
        require(poseidon != address(0), "poseidon deploy failed");
        address verifier = address(new Groth16Verifier());
        if (token == address(0)) token = address(new MockUSD());

        pool = new IcebergPool(
            IcebergPool.Config({
                token: IERC20(token),
                treasurer: vm.envAddress("TREASURER"),
                minters: [vm.envAddress("MINTER_0"), vm.envAddress("MINTER_1"), vm.envAddress("MINTER_2")],
                threshold: THRESHOLD,
                depositorAllowList: vm.envAddress("DEPOSITORS", ","),
                maxCap: vm.envOr("MAX_CAP", MAX_CAP),
                minterFee: vm.envOr("MINTER_FEE", MINTER_FEE),
                treasurerFee: vm.envOr("TREASURER_FEE", TREASURER_FEE),
                mintDeadlineSeconds: uint64(vm.envOr("MINT_DEADLINE_SECONDS", MINT_DEADLINE_SECONDS)),
                sessionLifetimeSeconds: uint64(vm.envOr("SESSION_LIFETIME_SECONDS", SESSION_LIFETIME_SECONDS)),
                settleDelaySeconds: uint64(vm.envOr("SETTLE_DELAY_SECONDS", SETTLE_DELAY_SECONDS)),
                settleDeadlineSeconds: uint64(vm.envOr("SETTLE_DEADLINE_SECONDS", SETTLE_DEADLINE_SECONDS)),
                settleTimeoutPolicy: IcebergPool.SettleTimeoutPolicy(
                    vm.envOr("SETTLE_TIMEOUT_POLICY", SETTLE_TIMEOUT_POLICY)
                ),
                treeDepth: TREE_DEPTH,
                verifier: ISpendVerifier(verifier),
                poseidon: IPoseidonT3(poseidon)
            })
        );
        vm.stopBroadcast();

        string memory json = "deployment";
        vm.serializeAddress(json, "pool", address(pool));
        vm.serializeAddress(json, "token", token);
        vm.serializeAddress(json, "verifier", verifier);
        vm.serializeAddress(json, "poseidon", poseidon);
        vm.serializeUint(json, "chainId", block.chainid);
        string memory output = vm.serializeUint(json, "deployBlock", block.number);
        vm.writeJson(output, string.concat("deployments/", vm.toString(block.chainid), ".json"));
    }
}
