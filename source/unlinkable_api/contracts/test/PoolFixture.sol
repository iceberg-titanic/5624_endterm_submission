// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IcebergPool} from "../src/IcebergPool.sol";
import {IERC20} from "../src/interfaces/IERC20.sol";
import {IPoseidonT3} from "../src/interfaces/IPoseidonT3.sol";
import {ISpendVerifier} from "../src/interfaces/ISpendVerifier.sol";
import {MockUSD} from "../src/mocks/MockUSD.sol";
import {Groth16Verifier} from "../src/generated/Groth16Verifier.sol";

/// Shared deployment and prover helpers for the pool tests.
/// Proofs and note values come from the Node prover in ../circuits via vm.ffi,
/// so every test also checks contract/circuit compatibility.
abstract contract PoolFixture is Test {
    // --- TUNABLE PARAMETERS ---
    string internal constant FFI_SCRIPT = "../circuits/scripts/ffi.mjs";
    string internal constant POSEIDON_BYTECODE_FILE = "src/generated/PoseidonT3.hex";
    uint256 internal constant TREE_DEPTH = 20;
    uint256 internal constant MAX_CAP = 100e6;
    uint64 internal constant MINT_DEADLINE = 10 minutes;
    uint64 internal constant SESSION_LIFETIME = 1 hours;
    uint64 internal constant SETTLE_DELAY = 5 minutes;
    uint64 internal constant SETTLE_DEADLINE = 1 days;
    uint256 internal constant MINTER_KEY_0 = 0xA1;
    uint256 internal constant MINTER_KEY_1 = 0xA2;
    uint256 internal constant MINTER_KEY_2 = 0xA3;
    uint256 internal constant OUTSIDER_KEY = 0xB1;

    uint256 internal constant FIELD_MODULUS =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    struct Note {
        uint256 secret;
        uint256 value;
        uint256 keyHash;
        uint256 commitment;
        uint256 nullifier;
        uint256 leafIndex;
    }

    struct Spend {
        uint256[8] proof;
        uint256 root;
        uint256 nullifier;
        uint256 changeCommitment;
    }

    IPoseidonT3 internal poseidon;
    ISpendVerifier internal verifier;
    MockUSD internal token;
    IcebergPool internal pool;
    /// Fee of the pools _deployPool creates; 0 unless a test contract sets it before setUp.
    uint256 internal minterFee;
    uint256 internal treasurerFee;

    address internal member = makeAddr("member");
    address internal treasurer = makeAddr("treasurer");
    address internal relayer = makeAddr("relayer");

    /// Mirror of the on-chain leaves, fed to the prover.
    uint256[] internal leaves;

    function setUp() public virtual {
        bytes memory poseidonCode = vm.parseBytes(vm.trim(vm.readFile(POSEIDON_BYTECODE_FILE)));
        address poseidonAddress;
        assembly {
            poseidonAddress := create(0, add(poseidonCode, 0x20), mload(poseidonCode))
        }
        require(poseidonAddress != address(0), "poseidon deploy failed");
        poseidon = IPoseidonT3(poseidonAddress);
        verifier = ISpendVerifier(address(new Groth16Verifier()));
        token = new MockUSD();
        pool = _deployPool(IcebergPool.SettleTimeoutPolicy.TREASURER_TAKES_ALL);
    }

    function _deployPool(IcebergPool.SettleTimeoutPolicy policy) internal returns (IcebergPool) {
        address[] memory depositors = new address[](1);
        depositors[0] = member;
        return new IcebergPool(
            IcebergPool.Config({
                token: IERC20(address(token)),
                treasurer: treasurer,
                minters: [vm.addr(MINTER_KEY_0), vm.addr(MINTER_KEY_1), vm.addr(MINTER_KEY_2)],
                threshold: 2,
                depositorAllowList: depositors,
                maxCap: MAX_CAP,
                minterFee: minterFee,
                treasurerFee: treasurerFee,
                mintDeadlineSeconds: MINT_DEADLINE,
                sessionLifetimeSeconds: SESSION_LIFETIME,
                settleDelaySeconds: SETTLE_DELAY,
                settleDeadlineSeconds: SETTLE_DEADLINE,
                settleTimeoutPolicy: policy,
                treeDepth: TREE_DEPTH,
                verifier: verifier,
                poseidon: poseidon
            })
        );
    }

    // ------------------------------------------------------------------
    // Prover bridge
    // ------------------------------------------------------------------

    function _ffi(string memory command, string[] memory args) private returns (bytes memory) {
        string[] memory argv = new string[](args.length + 3);
        argv[0] = "node";
        argv[1] = FFI_SCRIPT;
        argv[2] = command;
        for (uint256 i = 0; i < args.length; i++) {
            argv[i + 3] = args[i];
        }
        return vm.ffi(argv);
    }

    function _jsPoseidon(uint256 a, uint256 b) internal returns (uint256) {
        string[] memory args = new string[](2);
        args[0] = vm.toString(a);
        args[1] = vm.toString(b);
        return abi.decode(_ffi("poseidon", args), (uint256));
    }

    function _jsRoot() internal returns (uint256) {
        string[] memory args = new string[](1);
        args[0] = _leavesCsv();
        return abi.decode(_ffi("root", args), (uint256));
    }

    /// Derives key hash, commitment and nullifier of a note; leafIndex is unset.
    function _note(uint256 secret, uint256 value) internal returns (Note memory note) {
        string[] memory args = new string[](2);
        args[0] = vm.toString(secret);
        args[1] = vm.toString(value);
        (note.keyHash, note.commitment, note.nullifier) =
            abi.decode(_ffi("note", args), (uint256, uint256, uint256));
        note.secret = secret;
        note.value = value;
    }

    function _prove(Note memory note, uint256 amountOut, uint256 changeSecret, uint256 extDataHash)
        internal
        returns (Spend memory spend)
    {
        string[] memory args = new string[](7);
        args[0] = vm.toString(note.secret);
        args[1] = vm.toString(note.value);
        args[2] = vm.toString(note.leafIndex);
        args[3] = vm.toString(amountOut);
        args[4] = vm.toString(changeSecret);
        args[5] = vm.toString(extDataHash);
        args[6] = _leavesCsv();
        (spend.proof, spend.root, spend.nullifier, spend.changeCommitment) =
            abi.decode(_ffi("spend", args), (uint256[8], uint256, uint256, uint256));
    }

    function _leavesCsv() private view returns (string memory csv) {
        for (uint256 i = 0; i < leaves.length; i++) {
            csv = string.concat(csv, i == 0 ? "" : ",", vm.toString(leaves[i]));
        }
    }

    // ------------------------------------------------------------------
    // Protocol steps
    // ------------------------------------------------------------------

    function _sessionExtDataHash(uint256 refundKeyHash, bytes32 deliveryPubKey) internal view returns (uint256) {
        return uint256(keccak256(abi.encode(uint256(1), refundKeyHash, deliveryPubKey, block.chainid, address(pool))))
            % FIELD_MODULUS;
    }

    function _withdrawExtDataHash(address recipient) internal view returns (uint256) {
        return uint256(keccak256(abi.encode(uint256(2), recipient, block.chainid, address(pool)))) % FIELD_MODULUS;
    }

    function _deposit(uint256 secret, uint256 amount) internal returns (Note memory note) {
        note = _note(secret, amount);
        token.mint(member, amount);
        vm.startPrank(member);
        token.approve(address(pool), amount);
        pool.deposit(amount, note.keyHash);
        vm.stopPrank();
        note.leafIndex = _track(note.commitment);
    }

    /// Opens a session of `cap` from `note`. Returns the session id and the change note.
    function _request(Note memory note, uint256 cap, uint256 changeSecret, uint256 refundKeyHash, bytes32 dpk)
        internal
        returns (bytes32 sessionId, Note memory change)
    {
        Spend memory spend = _prove(note, cap, changeSecret, _sessionExtDataHash(refundKeyHash, dpk));
        assertEq(spend.nullifier, note.nullifier, "nullifier mismatch");
        vm.prank(relayer);
        pool.requestSession(spend.proof, spend.root, spend.nullifier, cap, spend.changeCommitment, refundKeyHash, dpk);

        sessionId = bytes32(spend.nullifier);
        change = _note(changeSecret, note.value - cap);
        assertEq(change.commitment, spend.changeCommitment, "change commitment mismatch");
        change.leafIndex = _track(change.commitment);
    }

    function _attest(bytes32 sessionId, bytes32 keyHash, uint256 cap, uint64 expiresAt) internal {
        bytes32 digest = pool.mintDigest(sessionId, keyHash, cap, expiresAt);
        pool.attestMint(sessionId, keyHash, expiresAt, _twoSignatures(digest), hex"aa", hex"bb");
    }

    function _settle(bytes32 sessionId, uint256 usage) internal {
        pool.settle(sessionId, usage, _twoSignatures(pool.usageDigest(sessionId, usage)));
    }

    /// Records a leaf the pool just inserted and checks the mirror stays in sync.
    function _track(uint256 commitment) internal returns (uint256 leafIndex) {
        leafIndex = leaves.length;
        leaves.push(commitment);
        assertEq(pool.nextLeafIndex(), leaves.length, "leaf mirror out of sync");
    }

    function _sign(uint256 privateKey, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signatures(uint256 keyA, uint256 keyB, bytes32 digest) internal pure returns (bytes[] memory sigs) {
        sigs = new bytes[](2);
        sigs[0] = _sign(keyA, digest);
        sigs[1] = _sign(keyB, digest);
    }

    function _twoSignatures(bytes32 digest) internal pure returns (bytes[] memory) {
        return _signatures(MINTER_KEY_0, MINTER_KEY_2, digest);
    }
}
