// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "./interfaces/IERC20.sol";
import {IPoseidonT3} from "./interfaces/IPoseidonT3.sol";
import {ISpendVerifier} from "./interfaces/ISpendVerifier.sol";
import {MerkleTree} from "./MerkleTree.sol";
import {MinterAttestations} from "./MinterAttestations.sol";

/// Shielded pool that funds per-session OpenRouter API keys (spec section 5).
///
/// PROOF OF CONCEPT. The Groth16 verifier comes from a TEST-ONLY trusted setup.
/// Two colluding minters can attest arbitrary mints and usage figures; nothing
/// here protects against malicious minters.
///
/// All amounts are micro-USD, equal to one base unit of the 6-decimal token.
contract IcebergPool is MerkleTree, MinterAttestations {
    // --- TUNABLE PARAMETERS ---
    /// Domain separation tags inside extDataHash. The member client must use the same values.
    uint256 public constant MODE_SESSION = 1;
    uint256 public constant MODE_WITHDRAW = 2;
    /// Value of `refundLeafIndex` in events when no refund note is inserted.
    uint256 public constant NO_LEAF = type(uint256).max;
    /// Of each half of the minter fee, this percentage goes to the minter whose signature comes first: the
    /// leader, which sent the transaction and paid its gas. The rest is split evenly among all signers.
    /// Paying by signature order, not msg.sender, means copying the calldata (front-running) gains nothing.
    uint256 public constant SENDER_SHARE_PCT = 50;

    enum SessionState {
        NONE,
        REQUESTED,
        MINTED,
        SETTLED,
        CANCELLED
    }

    /// What settleTimeout does with the cap of a minted, never settled session (spec F2).
    /// TREASURER_TAKES_ALL: safe for the treasurer, since the credits may have been
    ///   consumed; the member loses the unused part if the minters stay offline.
    /// MEMBER_REFUNDED: safe for the member; the treasurer pays for any usage the
    ///   minters failed to report.
    enum SettleTimeoutPolicy {
        TREASURER_TAKES_ALL,
        MEMBER_REFUNDED
    }

    struct Config {
        IERC20 token;
        address treasurer;
        address[MINTER_COUNT] minters;
        uint256 threshold;
        address[] depositorAllowList;
        uint256 maxCap;
        /// Micro-USD taken from every settled session's cap and paid to the minters: half among the minters
        /// who signed the mint, half among those who signed the settle (see SENDER_SHARE_PCT). It is meant to
        /// cover their gas and leave a profit. 0 = no fee.
        uint256 minterFee;
        /// Micro-USD taken from every settled session's cap and paid to the treasurer on top of the usage.
        /// The key's spend limit is cap - minterFee - treasurerFee; the sum must be below maxCap.
        uint256 treasurerFee;
        /// Minters must attest within this many seconds after the request.
        uint64 mintDeadlineSeconds;
        /// Upper bound on the lifetime of a minted key.
        uint64 sessionLifetimeSeconds;
        /// settle is allowed from expiresAt + settleDelaySeconds.
        uint64 settleDelaySeconds;
        /// settleTimeout is allowed after expiresAt + settleDeadlineSeconds.
        uint64 settleDeadlineSeconds;
        SettleTimeoutPolicy settleTimeoutPolicy;
        uint256 treeDepth;
        ISpendVerifier verifier;
        IPoseidonT3 poseidon;
    }

    struct Session {
        uint256 cap;
        uint256 refundKeyHash;
        bytes32 deliveryPubKey;
        bytes32 keyHash;
        uint64 requestedAt;
        uint64 expiresAt;
        SessionState state;
    }

    IERC20 public immutable token;
    address public immutable treasurer;
    ISpendVerifier public immutable verifier;
    uint256 public immutable maxCap;
    uint256 public immutable minterFee;
    uint256 public immutable treasurerFee;
    uint64 public immutable mintDeadlineSeconds;
    uint64 public immutable sessionLifetimeSeconds;
    uint64 public immutable settleDelaySeconds;
    uint64 public immutable settleDeadlineSeconds;
    SettleTimeoutPolicy public immutable settleTimeoutPolicy;

    mapping(address => bool) public isDepositor;
    mapping(uint256 => bool) public nullifierSpent;
    /// sessionId = nullifier of the note spent by requestSession.
    mapping(bytes32 => Session) public sessions;
    /// Who signed each session's mint, paid their part of the minter fee at settle.
    struct MintPayees {
        uint8 signers; // bit i set: minter i signed
        uint8 sender; // index of the first signature's minter (the leader, which sent attestMint)
    }

    mapping(bytes32 => MintPayees) public mintPayees;

    uint256 private reentrancyLock = 1;

    event Deposit(uint256 indexed commitment, uint256 leafIndex, uint256 amount);
    event SessionRequested(bytes32 indexed sessionId, uint256 cap, bytes32 deliveryPubKey);
    event Minted(bytes32 indexed sessionId, bytes32 keyHash);
    event Delivery(bytes32 indexed sessionId, uint8 shareIndex, bytes ciphertext);
    event Settled(bytes32 indexed sessionId, uint256 usage, uint256 refundLeafIndex);
    event Cancelled(bytes32 indexed sessionId, uint256 refundLeafIndex);
    event SettleTimedOut(bytes32 indexed sessionId, SettleTimeoutPolicy policy, uint256 refundLeafIndex);
    event Withdrawn(uint256 indexed nullifier, address recipient, uint256 amount);
    event MinterPaid(bytes32 indexed sessionId, address indexed minter, uint256 amount);

    error InvalidConfig();
    error Reentrancy();
    error NotDepositor();
    error ZeroAmount();
    error KeyHashOutOfField();
    error UnknownRoot();
    error NullifierAlreadySpent();
    error CapOutOfRange();
    error InvalidProof();
    error WrongSessionState();
    error MintDeadlinePassed();
    error MintDeadlineNotPassed();
    error ExpiryOutOfRange();
    error SettleTooEarly();
    error SettleDeadlineNotPassed();
    error TokenTransferFailed();

    modifier nonReentrant() {
        if (reentrancyLock != 1) revert Reentrancy();
        reentrancyLock = 2;
        _;
        reentrancyLock = 1;
    }

    constructor(Config memory config)
        MerkleTree(config.poseidon, config.treeDepth)
        MinterAttestations(config.minters, config.threshold)
    {
        if (
            address(config.token) == address(0) || config.treasurer == address(0)
                || address(config.verifier) == address(0) || address(config.poseidon) == address(0)
                || config.maxCap == 0 || config.minterFee + config.treasurerFee >= config.maxCap || config.mintDeadlineSeconds == 0
                || config.sessionLifetimeSeconds == 0
                || config.settleDeadlineSeconds <= config.settleDelaySeconds
        ) revert InvalidConfig();

        token = config.token;
        treasurer = config.treasurer;
        verifier = config.verifier;
        maxCap = config.maxCap;
        minterFee = config.minterFee;
        treasurerFee = config.treasurerFee;
        mintDeadlineSeconds = config.mintDeadlineSeconds;
        sessionLifetimeSeconds = config.sessionLifetimeSeconds;
        settleDelaySeconds = config.settleDelaySeconds;
        settleDeadlineSeconds = config.settleDeadlineSeconds;
        settleTimeoutPolicy = config.settleTimeoutPolicy;
        for (uint256 i = 0; i < config.depositorAllowList.length; i++) {
            isDepositor[config.depositorAllowList[i]] = true;
        }
    }

    // ------------------------------------------------------------------
    // Member entry points
    // ------------------------------------------------------------------

    /// Funds a new note with commitment Poseidon(keyHash, amount).
    function deposit(uint256 amount, uint256 keyHash) external nonReentrant {
        if (!isDepositor[msg.sender]) revert NotDepositor();
        if (amount == 0) revert ZeroAmount();
        if (keyHash >= FIELD_MODULUS) revert KeyHashOutOfField();

        uint256 commitment = _hashPair(keyHash, amount);
        uint256 leafIndex = _insertLeaf(commitment);
        emit Deposit(commitment, leafIndex, amount);

        if (!token.transferFrom(msg.sender, address(this), amount)) revert TokenTransferFailed();
    }

    /// Spends `cap` out of a note to open a session. `proof` is the Groth16
    /// proof as [a0, a1, b00, b01, b10, b11, c0, c1] in verifier limb order.
    function requestSession(
        uint256[8] calldata proof,
        uint256 root,
        uint256 nullifier,
        uint256 cap,
        uint256 changeCommitment,
        uint256 refundKeyHash,
        bytes32 deliveryPubKey
    ) external {
        // The key needs some budget left after the fees.
        if (cap <= sessionFee() || cap > maxCap) revert CapOutOfRange();
        if (refundKeyHash >= FIELD_MODULUS) revert KeyHashOutOfField();

        uint256 extDataHash = uint256(
            keccak256(abi.encode(MODE_SESSION, refundKeyHash, deliveryPubKey, block.chainid, address(this)))
        ) % FIELD_MODULUS;
        _spend(proof, root, nullifier, cap, changeCommitment, extDataHash);

        bytes32 sessionId = bytes32(nullifier);
        sessions[sessionId] = Session({
            cap: cap,
            refundKeyHash: refundKeyHash,
            deliveryPubKey: deliveryPubKey,
            keyHash: bytes32(0),
            requestedAt: uint64(block.timestamp),
            expiresAt: 0,
            state: SessionState.REQUESTED
        });
        emit SessionRequested(sessionId, cap, deliveryPubKey);
    }

    /// Spends `amount` out of a note and pays it to `recipient`.
    function withdraw(
        uint256[8] calldata proof,
        uint256 root,
        uint256 nullifier,
        uint256 amount,
        uint256 changeCommitment,
        address recipient
    ) external nonReentrant {
        if (amount == 0) revert ZeroAmount();
        uint256 extDataHash =
            uint256(keccak256(abi.encode(MODE_WITHDRAW, recipient, block.chainid, address(this)))) % FIELD_MODULUS;
        _spend(proof, root, nullifier, amount, changeCommitment, extDataHash);
        emit Withdrawn(nullifier, recipient, amount);

        _pay(recipient, amount);
    }

    // ------------------------------------------------------------------
    // Minter entry points (callable by anyone holding the signatures)
    // ------------------------------------------------------------------

    /// Records that the API key for a session exists and publishes the two
    /// sealed response shares.
    function attestMint(
        bytes32 sessionId,
        bytes32 keyHash,
        uint64 expiresAt,
        bytes[] calldata signatures,
        bytes calldata deliveryA,
        bytes calldata deliveryB
    ) external {
        Session storage session = sessions[sessionId];
        if (session.state != SessionState.REQUESTED) revert WrongSessionState();
        uint256 mintDeadline = uint256(session.requestedAt) + mintDeadlineSeconds;
        if (block.timestamp > mintDeadline) revert MintDeadlinePassed();
        // Bounds how long the minters can keep the cap locked.
        if (expiresAt <= session.requestedAt || expiresAt > mintDeadline + sessionLifetimeSeconds) {
            revert ExpiryOutOfRange();
        }
        (uint256 signers, uint256 sender) =
            _requireThreshold(mintDigest(sessionId, keyHash, session.cap, expiresAt), signatures);
        mintPayees[sessionId] = MintPayees(uint8(signers), uint8(sender));

        session.keyHash = keyHash;
        session.expiresAt = expiresAt;
        session.state = SessionState.MINTED;
        emit Minted(sessionId, keyHash);
        emit Delivery(sessionId, 0, deliveryA);
        emit Delivery(sessionId, 1, deliveryB);
    }

    /// Both fees, taken from every settled cap. A key's spend limit is cap - sessionFee().
    function sessionFee() public view returns (uint256) {
        return minterFee + treasurerFee;
    }

    /// Pays the fees, the attested usage to the treasurer, and refunds the rest as a note.
    /// No fee is paid on cancel or settleTimeout: fees are earned only by sessions that are minted and settled.
    /// `paid` in Settled is the usage part; the treasurer receives paid + treasurerFee.
    function settle(bytes32 sessionId, uint256 usage, bytes[] calldata signatures) external nonReentrant {
        Session storage session = sessions[sessionId];
        if (session.state != SessionState.MINTED) revert WrongSessionState();
        if (block.timestamp < uint256(session.expiresAt) + settleDelaySeconds) revert SettleTooEarly();
        (uint256 settleSigners, uint256 settleSender) = _requireThreshold(usageDigest(sessionId, usage), signatures);

        uint256 budget = session.cap - sessionFee(); // > 0: requestSession enforces cap > sessionFee()
        uint256 paid = usage > budget ? budget : usage;
        session.state = SessionState.SETTLED;
        uint256 refundLeafIndex = _insertRefund(session.refundKeyHash, budget - paid);
        emit Settled(sessionId, paid, refundLeafIndex);

        _pay(treasurer, paid + treasurerFee);
        uint256 mintHalf = minterFee / 2;
        MintPayees memory mint = mintPayees[sessionId];
        _payMinters(sessionId, mint.signers, mint.sender, mintHalf);
        _payMinters(sessionId, settleSigners, settleSender, minterFee - mintHalf);
    }

    // ------------------------------------------------------------------
    // Failure paths (callable by anyone)
    // ------------------------------------------------------------------

    /// F1: not minted before the mint deadline. Refunds the full cap as a note.
    function cancel(bytes32 sessionId) external {
        Session storage session = sessions[sessionId];
        if (session.state != SessionState.REQUESTED) revert WrongSessionState();
        if (block.timestamp <= uint256(session.requestedAt) + mintDeadlineSeconds) revert MintDeadlineNotPassed();

        session.state = SessionState.CANCELLED;
        emit Cancelled(sessionId, _insertRefund(session.refundKeyHash, session.cap));
    }

    /// F2: minted but not settled before the settle deadline.
    function settleTimeout(bytes32 sessionId) external nonReentrant {
        Session storage session = sessions[sessionId];
        if (session.state != SessionState.MINTED) revert WrongSessionState();
        if (block.timestamp <= uint256(session.expiresAt) + settleDeadlineSeconds) revert SettleDeadlineNotPassed();

        session.state = SessionState.SETTLED;
        if (settleTimeoutPolicy == SettleTimeoutPolicy.MEMBER_REFUNDED) {
            emit SettleTimedOut(sessionId, settleTimeoutPolicy, _insertRefund(session.refundKeyHash, session.cap));
        } else {
            emit SettleTimedOut(sessionId, settleTimeoutPolicy, NO_LEAF);
            _pay(treasurer, session.cap);
        }
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    /// Verifies a Spend proof, burns the nullifier and inserts the change note.
    /// The change note is always inserted: the contract cannot see its value.
    function _spend(
        uint256[8] calldata proof,
        uint256 root,
        uint256 nullifier,
        uint256 amountOut,
        uint256 changeCommitment,
        uint256 extDataHash
    ) private {
        if (!isKnownRoot(root)) revert UnknownRoot();
        if (nullifierSpent[nullifier]) revert NullifierAlreadySpent();
        bool valid = verifier.verifyProof(
            [proof[0], proof[1]],
            [[proof[2], proof[3]], [proof[4], proof[5]]],
            [proof[6], proof[7]],
            [root, nullifier, amountOut, changeCommitment, extDataHash]
        );
        if (!valid) revert InvalidProof();

        nullifierSpent[nullifier] = true;
        _insertLeaf(changeCommitment);
    }

    /// Inserts Poseidon(refundKeyHash, value); skips notes of value 0.
    function _insertRefund(uint256 refundKeyHash, uint256 value) private returns (uint256) {
        if (value == 0) return NO_LEAF;
        return _insertLeaf(_hashPair(refundKeyHash, value));
    }

    /// Pays `amount` to the minters in bitmask `signers`: SENDER_SHARE_PCT of it to minter `sender` (it paid
    /// the gas), the rest split evenly among all signers, the last one also getting the rounding dust.
    function _payMinters(bytes32 sessionId, uint256 signers, uint256 sender, uint256 amount) private {
        if (amount == 0) return;
        uint256 senderCut = amount * SENDER_SHARE_PCT / 100;
        uint256 left = amount - senderCut;
        uint256 count;
        for (uint256 i = 0; i < MINTER_COUNT; i++) {
            if (signers & (1 << i) != 0) count++;
        }
        uint256 each = left / count;
        for (uint256 i = 0; i < MINTER_COUNT; i++) {
            if (signers & (1 << i) == 0) continue;
            uint256 share = --count == 0 ? left : each;
            left -= share;
            if (i == sender) share += senderCut;
            emit MinterPaid(sessionId, minters[i], share);
            _pay(minters[i], share);
        }
    }

    function _pay(address to, uint256 amount) private {
        if (amount == 0) return;
        if (!token.transfer(to, amount)) revert TokenTransferFailed();
    }
}
