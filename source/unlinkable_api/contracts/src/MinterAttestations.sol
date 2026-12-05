// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Minter set and threshold EIP-712 attestations (spec 8.5).
/// The domain binds every signature to this chain id and this contract.
abstract contract MinterAttestations {
    // --- TUNABLE PARAMETERS ---
    uint256 public constant MINTER_COUNT = 3;
    string internal constant EIP712_NAME = "IcebergPool";
    string internal constant EIP712_VERSION = "1";

    bytes32 internal constant MINT_TYPEHASH =
        keccak256("Mint(bytes32 sessionId,bytes32 keyHash,uint256 cap,uint64 expiresAt)");
    bytes32 internal constant USAGE_TYPEHASH = keccak256("Usage(bytes32 sessionId,uint256 usage)");
    /// Signatures with s in the upper half of the secp256k1 order are rejected (malleability).
    uint256 private constant SECP256K1_HALF_ORDER =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    address[MINTER_COUNT] public minters;
    uint256 public immutable threshold;
    bytes32 public immutable DOMAIN_SEPARATOR;

    error InvalidMinterSet();
    error InvalidThreshold();
    error NotEnoughSignatures();
    error InvalidSignature();
    error SignerNotMinter();
    error DuplicateSigner();

    constructor(address[MINTER_COUNT] memory minters_, uint256 threshold_) {
        for (uint256 i = 0; i < MINTER_COUNT; i++) {
            if (minters_[i] == address(0)) revert InvalidMinterSet();
            for (uint256 j = 0; j < i; j++) {
                if (minters_[j] == minters_[i]) revert InvalidMinterSet();
            }
        }
        if (threshold_ == 0 || threshold_ > MINTER_COUNT) revert InvalidThreshold();
        minters = minters_;
        threshold = threshold_;
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(EIP712_NAME)),
                keccak256(bytes(EIP712_VERSION)),
                block.chainid,
                address(this)
            )
        );
    }

    /// Digest a minter signs to attest a mint.
    function mintDigest(bytes32 sessionId, bytes32 keyHash, uint256 cap, uint64 expiresAt)
        public
        view
        returns (bytes32)
    {
        return _typedDigest(keccak256(abi.encode(MINT_TYPEHASH, sessionId, keyHash, cap, expiresAt)));
    }

    /// Digest a minter signs to attest the usage of a session.
    function usageDigest(bytes32 sessionId, uint256 usage) public view returns (bytes32) {
        return _typedDigest(keccak256(abi.encode(USAGE_TYPEHASH, sessionId, usage)));
    }

    function _typedDigest(bytes32 structHash) private view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));
    }

    /// Reverts unless `signatures` holds at least `threshold` signatures over
    /// `digest`, every one from a minter, no minter twice. Returns the signers as a bitmask (bit i = minter i)
    /// and the index of the minter that made the first signature.
    function _requireThreshold(bytes32 digest, bytes[] calldata signatures)
        internal
        view
        returns (uint256 seen, uint256 first)
    {
        if (signatures.length < threshold) revert NotEnoughSignatures();
        for (uint256 i = 0; i < signatures.length; i++) {
            uint256 index = _minterIndex(_recover(digest, signatures[i]));
            if (i == 0) first = index;
            uint256 bit = 1 << index;
            if (seen & bit != 0) revert DuplicateSigner();
            seen |= bit;
        }
    }

    function _minterIndex(address signer) private view returns (uint256) {
        for (uint256 i = 0; i < MINTER_COUNT; i++) {
            if (minters[i] == signer) return i;
        }
        revert SignerNotMinter();
    }

    function _recover(bytes32 digest, bytes calldata signature) private pure returns (address signer) {
        if (signature.length != 65) revert InvalidSignature();
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if (uint256(s) > SECP256K1_HALF_ORDER || (v != 27 && v != 28)) revert InvalidSignature();
        signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert InvalidSignature();
    }
}
