// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IPoseidonT3} from "./interfaces/IPoseidonT3.sol";

/// Append-only incremental Merkle tree of note commitments (spec 5.3).
/// Must stay identical to circuits/lib/tree.mjs: empty leaf 0, node = Poseidon(left, right).
abstract contract MerkleTree {
    // --- TUNABLE PARAMETERS ---
    /// Proofs may use any of the last ROOT_HISTORY_SIZE roots.
    uint256 public constant ROOT_HISTORY_SIZE = 30;
    uint256 internal constant ZERO_LEAF = 0;
    uint256 internal constant MAX_TREE_DEPTH = 32;
    /// BN254 scalar field modulus; all tree values are below it.
    uint256 internal constant FIELD_MODULUS =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    IPoseidonT3 public immutable poseidon;
    uint256 public immutable treeDepth;

    uint256 public nextLeafIndex;
    uint256 public currentRootIndex;
    uint256[ROOT_HISTORY_SIZE] public roots;
    /// filledSubtrees[i]: latest left node at level i that still waits for its right sibling.
    mapping(uint256 => uint256) internal filledSubtrees;
    /// zeros[i]: root of an empty subtree of height i.
    mapping(uint256 => uint256) internal zeros;

    /// One event per inserted leaf, so clients rebuild the tree from this event alone.
    event LeafInserted(uint256 indexed leafIndex, uint256 commitment);

    error TreeDepthOutOfRange();
    error TreeFull();
    error CommitmentOutOfField();

    constructor(IPoseidonT3 poseidon_, uint256 treeDepth_) {
        if (treeDepth_ == 0 || treeDepth_ > MAX_TREE_DEPTH) revert TreeDepthOutOfRange();
        poseidon = poseidon_;
        treeDepth = treeDepth_;
        uint256 zero = ZERO_LEAF;
        for (uint256 level = 0; level < treeDepth_; level++) {
            zeros[level] = zero;
            filledSubtrees[level] = zero;
            zero = poseidon_.poseidon([zero, zero]);
        }
        roots[0] = zero;
    }

    function currentRoot() public view returns (uint256) {
        return roots[currentRootIndex];
    }

    function isKnownRoot(uint256 root) public view returns (bool) {
        if (root == 0) return false;
        for (uint256 i = 0; i < ROOT_HISTORY_SIZE; i++) {
            if (roots[i] == root) return true;
        }
        return false;
    }

    function _hashPair(uint256 left, uint256 right) internal view returns (uint256) {
        return poseidon.poseidon([left, right]);
    }

    function _insertLeaf(uint256 commitment) internal returns (uint256 leafIndex) {
        if (commitment >= FIELD_MODULUS) revert CommitmentOutOfField();
        leafIndex = nextLeafIndex;
        if (leafIndex >= (1 << treeDepth)) revert TreeFull();

        uint256 node = commitment;
        uint256 position = leafIndex;
        for (uint256 level = 0; level < treeDepth; level++) {
            if (position & 1 == 0) {
                filledSubtrees[level] = node;
                node = _hashPair(node, zeros[level]);
            } else {
                node = _hashPair(filledSubtrees[level], node);
            }
            position >>= 1;
        }

        currentRootIndex = (currentRootIndex + 1) % ROOT_HISTORY_SIZE;
        roots[currentRootIndex] = node;
        nextLeafIndex = leafIndex + 1;
        emit LeafInserted(leafIndex, commitment);
    }
}
