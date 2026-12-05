//! The walk of plan section 5.1: index the returned nodes by hash, start at a
//! trusted root, follow the nibbles of the target hash, and record the nodes
//! visited. Nodes embedded in a parent are read in place and are not listed.
//! Everything not on the path is ignored.
//!
//! The walk is the only way a point answer is turned into evidence, so its
//! three outcomes are kept apart:
//! - [`End::Leaf`]: the key is present (inclusion);
//! - [`End::Absent`]: the walk ended at an empty child, or at a leaf or
//!   extension whose path diverges from the key (exclusion);
//! - [`WalkError::MissingNode`]: a node the path needs is not in the answer.
//!   This proves nothing (rule SN1), and it is not a lie either: a peer that
//!   answered for another root produces it.
use alloy_primitives::{B256, Bytes, keccak256};
use alloy_rlp::Decodable;
use alloy_trie::{EMPTY_ROOT_HASH, Nibbles, nodes::TrieNode};
use std::collections::HashMap;

/// Where the walk ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// The leaf for the key; its value bytes as stored in the trie.
    Leaf(Vec<u8>),
    /// Proven absent.
    Absent,
}

/// A completed walk: the hashed nodes visited, root first, and the end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walk {
    pub nodes: Vec<Bytes>,
    pub end: End,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalkError {
    /// A node on the key's path (by hash) is not available.
    MissingNode(B256),
    /// A node on the path does not decode, or the trie shape is impossible
    /// for 32-byte keys. Every node reached is the preimage of a trusted
    /// hash, so this is a wrong trie, not a missing one.
    Malformed(String),
}

impl std::fmt::Display for WalkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingNode(hash) => write!(f, "proof lacks node {hash} on the key's path"),
            Self::Malformed(reason) => write!(f, "malformed trie node: {reason}"),
        }
    }
}

/// Indexes nodes by their Keccak-256 hash.
pub fn index(nodes: &[Bytes]) -> HashMap<B256, &[u8]> {
    nodes.iter().map(|node| (keccak256(node), node.as_ref())).collect()
}

/// Walks from `root` towards `key` through `nodes` (indexed by hash).
pub fn walk(root: B256, key: B256, nodes: &HashMap<B256, &[u8]>) -> Result<Walk, WalkError> {
    if root == EMPTY_ROOT_HASH {
        return Ok(Walk { nodes: Vec::new(), end: End::Absent });
    }
    let path = Nibbles::unpack(key);
    let first = nodes.get(&root).ok_or(WalkError::MissingNode(root))?;
    let mut visited = vec![Bytes::copy_from_slice(first)];
    let mut current: Vec<u8> = first.to_vec();
    let mut depth = 0usize;
    // A 64-nibble key passes at most 64 branches, with at most one extension
    // before each, and ends in one leaf.
    for _ in 0..=2 * 64 + 1 {
        let node = TrieNode::decode(&mut current.as_slice()).map_err(|e| WalkError::Malformed(e.to_string()))?;
        let child = match node {
            TrieNode::EmptyRoot => return Err(WalkError::Malformed("empty node inside a non-empty trie".into())),
            TrieNode::Leaf(leaf) => {
                let rest = path.slice(depth..);
                let end = if rest == leaf.key { End::Leaf(leaf.value) } else { End::Absent };
                return Ok(Walk { nodes: visited, end });
            }
            TrieNode::Extension(extension) => {
                if extension.key.is_empty() {
                    return Err(WalkError::Malformed("extension with an empty path".into()));
                }
                if !path.slice(depth..).starts_with(&extension.key) {
                    return Ok(Walk { nodes: visited, end: End::Absent });
                }
                depth += extension.key.len();
                extension.child
            }
            TrieNode::Branch(branch) => {
                let Some(nibble) = path.get(depth) else {
                    // Keys are 32 bytes, so a value can never sit in a branch.
                    return Err(WalkError::Malformed("key ends inside a branch".into()));
                };
                depth += 1;
                let child = branch.as_ref().children().find(|(n, _)| *n == nibble).and_then(|(_, child)| child.cloned());
                match child {
                    Some(child) => child,
                    None => return Ok(Walk { nodes: visited, end: End::Absent }),
                }
            }
        };
        if depth > path.len() {
            return Err(WalkError::Malformed("path longer than the key".into()));
        }
        match child.as_hash() {
            Some(hash) => {
                let node = nodes.get(&hash).ok_or(WalkError::MissingNode(hash))?;
                visited.push(Bytes::copy_from_slice(node));
                current = node.to_vec();
            }
            // Embedded: shorter than 32 bytes, read in place.
            None => current = child.to_vec(),
        }
    }
    Err(WalkError::Malformed("trie deeper than a 32-byte key allows".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::testing::{trie, k};

    #[test]
    fn inclusion_exclusion_and_missing_node() {
        let leaves = vec![(k(0x10), vec![0x2a]), (k(0x11), vec![0x2b]), (k(0x90), vec![0x63])];
        let (root, proofs) = trie(&leaves, &[k(0x10), k(0x50), k(0x90)]);
        let included = walk(root, k(0x10), &index(&proofs[&k(0x10)])).unwrap();
        assert_eq!(included.end, End::Leaf(vec![0x2a]));
        let absent = walk(root, k(0x50), &index(&proofs[&k(0x50)])).unwrap();
        assert_eq!(absent.end, End::Absent);
        // Dropping the last hashed node of a path is a missing node, not absence.
        let mut short = proofs[&k(0x90)].clone();
        let last = short.pop().unwrap();
        assert_eq!(walk(root, k(0x90), &index(&short)), Err(WalkError::MissingNode(keccak256(&last))));
        // A proof for another root proves nothing.
        assert!(matches!(walk(B256::repeat_byte(7), k(0x10), &index(&proofs[&k(0x10)])), Err(WalkError::MissingNode(_))));
        // The empty trie holds nothing and needs no node.
        assert_eq!(walk(EMPTY_ROOT_HASH, k(1), &HashMap::new()).unwrap().end, End::Absent);
    }

    #[test]
    fn visited_nodes_are_exactly_the_hashed_path() {
        let leaves: Vec<_> = (0u8..40).map(|n| (keccak256([n]), vec![n + 1])).collect();
        let target = leaves[7].0;
        let (root, proofs) = trie(&leaves, &[target]);
        let mut noisy = proofs[&target].clone();
        noisy.push(Bytes::from_static(&[0xc0]));
        let result = walk(root, target, &index(&noisy)).unwrap();
        assert_eq!(result.end, End::Leaf(vec![8]));
        assert_eq!(result.nodes.first().map(keccak256), Some(root));
        assert!(result.nodes.iter().all(|node| node.len() >= 32), "embedded nodes are read in place");
        assert!(!result.nodes.contains(&Bytes::from_static(&[0xc0])));
    }
}
