//! Answer normalization (plan section 5.1). Every state answer is put into
//! exactly one class before anything is stored:
//!
//! | Class | Condition | Result |
//! | --- | --- | --- |
//! | A | proof nodes present; the walk ends at the target's leaf | inclusion, form P |
//! | B | proof nodes present; the walk ends at an empty child or a diverging path | exclusion, form P |
//! | C | no proof nodes; the entries rebuild exactly the trusted root | the whole trie |
//! | D | the trusted root is the empty-trie root | every key absent; nothing to request |
//! | E | anything else | unknown; ask another peer |
//!
//! An answer that contradicts its own proof (SN2), or carries a node that
//! does not decode, is rejected: that is the only outcome that counts
//! against the peer. A missing node is class E, never absence (SN1), and
//! never a penalty.
use super::{HashedKey, PointProof, walk};
use alloy_primitives::{B256, Bytes};
use alloy_trie::{EMPTY_ROOT_HASH, HashBuilder, Nibbles};
use std::collections::BTreeMap;

/// One normalized answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Class {
    /// Inclusion: the canonical path and the leaf value bytes.
    A { proof: PointProof, value: Vec<u8> },
    /// Exclusion: the canonical path.
    B { proof: PointProof },
    /// The whole trie, by hashed key, verified against the root.
    C { entries: BTreeMap<B256, Vec<u8>> },
    /// The empty trie.
    D,
    /// Unknown.
    E { reason: String },
}

impl Class {
    pub fn letter(&self) -> &'static str {
        match self {
            Self::A { .. } => "A",
            Self::B { .. } => "B",
            Self::C { .. } => "C",
            Self::D => "D",
            Self::E { .. } => "E",
        }
    }
}

/// An answer that was checked and is wrong (it counts against the peer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected(pub String);

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "answer rejected: {}", self.0)
    }
}

/// A point answer as received: proof nodes, and the entries the peer listed
/// with their leaf values as stored in the trie (for accounts, the full
/// account encoding, after expanding the snapshot protocol's slim form).
#[derive(Debug, Clone, Default)]
pub struct Answer {
    pub proof: Vec<Bytes>,
    pub entries: Vec<(B256, Vec<u8>)>,
}

/// Normalizes an answer for the single key `target` against `root`.
pub fn normalize_point(root: B256, target: HashedKey, answer: &Answer) -> Result<Class, Rejected> {
    if root == EMPTY_ROOT_HASH {
        return Ok(Class::D);
    }
    if answer.proof.is_empty() {
        return Ok(complete_or_unknown(root, &answer.entries));
    }
    let listed = answer.entries.iter().find(|(key, _)| *key == target.0).map(|(_, value)| value);
    match walk::walk(root, target.0, &walk::index(&answer.proof)) {
        Err(walk::WalkError::MissingNode(hash)) => Ok(Class::E { reason: format!("proof lacks node {hash}") }),
        Err(walk::WalkError::Malformed(reason)) => Err(Rejected(reason)),
        Ok(walk::Walk { nodes, end: walk::End::Leaf(value) }) => match listed {
            Some(listed) if *listed == value => Ok(Class::A { proof: PointProof { key: target, nodes }, value }),
            Some(_) => Err(Rejected("listed value differs from the proven leaf".into())),
            None => Err(Rejected("the proven key is missing from the listed entries".into())),
        },
        Ok(walk::Walk { nodes, end: walk::End::Absent }) => match listed {
            Some(_) => Err(Rejected("an entry is listed for a key the proof shows absent".into())),
            None => Ok(Class::B { proof: PointProof { key: target, nodes } }),
        },
    }
}

/// A proof-less answer: the whole trie if it rebuilds the root, else unknown.
fn complete_or_unknown(root: B256, entries: &[(B256, Vec<u8>)]) -> Class {
    if entries.is_empty() {
        return Class::E { reason: "empty answer without proof".into() };
    }
    match trie_root(entries) {
        Some(rebuilt) if rebuilt == root => Class::C { entries: entries.iter().cloned().collect() },
        Some(_) => Class::E { reason: "entries without proof do not rebuild the root".into() },
        None => Class::E { reason: "entries without proof are not strictly ascending".into() },
    }
}

/// The root of a trie holding exactly `entries` (strictly ascending keys,
/// values as stored). `None` if the keys are not strictly ascending.
pub fn trie_root(entries: &[(B256, Vec<u8>)]) -> Option<B256> {
    if entries.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
        return None;
    }
    if entries.is_empty() {
        return Some(EMPTY_ROOT_HASH);
    }
    let mut builder = HashBuilder::default();
    for (key, value) in entries {
        builder.add_leaf(Nibbles::unpack(key), value);
    }
    Some(builder.root())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::testing::{k, trie};

    fn answer(proof: &[Bytes], entries: &[(B256, Vec<u8>)]) -> Answer {
        Answer { proof: proof.to_vec(), entries: entries.to_vec() }
    }

    #[test]
    fn every_class_and_every_contradiction() {
        let leaves = vec![(k(0x10), vec![0x2a]), (k(0x90), vec![0x63])];
        let (root, proofs) = trie(&leaves, &[k(0x10), k(0x40), k(0x90), k(0xf0)]);
        let target = |n| HashedKey(k(n));

        let a = normalize_point(root, target(0x10), &answer(&proofs[&k(0x10)], &leaves[..1])).unwrap();
        assert_eq!(a.letter(), "A");
        // Exclusion with the next key listed (the protocol's boundary entry).
        let b = normalize_point(root, target(0x40), &answer(&proofs[&k(0x40)], &leaves[1..])).unwrap();
        assert_eq!(b.letter(), "B");
        // Exclusion past the last key: no entries at all.
        assert_eq!(normalize_point(root, target(0xf0), &answer(&proofs[&k(0xf0)], &[])).unwrap().letter(), "B");
        assert_eq!(normalize_point(root, target(0x40), &answer(&[], &leaves)).unwrap().letter(), "C");
        assert_eq!(normalize_point(EMPTY_ROOT_HASH, target(0x40), &answer(&[], &[])).unwrap(), Class::D);

        for unknown in [
            answer(&[], &[]),
            answer(&[], &leaves[..1]),
            answer(&proofs[&k(0x90)][..proofs[&k(0x90)].len() - 1], &leaves[1..]),
        ] {
            assert_eq!(normalize_point(root, target(0x90), &unknown).unwrap().letter(), "E");
        }
        // A proof for another root: unknown, not absence and not a lie.
        assert_eq!(normalize_point(k(0x55), target(0x10), &answer(&proofs[&k(0x10)], &leaves[..1])).unwrap().letter(), "E");

        // SN2: an answer must not contradict its own proof.
        assert!(normalize_point(root, target(0x10), &answer(&proofs[&k(0x10)], &[(k(0x10), vec![0x2b])])).is_err());
        assert!(normalize_point(root, target(0x10), &answer(&proofs[&k(0x10)], &[])).is_err());
        assert!(normalize_point(root, target(0x40), &answer(&proofs[&k(0x40)], &[(k(0x40), vec![1])])).is_err());
    }
}
