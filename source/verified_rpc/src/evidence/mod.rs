//! Evidence: the schemas, normalization and offline verifier of plan
//! sections 3 and 5.1 (packages I-1, I-2a, C-3, I-11a).
//!
//! **Two roots (I-1).** Account evidence is verified against the *state root*
//! of an authenticated execution header. Storage evidence is verified against
//! the *storage root* taken from that account's own verified evidence at the
//! same block. Field names say which: `state_root` or `storage_root`.
//!
//! **Key rule (I-1).** Every map and bundle here is keyed by the hashed key
//! ([`HashedKey`]): `keccak256(address)` in the account trie,
//! `keccak256(slot)` in a storage trie. Raw slots ([`RawSlot`]) exist only at
//! three boundaries (requests for specific slots, block updates, engine
//! reads) and are hashed exactly once there, by [`RawSlot::hashed`].
//!
//! **Verdicts.** [`Verdict::Accept`]: every check passed. [`Verdict::Reject`]:
//! the evidence was checked and is wrong. [`Verdict::Unverifiable`]: the
//! evidence is insufficient; refuse and never guess.
//!
//! Nothing in this module touches the network.
// The probe (B-4a) and the evidence store (C-1) consume these types; until
// they are wired, parts are reachable from tests only.
#![allow(dead_code)]

pub mod conformance;
pub mod normalize;
pub mod probe;
pub mod request;
pub mod snap_answer;
pub mod verify;
pub mod walk;

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use serde::{Deserialize, Serialize};

/// Version of the schemas below. Changing a field changes the version.
pub const SCHEMA_VERSION: u32 = 1;

/// A trie path: the Keccak-256 hash of an address or of a raw slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HashedKey(pub B256);

impl HashedKey {
    pub fn of_address(address: Address) -> Self {
        Self(keccak256(address))
    }
}

/// A storage position as the EVM addresses it. Never a map key here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RawSlot(pub B256);

impl RawSlot {
    pub fn from_u256(slot: U256) -> Self {
        Self(B256::from(slot))
    }

    /// The only conversion from a raw slot to a trie path.
    pub fn hashed(self) -> HashedKey {
        HashedKey(keccak256(self.0))
    }
}

/// The block at which a piece of evidence was proven (plan section 3). A
/// proof is never attached to another anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Anchor {
    pub block_hash: B256,
    pub block_number: u64,
    /// The state root of that block's authenticated header.
    pub state_root: B256,
}

/// Form P: the ordered nodes from a trusted root to one hashed key, ending in
/// the key's leaf (inclusion) or in proof that no such leaf exists
/// (exclusion). Canonical: exactly the hashed nodes the walk visits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointProof {
    pub key: HashedKey,
    pub nodes: Vec<Bytes>,
}

/// Storage evidence carried by an evidence group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", content = "data")]
pub enum StorageEvidence {
    /// No storage claim.
    None,
    /// Form P for each slot, against the account's storage root.
    Points(Vec<PointProof>),
    /// Form W: every non-zero slot, strictly ascending by hashed key.
    Whole(Vec<(HashedKey, U256)>),
}

/// One account's evidence at one anchor (rule SN3: account and storage
/// evidence of a group are proven at the same block).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceGroup {
    pub version: u32,
    pub anchor: Anchor,
    /// Form P for the account, against `anchor.state_root`.
    pub account: PointProof,
    pub storage: StorageEvidence,
    /// Bytecode, accepted only if it hashes to the verified code hash (SN7).
    pub code: Option<Bytes>,
}

/// Outcome of checking evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict<T> {
    Accept(T),
    Reject(String),
    Unverifiable(String),
}

impl<T> Verdict<T> {
    pub fn is_accept(&self) -> bool {
        matches!(self, Self::Accept(_))
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Accept(_) => "accept",
            Self::Reject(_) => "reject",
            Self::Unverifiable(_) => "unverifiable",
        }
    }

    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Verdict<U> {
        match self {
            Self::Accept(value) => Verdict::Accept(f(value)),
            Self::Reject(reason) => Verdict::Reject(reason),
            Self::Unverifiable(reason) => Verdict::Unverifiable(reason),
        }
    }
}

/// Test helpers shared by the evidence tests and the vector generator.
#[cfg(test)]
pub(crate) mod testing {
    use alloy_primitives::{B256, Bytes};
    use alloy_trie::{HashBuilder, Nibbles, proof::ProofRetainer};
    use std::collections::HashMap;

    pub fn k(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    /// Builds a trie over `(hashed key, leaf value)` and returns its root and,
    /// for every target, the nodes the library retains along its path.
    pub fn trie(leaves: &[(B256, Vec<u8>)], targets: &[B256]) -> (B256, HashMap<B256, Vec<Bytes>>) {
        let mut sorted = leaves.to_vec();
        sorted.sort_by_key(|(key, _)| *key);
        let retainer = ProofRetainer::new(targets.iter().map(Nibbles::unpack).collect());
        let mut builder = HashBuilder::default().with_proof_retainer(retainer);
        for (key, value) in &sorted {
            builder.add_leaf(Nibbles::unpack(key), value);
        }
        let root = builder.root();
        let nodes = builder.take_proof_nodes();
        let proofs = targets
            .iter()
            .map(|key| {
                let path = nodes.matching_nodes_sorted(&Nibbles::unpack(key)).into_iter().map(|(_, node)| node).collect();
                (*key, path)
            })
            .collect();
        (root, proofs)
    }
}
