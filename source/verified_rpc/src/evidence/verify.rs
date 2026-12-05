//! The unified verifier (package C-3): one code path for evidence received
//! in a bundle, evidence normalized from a live answer, and evidence reloaded
//! at startup. It needs no network: the only outside input is which state
//! root the local consensus view authenticates for a block hash.
//!
//! - Account evidence is checked against the anchor's state root.
//! - Storage evidence is checked only against the storage root taken from
//!   that verified account (the two-root rule); an absent account has the
//!   empty storage root, so every slot of it is proven zero (LC2).
//! - Form P must be canonical: exactly the hashed nodes of the path.
//! - Form W must be strictly ascending, non-zero, and rebuild the storage root.
//! - Code must hash to the verified code hash (SN7).
use super::{EvidenceGroup, HashedKey, PointProof, SCHEMA_VERSION, StorageEvidence, Verdict, normalize::trie_root, walk};
use alloy_primitives::{B256, Bytes, KECCAK256_EMPTY, U256, keccak256};
use alloy_rlp::Decodable;
use alloy_trie::{EMPTY_ROOT_HASH, TrieAccount};
use std::collections::BTreeMap;

/// A verified evidence group: facts at one anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGroup {
    pub anchor: super::Anchor,
    pub account_key: HashedKey,
    /// `None`: the account is proven absent.
    pub account: Option<TrieAccount>,
    /// Proven slot values by hashed key; zero means proven absent.
    pub slots: BTreeMap<HashedKey, U256>,
    /// Whether `slots` is the account's whole storage (form W, or an absent
    /// account, or the empty storage root).
    pub complete: bool,
    pub code: Option<Bytes>,
}

/// Verifies a form P proof against `root`. `Accept(None)` is proven absence.
pub fn verify_point(root: B256, proof: &PointProof) -> Verdict<Option<Vec<u8>>> {
    match walk::walk(root, proof.key.0, &walk::index(&proof.nodes)) {
        Err(walk::WalkError::MissingNode(hash)) => Verdict::Unverifiable(format!("evidence lacks node {hash} on the path to {}", proof.key.0)),
        Err(walk::WalkError::Malformed(reason)) => Verdict::Reject(reason),
        Ok(found) if found.nodes != proof.nodes => Verdict::Reject("point evidence is not exactly the path's nodes".into()),
        Ok(found) => Verdict::Accept(match found.end {
            walk::End::Leaf(value) => Some(value),
            walk::End::Absent => None,
        }),
    }
}

/// Decodes an account leaf value, which must be one complete account encoding.
pub fn decode_account(value: &[u8]) -> Result<TrieAccount, String> {
    let mut rest = value;
    let account = TrieAccount::decode(&mut rest).map_err(|e| format!("account leaf: {e}"))?;
    if !rest.is_empty() {
        return Err("account leaf has trailing bytes".into());
    }
    Ok(account)
}

/// Decodes a storage leaf value: a canonical non-zero integer.
pub fn decode_slot(value: &[u8]) -> Result<U256, String> {
    let mut rest = value;
    let slot = U256::decode(&mut rest).map_err(|e| format!("storage leaf: {e}"))?;
    if !rest.is_empty() {
        return Err("storage leaf has trailing bytes".into());
    }
    if slot.is_zero() {
        return Err("zero storage leaf is noncanonical".into());
    }
    Ok(slot)
}

/// Verifies account evidence against a state root.
pub fn verify_account(state_root: B256, proof: &PointProof) -> Verdict<Option<TrieAccount>> {
    match verify_point(state_root, proof) {
        Verdict::Accept(None) => Verdict::Accept(None),
        Verdict::Accept(Some(value)) => match decode_account(&value) {
            Ok(account) => Verdict::Accept(Some(account)),
            Err(reason) => Verdict::Reject(reason),
        },
        Verdict::Reject(reason) => Verdict::Reject(reason),
        Verdict::Unverifiable(reason) => Verdict::Unverifiable(reason),
    }
}

/// Verifies slot evidence against a storage root. Absent is zero.
pub fn verify_slot(storage_root: B256, proof: &PointProof) -> Verdict<U256> {
    match verify_point(storage_root, proof) {
        Verdict::Accept(None) => Verdict::Accept(U256::ZERO),
        Verdict::Accept(Some(value)) => match decode_slot(&value) {
            Ok(slot) => Verdict::Accept(slot),
            Err(reason) => Verdict::Reject(reason),
        },
        Verdict::Reject(reason) => Verdict::Reject(reason),
        Verdict::Unverifiable(reason) => Verdict::Unverifiable(reason),
    }
}

/// Verifies form W: `slots` is every non-zero slot of a trie with `storage_root`.
pub fn verify_whole(storage_root: B256, slots: &[(HashedKey, U256)]) -> Verdict<BTreeMap<HashedKey, U256>> {
    if slots.iter().any(|(_, value)| value.is_zero()) {
        return Verdict::Reject("whole storage lists a zero slot".into());
    }
    let encoded: Vec<(B256, Vec<u8>)> = slots.iter().map(|(key, value)| (key.0, alloy_rlp::encode(value))).collect();
    match trie_root(&encoded) {
        None => Verdict::Reject("whole storage is not strictly ascending".into()),
        Some(root) if root != storage_root => Verdict::Reject("whole storage does not rebuild the storage root".into()),
        Some(_) => Verdict::Accept(slots.iter().copied().collect()),
    }
}

/// Verifies an evidence group. `authenticated` returns the state root the
/// local consensus view authenticates for a block hash, if any.
pub fn verify_group(group: &EvidenceGroup, authenticated: impl Fn(B256) -> Option<B256>) -> Verdict<VerifiedGroup> {
    if group.version != SCHEMA_VERSION {
        return Verdict::Unverifiable(format!("unsupported evidence schema version {}", group.version));
    }
    let anchor = group.anchor;
    match authenticated(anchor.block_hash) {
        None => return Verdict::Unverifiable(format!("anchor {} is not authenticated locally", anchor.block_hash)),
        Some(root) if root != anchor.state_root => {
            return Verdict::Reject("anchor state root differs from the authenticated header".into());
        }
        Some(_) => {}
    }
    let account = match verify_account(anchor.state_root, &group.account) {
        Verdict::Accept(account) => account,
        Verdict::Reject(reason) => return Verdict::Reject(reason),
        Verdict::Unverifiable(reason) => return Verdict::Unverifiable(reason),
    };
    // The two-root rule: storage is checked against this account's own root.
    let storage_root = account.as_ref().map_or(EMPTY_ROOT_HASH, |account| account.storage_root);
    let (slots, complete) = match &group.storage {
        StorageEvidence::None => (BTreeMap::new(), storage_root == EMPTY_ROOT_HASH),
        StorageEvidence::Points(points) => {
            let mut slots = BTreeMap::new();
            for point in points {
                let value = match verify_slot(storage_root, point) {
                    Verdict::Accept(value) => value,
                    Verdict::Reject(reason) => return Verdict::Reject(reason),
                    Verdict::Unverifiable(reason) => return Verdict::Unverifiable(reason),
                };
                if slots.insert(point.key, value).is_some() {
                    return Verdict::Reject("a slot is proven twice in one group".into());
                }
            }
            (slots, storage_root == EMPTY_ROOT_HASH)
        }
        StorageEvidence::Whole(listed) => {
            if account.is_none() && !listed.is_empty() {
                return Verdict::Reject("storage listed for an absent account".into());
            }
            match verify_whole(storage_root, listed) {
                Verdict::Accept(slots) => (slots, true),
                Verdict::Reject(reason) => return Verdict::Reject(reason),
                Verdict::Unverifiable(reason) => return Verdict::Unverifiable(reason),
            }
        }
    };
    if let Some(code) = &group.code {
        let expected = account.as_ref().map_or(KECCAK256_EMPTY, |account| account.code_hash);
        if account.is_none() && !code.is_empty() {
            return Verdict::Reject("code listed for an absent account".into());
        }
        if keccak256(code) != expected {
            return Verdict::Reject("code does not hash to the verified code hash".into());
        }
    }
    Verdict::Accept(VerifiedGroup {
        anchor,
        account_key: group.account.key,
        account,
        slots,
        complete,
        code: group.code.clone(),
    })
}
