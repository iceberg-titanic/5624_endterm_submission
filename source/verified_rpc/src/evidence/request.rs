//! The evidence request record (package I-2a) and request binding: an answer
//! is usable only for exactly what was asked.
//!
//! Anchor checks need the local header chain (is the anchor at or below the
//! requester's bound, how old is it), so they are passed in as lookups; the
//! key-set, kind and code checks are pure.
use super::{EvidenceGroup, HashedKey, StorageEvidence};
use alloy_primitives::B256;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RequestKind {
    /// Form P for the account and for each named slot.
    Point,
    /// Form W: the account's whole storage.
    Whole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CodeMode {
    /// No bytecode wanted.
    Omit,
    /// The bytecode, checked against the verified code hash.
    Include,
}

/// What a requester asks another participant for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceRequest {
    pub version: u32,
    pub account: HashedKey,
    pub kind: RequestKind,
    /// The exact slot set (hashed). Empty for a whole-storage request.
    pub slots: Vec<HashedKey>,
    /// The anchor must be this block or one of its ancestors.
    pub anchor_upper_bound: B256,
    /// The anchor may be at most this old when the answer is accepted.
    pub max_anchor_age_secs: u64,
    pub code: CodeMode,
}

/// Answers from the local header chain, used to check the anchor.
pub trait Chain {
    /// Whether `block` is `bound` or an ancestor of it; `None` if unknown.
    fn at_or_below(&self, block: B256, bound: B256) -> Option<bool>;
    /// Age of `block` in seconds by the wall clock; `None` if unknown.
    fn age_secs(&self, block: B256) -> Option<u64>;
}

/// Why an answer does not bind to a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unbound {
    /// The answer is for something else: wrong keys, kind or code.
    Mismatch(String),
    /// The anchor cannot be placed or is outside the bound or age.
    Anchor(String),
}

impl EvidenceRequest {
    /// Checks that `group` answers exactly this request.
    pub fn binds(&self, group: &EvidenceGroup, chain: &dyn Chain) -> Result<(), Unbound> {
        let mismatch = |reason: &str| Err(Unbound::Mismatch(reason.into()));
        if group.account.key != self.account {
            return mismatch("evidence is for another account");
        }
        match (self.kind, &group.storage) {
            (RequestKind::Whole, StorageEvidence::Whole(_)) => {}
            (RequestKind::Whole, _) => return mismatch("whole storage was requested"),
            (RequestKind::Point, StorageEvidence::Points(points)) => {
                let asked: BTreeSet<_> = self.slots.iter().collect();
                let given: BTreeSet<_> = points.iter().map(|point| &point.key).collect();
                if asked.len() != self.slots.len() {
                    return mismatch("the request names a slot twice");
                }
                if given != asked || points.len() != self.slots.len() {
                    return mismatch("the slot set differs from the request");
                }
            }
            (RequestKind::Point, StorageEvidence::None) if self.slots.is_empty() => {}
            (RequestKind::Point, _) => return mismatch("point evidence was requested"),
        }
        match (self.code, &group.code) {
            (CodeMode::Omit, None) | (CodeMode::Include, Some(_)) => {}
            (CodeMode::Omit, Some(_)) => return mismatch("code was not requested"),
            (CodeMode::Include, None) => return mismatch("code was requested"),
        }
        match chain.at_or_below(group.anchor.block_hash, self.anchor_upper_bound) {
            None => return Err(Unbound::Anchor("the anchor is not on the local chain".into())),
            Some(false) => return Err(Unbound::Anchor("the anchor is above the requester's bound".into())),
            Some(true) => {}
        }
        match chain.age_secs(group.anchor.block_hash) {
            None => Err(Unbound::Anchor("the anchor's age is unknown".into())),
            Some(age) if age > self.max_anchor_age_secs => Err(Unbound::Anchor("the anchor is too old".into())),
            Some(_) => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{Anchor, PointProof, SCHEMA_VERSION, testing::k};

    struct Linear;
    impl Chain for Linear {
        // Blocks are k(1) < k(2) < k(3); k(9) is unknown.
        fn at_or_below(&self, block: B256, bound: B256) -> Option<bool> {
            let known = [k(1), k(2), k(3)];
            let height = |hash| known.iter().position(|b| *b == hash);
            Some(height(block)? <= height(bound)?)
        }
        fn age_secs(&self, block: B256) -> Option<u64> {
            [k(1), k(2), k(3)].iter().position(|b| *b == block).map(|i| (3 - i as u64) * 12)
        }
    }

    fn group(anchor: B256, storage: StorageEvidence, code: bool) -> EvidenceGroup {
        EvidenceGroup {
            version: SCHEMA_VERSION,
            anchor: Anchor { block_hash: anchor, block_number: 0, state_root: B256::ZERO },
            account: PointProof { key: HashedKey(k(0xaa)), nodes: vec![] },
            storage,
            code: code.then(Default::default),
        }
    }

    fn points(keys: &[u8]) -> StorageEvidence {
        StorageEvidence::Points(keys.iter().map(|n| PointProof { key: HashedKey(k(*n)), nodes: vec![] }).collect())
    }

    #[test]
    fn binding_is_exact() {
        let request = EvidenceRequest {
            version: SCHEMA_VERSION,
            account: HashedKey(k(0xaa)),
            kind: RequestKind::Point,
            slots: vec![HashedKey(k(1)), HashedKey(k(2))],
            anchor_upper_bound: k(2),
            max_anchor_age_secs: 30,
            code: CodeMode::Omit,
        };
        assert_eq!(request.binds(&group(k(2), points(&[2, 1]), false), &Linear), Ok(()));
        assert!(matches!(request.binds(&group(k(2), points(&[1]), false), &Linear), Err(Unbound::Mismatch(_))));
        assert!(matches!(request.binds(&group(k(2), points(&[1, 2, 3]), false), &Linear), Err(Unbound::Mismatch(_))));
        assert!(matches!(request.binds(&group(k(2), points(&[1, 1]), false), &Linear), Err(Unbound::Mismatch(_))));
        assert!(matches!(request.binds(&group(k(2), points(&[1, 2]), true), &Linear), Err(Unbound::Mismatch(_))));
        assert!(matches!(request.binds(&group(k(2), StorageEvidence::Whole(vec![]), false), &Linear), Err(Unbound::Mismatch(_))));
        // Above the bound, unknown, or older than allowed.
        assert!(matches!(request.binds(&group(k(3), points(&[1, 2]), false), &Linear), Err(Unbound::Anchor(_))));
        assert!(matches!(request.binds(&group(k(9), points(&[1, 2]), false), &Linear), Err(Unbound::Anchor(_))));
        assert!(matches!(request.binds(&group(k(1), points(&[1, 2]), false), &Linear), Err(Unbound::Anchor(_))));

        let whole = EvidenceRequest { kind: RequestKind::Whole, slots: vec![], code: CodeMode::Include, ..request };
        assert_eq!(whole.binds(&group(k(2), StorageEvidence::Whole(vec![]), true), &Linear), Ok(()));
        assert!(matches!(whole.binds(&group(k(2), points(&[1, 2]), true), &Linear), Err(Unbound::Mismatch(_))));
    }
}
