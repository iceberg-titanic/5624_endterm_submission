//! Conformance vectors for the evidence layer (package I-11a, version 2 of
//! the vectors; first file `conformance/vectors/evidence-v1.json`).
//!
//! The expected results come from how each trie was built (which keys were
//! inserted, which values, which root), and the canonical paths come from the
//! trie library's own proof retainer, never from the verifier under test.
//! Both this crate and the independent reference model
//! (`conformance/reference_model.py`) must reproduce every expected result.
//!
//! Regenerate with `cargo test write_evidence_vectors -- --ignored`.
use super::{
    EvidenceGroup, HashedKey, RawSlot, Verdict,
    normalize::{Answer, Class, Rejected, normalize_point},
    verify::{VerifiedGroup, verify_group},
};
use alloy_primitives::{Address, B256, Bytes, U256};
use serde::{Deserialize, Serialize};

pub const VECTOR_FILE: &str = "conformance/vectors/evidence-v1.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VectorFile {
    pub version: u32,
    pub description: String,
    pub cases: Vec<Case>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Case {
    /// The key rule: one hash, exactly once.
    #[serde(rename_all = "camelCase")]
    HashedKey { name: String, address: Option<Address>, raw_slot: Option<B256>, expect: B256 },
    /// Normalization of a point answer (section 5.1).
    #[serde(rename_all = "camelCase")]
    Point { name: String, root: B256, target: B256, proof: Vec<Bytes>, entries: Vec<(B256, Bytes)>, expect: PointExpect },
    /// Verification of an evidence group (C-3).
    #[serde(rename_all = "camelCase")]
    Group { name: String, authenticated: Vec<(B256, B256)>, group: EvidenceGroup, expect: GroupExpect },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PointExpect {
    /// "A" to "E", or "reject".
    pub class: String,
    /// Class A: the leaf value.
    pub value: Option<Bytes>,
    /// Classes A and B: the canonical path.
    pub nodes: Option<Vec<Bytes>>,
    /// Class C: the number of entries held.
    pub entries: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupExpect {
    /// "accept", "reject" or "unverifiable".
    pub verdict: String,
    /// Accepted groups only: whether the account is present, and its fields.
    pub present: Option<bool>,
    pub nonce: Option<u64>,
    pub balance: Option<U256>,
    pub storage_root: Option<B256>,
    pub code_hash: Option<B256>,
    pub slots: Option<Vec<(B256, U256)>>,
    pub complete: Option<bool>,
}

impl GroupExpect {
    pub fn verdict(verdict: &str) -> Self {
        Self { verdict: verdict.into(), present: None, nonce: None, balance: None, storage_root: None, code_hash: None, slots: None, complete: None }
    }
}

/// Runs one case; `Err` describes the first difference.
pub fn run(case: &Case) -> Result<(), String> {
    match case {
        Case::HashedKey { address, raw_slot, expect, .. } => {
            let got = match (address, raw_slot) {
                (Some(address), None) => HashedKey::of_address(*address),
                (None, Some(slot)) => RawSlot(*slot).hashed(),
                _ => return Err("exactly one of address and rawSlot".into()),
            };
            (got.0 == *expect).then_some(()).ok_or_else(|| format!("hash {} != {}", got.0, expect))
        }
        Case::Point { root, target, proof, entries, expect, .. } => {
            let answer = Answer { proof: proof.clone(), entries: entries.iter().map(|(k, v)| (*k, v.to_vec())).collect() };
            let got = point_expect(&normalize_point(*root, HashedKey(*target), &answer));
            (got == *expect).then_some(()).ok_or_else(|| format!("got {got:?}, expected {expect:?}"))
        }
        Case::Group { authenticated, group, expect, .. } => {
            let lookup = |hash: B256| authenticated.iter().find(|(block, _)| *block == hash).map(|(_, root)| *root);
            let got = group_expect(&verify_group(group, lookup));
            (got == *expect).then_some(()).ok_or_else(|| format!("got {got:?}, expected {expect:?}"))
        }
    }
}

/// The vector form of a normalization result.
pub fn point_expect(result: &Result<Class, Rejected>) -> PointExpect {
    let plain = |class: &str| PointExpect { class: class.into(), value: None, nodes: None, entries: None };
    match result {
        Err(_) => plain("reject"),
        Ok(Class::A { proof, value }) => PointExpect { value: Some(value.clone().into()), nodes: Some(proof.nodes.clone()), ..plain("A") },
        Ok(Class::B { proof }) => PointExpect { nodes: Some(proof.nodes.clone()), ..plain("B") },
        Ok(Class::C { entries }) => PointExpect { entries: Some(entries.len()), ..plain("C") },
        Ok(Class::D) => plain("D"),
        Ok(Class::E { .. }) => plain("E"),
    }
}

/// The vector form of a group verdict.
pub fn group_expect(verdict: &Verdict<VerifiedGroup>) -> GroupExpect {
    match verdict {
        Verdict::Reject(_) => GroupExpect::verdict("reject"),
        Verdict::Unverifiable(_) => GroupExpect::verdict("unverifiable"),
        Verdict::Accept(verified) => GroupExpect {
            verdict: "accept".into(),
            present: Some(verified.account.is_some()),
            nonce: verified.account.map(|a| a.nonce),
            balance: verified.account.map(|a| a.balance),
            storage_root: verified.account.map(|a| a.storage_root),
            code_hash: verified.account.map(|a| a.code_hash),
            slots: Some(verified.slots.iter().map(|(k, v)| (k.0, *v)).collect()),
            complete: Some(verified.complete),
        },
    }
}

pub fn case_name(case: &Case) -> &str {
    match case {
        Case::HashedKey { name, .. } | Case::Point { name, .. } | Case::Group { name, .. } => name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{Anchor, PointProof, SCHEMA_VERSION, StorageEvidence, testing::k};
    use alloy_primitives::keccak256;
    use alloy_trie::{EMPTY_ROOT_HASH, HashBuilder, Nibbles, TrieAccount, proof::ProofRetainer};
    use std::collections::BTreeMap;

    /// A built trie: root, and per target the canonical path read off the
    /// library's retained nodes (root first; embedded nodes are part of their
    /// parent, so only the root and nodes of 32 bytes or more are listed),
    /// plus everything the retainer kept along the path.
    struct Built {
        root: B256,
        canonical: BTreeMap<B256, Vec<Bytes>>,
        retained: BTreeMap<B256, Vec<Bytes>>,
    }

    fn build(leaves: &[(B256, Vec<u8>)], targets: &[B256]) -> Built {
        let mut sorted = leaves.to_vec();
        sorted.sort_by_key(|(key, _)| *key);
        let mut builder = HashBuilder::default().with_proof_retainer(ProofRetainer::new(targets.iter().map(Nibbles::unpack).collect()));
        for (key, value) in &sorted {
            builder.add_leaf(Nibbles::unpack(key), value);
        }
        let root = builder.root();
        let nodes = builder.take_proof_nodes();
        let mut canonical = BTreeMap::new();
        let mut retained = BTreeMap::new();
        for target in targets {
            let path: Vec<Bytes> = nodes.matching_nodes_sorted(&Nibbles::unpack(target)).into_iter().map(|(_, node)| node).collect();
            canonical.insert(*target, path.iter().enumerate().filter(|(i, node)| *i == 0 || node.len() >= 32).map(|(_, n)| n.clone()).collect());
            retained.insert(*target, path);
        }
        Built { root, canonical, retained }
    }

    fn point(name: &str, root: B256, target: B256, proof: Vec<Bytes>, entries: Vec<(B256, Vec<u8>)>, expect: PointExpect) -> Case {
        Case::Point { name: name.into(), root, target, proof, entries: entries.into_iter().map(|(k, v)| (k, v.into())).collect(), expect }
    }

    fn class(letter: &str) -> PointExpect {
        PointExpect { class: letter.into(), value: None, nodes: None, entries: None }
    }

    fn account(nonce: u64, balance: u64, storage_root: B256, code_hash: B256) -> TrieAccount {
        TrieAccount { nonce, balance: U256::from(balance), storage_root, code_hash }
    }

    fn address(n: u8) -> Address {
        Address::with_last_byte(n)
    }

    fn generate() -> VectorFile {
        let mut cases = Vec::new();

        // The key rule.
        for n in [0u8, 1, 0xff] {
            cases.push(Case::HashedKey { name: format!("hashed_address_{n}"), address: Some(address(n)), raw_slot: None, expect: keccak256(address(n)) });
            let slot = B256::from(U256::from(n));
            cases.push(Case::HashedKey { name: format!("hashed_slot_{n}"), address: None, raw_slot: Some(slot), expect: keccak256(slot) });
        }

        // T1: two leaves under one branch: empty child, diverging leaf, tail.
        let t1_leaves = vec![(k(0x10), vec![0x2a]), (k(0x90), vec![0x63])];
        let t1 = build(&t1_leaves, &[k(0x10), k(0x11), k(0x40), k(0x90), k(0xf0)]);
        let with = |p: &PointExpect, nodes: &Vec<Bytes>| PointExpect { nodes: Some(nodes.clone()), ..p.clone() };
        cases.push(point("a_small_inclusion", t1.root, k(0x10), t1.retained[&k(0x10)].clone(), vec![t1_leaves[0].clone()],
            PointExpect { value: Some(vec![0x2a].into()), ..with(&class("A"), &t1.canonical[&k(0x10)]) }));
        cases.push(point("b_empty_child_next_key_listed", t1.root, k(0x40), [t1.retained[&k(0x40)].clone(), t1.retained[&k(0x90)].clone()].concat(), vec![t1_leaves[1].clone()],
            with(&class("B"), &t1.canonical[&k(0x40)])));
        cases.push(point("b_diverging_leaf", t1.root, k(0x11), t1.retained[&k(0x11)].clone(), vec![t1_leaves[1].clone()],
            with(&class("B"), &t1.canonical[&k(0x11)])));
        cases.push(point("b_past_last_key", t1.root, k(0xf0), t1.retained[&k(0xf0)].clone(), vec![],
            with(&class("B"), &t1.canonical[&k(0xf0)])));
        cases.push(point("c_complete_trie_without_proof", t1.root, k(0x40), vec![], t1_leaves.clone(), PointExpect { entries: Some(2), ..class("C") }));
        cases.push(point("d_empty_root", EMPTY_ROOT_HASH, k(0x40), vec![], vec![], class("D")));
        cases.push(point("e_empty_answer", t1.root, k(0x10), vec![], vec![], class("E")));
        cases.push(point("e_unproven_partial_entries", t1.root, k(0x10), vec![], vec![t1_leaves[0].clone()], class("E")));
        cases.push(point("e_unproven_entries_out_of_order", t1.root, k(0x10), vec![], vec![t1_leaves[1].clone(), t1_leaves[0].clone()], class("E")));
        cases.push(point("e_proof_for_another_root", k(0x55), k(0x10), t1.retained[&k(0x10)].clone(), vec![t1_leaves[0].clone()], class("E")));
        cases.push(point("reject_listed_value_differs", t1.root, k(0x10), t1.retained[&k(0x10)].clone(), vec![(k(0x10), vec![0x2b])], class("reject")));
        cases.push(point("reject_proven_key_not_listed", t1.root, k(0x10), t1.retained[&k(0x10)].clone(), vec![], class("reject")));
        cases.push(point("reject_absent_key_listed", t1.root, k(0x40), t1.retained[&k(0x40)].clone(), vec![(k(0x40), vec![1])], class("reject")));

        // T2: an extension over an embedded branch with embedded leaves.
        let deep = |last: u8, first: u8| { let mut key = [first; 32]; key[31] = last; B256::from(key) };
        let t2_leaves = vec![(deep(0x01, 0xab), vec![0x05]), (deep(0x02, 0xab), vec![0x06])];
        let t2 = build(&t2_leaves, &[deep(0x01, 0xab), deep(0x05, 0xab), deep(0x01, 0xac)]);
        assert_eq!(t2.canonical[&deep(0x01, 0xab)].len(), 1, "the branch and leaves are embedded in the root");
        cases.push(point("a_embedded_leaf", t2.root, deep(0x01, 0xab), t2.retained[&deep(0x01, 0xab)].clone(), vec![t2_leaves[0].clone()],
            PointExpect { value: Some(vec![0x05].into()), ..with(&class("A"), &t2.canonical[&deep(0x01, 0xab)]) }));
        cases.push(point("b_embedded_branch_empty_child", t2.root, deep(0x05, 0xab), t2.retained[&deep(0x05, 0xab)].clone(), vec![],
            with(&class("B"), &t2.canonical[&deep(0x05, 0xab)])));
        cases.push(point("b_diverging_extension", t2.root, deep(0x01, 0xac), t2.retained[&deep(0x01, 0xac)].clone(), vec![],
            with(&class("B"), &t2.canonical[&deep(0x01, 0xac)])));

        // T3: a realistic state trie of hashed addresses, with storage, code,
        // a zero storage leaf and an undecodable account leaf.
        let slots: Vec<(B256, U256)> = (0u64..7).map(|n| (keccak256(B256::from(U256::from(n))), U256::from(1000 + n))).collect();
        let mut sorted_slots = slots.clone();
        sorted_slots.sort();
        let slot_targets: Vec<B256> = slots.iter().map(|(k, _)| *k).chain([keccak256(B256::from(U256::from(99u64)))]).collect();
        let storage = build(&slots.iter().map(|(k, v)| (*k, alloy_rlp::encode(v))).collect::<Vec<_>>(), &slot_targets);
        let zero_key = keccak256(B256::from(U256::from(5u64)));
        let zero_storage = build(&[(zero_key, alloy_rlp::encode(U256::ZERO))], &[zero_key]);
        let code = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
        let mut state_leaves: Vec<(B256, Vec<u8>)> = (10u8..34)
            .map(|n| (keccak256(address(n)), alloy_rlp::encode(account(n as u64, 1_000 * n as u64, EMPTY_ROOT_HASH, alloy_primitives::KECCAK256_EMPTY))))
            .collect();
        state_leaves.push((keccak256(address(1)), alloy_rlp::encode(account(3, 77, storage.root, alloy_primitives::KECCAK256_EMPTY))));
        state_leaves.push((keccak256(address(2)), alloy_rlp::encode(account(1, 0, EMPTY_ROOT_HASH, keccak256(&code)))));
        state_leaves.push((keccak256(address(4)), alloy_rlp::encode(account(0, 5, zero_storage.root, alloy_primitives::KECCAK256_EMPTY))));
        state_leaves.push((keccak256(address(5)), vec![0x82, 0x01, 0x02]));
        let state_targets: Vec<B256> = [1u8, 2, 4, 5, 9, 12].iter().map(|n| keccak256(address(*n))).collect();
        let state = build(&state_leaves, &state_targets);
        let key_of = |n: u8| keccak256(address(n));
        let leaf_of = |n: u8| state_leaves.iter().find(|(k, _)| *k == key_of(n)).unwrap().clone();
        cases.push(point("a_state_trie_inclusion_with_noise", state.root, key_of(12),
            [state.retained[&key_of(12)].clone(), state.retained[&key_of(9)].clone(), vec![Bytes::from_static(&[0xc0])]].concat(), vec![leaf_of(12)],
            PointExpect { value: Some(leaf_of(12).1.into()), ..with(&class("A"), &state.canonical[&key_of(12)]) }));
        cases.push(point("b_state_trie_absent_account", state.root, key_of(9), state.retained[&key_of(9)].clone(), vec![],
            with(&class("B"), &state.canonical[&key_of(9)])));
        let mut truncated = state.canonical[&key_of(12)].clone();
        truncated.pop();
        cases.push(point("e_state_trie_missing_node", state.root, key_of(12), truncated, vec![leaf_of(12)], class("E")));

        let anchor = Anchor { block_hash: k(0xbb), block_number: 100, state_root: state.root };
        let trusted = vec![(k(0xbb), state.root)];
        let account_proof = |n: u8| PointProof { key: HashedKey(key_of(n)), nodes: state.canonical[&key_of(n)].clone() };
        let slot_proof = |key: B256| PointProof { key: HashedKey(key), nodes: storage.canonical[&key].clone() };
        let group = |account: PointProof, storage: StorageEvidence, code: Option<Bytes>| EvidenceGroup { version: SCHEMA_VERSION, anchor, account, storage, code };
        let accepted = |present: bool, acct: Option<TrieAccount>, slots: Vec<(B256, U256)>, complete: bool| GroupExpect {
            verdict: "accept".into(), present: Some(present),
            nonce: acct.map(|a| a.nonce), balance: acct.map(|a| a.balance), storage_root: acct.map(|a| a.storage_root), code_hash: acct.map(|a| a.code_hash),
            slots: Some(slots), complete: Some(complete),
        };
        let a1 = account(3, 77, storage.root, alloy_primitives::KECCAK256_EMPTY);
        let a2 = account(1, 0, EMPTY_ROOT_HASH, keccak256(&code));
        let absent_slot = keccak256(B256::from(U256::from(99u64)));
        let gcase = |name: &str, authenticated: Vec<(B256, B256)>, group: EvidenceGroup, expect: GroupExpect| Case::Group { name: name.into(), authenticated, group, expect };

        let mut point_slots = vec![(slots[0].0, slots[0].1), (slots[1].0, slots[1].1), (absent_slot, U256::ZERO)];
        point_slots.sort();
        cases.push(gcase("g_accept_points_including_absent_slot", trusted.clone(),
            group(account_proof(1), StorageEvidence::Points(vec![slot_proof(slots[0].0), slot_proof(slots[1].0), slot_proof(absent_slot)]), None),
            accepted(true, Some(a1), point_slots, false)));
        let whole: Vec<(HashedKey, U256)> = sorted_slots.iter().map(|(k, v)| (HashedKey(*k), *v)).collect();
        cases.push(gcase("g_accept_whole_storage", trusted.clone(), group(account_proof(1), StorageEvidence::Whole(whole.clone()), None),
            accepted(true, Some(a1), sorted_slots.clone(), true)));
        cases.push(gcase("g_accept_absent_account_is_complete", trusted.clone(), group(account_proof(9), StorageEvidence::None, None),
            accepted(false, None, vec![], true)));
        cases.push(gcase("g_accept_code", trusted.clone(), group(account_proof(2), StorageEvidence::None, Some(code.clone())),
            accepted(true, Some(a2), vec![], true)));
        cases.push(gcase("g_reject_code_hash_mismatch", trusted.clone(), group(account_proof(2), StorageEvidence::None, Some(Bytes::from_static(&[0x00]))),
            GroupExpect::verdict("reject")));
        cases.push(gcase("g_unverifiable_anchor_not_authenticated", vec![], group(account_proof(1), StorageEvidence::None, None),
            GroupExpect::verdict("unverifiable")));
        cases.push(gcase("g_reject_anchor_root_differs", vec![(k(0xbb), k(0x01))], group(account_proof(1), StorageEvidence::None, None),
            GroupExpect::verdict("reject")));
        // Two-root rule: a path in the state trie offered as storage evidence.
        cases.push(gcase("g_unverifiable_state_path_as_storage", trusted.clone(),
            group(account_proof(1), StorageEvidence::Points(vec![PointProof { key: HashedKey(key_of(12)), nodes: state.canonical[&key_of(12)].clone() }]), None),
            GroupExpect::verdict("unverifiable")));
        let mut changed = whole.clone();
        changed[0].1 += U256::from(1);
        cases.push(gcase("g_reject_whole_value_changed", trusted.clone(), group(account_proof(1), StorageEvidence::Whole(changed), None), GroupExpect::verdict("reject")));
        cases.push(gcase("g_reject_whole_slot_missing", trusted.clone(), group(account_proof(1), StorageEvidence::Whole(whole[1..].to_vec()), None), GroupExpect::verdict("reject")));
        let mut reversed = whole.clone();
        reversed.swap(0, 1);
        cases.push(gcase("g_reject_whole_out_of_order", trusted.clone(), group(account_proof(1), StorageEvidence::Whole(reversed), None), GroupExpect::verdict("reject")));
        cases.push(gcase("g_reject_storage_for_absent_account", trusted.clone(), group(account_proof(9), StorageEvidence::Whole(whole[..1].to_vec()), None), GroupExpect::verdict("reject")));
        let mut noisy = account_proof(1);
        noisy.nodes.push(Bytes::from_static(&[0xc0]));
        cases.push(gcase("g_reject_noncanonical_point", trusted.clone(), group(noisy, StorageEvidence::None, None), GroupExpect::verdict("reject")));
        cases.push(gcase("g_reject_zero_storage_leaf", trusted.clone(),
            group(account_proof(4), StorageEvidence::Points(vec![PointProof { key: HashedKey(zero_key), nodes: zero_storage.canonical[&zero_key].clone() }]), None),
            GroupExpect::verdict("reject")));
        cases.push(gcase("g_reject_slot_proven_twice", trusted.clone(),
            group(account_proof(1), StorageEvidence::Points(vec![slot_proof(slots[0].0), slot_proof(slots[0].0)]), None), GroupExpect::verdict("reject")));
        cases.push(gcase("g_reject_undecodable_account_leaf", trusted.clone(), group(account_proof(5), StorageEvidence::None, None), GroupExpect::verdict("reject")));
        let mut future = group(account_proof(1), StorageEvidence::None, None);
        future.version = SCHEMA_VERSION + 1;
        cases.push(gcase("g_unverifiable_unknown_schema_version", trusted.clone(), future, GroupExpect::verdict("unverifiable")));

        VectorFile {
            version: 1,
            description: "Iceberg evidence conformance vectors: key rule, point normalization classes A to E and SN2 rejections, evidence groups (forms P and W, two-root rule, anchors, code). Expected results come from trie construction.".into(),
            cases,
        }
    }

    fn path() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(VECTOR_FILE)
    }

    #[test]
    #[ignore = "writes the vector file"]
    fn write_evidence_vectors() {
        let file = generate();
        std::fs::create_dir_all(path().parent().unwrap()).unwrap();
        std::fs::write(path(), serde_json::to_string_pretty(&file).unwrap() + "\n").unwrap();
    }

    #[test]
    fn evidence_vectors_pass_and_match_the_generator() {
        let text = std::fs::read_to_string(path()).expect("vector file missing: run write_evidence_vectors");
        let file: VectorFile = serde_json::from_str(&text).unwrap();
        let failures: Vec<String> = file.cases.iter().filter_map(|case| run(case).err().map(|e| format!("{}: {e}", case_name(case)))).collect();
        assert!(failures.is_empty(), "{} of {} cases failed:\n{}", failures.len(), file.cases.len(), failures.join("\n"));
        // The published file is the generator's output, so it cannot drift silently.
        assert_eq!(serde_json::to_value(&file).unwrap(), serde_json::to_value(generate()).unwrap(), "vector file is stale: regenerate it");
    }
}
