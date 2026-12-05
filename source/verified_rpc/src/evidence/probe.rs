//! The state-acquisition probe (package B-4a, checkpoint DC-1). For every
//! connected snapshot peer, every probed block and every target it:
//!
//! 1. normalizes the raw answer into class A to E (section 5.1), or rejects it;
//! 2. assembles the A and B answers of one account at one block into an
//!    evidence group and verifies it with the unified verifier, offline;
//! 3. records the answer as a conformance case whose expected result is this
//!    crate's, so the reference model can re-check every live answer offline.
//!
//! Nothing here is stored as coverage, and nothing feeds a served value.
use super::{
    Anchor, EvidenceGroup, HashedKey, PointProof, SCHEMA_VERSION, StorageEvidence,
    conformance::{Case, group_expect, point_expect},
    normalize::{Answer, Class, normalize_point},
    verify::verify_group,
};
use alloy_primitives::{B256, Bytes};
use serde::Serialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Duration};

/// A probed block. `depth: None` is a root no peer holds (it must give E).
#[derive(Debug, Clone, Copy)]
pub struct Block {
    pub number: u64,
    pub hash: B256,
    pub state_root: B256,
    pub depth: Option<u64>,
}

/// The peer an answer came from.
#[derive(Debug, Clone)]
pub struct Peer {
    pub id: String,
    pub client: Option<String>,
    pub version: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct Observation {
    pub peer: String,
    pub client: Option<String>,
    pub version: u8,
    pub depth: Option<u64>,
    pub number: u64,
    pub kind: &'static str,
    pub target: B256,
    /// "A" to "E", "reject", or "no_answer" (timeout, busy, closed session).
    pub class: String,
    pub reason: Option<String>,
    pub ms: u64,
}

#[derive(Debug, Default)]
pub struct Recorder {
    pub cases: Vec<Case>,
    pub observations: Vec<Observation>,
    /// Evidence group verdicts: "accept", "reject", "unverifiable".
    pub groups: BTreeMap<&'static str, u64>,
}

impl Recorder {
    /// Records one point answer (`Err`: no answer arrived) and returns its class.
    #[allow(clippy::too_many_arguments)]
    pub fn answer(&mut self, peer: &Peer, block: &Block, kind: &'static str, root: B256, target: B256,
        answer: Result<&Answer, String>, elapsed: Duration) -> Option<Class> {
        let answer = match answer {
            Ok(answer) => answer,
            Err(reason) => {
                self.observe(peer, block, kind, target, "no_answer".into(), Some(reason), elapsed);
                return None;
            }
        };
        let result = normalize_point(root, HashedKey(target), answer);
        let reason = match &result {
            Err(rejected) => Some(rejected.0.clone()),
            Ok(Class::E { reason }) => Some(reason.clone()),
            Ok(_) => None,
        };
        let expect = point_expect(&result);
        self.observe(peer, block, kind, target, expect.class.clone(), reason, elapsed);
        self.cases.push(Case::Point {
            name: format!("live/{}/{}/{}/{kind}/{target}", peer.id, depth_label(block), block.number),
            root,
            target,
            proof: answer.proof.clone(),
            entries: answer.entries.iter().map(|(key, value)| (*key, Bytes::from(value.clone()))).collect(),
            expect,
        });
        result.ok()
    }

    /// Records an answer rejected before normalization (it answers another question).
    pub fn rejected(&mut self, peer: &Peer, block: &Block, kind: &'static str, target: B256, reason: String, elapsed: Duration) {
        self.observe(peer, block, kind, target, "reject".into(), Some(reason), elapsed);
    }

    /// Verifies the evidence one peer gave for one account at one block.
    pub fn group(&mut self, peer: &Peer, block: &Block, account: PointProof, slots: Vec<PointProof>) -> &'static str {
        let group = EvidenceGroup {
            version: SCHEMA_VERSION,
            anchor: Anchor { block_hash: block.hash, block_number: block.number, state_root: block.state_root },
            account,
            storage: if slots.is_empty() { StorageEvidence::None } else { StorageEvidence::Points(slots) },
            code: None,
        };
        let verdict = verify_group(&group, |hash| (hash == block.hash).then_some(block.state_root));
        let kind = verdict.kind();
        *self.groups.entry(kind).or_default() += 1;
        self.cases.push(Case::Group {
            name: format!("live/{}/{}/{}/group/{}", peer.id, depth_label(block), block.number, group.account.key.0),
            authenticated: vec![(block.hash, block.state_root)],
            expect: group_expect(&verdict),
            group,
        });
        kind
    }

    pub fn merge(&mut self, other: Recorder) {
        self.cases.extend(other.cases);
        self.observations.extend(other.observations);
        for (verdict, count) in other.groups {
            *self.groups.entry(verdict).or_default() += count;
        }
    }

    /// Class counts per client family, protocol version and kind of answer,
    /// plus the unheld-root answers separately (each must be E or no answer).
    pub fn summary(&self) -> Value {
        let mut table: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
        let mut unheld: BTreeMap<String, u64> = BTreeMap::new();
        for observation in &self.observations {
            if observation.depth.is_none() {
                *unheld.entry(observation.class.clone()).or_default() += 1;
                continue;
            }
            let row = format!("{} snap/{} {}", client_family(observation.client.as_deref()), observation.version, observation.kind);
            *table.entry(row).or_default().entry(observation.class.clone()).or_default() += 1;
        }
        let unheld_ok = unheld.keys().all(|class| class == "E" || class == "no_answer");
        json!({
            "answers": self.observations.len(),
            "by_client_version_kind": table,
            "unheld_root": {"classes": unheld, "never_absence": unheld_ok},
            "groups": self.groups,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn observe(&mut self, peer: &Peer, block: &Block, kind: &'static str, target: B256, class: String, reason: Option<String>, elapsed: Duration) {
        self.observations.push(Observation {
            peer: peer.id.clone(),
            client: peer.client.clone(),
            version: peer.version,
            depth: block.depth,
            number: block.number,
            kind,
            target,
            class,
            reason,
            ms: elapsed.as_millis() as u64,
        });
    }
}

fn depth_label(block: &Block) -> String {
    block.depth.map_or_else(|| "unheld".to_owned(), |depth| format!("d{depth}"))
}

/// "Geth/v1.17.10-stable/linux-amd64/go1.25" -> "Geth".
pub fn client_family(client: Option<&str>) -> String {
    client.and_then(|c| c.split('/').next()).filter(|c| !c.is_empty()).unwrap_or("unknown").to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{conformance::run, testing::{k, trie}};

    #[test]
    fn recorded_cases_replay_and_the_summary_separates_unheld_roots() {
        let leaves = vec![(k(0x10), vec![0x2a]), (k(0x90), vec![0x63])];
        let (root, proofs) = trie(&leaves, &[k(0x10), k(0x40)]);
        let peer = Peer { id: "p1".into(), client: Some("Geth/v1.17.10-stable".into()), version: 2 };
        let held = Block { number: 7, hash: k(0xb7), state_root: root, depth: Some(0) };
        let unheld = Block { number: 0, hash: k(0xee), state_root: k(0xef), depth: None };
        let mut recorder = Recorder::default();
        let included = Answer { proof: proofs[&k(0x10)].clone(), entries: leaves[..1].to_vec() };
        let Some(Class::A { proof, .. }) = recorder.answer(&peer, &held, "account", root, k(0x10), Ok(&included), Duration::ZERO) else { panic!() };
        assert!(recorder.answer(&peer, &unheld, "account", unheld.state_root, k(0x10), Ok(&Answer::default()), Duration::ZERO).is_some());
        assert!(recorder.answer(&peer, &held, "account", root, k(0x40), Err("timeout".into()), Duration::ZERO).is_none());
        // The leaf value 0x2a is not an account, so the group is rejected, and recorded as such.
        assert_eq!(recorder.group(&peer, &held, proof, vec![]), "reject");
        for case in &recorder.cases {
            run(case).unwrap();
        }
        let summary = recorder.summary();
        assert_eq!(summary["by_client_version_kind"]["Geth snap/2 account"]["A"], 1);
        assert_eq!(summary["by_client_version_kind"]["Geth snap/2 account"]["no_answer"], 1);
        assert_eq!(summary["unheld_root"]["classes"]["E"], 1);
        assert_eq!(summary["unheld_root"]["never_absence"], true);
        assert_eq!(summary["groups"]["reject"], 1);
    }
}
