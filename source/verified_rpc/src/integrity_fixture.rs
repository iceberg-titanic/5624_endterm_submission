//! Stored values against rebuilt values (plan C-6; remaining-work list,
//! section 4, "Startup integrity"): the stored proof stays valid while a
//! stored value is damaged, and the check must find it.
//!
//! A token contract's whole storage is acquired as evidence at an anchor and
//! materialized in the SQLite store. One more block is applied from its
//! verified access list and flattened. The check then rebuilds the contract
//! from the evidence and the archived access list and compares.
use crate::{
    bal::{ServingLag, StateView},
    flat_store::FlatStore,
    layers::{LayerTree, StateDiff, account_key, slot_key},
    proof_rpc::{ProofRpc, StateBlock},
    snap::tests::{Server, peer, snap_with},
    state_store::{Head, StateStore},
};
use alloy_consensus::Header;
use alloy_eip7928::{AccountChanges, BalanceChange, BlockAccessIndex, SlotChanges, StorageChange};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use serde_json::Value;
use std::{sync::Arc, time::Duration};

const SEPOLIA: u64 = 11_155_111;
const TOKEN: Address = Address::repeat_byte(0xa2);
const ANCHOR: u64 = 12_000_000;

struct Fixture {
    path: std::path::PathBuf,
    store: Arc<StateStore>,
    view: Arc<StateView>,
    proofs: Arc<ProofRpc>,
    next: Head,
}

impl Fixture {
    /// A view over the same database with nothing cached, as after a restart.
    async fn reopened(&self) -> Arc<StateView> {
        let flat = Arc::new(FlatStore::open(self.store.pool(), self.store.writer(), SEPOLIA, u64::MAX, Default::default()).await.unwrap());
        let tree = Arc::new(LayerTree::new(flat.clone(), 4));
        Arc::new(StateView::new(self.store.clone(), tree, flat, self.proofs.clone(), ServingLag::uniform(1)))
    }

    async fn execute(&self, sql: &str, binds: &[&[u8]]) {
        let mut query = sqlx::query(sql);
        for bind in binds {
            query = query.bind(*bind);
        }
        assert!(query.execute(&self.store.pool()).await.unwrap().rows_affected() >= 1, "{sql} changed nothing");
    }

    async fn close(self) {
        self.store.close().await;
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.path.display()));
        }
    }
}

fn header(number: u64, parent: B256, state_root: B256, update: &[u8]) -> Header {
    // Every optional field up to the access-list commitment is set, as on the chain: the header encoding
    // has no gaps.
    Header { number, parent_hash: parent, state_root, timestamp: 1_800_000_000 + number, gas_limit: 60_000_000,
        base_fee_per_gas: Some(7), withdrawals_root: Some(alloy_trie::EMPTY_ROOT_HASH), blob_gas_used: Some(0),
        excess_blob_gas: Some(0), parent_beacon_block_root: Some(B256::repeat_byte(1)), requests_hash: Some(B256::repeat_byte(2)),
        block_access_list_hash: Some(keccak256(update)), slot_number: Some(1), ..Default::default() }
}

/// The token with slots 1 to 4 at the anchor, then one block that changes slot 2, clears slot 3 and sets
/// the balance; the store sits at that block.
async fn fixture() -> Fixture {
    let slots: Vec<(B256, U256)> = (1..=4u64).map(|n| (slot_key(U256::from(n)), U256::from(n * 100))).collect();
    let server = Arc::new(Server::new(TOKEN, slots, ANCHOR).with_contract(U256::from(5), Bytes::from_static(&[0x60, 0x00])));
    let (snap, _) = snap_with(vec![(peer(1), 2)], Arc::new({
        let server = server.clone();
        move |_, request| (Duration::ZERO, server.answer(request, 64))
    }));
    let proofs = Arc::new(
        ProofRpc::new(vec![], crate::net::Egress::direct().client(crate::net::Purpose::Provider, Duration::from_secs(30)), SEPOLIA, (0, 0))
            .unwrap().with_snap(snap.clone()),
    );
    let path = std::env::temp_dir().join(format!("integrity-{}.sqlite3", rand::random::<u64>()));
    let store = Arc::new(StateStore::open(&path, SEPOLIA).await.unwrap());
    let flat = Arc::new(FlatStore::open(store.pool(), store.writer(), SEPOLIA, u64::MAX, Default::default()).await.unwrap());
    let tree = Arc::new(LayerTree::new(flat.clone(), 4));
    let view = Arc::new(StateView::new(store.clone(), tree, flat, proofs.clone(), ServingLag::uniform(1)));

    // The anchor block, and the evidence acquired at it.
    let anchor_header = header(ANCHOR, B256::repeat_byte(7), server.block.state_root, &[0xc0]);
    let anchor = Head { number: ANCHOR, hash: anchor_header.hash_slow(), parent: anchor_header.parent_hash };
    store.reset_heads(anchor, &alloy_rlp::encode(&anchor_header)).await.unwrap();
    view.tree.reset(anchor, None).await.unwrap();
    let block = StateBlock { number: ANCHOR, hash: anchor.hash, state_root: anchor_header.state_root };
    let group = snap.evidence_group(TOKEN, &[], Some(crate::snap::MAX_STORAGE), block).await.unwrap();
    let key = account_key(TOKEN);
    store.save_evidence(key, anchor.hash, ANCHOR, anchor_header.timestamp, &serde_json::to_string(&group).unwrap()).await.unwrap();
    // Materialized from the verified group, as a renewal does.
    assert!(view.materialize_group(&group, &block).await);

    // The next block's verified access list, archived as received, applied and flattened.
    let index = BlockAccessIndex::new;
    let mut change = AccountChanges::new(TOKEN);
    change.storage_changes.push(SlotChanges::new(U256::from(2), vec![StorageChange::new(index(1), U256::from(222))]));
    change.storage_changes.push(SlotChanges::new(U256::from(3), vec![StorageChange::new(index(2), U256::ZERO)]));
    change.balance_changes = vec![BalanceChange::new(index(2), U256::from(9))];
    let update = vec![change];
    let raw = alloy_rlp::encode(&update);
    let next_header = header(ANCHOR + 1, anchor.hash, B256::repeat_byte(8), &raw);
    let next = Head { number: ANCHOR + 1, hash: next_header.hash_slow(), parent: anchor.hash };
    store.record_head(next, &alloy_rlp::encode(&next_header)).await.unwrap();
    store.save_update(next, &raw).await.unwrap();
    view.tree.apply(next, StateDiff::from_bal(&update)).await.unwrap();
    view.tree.set_finalized(next);
    assert_eq!(view.tree.cap().await.unwrap(), 1, "the block is flattened into the store");
    Fixture { path, store, view, proofs, next }
}

fn mismatches(report: &Value) -> Vec<String> {
    report["mismatched"].as_array().unwrap().iter().map(|entry| entry.as_str().unwrap().to_owned()).collect()
}

#[tokio::test]
async fn stored_values_equal_to_the_rebuilt_ones_pass_after_replaying_an_update() {
    let fixture = fixture().await;
    let report = fixture.view.check_materialized().await.unwrap();
    assert_eq!(mismatches(&report), Vec::<String>::new(), "{report}");
    // The account, the three slots that remain (1, 2 changed, 4), and the cleared slot's stored zero row.
    assert_eq!((report["groups"].as_u64(), report["accounts"].as_u64(), report["storedBlock"].as_u64()), (Some(1), Some(1), Some(fixture.next.number)), "{report}");
    assert_eq!(report["slots"].as_u64(), Some(4), "{report}");
    assert_eq!(report["updatesNotHeld"].as_u64(), Some(0));
    // The same over a store opened again, as at startup.
    assert_eq!(mismatches(&fixture.reopened().await.check_materialized().await.unwrap()), Vec::<String>::new());
    fixture.close().await;
}

#[tokio::test]
async fn a_damaged_stored_slot_or_account_is_found_although_the_stored_proof_is_valid() {
    let fixture = fixture().await;
    let key = account_key(TOKEN);
    // A stored slot value changes on disk. The evidence group is untouched and still verifies.
    fixture.execute("UPDATE flat_storage SET value = ? WHERE account = ? AND slot = ?",
        &[&U256::from(223).to_be_bytes::<32>()[..], key.as_slice(), slot_key(U256::from(2)).as_slice()]).await;
    let report = fixture.reopened().await.check_materialized().await.unwrap();
    let found = mismatches(&report);
    assert_eq!(found.len(), 1, "{report}");
    assert!(found[0].contains(&slot_key(U256::from(2)).to_string()) && found[0].contains("stored 223, rebuilt 222"), "{found:?}");
    // A stored balance changes too.
    fixture.execute("UPDATE flat_accounts SET balance = ? WHERE account = ?", &[&U256::from(10).to_be_bytes::<32>()[..], key.as_slice()]).await;
    assert_eq!(mismatches(&fixture.reopened().await.check_materialized().await.unwrap()).len(), 2);
    // A slot the contract does not have appears in the store.
    fixture.execute("INSERT INTO flat_storage(account, slot, value, epoch, pinned, last_used) SELECT account, ?, ?, epoch, pinned, last_used FROM flat_storage WHERE account = ? LIMIT 1",
        &[slot_key(U256::from(77)).as_slice(), &U256::from(1).to_be_bytes::<32>()[..], key.as_slice()]).await;
    assert_eq!(mismatches(&fixture.reopened().await.check_materialized().await.unwrap()).len(), 3);
    fixture.close().await;
}

#[tokio::test]
async fn without_the_complete_update_sequence_nothing_is_judged() {
    let fixture = fixture().await;
    let key = account_key(TOKEN);
    fixture.execute("UPDATE flat_storage SET value = ? WHERE account = ? AND slot = ?",
        &[&U256::from(223).to_be_bytes::<32>()[..], key.as_slice(), slot_key(U256::from(2)).as_slice()]).await;
    // The archived list is altered: it no longer matches its header, so it is not an authenticated update.
    fixture.execute("UPDATE update_archive SET body = ?", &[&[0xc0u8][..]]).await;
    let report = fixture.reopened().await.check_materialized().await.unwrap();
    assert_eq!((report["updatesNotHeld"].as_u64(), report["groups"].as_u64()), (Some(1), Some(0)), "{report}");
    assert_eq!(mismatches(&report), Vec::<String>::new());
    fixture.close().await;
}
