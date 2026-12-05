use super::*;
use crate::{
    bal::{ExecHead, verify_bal},
    flat_store::FlatStore,
    layers::{LayerTree, StateDiff},
    proof_rpc::ProofRpc,
    snap::{
        Failure,
        tests::{Server, peer, snap_with},
    },
    state_store::{Head, StateStore},
};
use alloy_primitives::keccak256;
use alloy_trie::TrieAccount;
use reth_eth_wire::snap::SnapProtocolMessage;
use secp256k1::{PublicKey, SECP256K1, SecretKey};
use std::{path::PathBuf, time::Duration};

const PRESENT: Address = Address::repeat_byte(0x74);
const ABSENT: Address = Address::repeat_byte(0x77);
const UNKNOWN: Address = Address::repeat_byte(0x78);
const BENEFICIARY: Address = Address::repeat_byte(0xcb);

fn head(header: Header) -> ExecHead {
    ExecHead {
        head: Head {
            number: header.number,
            hash: header.hash_slow(),
            parent: header.parent_hash,
        },
        header,
    }
}

async fn apply(view: &StateView, exec: &ExecHead, raw_bal: &[u8]) {
    let bal = verify_bal(raw_bal, exec.header.block_access_list_hash.unwrap()).unwrap();
    view.store
        .record_head(exec.head, &alloy_rlp::encode(&exec.header))
        .await
        .unwrap();
    view.tree
        .apply(exec.head, StateDiff::from_bal(&bal))
        .await
        .unwrap();
    view.confirm(exec.clone());
}

struct Fixture {
    key: SecretKey,
    sender: Address,
    view: Arc<StateView>,
    evm: Arc<LocalEvm>,
    anchor: ExecHead,
    tip: ExecHead,
    raw_bal: Vec<u8>,
    head_time: Arc<AtomicU64>,
    denied: Arc<AtomicBool>,
    denied_attempts: Arc<AtomicU64>,
    transport: Arc<crate::snap::tests::MockTransport>,
    path: PathBuf,
}

const WALLET: Address = Address::repeat_byte(0x90);
/// The synthetic chain's time unless a test needs it close to the wall clock.
const DEFAULT_TIMESTAMP: u64 = 1_791_306_816;

pub(super) struct Options {
    pub wallet: bool,
    /// The funded sender; by default the public fixture key's address.
    pub sender: Option<Address>,
    pub timestamp: u64,
}

/// The synthetic wallet's storage, authorizing `sender` to pay `PRESENT`.
fn wallet_state(sender: Address, number: u64, nonce: u64, timestamp: u64) -> Server {
    let word = |address: Address| U256::from_be_slice(address.as_slice());
    let mut key = [0u8; 64];
    key[12..32].copy_from_slice(PRESENT.as_slice());
    key[63] = 3;
    let slots = [
        (U256::ZERO, word(Address::repeat_byte(0x92))),
        (U256::from(1), word(sender) | (U256::from(timestamp + 86_400) << 160)),
        (U256::from(2), U256::from(10_000) | (U256::from(50_000) << 128)),
        (U256::from_be_bytes(keccak256(key).0), U256::from(1)),
        (U256::from(4), (U256::from(2_000) << 64) | U256::from(timestamp / 86_400)),
    ];
    // `STRICT_WALLET_RUNTIME=9f3f7eb` (set only by the end-to-end harness) serves the runtime the app
    // ships; it keeps the storage `execute` reads in the same slots 0 to 6.
    let runtime = match std::env::var("STRICT_WALLET_RUNTIME").as_deref() {
        Ok("9f3f7eb") => include_str!("../testdata/policy_wallet_iceberg_ui_9f3f7eb.hex"),
        _ => include_str!("../testdata/policy_wallet_iceberg_90d2687.hex"),
    };
    let code = Bytes::from(hex::decode(runtime.trim()).unwrap());
    Server::new(WALLET, slots.into_iter().map(|(slot, value)| (slot_key(slot), value)).collect(), number)
        .with_contract(U256::from(1_000_000), code)
        .with_accounts([
            (keccak256(sender), TrieAccount { nonce, balance: U256::from(10u64.pow(18)), ..Default::default() }),
            (keccak256(PRESENT), TrieAccount { balance: U256::from(100), ..Default::default() }),
            (B256::repeat_byte(0xff), TrieAccount { nonce: 1, balance: U256::from(10u64.pow(18)), ..Default::default() }),
        ])
}

impl Fixture {
    async fn new() -> Self {
        Self::build(Options { wallet: false, sender: None, timestamp: DEFAULT_TIMESTAMP }).await
    }

    /// With the approved PolicyWallet deployed at `WALLET`.
    async fn with_wallet() -> Self {
        Self::build(Options { wallet: true, sender: None, timestamp: DEFAULT_TIMESTAMP }).await
    }

    async fn build(options: Options) -> Self {
        let Options { wallet, sender: sender_override, timestamp } = options;
        use alloy_eip7928::{AccountChanges, BlockAccessIndex, NonceChange};

        // A public fixture key, with funds only in the synthetic state trie.
        let key = SecretKey::from_byte_array(&[0x42; 32]).unwrap();
        let public = PublicKey::from_secret_key(SECP256K1, &key).serialize_uncompressed();
        let sender = sender_override.unwrap_or_else(|| Address::from_slice(&keccak256(&public[1..])[12..]));
        let funded = |nonce| TrieAccount {
            nonce,
            balance: U256::from(10u64.pow(18)),
            ..Default::default()
        };
        let (server, new_state) = if wallet {
            (Arc::new(wallet_state(sender, 12_000_000, 3, timestamp)), wallet_state(sender, 12_000_001, 4, timestamp))
        } else {
            (
                Arc::new(Server::new(PRESENT, vec![], 12_000_000).with_accounts([
                    (keccak256(sender), funded(3)),
                    (B256::repeat_byte(0xff), funded(1)),
                ])),
                Server::new(PRESENT, vec![], 12_000_001).with_accounts([
                    (keccak256(sender), funded(4)),
                    (B256::repeat_byte(0xff), funded(1)),
                ]),
            )
        };
        let denied = Arc::new(AtomicBool::new(false));
        let denied_attempts = Arc::new(AtomicU64::new(0));
        let (snap, transport) = snap_with(
            vec![(peer(1), 2)],
            Arc::new({
                let server = server.clone();
                let denied = denied.clone();
                let denied_attempts = denied_attempts.clone();
                move |_, request| {
                    let response = if denied.load(Ordering::SeqCst) {
                        denied_attempts.fetch_add(1, Ordering::SeqCst);
                        Err(Failure::Transport("final phase transport disabled".into()))
                    } else if matches!(request, SnapProtocolMessage::GetAccountRange(query) if query.starting_hash == keccak256(UNKNOWN))
                    {
                        Err(Failure::Unavailable(
                            "fixture omitted this account proof".into(),
                        ))
                    } else {
                        server.answer(request, 64)
                    };
                    (Duration::ZERO, response)
                }
            }),
        );

        let config_text = include_str!("../../config.sepolia.toml");
        let mut config: crate::config::Config = config::Config::builder()
            .add_source(config::File::from_str(
                config_text,
                config::FileFormat::Toml,
            ))
            .set_default("database_url", "postgres://localhost/unused")
            .unwrap()
            .set_override("execution_rpc_enabled", false)
            .unwrap()
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        // A strict profile names no execution endpoint (plan AB7).
        config.state_rpc_url = None;
        config.proof_rpc_pool.clear();
        config.simulation_rpc_url = None;
        config.strict_review_enabled = true;
        config.apply_execution_rpc_policy().unwrap();
        assert!(!config.execution_rpc_enabled && !config.provisional_tip && config.snap_enabled);
        assert!(config.proof_rpc_pool.is_empty() && config.state_rpc_url.is_none());
        let proofs = Arc::new(
            ProofRpc::new(vec![], crate::net::Egress::direct().client(crate::net::Purpose::Provider, std::time::Duration::from_secs(30)), SEPOLIA, (0, 0))
                .unwrap()
                .with_snap(snap),
        );
        let path =
            std::env::temp_dir().join(format!("strict-transfer-{}.sqlite3", rand::random::<u64>()));
        let store = Arc::new(StateStore::open(&path, SEPOLIA).await.unwrap());
        let flat = Arc::new(
            FlatStore::open(
                store.pool(),
                store.writer(),
                SEPOLIA,
                u64::MAX,
                Default::default(),
            )
            .await
            .unwrap(),
        );
        let tree = Arc::new(LayerTree::new(flat.clone(), 4));
        let view = Arc::new(StateView::new(
            store.clone(),
            tree,
            flat,
            proofs,
            config.serving_lag(),
        ));

        let anchor = head(Header {
            number: 12_000_000,
            state_root: server.block.state_root,
            beneficiary: BENEFICIARY,
            gas_limit: 60_000_000,
            base_fee_per_gas: Some(7),
            // Post-Amsterdam Sepolia, matching the existing gas conformance fixture.
            timestamp,
            transactions_root: alloy_trie::EMPTY_ROOT_HASH,
            receipts_root: alloy_trie::EMPTY_ROOT_HASH,
            withdrawals_root: Some(alloy_trie::EMPTY_ROOT_HASH),
            excess_blob_gas: Some(0),
            blob_gas_used: Some(0),
            parent_beacon_block_root: Some(B256::repeat_byte(1)),
            requests_hash: Some(B256::repeat_byte(2)),
            block_access_list_hash: Some(keccak256([0xc0])),
            slot_number: Some(1),
            ..Default::default()
        });
        assert_eq!(
            alloy_rlp::decode_exact::<Header>(alloy_rlp::encode(&anchor.header)).unwrap(),
            anchor.header
        );
        store
            .reset_heads(anchor.head, &alloy_rlp::encode(&anchor.header))
            .await
            .unwrap();
        view.tree.reset(anchor.head, None).await.unwrap();
        let mut change = AccountChanges::new(sender);
        change
            .nonce_changes
            .push(NonceChange::new(BlockAccessIndex::new(1), 4));
        let mut raw_bal = Vec::new();
        alloy_rlp::encode_list(&[change], &mut raw_bal);
        let tip = head(Header {
            number: anchor.head.number + 1,
            parent_hash: anchor.head.hash,
            state_root: new_state.block.state_root,
            block_access_list_hash: Some(keccak256(&raw_bal)),
            timestamp: anchor.header.timestamp + 12,
            ..anchor.header.clone()
        });
        apply(&view, &tip, &raw_bal).await;
        let head_time = Arc::new(AtomicU64::new(tip.header.timestamp));
        view.set_head_time(Box::new({
            let head_time = head_time.clone();
            move || Some(head_time.load(Ordering::SeqCst))
        }));

        struct DeniedAncestors(Arc<AtomicU64>);
        impl Ancestors for DeniedAncestors {
            fn block_hash(
                &self,
                _: u64,
            ) -> futures_util::future::BoxFuture<'_, anyhow::Result<B256>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { anyhow::bail!("historical peer requests disabled") })
            }
        }
        let evm = Arc::new(LocalEvm::new(
            view.clone(),
            Arc::new(DeniedAncestors(denied_attempts.clone())),
            crate::chain::sepolia_spec(),
            SEPOLIA,
            0,
            Duration::from_secs(10),
            false,
        ));
        Self {
            key,
            sender,
            view,
            evm,
            anchor,
            tip,
            raw_bal,
            head_time,
            denied,
            denied_attempts,
            transport,
            path,
        }
    }

    async fn cleanup(self) {
        self.view.store.close().await;
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.path.display()));
        }
    }
}

fn draft(to: Address) -> TxEip1559 {
    TxEip1559 {
        chain_id: SEPOLIA,
        nonce: 4,
        gas_limit: 300_000,
        max_fee_per_gas: 20,
        max_priority_fee_per_gas: 2,
        to: TxKind::Call(to),
        value: U256::from(1),
        ..Default::default()
    }
}

#[tokio::test]
async fn strict_sepolia_transfer() {
    let fixture = Fixture::new().await;
    let Fixture {
        sender,
        view,
        evm,
        anchor,
        tip,
        raw_bal,
        head_time,
        denied,
        denied_attempts,
        transport,
        ..
    } = &fixture;
    let sender = *sender;
    let store = &view.store;

    let present = prepare_transfer(&evm, sender, draft(PRESENT))
        .await
        .unwrap();
    let absent = prepare_transfer(&evm, sender, draft(ABSENT)).await.unwrap();
    assert!(absent.db.basic_ref(ABSENT).unwrap().is_none());
    assert!(present.db.basic_ref(UNKNOWN).is_err());
    assert!(
        matches!(prepare_transfer(&evm, sender, draft(UNKNOWN)).await,
        Err(TransferError::PeerData(address, _)) if address == UNKNOWN)
    );
    let disk = view.tree.snapshot(anchor.head.hash).unwrap();
    assert_eq!(
        disk.account(account_key(sender))
            .await
            .unwrap()
            .unwrap()
            .nonce,
        3
    );
    assert_eq!(present.db.basic_ref(sender).unwrap().unwrap().nonce, 4);
    let acquisition_attempts = transport.log.lock().unwrap().len();
    assert!(acquisition_attempts > 0);

    // Advance the verified head before final execution. Both reviews must still use the old pin.
    let empty_bal = [0xc0];
    let child = head(Header {
        number: tip.head.number + 1,
        parent_hash: tip.head.hash,
        block_access_list_hash: Some(keccak256(empty_bal)),
        timestamp: tip.header.timestamp + 12,
        ..tip.header.clone()
    });
    apply(&view, &child, &empty_bal).await;
    head_time.store(child.header.timestamp, Ordering::SeqCst);
    denied.store(true, Ordering::SeqCst);
    let existing = execute_transfer(&evm, &present).unwrap();
    let created = execute_transfer(&evm, &absent).unwrap();
    assert_eq!(existing.block_hash, tip.head.hash);
    assert_eq!(created.block_hash, tip.head.hash);
    assert_eq!((existing.gas_used, existing.estimate), (21_000, 21_000));
    // Same Geth 1.17 gas-estimate reference as the existing post-Amsterdam fixture.
    assert_eq!(created.estimate, 207_391);
    assert!(created.gas_used > existing.gas_used && created.gas_used <= created.estimate);

    if let Some(dir) = super::replay_export::directory() {
        let secret = format!("0x{}", hex::encode([0x42u8; 32]));
        for (name, prepared, result, to) in [
            ("transfer_present_recipient", &present, &existing, PRESENT),
            ("transfer_absent_recipient", &absent, &created, ABSENT),
        ] {
            let before = prepared.db.basic_ref(to).unwrap().map_or(U256::ZERO, |account| account.balance);
            let draft = &prepared.review.tx;
            let expected = super::replay_export::Expected {
                status: 1,
                gas_used: result.gas_used,
                estimate: Some(result.estimate),
                balances: vec![(to, before + draft.value)],
                slots: vec![],
            };
            super::replay_export::export(
                &dir,
                name,
                &prepared.db,
                &prepared.review.pin.exec.header,
                super::replay_export::Tx::Keyed { draft, secret: &secret },
                &expected,
            );
        }
    }

    let mut missing = present.db.clone();
    missing.accounts.remove(&BENEFICIARY);
    let incomplete = PreparedTransfer {
        view: view.clone(),
        expires_at: present.expires_at,
        review: TransferV1 {
            sender,
            tx: draft(PRESENT),
            pin: present.review.pin.clone(),
        },
        db: missing,
        plan: present.plan,
        registry_version: present.registry_version,
        required_accounts: present.required_accounts.clone(),
        required_slots: present.required_slots.clone(),
        dependencies: Default::default(),
    };
    assert_eq!(
        execute_transfer(&evm, &incomplete),
        Err(TransferError::MissingCoverage)
    );

    let wrong_nonce = PreparedTransfer {
        view: view.clone(),
        expires_at: present.expires_at,
        review: TransferV1 {
            sender,
            tx: TxEip1559 {
                nonce: 3,
                ..draft(PRESENT)
            },
            pin: present.review.pin.clone(),
        },
        db: present.db.clone(),
        plan: present.plan,
        registry_version: present.registry_version,
        required_accounts: present.required_accounts.clone(),
        required_slots: present.required_slots.clone(),
        dependencies: Default::default(),
    };
    assert!(matches!(
        execute_transfer(&evm, &wrong_nonce),
        Err(TransferError::Execution(Outcome::Error { .. }))
    ));

    view.confirm_with(child.clone(), false);
    assert_eq!(
        execute_transfer(&evm, &present),
        Err(TransferError::Pin("provisional_head"))
    );

    assert!(view.tree.reorg_to(anchor.head.hash).await);
    store.truncate_heads(anchor.head.number).await.unwrap();
    let fork = head(Header {
        extra_data: Bytes::from_static(b"fork"),
        ..tip.header.clone()
    });
    apply(&view, &fork, &raw_bal).await;
    assert_eq!(
        execute_transfer(&evm, &present),
        Err(TransferError::Pin("orphaned_pin"))
    );
    let final_attempts = denied_attempts.load(Ordering::SeqCst);
    assert_eq!(final_attempts, 0);
    assert_eq!(transport.log.lock().unwrap().len(), acquisition_attempts);
    println!(
        "strict Sepolia fixture: {acquisition_attempts} preparation peer attempts, {final_attempts} final outbound attempts"
    );
    fixture.cleanup().await;
}

#[path = "strict_admission_fixture.rs"]
mod admission;
#[path = "strict_endpoint_fixture.rs"]
mod endpoint;
