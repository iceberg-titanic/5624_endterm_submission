//! Native Iceberg session-key ETH payment using the archived PolicyWallet runtime,
//! prepared and executed through the production strict-operation path.
use super::operations::{self, Registry};
use super::replay_export;
use super::strict_transfer::{self, TransferError};
use super::*;
use crate::{
    bal::{ExecHead, ServingLag},
    flat_store::FlatStore,
    layers::LayerTree,
    proof_rpc::ProofRpc,
    snap::{
        Failure,
        tests::{Server, peer, snap_with},
    },
    state_store::{Head, StateStore},
};
use alloy_consensus::{Transaction, TxEip1559};
use alloy_eips::eip2718::Decodable2718;
use alloy_primitives::{KECCAK256_EMPTY, keccak256};
use alloy_trie::TrieAccount;
use reth_primitives::TransactionSigned;
use reth_primitives_traits::SignerRecoverable;
use std::time::Duration;

const SEPOLIA: u64 = 11_155_111;
const TIMESTAMP: u64 = 1_791_306_816;
const WALLET: Address = Address::repeat_byte(0x90);
const RECIPIENT: Address = Address::repeat_byte(0x91);
const OWNER: Address = Address::repeat_byte(0x92);
const ABSENT: Address = Address::repeat_byte(0x93);
const UNKNOWN: Address = Address::repeat_byte(0x94);
const BENEFICIARY: Address = Address::repeat_byte(0xcb);
const PAYMENT: u64 = 5_000;
const WALLET_BALANCE: u64 = 1_000_000;
const RECIPIENT_BALANCE: u64 = 100;
const SPENT: u64 = 2_000;

fn address_word(address: Address) -> U256 {
    U256::from_be_slice(address.as_slice())
}

fn recipient_slot(recipient: Address) -> U256 {
    let mut key = [0; 64];
    key[12..32].copy_from_slice(recipient.as_slice());
    key[63] = 3;
    U256::from_be_bytes(keccak256(key).0)
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Case {
    Present,
    Absent,
    Paused,
    TamperedCode,
    Unknown,
}

fn calldata(recipient: Address) -> Bytes {
    let mut input = operations::POLICY_WALLET_EXECUTE.to_vec();
    input.extend(U256::from_be_slice(recipient.as_slice()).to_be_bytes::<32>());
    input.extend(U256::from(PAYMENT).to_be_bytes::<32>());
    input.into()
}

/// The approved runtimes (see `operations::POLICY_WALLET_CODE_HASHES`).
const RUNTIMES: [&str; 3] = [
    include_str!("../testdata/policy_wallet_iceberg_90d2687.hex"),
    include_str!("../testdata/policy_wallet_iceberg_ui_9f3f7eb.hex"),
    include_str!("../testdata/policy_wallet_iceberg_w1_5e18d6e.hex"),
];

async fn exercise(case: Case) {
    exercise_runtime(case, RUNTIMES[0]).await;
}

async fn exercise_runtime(case: Case, runtime: &str) {
    let raw =
        hex::decode(include_str!("../testdata/policy_wallet_iceberg_payment.hex").trim()).unwrap();
    let mut encoded = raw.as_slice();
    let signed = TransactionSigned::decode_2718(&mut encoded).unwrap();
    assert!(encoded.is_empty());
    assert_eq!(
        *signed.hash(),
        alloy_primitives::b256!("b4df4603f5ce62ce8183a240de4512388fd965009aa6761cc92c28f8176dcc48")
    );
    let captured_sender = signed.recover_signer().unwrap();
    // The proven-absent case changes the draft, so it is signed by a public fixture key instead of the
    // captured session key; that lets the replay vary its gas limit.
    const FIXTURE_SECRET: [u8; 32] = [0x42; 32];
    let fixture_sender = {
        let key = secp256k1::SecretKey::from_byte_array(&FIXTURE_SECRET).unwrap();
        let public = secp256k1::PublicKey::from_secret_key(secp256k1::SECP256K1, &key).serialize_uncompressed();
        Address::from_slice(&keccak256(&public[1..])[12..])
    };
    let sender = if case == Case::Absent { fixture_sender } else { captured_sender };
    let signed_draft = signed.as_eip1559().unwrap().tx();
    assert_eq!(signed_draft.input, calldata(RECIPIENT));
    assert_eq!(signed_draft.to, TxKind::Call(WALLET));
    assert!(signed_draft.value.is_zero() && signed_draft.access_list.is_empty());
    assert_eq!(signed.chain_id(), Some(SEPOLIA));
    // The signed payment goes to an existing recipient. Other cases change only the recipient.
    let recipient = if case == Case::Absent { ABSENT } else { RECIPIENT };
    let mut draft = TxEip1559 { input: calldata(recipient), ..signed_draft.clone() };
    let signed_gas_limit = draft.gas_limit;
    if case == Case::Absent {
        // Creating the recipient costs more than the existing-recipient payment's gas limit.
        draft.gas_limit = 400_000;
    }

    let mut code = hex::decode(runtime.trim()).unwrap();
    if case == Case::TamperedCode {
        code.push(0x00);
    }
    let code = Bytes::from(code);
    let code_hash = keccak256(&code);
    assert_eq!(operations::approved_policy_wallet_code(code_hash), case != Case::TamperedCode);
    let day = U256::from(TIMESTAMP / 86_400);
    let stored_spend = (U256::from(SPENT) << 64) | day;
    let mut slots = vec![
        (U256::ZERO, address_word(OWNER)),
        (U256::from(1), address_word(sender) | (U256::from(TIMESTAMP + 600) << 160)),
        (U256::from(2), U256::from(10_000) | (U256::from(50_000) << 128)),
        (recipient_slot(recipient), U256::from(1)),
        (U256::from(4), stored_spend),
    ];
    if case == Case::Paused {
        slots.push((U256::from(6), U256::from(1) << 64));
    }
    let server = Arc::new(
        Server::new(
            WALLET,
            slots.into_iter().map(|(slot, value)| (slot_key(slot), value)).collect(),
            12_000_000,
        )
        .with_contract(U256::from(WALLET_BALANCE), code)
        .with_accounts([
            (
                account_key(sender),
                TrieAccount {
                    balance: U256::from(10u64.pow(18)),
                    nonce: draft.nonce,
                    ..Default::default()
                },
            ),
            (
                account_key(RECIPIENT),
                TrieAccount { balance: U256::from(RECIPIENT_BALANCE), ..Default::default() },
            ),
            (B256::repeat_byte(0xff), TrieAccount { balance: U256::from(1), ..Default::default() }),
        ]),
    );
    let deny_network = Arc::new(AtomicBool::new(false));
    let final_attempts = Arc::new(AtomicU64::new(0));
    let (snap, transport) = snap_with(
        vec![(peer(1), 2)],
        Arc::new({
            let server = server.clone();
            let deny_network = deny_network.clone();
            let final_attempts = final_attempts.clone();
            move |_, request| {
                let reply = if deny_network.load(Ordering::SeqCst) {
                    final_attempts.fetch_add(1, Ordering::SeqCst);
                    Err(Failure::Transport("PolicyWallet final phase denies SNAP".into()))
                } else {
                    server.answer(request, 64)
                };
                (Duration::ZERO, reply)
            }
        }),
    );
    let proofs = Arc::new(
        ProofRpc::new(vec![], crate::net::Egress::direct().client(crate::net::Purpose::Provider, std::time::Duration::from_secs(30)), SEPOLIA, (0, 0)).unwrap().with_snap(snap),
    );
    assert!(!proofs.has_endpoints());
    let path = std::env::temp_dir().join(format!("policy-wallet-{}.sqlite3", rand::random::<u64>()));
    let store = Arc::new(StateStore::open(&path, SEPOLIA).await.unwrap());
    let flat = Arc::new(
        FlatStore::open(store.pool(), store.writer(), SEPOLIA, u64::MAX, Default::default())
            .await
            .unwrap(),
    );
    let tree = Arc::new(LayerTree::new(flat.clone(), 4));
    let view = Arc::new(StateView::new(store.clone(), tree, flat, proofs, ServingLag::uniform(1)));
    let header = Header {
        number: server.block.number,
        state_root: server.block.state_root,
        timestamp: TIMESTAMP,
        beneficiary: BENEFICIARY,
        gas_limit: 60_000_000,
        base_fee_per_gas: Some(7),
        withdrawals_root: Some(alloy_trie::EMPTY_ROOT_HASH),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some(B256::repeat_byte(1)),
        requests_hash: Some(B256::repeat_byte(2)),
        block_access_list_hash: Some(keccak256([0xc0])),
        slot_number: Some(1),
        ..Default::default()
    };
    let head = Head { number: header.number, hash: header.hash_slow(), parent: header.parent_hash };
    store.reset_heads(head, &alloy_rlp::encode(&header)).await.unwrap();
    view.tree.reset(head, None).await.unwrap();
    view.set_head_time(Box::new(|| Some(TIMESTAMP)));
    view.confirm(ExecHead { head, header: header.clone() });
    let pin = view.fresh_for(LagClass::Estimate).unwrap();
    struct DeniedHistory(Arc<AtomicU64>);
    impl Ancestors for DeniedHistory {
        fn block_hash(&self, _: u64) -> futures_util::future::BoxFuture<'_, anyhow::Result<B256>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { anyhow::bail!("PolicyWallet final phase denies historical peer requests") })
        }
    }
    let spec = crate::chain::sepolia_spec();
    let local = LocalEvm::new(
        view.clone(),
        Arc::new(DeniedHistory(final_attempts.clone())),
        spec.clone(),
        SEPOLIA,
        0,
        Duration::from_secs(10),
        false,
    );
    let registry = Registry::with_policy_wallets(SEPOLIA, [WALLET]);
    // The wallet is not an approved operation unless the registry names it, or if its code differs.
    assert!(matches!(
        strict_transfer::prepare_transfer(&local, sender, draft.clone()).await,
        Err(TransferError::Unsupported)
    ));
    if case == Case::TamperedCode {
        assert!(matches!(
            strict_transfer::prepare_operation(&local, &registry, sender, draft).await,
            Err(TransferError::Unsupported)
        ));
        cleanup(store, path).await;
        return;
    }
    let prepared = strict_transfer::prepare_operation(&local, &registry, sender, draft.clone())
        .await
        .unwrap();
    assert_eq!(prepared.operation(), "policy_wallet_execute_v1");
    assert_eq!(prepared.registry_version(), operations::REGISTRY_VERSION);
    prepared.validate().unwrap();
    if case == Case::Absent {
        let tight = TxEip1559 { gas_limit: signed_gas_limit, ..draft.clone() };
        let tight = strict_transfer::prepare_operation(&local, &registry, sender, tight).await.unwrap();
        assert!(matches!(
            strict_transfer::execute_transfer(&local, &tight),
            Err(TransferError::Execution(Outcome::Error { .. }))
        ));
    }
    let prepares = transport.log.lock().unwrap().len();
    assert!(prepares >= 10);

    if case == Case::Unknown {
        // Sender, wallet and slots are now local. A recipient no peer can prove is not guessed.
        deny_network.store(true, Ordering::SeqCst);
        let unknown = TxEip1559 { input: calldata(UNKNOWN), ..draft };
        assert!(matches!(
            strict_transfer::prepare_operation(&local, &registry, sender, unknown).await,
            Err(TransferError::PeerData(address, _)) if address == UNKNOWN
        ));
        assert!(final_attempts.load(Ordering::SeqCst) > 0);
        cleanup(store, path).await;
        return;
    }

    let state = prepared.state().clone();
    assert_eq!(
        pin.snapshot.account(account_key(WALLET)).await.unwrap().unwrap().code_hash,
        code_hash
    );
    assert_eq!(state.basic_ref(WALLET).unwrap().unwrap().code_hash, code_hash);
    let before = state.basic_ref(recipient).unwrap();
    let existed = before.is_some();
    if case == Case::Absent {
        assert!(!existed, "proven absence is distinct from missing data");
        assert!(state.basic_ref(UNKNOWN).is_err());
    } else {
        let before = before.unwrap();
        assert_eq!(before.code_hash, KECCAK256_EMPTY);
        assert_eq!(before.balance, U256::from(RECIPIENT_BALANCE));
    }
    assert!(state.basic_ref(BENEFICIARY).unwrap().is_none());
    let paused = case == Case::Paused;
    assert_eq!(
        state.storage_ref(WALLET, U256::from(6)).unwrap(),
        U256::from(u64::from(paused)) << 64
    );

    deny_network.store(true, Ordering::SeqCst);
    let reviewed = strict_transfer::execute_transfer(&local, &prepared);
    let (mut cfg, block) = environment(&spec, SEPOLIA, &header);
    cfg.disable_nonce_check = false;
    cfg.disable_eip3607 = false;
    let request = CallRequest {
        from: Some(sender),
        to: Some(WALLET),
        gas: Some(draft.gas_limit),
        max_fee: Some(draft.max_fee_per_gas),
        max_priority_fee: Some(draft.max_priority_fee_per_gas),
        nonce: Some(draft.nonce),
        data: draft.input.clone(),
        ..Default::default()
    };
    let caller = state.basic_ref(sender).unwrap().unwrap();
    let tx = transaction(&request, caller.nonce, SEPOLIA, draft.gas_limit);
    view.check_verified_transfer_pin(&pin).unwrap();
    let outcome = build_evm(&state, cfg.clone(), block.clone()).inspect_tx(tx.clone()).unwrap();
    if paused {
        let paused_gas = outcome.result.tx_gas_used();
        let expected = keccak256("WalletPaused()");
        assert!(
            matches!(outcome.result, ExecutionResult::Revert { output, .. } if output.as_ref() == &expected[..4])
        );
        assert!(
            matches!(reviewed, Err(TransferError::Execution(Outcome::Revert { data, .. })) if data.as_ref() == &expected[..4])
        );
        if let Some(dir) = replay_export::directory() {
            let expected = replay_export::Expected { status: 0, gas_used: paused_gas, estimate: None, balances: vec![], slots: vec![] };
            replay_export::export(&dir, "wallet_paused", &state, &header, replay_export::Tx::Raw(&raw), &expected);
        }
    } else {
        let gas_used = outcome.result.tx_gas_used();
        let result = outcome.result;
        let ExecutionResult::Success { logs, .. } = result else {
            panic!("PolicyWallet payment failed: {result:?}");
        };
        let wallet = &outcome.state[&WALLET];
        assert_eq!(wallet.info.balance, U256::from(WALLET_BALANCE - PAYMENT));
        let credited = if existed { RECIPIENT_BALANCE } else { 0 } + PAYMENT;
        assert_eq!(outcome.state[&recipient].info.balance, U256::from(credited));
        assert_eq!(
            wallet.storage[&U256::from(4)].present_value(),
            (U256::from(SPENT + PAYMENT) << 64) | day
        );
        let executed = keccak256("Executed(address,address,uint256,bool)");
        let mut events = logs
            .iter()
            .filter(|log| log.address == WALLET && log.data.topics().first() == Some(&executed));
        let event = events.next().expect("PolicyWallet Executed event");
        assert!(events.next().is_none());
        assert_eq!(
            event.data.topics(),
            &[executed, B256::from(address_word(sender)), B256::from(address_word(recipient))]
        );
        assert_eq!(U256::from_be_slice(&event.data.data[..32]), U256::from(PAYMENT));
        assert_eq!(U256::from_be_slice(&event.data.data[32..]), U256::from(1));
        // The production path agrees with a direct run over the same prepared facts.
        let reviewed = reviewed.expect("reviewed PolicyWallet payment");
        assert_eq!(reviewed.operation, "policy_wallet_execute_v1");
        assert_eq!(reviewed.block_hash, head.hash);
        assert_eq!(reviewed.gas_used, gas_used);
        assert!((gas_used..=draft.gas_limit).contains(&reviewed.estimate));
        let mut limit = tx.clone();
        limit.gas_limit = reviewed.estimate;
        assert!(matches!(
            attempt(&mut build_evm(&state, cfg.clone(), block.clone()), &limit),
            Some(Attempt::Success { .. })
        ));
        // An unproven allowlist slot is a coverage failure, never an empty value.
        let mut incomplete = state.clone();
        incomplete.storage.remove(&(WALLET, recipient_slot(recipient)));
        assert!(matches!(
            build_evm(&incomplete, cfg, block).inspect_tx(tx),
            Err(EVMError::Database(_))
        ));
        assert_eq!(
            strict_transfer::execute_transfer(&local, &prepared.with_state(incomplete)),
            Err(TransferError::MissingCoverage)
        );
        if let Some(dir) = replay_export::directory() {
            let expected = replay_export::Expected {
                status: 1,
                gas_used,
                estimate: Some(reviewed.estimate),
                balances: vec![(WALLET, wallet.info.balance), (recipient, outcome.state[&recipient].info.balance)],
                slots: vec![(WALLET, U256::from(4), wallet.storage[&U256::from(4)].present_value())],
            };
            let secret = format!("0x{}", hex::encode(FIXTURE_SECRET));
            let (name, tx) = if case == Case::Absent {
                ("wallet_absent_recipient", replay_export::Tx::Keyed { draft: &draft, secret: &secret })
            } else {
                ("wallet_present_recipient", replay_export::Tx::Raw(&raw))
            };
            replay_export::export(&dir, name, &state, &header, tx, &expected);
        }
        println!(
            "PolicyWallet {case:?}: {head:?}, {gas_used} gas used, {} estimated, {prepares} preparation attempts",
            reviewed.estimate
        );
    }
    view.check_verified_transfer_pin(&pin).unwrap();
    assert_eq!(final_attempts.load(Ordering::SeqCst), 0);
    assert_eq!(transport.log.lock().unwrap().len(), prepares);
    assert_eq!(
        pin.snapshot.storage(account_key(WALLET), slot_key(U256::from(4))).await.unwrap(),
        Some(stored_spend)
    );
    cleanup(store, path).await;
}

async fn cleanup(store: Arc<StateStore>, path: std::path::PathBuf) {
    store.close().await;
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[tokio::test]
async fn policy_wallet_native_payment_uses_verified_state_and_cache_only_execution() {
    exercise(Case::Present).await;
    exercise(Case::Paused).await;
}

#[tokio::test]
async fn policy_wallet_recipient_absence_unknowns_and_code_changes_are_distinguished() {
    exercise(Case::Absent).await;
    exercise(Case::Unknown).await;
    exercise(Case::TamperedCode).await;
}

#[tokio::test]
async fn every_approved_policy_wallet_runtime_pays_from_verified_state_and_refuses_tampering() {
    assert_eq!(RUNTIMES.len(), operations::POLICY_WALLET_CODE_HASHES.len());
    for (runtime, (hash, _)) in RUNTIMES.iter().zip(operations::POLICY_WALLET_CODE_HASHES) {
        assert_eq!(keccak256(hex::decode(runtime.trim()).unwrap()), hash);
    }
    for runtime in &RUNTIMES[1..] {
        exercise_runtime(Case::Present, runtime).await;
        exercise_runtime(Case::Paused, runtime).await;
        exercise_runtime(Case::TamperedCode, runtime).await;
    }
}
