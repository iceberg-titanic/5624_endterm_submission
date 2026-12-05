//! Cooperative execution (plan G6; remaining-work list, section 2): a real
//! PolicyWallet `transferToken` whose token contract is absent locally and
//! cannot be had from Ethereum peers. The resolver fetches it from another
//! Iceberg participant on its own, verifies it against this participant's
//! header, and the reviewed execution equals one over state supplied
//! directly. Invalid or missing evidence refuses. Wallet-specific keys are
//! never named to a participant.
//!
//! The comparison here is with direct state through the same EVM. The
//! independent referee of G-3 (a reference node) is a separate, unpassed gate.
use super::operations::{self, Registry};
use super::strict_transfer::{self, TransferError};
use super::*;
use crate::{
    bal::{ExecHead, ServingLag, SharedAnswer, SharedSource},
    evidence::{EvidenceGroup, StorageEvidence, request::{EvidenceRequest, RequestKind}},
    flat_store::FlatStore,
    layers::LayerTree,
    proof_rpc::{ProofRpc, StateBlock},
    registry::{SharedRegistry, mapping_slot},
    snap::{
        Failure,
        tests::{Server, peer, snap_with},
    },
    state_store::{Head, StateStore},
};
use alloy_consensus::TxEip1559;
use alloy_primitives::{KECCAK256_EMPTY, keccak256};
use alloy_trie::TrieAccount;
use reth_eth_wire::snap::SnapProtocolMessage;
use std::time::Duration;

const SEPOLIA: u64 = 11_155_111;
const WALLET: Address = Address::repeat_byte(0x90);
const RECIPIENT: Address = Address::repeat_byte(0x91);
const OWNER: Address = Address::repeat_byte(0x92);
const TOKEN: Address = Address::repeat_byte(0xa2);
const SENDER: Address = Address::repeat_byte(0x11);
const BENEFICIARY: Address = Address::repeat_byte(0xcb);
const WALLET_BALANCE: u64 = 1_000_000;
const TOKEN_BALANCE: u64 = 1_000;
const AMOUNT: u64 = 250;
/// `tokenLimits` in the integrated W-1 layout.
const TOKEN_LIMITS_SLOT: u64 = 11;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Evidence {
    Honest,
    Tampered,
    Unavailable,
    /// No participant is configured at all.
    NoParticipants,
    /// No participant: the evidence arrives in a file (plan E-7), honest or forged.
    File,
    ForgedFile,
    /// A file whose request names a bound this participant does not hold, or asks something else.
    FileWrongBound,
    FileOtherQuestion,
}

impl Evidence {
    fn by_file(self) -> bool {
        matches!(self, Self::File | Self::ForgedFile | Self::FileWrongBound | Self::FileOtherQuestion)
    }
}

/// What Ethereum peers refuse to serve about the token.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Blocked {
    Everything,
    /// Only its bytecode: a storage proof needs the account from the same peers.
    Code,
    Nothing,
}

struct Participant {
    whole: EvidenceGroup,
    account: EvidenceGroup,
    evidence: Evidence,
    requests: Mutex<Vec<EvidenceRequest>>,
    invalid: AtomicU64,
}

impl SharedSource for Participant {
    fn fetch(&self, request: EvidenceRequest) -> futures_util::future::BoxFuture<'_, Vec<SharedAnswer>> {
        self.requests.lock().unwrap().push(request.clone());
        let mut group = if request.kind == RequestKind::Whole { self.whole.clone() } else { self.account.clone() };
        let answer = match self.evidence {
            Evidence::Unavailable | Evidence::NoParticipants => Err(("unavailable_anchor".to_owned(), String::new())),
            Evidence::File | Evidence::ForgedFile | Evidence::FileWrongBound | Evidence::FileOtherQuestion => Err(("unavailable_anchor".to_owned(), String::new())),
            Evidence::Honest => Ok(group),
            Evidence::Tampered => {
                // One changed storage value, or one extra code byte.
                match &mut group.storage {
                    StorageEvidence::Whole(slots) => slots[0].1 += U256::from(1),
                    _ => group.code = group.code.map(|code| [code.as_ref(), &[0u8]].concat().into()),
                }
                Ok(group)
            }
        };
        Box::pin(async move { vec![SharedAnswer { participant: "participant-1".into(), answer }] })
    }

    fn report_invalid(&self, _: &str) {
        self.invalid.fetch_add(1, Ordering::SeqCst);
    }
}

fn word(address: Address) -> U256 {
    U256::from_be_slice(address.as_slice())
}

fn draft() -> TxEip1559 {
    let mut input = keccak256("transferToken(address,address,uint256)")[..4].to_vec();
    for argument in [word(TOKEN), word(RECIPIENT), U256::from(AMOUNT)] {
        input.extend(argument.to_be_bytes::<32>());
    }
    TxEip1559 {
        chain_id: SEPOLIA,
        nonce: 4,
        // Creating storage is expensive under Sepolia's current rules (two new slots here).
        gas_limit: 3_000_000,
        max_fee_per_gas: 100,
        max_priority_fee_per_gas: 1,
        to: TxKind::Call(WALLET),
        input: input.into(),
        ..Default::default()
    }
}

struct Run {
    result: Result<(strict_transfer::ReviewedExecution, strict_transfer::ReviewedExecution, strict_transfer::Dependencies), TransferError>,
    requests: Vec<EvidenceRequest>,
    invalid: u64,
    /// Requests Ethereum peers were sent that name the token (account, storage or code).
    upstream_token_requests: usize,
    /// The report of importing the evidence file, when there was one.
    file: Option<Value>,
}

async fn run(coverage: &str, evidence: Evidence, blocked: Blocked) -> Run {
    // A recent block: imported evidence is checked against the anchor age limit by the wall clock.
    let timestamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() - 30;
    let wallet_code = Bytes::from(hex::decode(include_str!("../testdata/policy_wallet_iceberg_w1_5e18d6e.hex").trim()).unwrap());
    let token_code = Bytes::from(hex::decode(include_str!("../testdata/mock_token_runtime.hex").trim()).unwrap());
    let limits = mapping_slot(TOKEN, U256::from(TOKEN_LIMITS_SLOT));
    let wallet_slots = vec![
        (U256::ZERO, word(OWNER)),
        (U256::from(1), word(SENDER) | (U256::from(timestamp + 600) << 160)),
        (U256::from(2), U256::from(10_000) | (U256::from(50_000) << 128)),
        (mapping_slot(RECIPIENT, U256::from(3)), U256::from(1)),
        // perTx 500, daily 2000 token units.
        (limits, U256::from(500) | (U256::from(2_000) << 128)),
    ];
    let token_slots = vec![(mapping_slot(WALLET, U256::ZERO), U256::from(TOKEN_BALANCE))];
    let sender = TrieAccount { balance: U256::from(10u64.pow(18)), nonce: draft().nonce, ..Default::default() };
    let server = Arc::new(
        Server::new(WALLET, wallet_slots.iter().map(|(slot, value)| (slot_key(*slot), *value)).collect(), 12_000_000)
            .with_contract(U256::from(WALLET_BALANCE), wallet_code.clone())
            .with_other_contract(TOKEN, token_slots.iter().map(|(slot, value)| (slot_key(*slot), *value)).collect(), U256::ZERO, token_code.clone())
            .with_accounts([
                (account_key(SENDER), sender),
                (account_key(RECIPIENT), TrieAccount { balance: U256::from(100), ..Default::default() }),
                (B256::repeat_byte(0xff), TrieAccount { balance: U256::from(1), ..Default::default() }),
            ]),
    );
    let token_key = account_key(TOKEN);
    let token_code_hash = keccak256(&token_code);
    let names_token = move |request: &SnapProtocolMessage, all: bool| match request {
        SnapProtocolMessage::GetAccountRange(range) => all && range.starting_hash == token_key,
        SnapProtocolMessage::GetStorageRanges(ranges) => all && ranges.account_hashes.contains(&token_key),
        SnapProtocolMessage::GetByteCodes(codes) => codes.hashes.contains(&token_code_hash),
        _ => false,
    };
    let (snap, transport) = snap_with(
        vec![(peer(1), 2)],
        Arc::new({
            let server = server.clone();
            move |_, request| {
                let refused = match blocked {
                    Blocked::Everything => names_token(request, true),
                    Blocked::Code => names_token(request, false),
                    Blocked::Nothing => false,
                };
                let reply = if refused { Err(Failure::Transport("Ethereum peers do not serve the token".into())) } else { server.answer(request, 64) };
                (Duration::ZERO, reply)
            }
        }),
    );
    let proofs = Arc::new(
        ProofRpc::new(vec![], crate::net::Egress::direct().client(crate::net::Purpose::Provider, Duration::from_secs(30)), SEPOLIA, (0, 0)).unwrap().with_snap(snap),
    );
    let path = std::env::temp_dir().join(format!("cooperative-{}.sqlite3", rand::random::<u64>()));
    let store = Arc::new(StateStore::open(&path, SEPOLIA).await.unwrap());
    let flat = Arc::new(FlatStore::open(store.pool(), store.writer(), SEPOLIA, u64::MAX, Default::default()).await.unwrap());
    let tree = Arc::new(LayerTree::new(flat.clone(), 4));
    let view = Arc::new(StateView::new(store.clone(), tree, flat, proofs, ServingLag::uniform(1)));
    let header = Header {
        number: server.block.number,
        state_root: server.block.state_root,
        timestamp: timestamp,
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
    view.set_head_time(Box::new(move || Some(timestamp)));
    view.confirm(ExecHead { head, header: header.clone() });

    // The other participant's holdings: acquired by it from a source this
    // participant cannot reach, at the block both authenticate.
    let (replica_snap, _) = snap_with(vec![(peer(9), 2)], Arc::new({
        let server = server.clone();
        move |_, request| (Duration::ZERO, server.answer(request, 64))
    }));
    let block = StateBlock { number: head.number, hash: head.hash, state_root: header.state_root };
    let mut whole = replica_snap.evidence_group(TOKEN, &[], Some(crate::snap::MAX_STORAGE), block).await.unwrap();
    let mut account = replica_snap.evidence_group(TOKEN, &[], None, block).await.unwrap();
    whole.code = Some(token_code.clone());
    account.code = Some(token_code.clone());
    let participant = Arc::new(Participant { whole, account, evidence, requests: Default::default(), invalid: Default::default() });
    if evidence != Evidence::NoParticipants && !evidence.by_file() {
        view.set_shared_source(participant.clone());
    }
    view.set_registry(Arc::new(SharedRegistry::parse(&format!(r#"{{"version": 1, "chainId": 11155111, "contracts": [
        {{"name": "token", "role": "token", "address": "{TOKEN:#x}", "coverage": "{coverage}", "codeHash": "{token_code_hash}"}}
    ], "derivation": {{"maxMappingIndex": 16, "structOffsets": 1}}}}"#)).unwrap()));

    struct NoHistory;
    impl Ancestors for NoHistory {
        fn block_hash(&self, _: u64) -> futures_util::future::BoxFuture<'_, anyhow::Result<B256>> {
            Box::pin(async { anyhow::bail!("no history in this fixture") })
        }
    }
    // The file carrier: this participant writes its request, the other answers
    // from its holdings, and the bundle comes back as a file.
    let mut file = None;
    if evidence.by_file() {
        let mut request = view.evidence_request(TOKEN, true, &[]).unwrap();
        let mut group = participant.whole.clone();
        match evidence {
            Evidence::ForgedFile => {
                if let StorageEvidence::Whole(slots) = &mut group.storage { slots[0].1 += U256::from(1) }
            }
            Evidence::FileWrongBound => request.anchor_upper_bound = B256::repeat_byte(0x99),
            Evidence::FileOtherQuestion => request.kind = RequestKind::Point,
            _ => {}
        }
        let carried = std::env::temp_dir().join(format!("evidence-bundle-{}.json", rand::random::<u64>()));
        std::fs::write(&carried, serde_json::to_vec(&json!({"version": 1, "entries": [{"request": request, "group": group}]})).unwrap()).unwrap();
        let bundle: Value = serde_json::from_slice(&std::fs::read(&carried).unwrap()).unwrap();
        let _ = std::fs::remove_file(&carried);
        file = Some(view.import_bundle(&bundle).await);
    }
    let local = LocalEvm::new(view.clone(), Arc::new(NoHistory), crate::chain::sepolia_spec(), SEPOLIA, 0, Duration::from_secs(10), false);
    let registry = Registry::with_policy_wallets(SEPOLIA, [WALLET]);
    let prepared = strict_transfer::prepare_operation(&local, &registry, SENDER, draft()).await;
    let result = match prepared {
        Err(error) => Err(error),
        Ok(prepared) => {
            assert_eq!(prepared.operation(), "policy_wallet_token_transfer_v1");
            prepared.validate().unwrap();
            // The same transaction over state written down directly: no
            // resolver, no proofs, no peers.
            let mut direct = operations::PreparedState::default();
            let plain = |account: &TrieAccount| AccountInfo::new(account.balance, account.nonce, KECCAK256_EMPTY, Bytecode::default());
            direct.accounts.insert(SENDER, Some(plain(&sender)));
            direct.accounts.insert(RECIPIENT, Some(plain(&TrieAccount { balance: U256::from(100), ..Default::default() })));
            direct.accounts.insert(BENEFICIARY, None);
            direct.accounts.insert(WALLET, Some(AccountInfo::new(U256::from(WALLET_BALANCE), 1, keccak256(&wallet_code), Bytecode::new_raw(wallet_code.clone()))));
            direct.accounts.insert(TOKEN, Some(AccountInfo::new(U256::ZERO, 1, token_code_hash, Bytecode::new_raw(token_code.clone()))));
            for slot in 0..=17u64 {
                direct.storage.insert((WALLET, U256::from(slot)), U256::ZERO);
            }
            direct.storage.insert((WALLET, limits + U256::from(1)), U256::ZERO);
            direct.storage.extend(wallet_slots.iter().map(|(slot, value)| ((WALLET, *slot), *value)));
            direct.storage.insert((TOKEN, mapping_slot(RECIPIENT, U256::ZERO)), U256::ZERO);
            direct.storage.extend(token_slots.iter().map(|(slot, value)| ((TOKEN, *slot), *value)));
            let expected = strict_transfer::execute_transfer(&local, &prepared.with_state(direct)).expect("the fixture's own state executes");
            let reviewed = strict_transfer::execute_transfer(&local, &prepared).unwrap_or_else(|error| panic!("{error:?} with {:?}", prepared.dependencies()));
            Ok((reviewed, expected, prepared.dependencies().clone()))
        }
    };
    let upstream_token_requests = transport.log.lock().unwrap().iter().filter(|(_, request)| names_token(request, true)).count();
    let outcome = Run {
        result,
        requests: participant.requests.lock().unwrap().clone(),
        invalid: participant.invalid.load(Ordering::SeqCst),
        upstream_token_requests,
        file,
    };
    drop(local);
    drop(view);
    store.close().await;
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    outcome
}

#[tokio::test]
async fn a_shared_dependency_comes_from_a_participant_alone_and_matches_direct_state() {
    let outcome = run("whole", Evidence::Honest, Blocked::Everything).await;
    let (reviewed, expected, dependencies) = outcome.result.unwrap();
    assert_eq!(reviewed, expected, "the reviewed execution equals the one over direct state");
    assert!(reviewed.gas_used > 21_000 && reviewed.estimate >= reviewed.gas_used);
    println!("token transfer under Sepolia's current rules: {} gas used, {} estimated; {dependencies:?}", reviewed.gas_used, reviewed.estimate);
    // The token came from the participant: its account, and with it the whole storage.
    assert_eq!(dependencies.from_participants, vec![TOKEN]);
    assert!(dependencies.iceberg >= 1 && dependencies.rounds >= 1, "{dependencies:?}");
    assert_eq!(outcome.upstream_token_requests, 0, "Ethereum peers were never asked for the token");
    // One request, naming the account only: whole storage, no slot.
    assert_eq!(outcome.requests.len(), 1);
    assert_eq!(outcome.requests[0].account.0, account_key(TOKEN));
    assert_eq!(outcome.requests[0].kind, RequestKind::Whole);
    assert!(outcome.requests[0].slots.is_empty());
    assert_eq!(outcome.invalid, 0);
}

#[tokio::test]
async fn invalid_or_missing_participant_evidence_refuses_when_nobody_else_has_the_state() {
    for coverage in ["whole", "account"] {
        let tampered = run(coverage, Evidence::Tampered, Blocked::Everything).await;
        assert!(matches!(tampered.result, Err(TransferError::PeerData(address, _)) if address == TOKEN), "{coverage}");
        assert_eq!(tampered.invalid, 1, "{coverage}: invalid evidence counts against the participant");
        assert!(tampered.upstream_token_requests > 0, "{coverage}: Ethereum peers were tried next and refused");
    }
    let missing = run("whole", Evidence::Unavailable, Blocked::Everything).await;
    assert!(matches!(missing.result, Err(TransferError::PeerData(address, _)) if address == TOKEN));
    assert_eq!(missing.invalid, 0, "an unavailable anchor is not invalid evidence");
}

#[tokio::test]
async fn wallet_specific_slots_are_never_named_to_a_participant() {
    // Account coverage: the participant may supply the token's account and code,
    // and Ethereum peers do not have the code. The balance slots are derived
    // from the wallet and the recipient, so they come from Ethereum peers.
    let outcome = run("account", Evidence::Honest, Blocked::Code).await;
    let (reviewed, expected, dependencies) = outcome.result.unwrap();
    assert_eq!(reviewed, expected);
    assert_eq!(dependencies.from_participants, vec![TOKEN]);
    assert!(dependencies.wallet_specific >= 2 && dependencies.ethereum >= 2, "{dependencies:?}");
    assert!(!outcome.requests.is_empty());
    for request in &outcome.requests {
        assert_eq!(request.account.0, account_key(TOKEN), "only the registered contract is named");
        assert_eq!(request.kind, RequestKind::Point);
        assert!(request.slots.is_empty(), "no slot is named");
    }
    // Even with whole coverage, a wallet-derived slot found missing later is not sent to a participant:
    // the request above is by account, and classification puts privacy first (registry tests).
}

#[tokio::test]
async fn without_participants_the_operation_runs_from_ethereum_peers_alone() {
    let outcome = run("whole", Evidence::NoParticipants, Blocked::Nothing).await;
    let (reviewed, expected, dependencies) = outcome.result.unwrap();
    assert_eq!(reviewed, expected);
    assert_eq!((dependencies.iceberg, dependencies.from_participants.len()), (0, 0));
    assert!(outcome.requests.is_empty());
    assert!(outcome.upstream_token_requests > 0);
    // And with participants configured but silent, Ethereum peers still serve it.
    let fallback = run("whole", Evidence::Unavailable, Blocked::Nothing).await;
    let (reviewed, expected, dependencies) = fallback.result.unwrap();
    assert_eq!(reviewed, expected);
    assert_eq!(dependencies.iceberg, 0);
}

#[tokio::test]
async fn evidence_carried_in_a_file_is_verified_like_any_other_and_forgeries_are_refused() {
    // Ethereum peers refuse the token, and no participant is connected: the file is the only source.
    let outcome = run("whole", Evidence::File, Blocked::Everything).await;
    let report = outcome.file.unwrap();
    assert_eq!((report["accepted"].as_u64(), report["refused"].as_array().map(Vec::len)), (Some(1), Some(0)), "{report}");
    let (reviewed, expected, dependencies) = outcome.result.unwrap();
    assert_eq!(reviewed, expected);
    // Imported before the operation: by then it is verified local state.
    assert_eq!((dependencies.iceberg, dependencies.ethereum > 0), (0, true), "{dependencies:?}");
    assert_eq!(outcome.upstream_token_requests, 0);
    assert!(outcome.requests.is_empty());

    for (evidence, class) in [
        (Evidence::ForgedFile, "invalid"),
        (Evidence::FileWrongBound, "anchor_not_held"),
        (Evidence::FileOtherQuestion, "unbound"),
    ] {
        let outcome = run("whole", evidence, Blocked::Everything).await;
        let report = outcome.file.unwrap();
        assert_eq!(report["accepted"], 0, "{evidence:?}: {report}");
        assert_eq!(report["refused"][0]["class"], class, "{evidence:?}: {report}");
        assert!(matches!(outcome.result, Err(TransferError::PeerData(address, _)) if address == TOKEN), "{evidence:?}");
    }
}

/// Deployment cost of the integrated W-1 wallet under the rules Sepolia runs
/// now. Compiler gas reports use older rules and understate it; funding for
/// the deployment is planned from this number.
#[test]
fn deployment_gas_of_the_integrated_wallet_under_current_rules() {
    let timestamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let header = Header {
        number: 12_000_000,
        timestamp,
        beneficiary: BENEFICIARY,
        gas_limit: 200_000_000,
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
    let spec = crate::chain::sepolia_spec();
    for (name, creation) in [
        ("bare", include_str!("../testdata/policy_wallet_w1_create_bare.hex")),
        ("one-transaction setup (session, 3 recipients, guardian, 2 tokens, router, 1 pair)", include_str!("../testdata/policy_wallet_w1_create_setup.hex")),
    ] {
        let initcode = Bytes::from(hex::decode(creation.trim()).unwrap());
        let gas = strict_transfer::measure_creation(&spec, &header, SENDER, initcode, 150_000_000).unwrap();
        println!("W-1 deployment, {name}: {gas} gas");
        assert!(gas > 4_000_000, "{name}: {gas}");
    }
}
