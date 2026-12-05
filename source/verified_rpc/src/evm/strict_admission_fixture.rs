use super::operations::Registry;
use super::*;
use crate::{
    bal::{BalSync, HeadSource},
    good_peers::GoodPeers,
    network::PeerSessionInfo,
    relay::Relay,
    rpc::{self, RpcState},
    submissions::Submissions,
    telemetry::PeerTelemetry,
};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::Signature;
use dashmap::DashMap;
use futures_util::StreamExt;
use reth_network::{
    EthNetworkPrimitives, NetworkConfigBuilder, NetworkEventListenerProvider, NetworkManager,
    transactions::NetworkTransactionEvent,
};
use reth_network_api::{NetworkEvent, Peers, events::PeerEvent};
use reth_primitives::TransactionSigned;
use reth_storage_api::noop::NoopProvider;
use reth_tasks::{RuntimeBuilder, RuntimeConfig, TokioConfig};
use secp256k1::Message;
use tokio::{sync::mpsc, time::timeout};

fn signed(draft: TxEip1559, key: &SecretKey) -> TransactionSigned {
    let message = Message::from_digest(draft.signature_hash().0);
    let (parity, bytes) = SECP256K1
        .sign_ecdsa_recoverable(&message, key)
        .serialize_compact();
    let signature = Signature::from_scalars_and_parity(
        B256::from_slice(&bytes[..32]),
        B256::from_slice(&bytes[32..]),
        i32::from(parity) == 1,
    );
    TransactionSigned::Eip1559(draft.into_signed(signature))
}

async fn call(rpc: &Arc<RpcState>, method: &str, params: Value) -> Value {
    rpc::request(
        rpc,
        &json!({"jsonrpc":"2.0", "id":1, "method":method, "params":params}),
        "rpc",
    )
    .await
    .unwrap()
}

async fn raw(rpc: &Arc<RpcState>, tx: &TransactionSigned) -> Value {
    call(
        rpc,
        "eth_sendRawTransaction",
        json!([format!("0x{}", hex::encode(tx.encoded_2718()))]),
    )
    .await
}

async fn review(rpc: &Arc<RpcState>, fixture: &Fixture, draft: &TxEip1559) -> Value {
    let response = call(
        rpc,
        "crawler_prepareTransfer",
        json!([fixture.sender, draft]),
    )
    .await;
    assert_eq!(
        response["result"]["signingHash"],
        json!(draft.signature_hash()),
        "{response}"
    );
    assert_eq!(response["result"]["draft"], json!(draft));
    let check = call(rpc, "crawler_validateTransferReview",
        json!([fixture.sender, draft.signature_hash(), response["result"]["blockHash"]])).await;
    assert_eq!(check["result"], true, "{check}");
    assert_refused(call(rpc, "crawler_validateTransferReview",
        json!([fixture.sender, draft.signature_hash(), B256::ZERO])).await, "No matching");
    response["result"].clone()
}

fn assert_refused(value: Value, reason: &str) {
    assert!(
        value["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains(reason)),
        "{value}"
    );
}

#[tokio::test]
async fn raw_submissions_require_a_live_review_and_relay_once_to_a_loopback_peer() {
    admission(false).await;
}

#[tokio::test]
async fn policy_wallet_raw_submissions_require_a_live_review_and_relay_once_to_a_loopback_peer() {
    admission(true).await;
}

/// The reviewed draft: a plain transfer to `PRESENT`, or the wallet paying `PRESENT`.
fn reviewed(wallet: bool) -> TxEip1559 {
    if !wallet {
        return draft(PRESENT);
    }
    let mut input = super::operations::POLICY_WALLET_EXECUTE.to_vec();
    input.extend(U256::from_be_slice(PRESENT.as_slice()).to_be_bytes::<32>());
    input.extend(U256::from(5_000).to_be_bytes::<32>());
    TxEip1559 { to: TxKind::Call(WALLET), value: U256::ZERO, input: input.into(), gas_limit: 180_000, ..draft(PRESENT) }
}

async fn admission(wallet: bool) {
    let registry = if wallet {
        Registry::with_policy_wallets(SEPOLIA, [WALLET])
    } else {
        Registry::transfers_only(SEPOLIA)
    };
    let fixture = if wallet { Fixture::with_wallet().await } else { Fixture::new().await };
    let executor = RuntimeBuilder::new(RuntimeConfig::default().with_tokio(
        TokioConfig::existing_handle(tokio::runtime::Handle::current()),
    ))
    .build()
    .unwrap();
    let spec = crate::chain::sepolia_spec();
    let network_config = |byte| {
        let key = SecretKey::from_byte_array(&[byte; 32]).unwrap();
        NetworkConfigBuilder::<EthNetworkPrimitives>::new(key, executor.clone())
            .listener_addr("127.0.0.1:0".parse().unwrap())
            .disable_discovery()
            .network_id(Some(SEPOLIA))
            .set_head(reth_chainspec::Head {
                number: fixture.tip.head.number,
                hash: spec.genesis_hash(),
                timestamp: fixture.tip.header.timestamp,
                total_difficulty: spec
                    .paris_block_and_final_difficulty
                    .map(|(_, td)| td)
                    .unwrap_or_default(),
                ..Default::default()
            })
            .build(NoopProvider::<ChainSpec>::new(spec.clone()))
    };
    let sender_net = NetworkManager::new(network_config(0x11)).await.unwrap();
    let mut receiver_net = NetworkManager::new(network_config(0x12)).await.unwrap();
    let peer_id = *receiver_net.peer_id();
    let peer_addr = receiver_net.local_addr();
    assert!(peer_addr.ip().is_loopback());
    let sender_handle = sender_net.handle().clone();
    let (events_tx, mut events_rx) = reth_metrics::common::mpsc::memory_bounded_channel::<
        NetworkTransactionEvent,
    >(1024 * 1024, "strict_loopback_receiver");
    receiver_net.set_transactions(events_tx);
    let mut sessions = sender_handle.event_listener();
    let sender_task = tokio::spawn(sender_net);
    let receiver_task = tokio::spawn(receiver_net);
    let peers = Arc::new(DashMap::new());
    let bal = Arc::new(
        BalSync::new(
            fixture.view.clone(),
            sender_handle.clone(),
            peers.clone(),
            crate::net::Egress::direct().client(crate::net::Purpose::Provider, std::time::Duration::from_secs(30)),
            None,
            SEPOLIA,
            4,
            &[],
            HeadSource::Provider,
            Arc::new(GoodPeers::load(std::path::Path::new(""))),
        )
        .await
        .unwrap(),
    );
    let relay = Arc::new(Relay::new(SEPOLIA, true));
    let (decoded, mut operations) = mpsc::unbounded_channel();
    let journal_path = fixture.path.with_extension("submissions.sqlite3");
    let rpc = Arc::new(
        RpcState::new(
            sender_handle.clone(),
            peers.clone(),
            decoded.clone(),
            None,
            None,
            SEPOLIA,
            SEPOLIA,
            Arc::new(PeerTelemetry::default()),
            relay.clone(),
            bal.clone(),
            Some(fixture.evm.clone()),
            Some(registry.clone()),
            &journal_path,
            crate::net::Egress::direct(),
        )
        .await
        .unwrap(),
    );

    // A refusal to answer from local state carries structured data, so clients
    // decide on it rather than on the message: a read at another block will
    // not change; an account the peers could not prove in time may.
    let older = call(&rpc, "eth_getBalance", json!([fixture.sender, "0x1"])).await;
    assert_eq!(older["error"]["data"], json!({"reason": "unavailable_locally", "detail": "other_block", "retryable": false}), "{older}");
    let unproven = call(&rpc, "eth_getBalance", json!([UNKNOWN, "latest"])).await;
    assert_eq!(unproven["error"]["data"]["reason"], "unavailable_locally", "{unproven}");
    assert_eq!(unproven["error"]["data"]["retryable"], true, "{unproven}");
    assert_eq!(call(&rpc, "eth_getBalance", json!([fixture.sender, "latest"])).await["error"], Value::Null);

    let reviewed_draft = reviewed(wallet);
    // Readiness answers without issuing a review.
    let readiness = call(&rpc, "crawler_operationReadiness", json!([fixture.sender, &reviewed_draft])).await;
    assert_eq!(readiness["result"]["state"], "ready", "{readiness}");
    assert_eq!(
        readiness["result"]["operation"],
        if wallet { "policy_wallet_execute_v1" } else { "eth_transfer_v1" }
    );
    assert_refused(
        call(&rpc, "crawler_validateTransferReview",
            json!([fixture.sender, reviewed_draft.signature_hash(), readiness["result"]["blockHash"]])).await,
        "No matching",
    );
    let unsupported_draft = TxEip1559 {
        to: TxKind::Call(Address::repeat_byte(0x55)),
        input: Bytes::from_static(&[1, 2, 3]),
        ..reviewed_draft.clone()
    };
    let unsupported = call(&rpc, "crawler_operationReadiness", json!([fixture.sender, unsupported_draft])).await;
    assert_eq!(unsupported["result"]["state"], "unsupported", "{unsupported}");
    assert_eq!(unsupported["result"]["reason"], "unsupported_scope");
    // Declared operations are prepared ahead of any wallet request.
    use super::operations::watch_draft;
    let (to, wallet_recipient) = if wallet { (WALLET, Some(PRESENT)) } else { (PRESENT, None) };
    rpc.set_watch(vec![
        (fixture.sender, watch_draft(SEPOLIA, to, wallet_recipient)),
        (fixture.sender, watch_draft(SEPOLIA, Address::repeat_byte(0x55), Some(PRESENT))),
    ]);
    assert_eq!(call(&rpc, "crawler_watchedOperations", json!([])).await["result"], json!([]));
    rpc.run_watch_cycle().await;
    let watched = call(&rpc, "crawler_watchedOperations", json!([])).await["result"].clone();
    assert_eq!(watched[0]["state"], "ready", "{watched}");
    assert_eq!(watched[0]["blockHash"], readiness["result"]["blockHash"]);
    assert_eq!(watched[1]["state"], "unsupported", "{watched}");
    assert_eq!(watched[1]["reason"], "unsupported_scope");
    rpc.set_watch(vec![]);
    let matching = signed(reviewed_draft.clone(), &fixture.key);
    assert_refused(raw(&rpc, &matching).await, "No matching");
    let expired_draft = TxEip1559 {
        max_priority_fee_per_gas: 1,
        ..reviewed_draft.clone()
    };
    let expired = signed(expired_draft.clone(), &fixture.key);
    review(&rpc, &fixture, &expired_draft).await;
    tokio::time::pause();
    tokio::time::advance(REVIEW_TTL + Duration::from_secs(1)).await;
    tokio::time::resume();
    assert_refused(raw(&rpc, &expired).await, "expired_review");

    sender_handle.add_peer(peer_id, peer_addr);
    let session = timeout(Duration::from_secs(5), async {
        loop {
            let event = sessions.next().await.expect("RLPx event stream");
            match event {
                NetworkEvent::Peer(PeerEvent::SessionEstablished(info))
                    if info.peer_id == peer_id =>
                {
                    break Arc::new(info);
                }
                NetworkEvent::ActivePeerSession { info, .. } if info.peer_id == peer_id => {
                    break Arc::new(info.into());
                }
                _ => {}
            }
        }
    })
    .await
    .expect("loopback RLPx handshake");
    peers.insert(
        peer_id,
        PeerSessionInfo {
            status: session.status.clone(),
            connected_at: Instant::now(),
            session_info: session,
        },
    );
    assert_refused(raw(&rpc, &expired).await, "expired_review");
    let unreviewed = signed(
        TxEip1559 {
            max_priority_fee_per_gas: 4,
            ..reviewed_draft.clone()
        },
        &fixture.key,
    );
    assert_refused(raw(&rpc, &unreviewed).await, "No matching");
    // Even past the RPC layer, the relay itself refuses an unreviewed local transaction.
    assert!(relay.stage(Arc::new(unreviewed.clone())).unwrap_err().contains("unreviewed"));

    let orphan_draft = TxEip1559 {
        max_priority_fee_per_gas: 3,
        ..reviewed_draft.clone()
    };
    let orphan_draft_hash = orphan_draft.signature_hash();
    let orphan = Arc::new(signed(orphan_draft.clone(), &fixture.key));
    review(&rpc, &fixture, &orphan_draft).await;
    let staged = Arc::new(
        strict_transfer::prepare_operation(&fixture.evm, &registry, fixture.sender, orphan_draft)
            .await
            .unwrap(),
    );
    let pending_relay = Relay::new(SEPOLIA, true);
    pending_relay
        .stage_reviewed(orphan.clone(), staged)
        .unwrap();
    assert!(pending_relay.activate_reviewed(*orphan.hash()));
    // The readiness worker has run once for the pin that is about to be orphaned.
    rpc.set_watch(vec![(fixture.sender, super::operations::watch_draft(SEPOLIA, to, wallet_recipient))]);
    rpc.run_watch_cycle().await;
    let before_cycle = call(&rpc, "crawler_watchedOperations", json!([])).await["result"][0].clone();
    assert_eq!(before_cycle["state"], "ready", "{before_cycle}");
    let mut selected_before_reorg = pending_relay.batch(peer_id);
    assert_eq!(selected_before_reorg.len(), 1);
    assert!(fixture.view.tree.reorg_to(fixture.anchor.head.hash).await);
    fixture
        .view
        .store
        .truncate_heads(fixture.anchor.head.number)
        .await
        .unwrap();
    let fork = head(Header {
        extra_data: Bytes::from_static(b"strict-admission-fork"),
        ..fixture.tip.header.clone()
    });
    apply(&fixture.view, &fork, &fixture.raw_bal).await;
    assert_refused(raw(&rpc, &orphan).await, "orphaned_pin");
    // Between worker cycles the last report still says `ready` for the old block, but it authorizes
    // nothing: validation and submission look at the live pin, and the next cycle moves to the new head.
    let between = call(&rpc, "crawler_watchedOperations", json!([])).await["result"][0].clone();
    assert_eq!(between["blockHash"], before_cycle["blockHash"]);
    assert_refused(
        call(&rpc, "crawler_validateTransferReview", json!([fixture.sender, orphan_draft_hash, between["blockHash"]])).await,
        "orphaned_pin",
    );
    rpc.run_watch_cycle().await;
    let after_cycle = call(&rpc, "crawler_watchedOperations", json!([])).await["result"][0].clone();
    assert_eq!(after_cycle["state"], "ready");
    assert_ne!(after_cycle["blockHash"], before_cycle["blockHash"]);
    rpc.set_watch(vec![]);
    pending_relay.retain_releasable(&mut selected_before_reorg);
    assert!(selected_before_reorg.is_empty());
    assert!(pending_relay.batch(peer_id).is_empty());
    assert!(pending_relay.serve(peer_id, &[*orphan.hash()]).is_empty());

    let checked = review(&rpc, &fixture, &reviewed_draft).await;
    assert_eq!(checked["blockHash"], json!(fork.head.hash));
    let mutated = signed(
        TxEip1559 {
            gas_limit: 299_999,
            ..reviewed_draft.clone()
        },
        &fixture.key,
    );
    let wrong_key = SecretKey::from_byte_array(&[0x43; 32]).unwrap();
    let wrong_signer = signed(reviewed_draft.clone(), &wrong_key);
    assert_refused(raw(&rpc, &mutated).await, "No matching");
    assert_refused(raw(&rpc, &wrong_signer).await, "No matching");
    assert_refused(
        call(&rpc, "crawler_setRelay", json!([false])).await,
        "guarded relay",
    );

    let journal = Submissions::open(&journal_path).await.unwrap();
    assert_eq!(journal.list(SEPOLIA, 0, 50).await.unwrap()["total"], 0);
    assert!(
        relay
            .serve(
                peer_id,
                &[
                    *expired.hash(),
                    *orphan.hash(),
                    *mutated.hash(),
                    *wrong_signer.hash(),
                    *unreviewed.hash()
                ]
            )
            .is_empty()
    );
    assert!(relay.batch(peer_id).is_empty());
    assert!(
        timeout(Duration::from_millis(100), events_rx.recv())
            .await
            .is_err()
    );

    // Drop the first RPC response and race a retry with it.
    let (_, retry) = tokio::join!(raw(&rpc, &matching), raw(&rpc, &matching));
    assert_eq!(retry["result"], json!(matching.hash()), "{retry}");
    let mut batch = relay.batch(peer_id);
    relay.retain_releasable(&mut batch);
    assert_eq!(batch.len(), 1);
    relay.note_sent(&batch);
    sender_handle.send_transactions(peer_id, batch);
    let event = timeout(Duration::from_secs(5), events_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let NetworkTransactionEvent::IncomingTransactions { msg, .. } = event else {
        panic!("expected transaction body");
    };
    assert_eq!(msg.0.len(), 1);
    assert_eq!(msg.0[0].encoded_2718(), matching.encoded_2718());
    assert_eq!(operations.try_recv().unwrap().hash(), matching.hash());
    assert!(operations.try_recv().is_err());
    assert!(relay.batch(peer_id).is_empty());
    assert_eq!(
        journal.list(SEPOLIA, 0, 50).await.unwrap()["transactions"][0]["attempts"],
        1
    );

    // A process that ended before the handoff was recorded: the journal says delivery is unknown.
    drop(rpc);
    let crashed_relay = Arc::new(Relay::new(SEPOLIA, true));
    let crashed = Arc::new(
        RpcState::new(
            sender_handle.clone(),
            peers.clone(),
            decoded.clone(),
            None,
            None,
            SEPOLIA,
            SEPOLIA,
            Arc::new(PeerTelemetry::default()),
            crashed_relay.clone(),
            bal.clone(),
            Some(fixture.evm.clone()),
            Some(registry.clone()),
            &journal_path,
            crate::net::Egress::direct(),
        )
        .await
        .unwrap(),
    );
    // Without a review the retry must not be acknowledged, and nothing is relayed.
    assert_refused(raw(&crashed, &matching).await, "delivery_unknown");
    assert!(crashed_relay.batch(peer_id).is_empty());
    assert_refused(raw(&crashed, &mutated).await, "nonce_occupied");
    // A fresh review of the same transaction releases it exactly once.
    review(&crashed, &fixture, &reviewed_draft).await;
    assert_eq!(raw(&crashed, &matching).await["result"], json!(matching.hash()));
    assert_eq!(operations.try_recv().unwrap().hash(), matching.hash());
    let resumed = crashed_relay.batch(peer_id);
    assert_eq!(resumed.len(), 1);
    crashed_relay.note_sent(&resumed);
    crashed.persist_handoffs().await.unwrap();
    assert_eq!(raw(&crashed, &matching).await["result"], json!(matching.hash()));
    assert!(crashed_relay.batch(peer_id).is_empty());
    drop(crashed);
    let restarted_relay = Arc::new(Relay::new(SEPOLIA, true));
    let restarted = Arc::new(
        RpcState::new(
            sender_handle,
            peers,
            decoded,
            None,
            None,
            SEPOLIA,
            SEPOLIA,
            Arc::new(PeerTelemetry::default()),
            restarted_relay.clone(),
            bal,
            Some(fixture.evm.clone()),
            Some(registry.clone()),
            &journal_path,
            crate::net::Egress::direct(),
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        raw(&restarted, &matching).await["result"],
        json!(matching.hash())
    );
    assert_refused(raw(&restarted, &mutated).await, "already owns");
    assert!(restarted_relay.batch(peer_id).is_empty());
    assert!(operations.try_recv().is_err());
    assert_eq!(journal.list(SEPOLIA, 0, 50).await.unwrap()["total"], 1);
    assert!(
        timeout(Duration::from_millis(100), events_rx.recv())
            .await
            .is_err()
    );
    sender_task.abort();
    receiver_task.abort();
    drop((restarted, journal));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", journal_path.display()));
    }
    fixture.cleanup().await;
}
