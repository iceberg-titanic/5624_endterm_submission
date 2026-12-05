//! A strict crawler served over loopback HTTP for an external wallet, with a second local peer.
//!
//! Ignored by default: `scripts/strict_endpoint_e2e.py` starts it. The chain is synthetic and the
//! network is loopback only. It never reaches a public peer or endpoint.
//!
//! Files in `STRICT_ENDPOINT_DIR`:
//! - `ready.json`: written once serving, with the URL and the approved PolicyWallet.
//! - `received.jsonl`: one line per transaction the second peer received over RLPx.
//! - `reorg.request` (written by the harness): replace the tip with a competing block, then
//!   `reorg.done` is written. This orphans every review pinned to the old tip.
//! - `stop` (written by the harness): shut down.
use super::*;
use crate::{
    api::AppState,
    bal::{BalSync, HeadSource},
    good_peers::GoodPeers,
    network::PeerSessionInfo,
    oracle::GasOracle,
    relay::Relay,
    rpc::RpcState,
    telemetry::PeerTelemetry,
};
use super::operations::Registry;
use alloy_eips::eip2718::Encodable2718;
use dashmap::DashMap;
use futures_util::StreamExt;
use reth_network::{
    EthNetworkPrimitives, NetworkConfigBuilder, NetworkEventListenerProvider, NetworkManager,
    transactions::NetworkTransactionEvent,
};
use reth_network_api::{NetworkEvent, Peers, events::PeerEvent};
use reth_storage_api::noop::NoopProvider;
use reth_tasks::{RuntimeBuilder, RuntimeConfig, TokioConfig};
use std::path::Path;
use tokio::{sync::mpsc, time::timeout};

fn read(dir: &Path, name: &str) -> Option<String> {
    std::fs::read_to_string(dir.join(name)).ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "served for scripts/strict_endpoint_e2e.py"]
async fn serve_strict_endpoint_for_an_external_wallet() {
    let dir = std::path::PathBuf::from(std::env::var("STRICT_ENDPOINT_DIR").expect("STRICT_ENDPOINT_DIR"));
    let session: Address = std::env::var("STRICT_SESSION_ADDRESS").expect("STRICT_SESSION_ADDRESS").parse().unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let fixture = Fixture::build(Options { wallet: true, sender: Some(session), timestamp: now }).await;
    let registry = Registry::with_policy_wallets(SEPOLIA, [WALLET]);

    let executor = RuntimeBuilder::new(RuntimeConfig::default().with_tokio(TokioConfig::existing_handle(
        tokio::runtime::Handle::current(),
    )))
    .build()
    .unwrap();
    let spec = crate::chain::sepolia_spec();
    let network_config = |byte| {
        let key = secp256k1::SecretKey::from_byte_array(&[byte; 32]).unwrap();
        NetworkConfigBuilder::<EthNetworkPrimitives>::new(key, executor.clone())
            .listener_addr("127.0.0.1:0".parse().unwrap())
            .disable_discovery()
            .network_id(Some(SEPOLIA))
            .set_head(reth_chainspec::Head {
                number: fixture.tip.head.number,
                hash: spec.genesis_hash(),
                timestamp: fixture.tip.header.timestamp,
                total_difficulty: spec.paris_block_and_final_difficulty.map(|(_, td)| td).unwrap_or_default(),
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
    let (events_tx, mut events_rx) =
        reth_metrics::common::mpsc::memory_bounded_channel::<NetworkTransactionEvent>(1024 * 1024, "strict_endpoint_receiver");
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
            Arc::new(GoodPeers::load(Path::new(""))),
        )
        .await
        .unwrap(),
    );
    bal.seed_empty_block(&fixture.tip);
    let relay = Arc::new(Relay::new(SEPOLIA, true));
    let (decoded, _operations) = mpsc::unbounded_channel();
    let journal_path = fixture.path.with_extension("endpoint.sqlite3");
    let seeding = bal.clone();
    let rpc = Arc::new(
        RpcState::new(
            sender_handle.clone(),
            peers.clone(),
            decoded,
            None,
            None,
            SEPOLIA,
            SEPOLIA,
            Arc::new(PeerTelemetry::default()),
            relay.clone(),
            bal,
            Some(fixture.evm.clone()),
            Some(registry),
            &journal_path,
            crate::net::Egress::direct(),
        )
        .await
        .unwrap(),
    );

    sender_handle.add_peer(peer_id, peer_addr);
    let session_info = timeout(Duration::from_secs(10), async {
        loop {
            match sessions.next().await.expect("RLPx event stream") {
                NetworkEvent::Peer(PeerEvent::SessionEstablished(info)) if info.peer_id == peer_id => break Arc::new(info),
                NetworkEvent::ActivePeerSession { info, .. } if info.peer_id == peer_id => break Arc::new(info.into()),
                _ => {}
            }
        }
    })
    .await
    .expect("loopback RLPx handshake");
    peers.insert(
        peer_id,
        PeerSessionInfo {
            status: session_info.status.clone(),
            connected_at: Instant::now(),
            session_info,
        },
    );

    // The router a wallet talks to: the same one the binary serves.
    let app = Arc::new(AppState {
        rpc: rpc.clone(),
        tx_broadcaster: tokio::sync::broadcast::channel(8).0,
        db_pool: sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://localhost/unused").unwrap(),
        gas_oracle: Arc::new(GasOracle::new()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/rpc", listener.local_addr().unwrap());
    let guard = crate::api::Guard::new(&[], listener.local_addr().unwrap()).unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, crate::api::create_router(app, guard)).await });

    // The head stays fresh, as the beacon-driven sync would keep it.
    let view = fixture.view.clone();
    let mut current = fixture.tip.clone();
    let keep_fresh = Arc::new(tokio::sync::Mutex::new(current.clone()));
    let freshener = {
        let keep_fresh = keep_fresh.clone();
        let view = view.clone();
        tokio::spawn(async move {
            loop {
                let head = keep_fresh.lock().await.clone();
                view.confirm(head);
                tokio::time::sleep(Duration::from_secs(4)).await;
            }
        })
    };

    // The relay loop, as the binary runs it: release, record the handoff, send.
    let relay_loop = {
        let (relay, rpc, handle) = (relay.clone(), rpc.clone(), sender_handle.clone());
        tokio::spawn(async move {
            loop {
                let mut batch = relay.batch(peer_id);
                relay.retain_releasable(&mut batch);
                if !batch.is_empty() {
                    relay.note_sent(&batch);
                    handle.send_transactions(peer_id, batch);
                }
                let _ = rpc.persist_handoffs().await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
    };

    // What the second peer receives, recorded for the harness.
    let received_path = dir.join("received.jsonl");
    let receiver_log = tokio::spawn(async move {
        while let Some(event) = events_rx.recv().await {
            if let NetworkTransactionEvent::IncomingTransactions { msg, .. } = event {
                for tx in msg.0 {
                    let line = json!({"hash": tx.hash(), "raw": format!("0x{}", hex::encode(tx.encoded_2718()))});
                    let mut text = std::fs::read_to_string(&received_path).unwrap_or_default();
                    text.push_str(&format!("{line}\n"));
                    std::fs::write(&received_path, text).unwrap();
                }
            }
        }
    });

    std::fs::write(
        dir.join("ready.json"),
        json!({"url": url, "wallet": WALLET, "recipient": PRESENT, "session": session, "chainId": SEPOLIA,
            "head": fixture.tip.head.number, "peer": peer_id}).to_string(),
    )
    .unwrap();

    let mut forks = 0u64;
    let deadline = Instant::now() + Duration::from_secs(900);
    while read(&dir, "stop").is_none() && Instant::now() < deadline {
        if read(&dir, "reorg.request").is_some() {
            // A competing block replaces the tip. Reviews pinned to the old tip are orphaned.
            forks += 1;
            assert!(fixture.view.tree.reorg_to(fixture.anchor.head.hash).await);
            fixture.view.store.truncate_heads(fixture.anchor.head.number).await.unwrap();
            let fork = head(Header {
                extra_data: Bytes::from(format!("strict-endpoint-fork-{forks}").into_bytes()),
                ..fixture.tip.header.clone()
            });
            apply(&fixture.view, &fork, &fixture.raw_bal).await;
            seeding.seed_empty_block(&fork);
            *keep_fresh.lock().await = fork.clone();
            current = fork;
            let _ = std::fs::remove_file(dir.join("reorg.request"));
            std::fs::write(dir.join("reorg.done"), format!("{:#x}", current.head.hash)).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    server.abort();
    freshener.abort();
    relay_loop.abort();
    receiver_log.abort();
    sender_task.abort();
    receiver_task.abort();
    drop(rpc);
    let _ = std::fs::remove_file(&journal_path);
    fixture.cleanup().await;
}
