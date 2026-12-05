mod analysis;
mod api;
mod availability;
mod bal;
mod beacon;
mod chain;
mod config;
mod db;
mod dial_backoff;
mod discovery;
mod evm;
mod flat_store;
mod history;
mod icb;
mod registry;
mod footprint;
mod good_peers;
mod heal;
mod layers;
mod lifecycle;
mod materialized;
#[cfg(test)]
mod integrity_fixture;
mod net;
mod network;
mod oracle;
mod owner;
mod proof_rpc;
mod snap;
mod eth_data;
mod evidence;
mod snap_wire;
mod relay;
mod rpc;
mod rpc_metrics;
mod state_store;
mod submissions;
mod telemetry;
mod types;
mod ui;

use crate::{
    api::{ApiTransaction, AppState, create_router},
    config::{load_config, load_or_generate_key, setup_logging},
    network::{EthP2PHandler, spawn_block_poller},
    oracle::GasOracle,
    types::UiUpdate,
};
use alloy_primitives::{B256, B512, U256};
use anyhow::Result;
use dashmap::DashMap;
use futures_util::StreamExt;
use reth_chainspec::ChainSpec;
use reth_chainspec::Head;
use reth_discv4::{Discv4ConfigBuilder, NodeRecord};
use reth_network::transactions::NetworkTransactionEvent;
use reth_network::{
    EthNetworkPrimitives, NetworkConfigBuilder, NetworkEventListenerProvider, NetworkManager,
    PeersConfig, PeersInfo, config::SecretKey as RethSecretKey,
};
use reth_network_api::test_utils::PeersHandleProvider;
use reth_network_api::{PeerId, Peers};
use reth_primitives::{Block, TransactionSigned};
use reth_storage_api::noop::NoopProvider;
use reth_tasks::{RuntimeBuilder, RuntimeConfig, TokioConfig};
use secp256k1::Secp256k1;
use sqlx::postgres::PgPoolOptions;
use std::collections::{HashMap, HashSet};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::{
    signal,
    sync::{
        RwLock, broadcast,
        mpsc::{self},
    },
};
use tracing::{error, info, trace, warn};

// Flip to `true` only if you have a live PostgreSQL instance running
const ENABLE_DB_WRITES: bool = false;
/// Time allowed for each attempt of a proof lookup (short: a slow endpoint is
/// skipped, not waited on) and of a Beacon API request.
const PROOF_TIMEOUT: Duration = Duration::from_secs(6);
/// Over Tor, a proof request silent this long is sent again on another circuit,
/// and one endpoint gets at most PROOF_LIMIT: of the 15 s a lookup has, 6 s
/// remain for the next endpoint.
const PROOF_HEDGE_AFTER: Duration = Duration::from_secs(3);
const PROOF_LIMIT: Duration = Duration::from_secs(9);
const BEACON_TIMEOUT: Duration = Duration::from_secs(15);

/// Prints every detail of a received transaction to the terminal
fn print_full_transaction(
    tx_signed: &TransactionSigned,
    analysis: &analysis::TxAnalysisResult,
    block_number: Option<u64>,
    tx_count: u64,
) {
    let block_str = match block_number {
        Some(num) => format!("Mined in Block #{}", num),
        None => "Pending (Mempool)".to_string(),
    };

    let sender_str = analysis
        .sender
        .map(|s| format!("{:?}", s))
        .unwrap_or_else(|| "Unknown".to_string());

    let receiver_str = analysis
        .receiver
        .map(|r| format!("{:?}", r))
        .unwrap_or_else(|| "Contract Creation".to_string());

    let max_fee_str = analysis
        .gas_price_or_max_fee
        .map(|p| p.to_string())
        .unwrap_or_else(|| "N/A".to_string());

    let priority_fee_str = analysis
        .max_priority_fee
        .map(|p| p.to_string())
        .unwrap_or_else(|| "N/A".to_string());

    println!(
        "\n==================== [TRANSACTION #{}] ====================\n\
         📦 STATUS / BLOCK : {}\n\
         🔗 TX HASH        : {:?}\n\
         🏷️  TX TYPE        : {:?} (Private: {})\n\
         📤 FROM (SENDER)  : {}\n\
         📥 TO (RECEIVER)  : {}\n\
         💰 VALUE (WEI)    : {}\n\
         ⛽ GAS LIMIT      : {}\n\
         🔥 MAX FEE / GAS  : {} wei\n\
         ⚡ PRIORITY FEE   : {} wei\n\
         📝 INPUT SIZE     : {} bytes\n\
         🕒 FIRST SEEN AT  : {}\n\
         🔍 RAW TX DETAILS : {:?}\n\
         ===========================================================",
        tx_count,
        block_str,
        analysis.hash,
        analysis.tx_type,
        analysis.is_private,
        sender_str,
        receiver_str,
        analysis.value,
        analysis.gas_limit,
        max_fee_str,
        priority_fee_str,
        analysis.input_len,
        analysis.first_seen_at,
        tx_signed,
    );
}

/// Ctrl-C, or a service stop: SIGTERM on Unix, Ctrl-Break or console close on
/// Windows. Each one saves the peer book and the layers journal.
async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = signal::ctrl_c() => result?,
            _ = terminate.recv() => {}
        }
    }
    #[cfg(windows)]
    {
        let mut ctrl_break = signal::windows::ctrl_break()?;
        let mut close = signal::windows::ctrl_close()?;
        tokio::select! {
            result = signal::ctrl_c() => result?,
            _ = ctrl_break.recv() => {}
            _ = close.recv() => {}
        }
    }
    #[cfg(not(any(unix, windows)))]
    signal::ctrl_c().await?;
    Ok(())
}

/// Background renewal (`--renew-checkpoint`; scheduled every 4 hours while the
/// app is closed, owner decision of 4 December). Renews the saved beacon
/// checkpoint once under the light client's own rules and exits: a stale
/// checkpoint is refused, never replaced, and no endpoint is trusted on first
/// use. Skipped while this profile's crawler answers on its RPC address (it
/// renews continuously). The outcome is written next to the checkpoint
/// (`<checkpoint>.renewal.json`) for the app to show; a failure exits non-zero
/// so the scheduler records it.
async fn renew_checkpoint(config: &config::Config, egress: &Arc<net::Egress>) -> Result<()> {
    let report_path = config.beacon_checkpoint_path.with_extension("renewal.json");
    let unix = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default();
    let write = |report: serde_json::Value| {
        if let Some(parent) = report_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let temporary = report_path.with_extension("tmp");
        if let Err(error) = std::fs::write(&temporary, report.to_string()).and_then(|()| std::fs::rename(&temporary, &report_path)) {
            eprintln!("could not write {}: {error}", report_path.display());
        }
    };
    if std::net::TcpStream::connect_timeout(&config.rpc_listen_addr, Duration::from_secs(1)).is_ok() {
        write(serde_json::json!({"at_unix": unix(), "outcome": "skipped", "detail": "the crawler is running and renews the checkpoint itself"}));
        println!("skipped: the crawler is running and renews the checkpoint itself");
        return Ok(());
    }
    // Tor's availability decides whether requests use it or go direct (tor_fallback_direct): without the
    // monitor a profile with Tor on would wait for a Tor client that never comes.
    let _monitor = net::spawn(egress.clone().monitor());
    let url = config.beacon_api_url.clone().ok_or_else(|| anyhow::anyhow!("renewal needs beacon_api_url"))?;
    anyhow::ensure!(matches!(config.chain, config::Network::Sepolia), "renewal supports sepolia only");
    let checkpoint = config.beacon_checkpoint.as_deref()
        .map(|raw| raw.parse::<B256>().map_err(|_| anyhow::anyhow!("Invalid beacon_checkpoint: {raw}")))
        .transpose()?;
    let oracle = beacon::BeaconOracle::new(url, &config.beacon_api_fallback_urls,
        egress.client(net::Purpose::Beacon, BEACON_TIMEOUT), beacon::Network::sepolia(), checkpoint,
        config.beacon_checkpoint_path.clone(), false)?;
    let outcome = match tokio::time::timeout(Duration::from_secs(180), oracle.renew_once()).await {
        Ok(result) => result,
        Err(_) => Err(anyhow::anyhow!("renewal took longer than 180 s")),
    };
    match outcome {
        Ok(renewed) => {
            write(serde_json::json!({"at_unix": unix(), "outcome": "renewed", "detail": renewed}));
            println!("renewed: {renewed}");
            Ok(())
        }
        Err(error) => {
            let message = format!("{error:#}");
            write(serde_json::json!({"at_unix": unix(), "outcome": "failed", "detail": message}));
            Err(error)
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut app_config = load_config()?;
    // Provider-free: remove every execution HTTP route at construction,
    // including background head polls, proof probes and receipt lookups.
    // The Iceberg build refuses provider endpoints outright (plan AB7).
    app_config.apply_execution_rpc_policy()?;
    anyhow::ensure!(
        !app_config.strict_review_enabled || !app_config.execution_rpc_enabled,
        "strict_review_enabled requires execution_rpc_enabled = false"
    );
    setup_logging(app_config.debug_logging);
    // Every outbound HTTP request goes through this (see net.rs).
    let egress = net::Egress::new(app_config.tor()?);
    if app_config.renew_checkpoint {
        return renew_checkpoint(&app_config, &egress).await;
    }

    println!("===========================================================");
    println!("🚀 Starting Ethereum P2P Mempool Crawler (Console Mode)...");
    println!("===========================================================");

    // Lazy DB pool so startup never hangs when Postgres is offline
    let db_pool = PgPoolOptions::new()
        .max_connections(5)
        .connect_lazy(&app_config.database_url)?;

    let (tx_broadcaster, _) = broadcast::channel::<String>(100);
    let gas_oracle = Arc::new(GasOracle::new());

    let secret_key: RethSecretKey = load_or_generate_key(app_config.node_key_file.clone())?;
    let secp = Secp256k1::new();
    let public_key = secret_key.public_key(&secp);
    let serialized_pk_bytes = public_key.serialize_uncompressed();
    let our_peer_id: PeerId = B512::from_slice(&serialized_pk_bytes[1..65]);
    println!("🔑 Our Peer ID: {}", our_peer_id);

    let chain_spec: Arc<ChainSpec> = app_config.resolve_chain_spec()?;
    let chain_id = chain_spec.chain.id();
    println!("Chain: {} ({chain_id})", app_config.chain.as_str());
    tracing::info!(
        chain = app_config.chain.as_str(),
        chain_id,
        "Selected P2P network"
    );
    // Built-in seeds follow the selected network; explicit seeds override them.
    let bootnodes: Vec<NodeRecord> = match &app_config.bootnodes {
        Some(nodes) if !nodes.is_empty() => nodes
            .iter()
            .map(|node| node.parse::<NodeRecord>().map_err(anyhow::Error::from))
            .collect::<Result<_>>()?,
        _ => match app_config.chain {
            config::Network::Sepolia => chain::sepolia_bootnodes()?,
            _ => chain_spec.bootnodes().unwrap_or_default(),
        },
    };
    println!(
        "🌳 Bootnodes  : {} unique seed nodes loaded",
        bootnodes.len()
    );

    // Synthetic post-Merge head for the selected chain, not a synced tip.
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let terminal_td = chain_spec
        .paris_block_and_final_difficulty
        .map(|(_, difficulty)| difficulty)
        .unwrap_or(U256::ZERO);

    let initial_head = Head {
        number: 23_290_350,
        hash: chain_spec.genesis_hash(),
        difficulty: U256::ZERO,
        total_difficulty: terminal_td,
        timestamp: now_ts,
    };
    let fork_id = chain_spec.fork_id(&initial_head);
    println!(
        "P2P fork ID: {:?}, next activation: {}",
        fork_id.hash, fork_id.next
    );
    tracing::info!(
        ?fork_id,
        seeds = bootnodes.len(),
        "P2P handshake configuration"
    );

    let tokio_handle = tokio::runtime::Handle::current();
    let executor = RuntimeBuilder::new(
        RuntimeConfig::default().with_tokio(TokioConfig::existing_handle(tokio_handle)),
    )
    .build()?;

    let (tx_event_sender, mut tx_event_receiver) =
        reth_metrics::common::mpsc::memory_bounded_channel::<NetworkTransactionEvent>(
            32 * 1024 * 1024,
            "crawler_transactions",
        );
    let (decoded_tx_sender, mut decoded_tx_receiver) =
        mpsc::unbounded_channel::<Arc<TransactionSigned>>();
    let (db_writer_tx, mut db_writer_rx) = mpsc::unbounded_channel::<analysis::TxAnalysisResult>();
    let (ui_tx, mut ui_rx) = mpsc::unbounded_channel::<UiUpdate>();
    let (block_sender, mut block_receiver) = mpsc::unbounded_channel::<Block>();
    // Transactions seen in gossip, by hash; entries older than SEEN_FOR are
    // pruned so lookups stay constant-time and memory stays bounded.
    let public_tx_cache = Arc::new(RwLock::new(HashMap::<B256, Instant>::new()));
    const SEEN_FOR: Duration = Duration::from_secs(600);
    let print_transactions = app_config.print_transactions;
    let block_db_writer_tx = db_writer_tx.clone();
    let peers = Arc::new(DashMap::new());
    let peer_telemetry = Arc::new(telemetry::PeerTelemetry::default());
    let transaction_relay = Arc::new(relay::Relay::new(chain_id, app_config.relay_enabled));

    // Aggressive 1-second Kademlia DHT lookup interval
    let mut discv4_builder = Discv4ConfigBuilder::default();
    discv4_builder
        .add_boot_nodes(bootnodes.clone())
        .lookup_interval(Duration::from_secs(1))
        // Reth's default asks public IP-echo services (ipinfo.io and others)
        // for this node's address; `add_nat` below does not change it.
        .external_ip_resolver(config::nat_resolver(&app_config.p2p_nat)?);

    // Refill peer slots every 200ms and pre-seed with bootnodes as basic nodes (HashSet)
    let max_outbound = app_config.max_peers_outbound;
    let max_inbound = app_config.max_peers_inbound;
    let basic_nodes_set: HashSet<NodeRecord> = bootnodes
        .iter()
        .copied()
        .filter(|node| node.tcp_port != 0)
        .collect();
    let peers_config = PeersConfig::default()
        .with_max_outbound(max_outbound)
        .with_max_inbound(max_inbound)
        .with_basic_nodes(basic_nodes_set)
        .with_refill_slots_interval(Duration::from_millis(200));
    // The saved peer book: dialed at the first slot refill, before discovery.
    let peers_config = match peers_config
        .clone()
        .with_basic_nodes_from_file(Some(&app_config.known_peers_path))
    {
        Ok(config) => config,
        Err(error) => {
            warn!(%error, path = %app_config.known_peers_path.display(), "Ignoring unreadable peer book");
            peers_config
        }
    };
    executor.spawn_task(egress.clone().monitor());
    let nat = config::nat_resolver(&app_config.p2p_nat)?;

    let snap1_sessions = Arc::new(DashMap::new());
    // Plan A8: the Iceberg subprotocol, offered only to configured participants.
    let (participant_requests_tx, participant_requests) = tokio::sync::mpsc::channel(64);
    let participants = (!app_config.iceberg_participants.is_empty())
        .then(|| icb::parse_participants(&app_config.iceberg_participants))
        .transpose()?
        .map(|allowed| icb::Participants::new(allowed, chain_id, icb::registry_digest(chain_id), participant_requests_tx));
    let mut config_builder: NetworkConfigBuilder<EthNetworkPrimitives> =
        NetworkConfigBuilder::new(secret_key, executor.clone())
            .listener_addr(app_config.p2p_listen_addr)
            .discovery_addr(app_config.discv4_listen_addr)
            .discovery(discv4_builder)
            .boot_nodes(bootnodes.clone())
            .set_head(initial_head)
            .network_id(app_config.network_id)
            // Default none: no external lookups at startup (no UPnP delay).
            .add_nat(nat)
            .peer_config(peers_config);
    anyhow::ensure!(
        app_config.discovery_dns_https_url.is_none(),
        "discovery_dns_https_url was removed: peers now come from the published lists, set discovery_list_url \
         (e.g. \"https://raw.githubusercontent.com/ethereum/discv4-dns-lists/master\") instead"
    );
    // Reth would also read the peer trees over plain system DNS. With the
    // published lists configured, they (discovery.rs) are the only source.
    if app_config.discovery_list_url.is_some() {
        config_builder = config_builder.disable_dns_discovery();
    }
    if app_config.snap_enabled {
        config_builder = config_builder.with_snap(true)
            .add_rlpx_sub_protocol(snap_wire::Snap1(snap1_sessions.clone()));
    }
    if let Some(participants) = &participants {
        config_builder = config_builder.add_rlpx_sub_protocol(icb::Handler(participants.clone()));
    }

    let client = NoopProvider::<ChainSpec>::new(chain_spec.clone());
    let mut network_config = config_builder.build(client);
    // Fork filtering uses the current schedule, while the advertised serving
    // range is honestly limited to genesis: this crawler has no synced history.
    network_config.status.earliest_block = Some(0);
    network_config.status.latest_block = Some(0);

    let mut network_manager = NetworkManager::new(network_config).await?;
    network_manager.set_transactions(tx_event_sender);
    let network_handle = network_manager.handle().clone();
    let (eth_request_tx, mut incoming_eth_rx) = mpsc::channel(256);
    let (forward_eth_tx, eth_request_rx) = mpsc::channel(256);
    network_manager.set_eth_request_handler(eth_request_tx);
    let request_telemetry = peer_telemetry.clone();
    executor.spawn_task(async move {
        use reth_network::eth_requests::IncomingEthRequest::*;
        while let Some(request) = incoming_eth_rx.recv().await {
            let (peer, kind) = match &request {
                GetBlockHeaders { peer_id, .. } => (*peer_id, "get_block_headers"),
                GetBlockBodies { peer_id, .. } => (*peer_id, "get_block_bodies"),
                GetNodeData { peer_id, .. } => (*peer_id, "get_node_data"),
                GetReceipts { peer_id, .. } => (*peer_id, "get_receipts"),
                GetReceipts69 { peer_id, .. } => (*peer_id, "get_receipts_69"),
                GetReceipts70 { peer_id, .. } => (*peer_id, "get_receipts_70"),
                GetBlockAccessLists { peer_id, .. } => (*peer_id, "get_block_access_lists"),
                GetCells { peer_id, .. } => (*peer_id, "get_cells"),
                GetSnap { peer_id, .. } => (*peer_id, "get_snap"),
            };
            request_telemetry.record(
                peer,
                kind,
                kind.replace('_', " "),
                serde_json::json!({"request":format!("{request:?}")}),
                0,
            );
            if forward_eth_tx.send(request).await.is_err() {
                break;
            }
        }
    });
    let eth_handler = reth_network::eth_requests::EthRequestHandler::new(
        NoopProvider::<ChainSpec>::new(chain_spec.clone()),
        network_handle.peers_handle().clone(),
        eth_request_rx,
    );
    executor.spawn_task(eth_handler);
    // Peers from the signed published lists.
    if let Some(url) = app_config.discovery_list_url.clone() {
        let urls: Vec<String> = std::iter::once(url)
            .chain(app_config.discovery_list_fallback_urls.iter().cloned())
            .collect();
        discovery::spawn_list_discovery(
            &executor,
            network_handle.clone(),
            chain_spec.clone(),
            initial_head,
            urls,
            &egress,
        )?;
    }
    let watched_addresses = app_config
        .watched_addresses
        .iter()
        .map(|raw| {
            raw.parse::<alloy_primitives::Address>()
                .map_err(|_| anyhow::anyhow!("Invalid watched address: {raw}"))
        })
        .collect::<Result<Vec<_>>>()?;
    let preload_contracts = app_config
        .preload_contracts
        .iter()
        .map(|raw| {
            raw.parse::<alloy_primitives::Address>()
                .map_err(|_| anyhow::anyhow!("Invalid preload contract: {raw}"))
        })
        .collect::<Result<Vec<_>>>()?;
    let head_source = match (&app_config.beacon_api_url, app_config.chain) {
        (Some(url), config::Network::Sepolia) => {
            let checkpoint = app_config
                .beacon_checkpoint
                .as_deref()
                .map(|raw| {
                    raw.parse::<B256>()
                        .map_err(|_| anyhow::anyhow!("Invalid beacon_checkpoint: {raw}"))
                })
                .transpose()?;
            let oracle = Arc::new(beacon::BeaconOracle::new(
                url.clone(),
                &app_config.beacon_api_fallback_urls,
                egress.client(net::Purpose::Beacon, BEACON_TIMEOUT),
                beacon::Network::sepolia(),
                checkpoint,
                app_config.beacon_checkpoint_path.clone(),
                app_config.beacon_checkpoint_first_use,
            )?);
            beacon::validate_recovery_endpoints(&app_config.beacon_recovery_endpoints)?;
            oracle.set_recovery_endpoints(app_config.beacon_recovery_endpoints.clone());
            // Plan E-4: participants relay the light-client objects they hold.
            // Each side verifies what it receives from its own checkpoint.
            if let Some(participants) = &participants {
                oracle.set_relay(participants.clone());
                let source = oracle.clone();
                participants.set_consensus_source(Arc::new(move || source.relay_objects()));
            }
            executor.spawn_task(oracle.clone().run());
            executor.spawn_task(oracle.clone().run_events());
            bal::HeadSource::Beacon(oracle)
        }
        (Some(_), chain) => anyhow::bail!(
            "beacon_api_url is supported for sepolia only, not {}",
            chain.as_str()
        ),
        (None, _) => {
            anyhow::ensure!(app_config.beacon_api_fallback_urls.is_empty(), "Beacon fallbacks require beacon_api_url");
            // The provider's newest block is unauthenticated (plan R3): legacy build only.
            anyhow::ensure!(net::PROVIDER_ENABLED, "beacon_api_url is required: this build authenticates every head through consensus (plan R2, R3)");
            bal::HeadSource::Provider
        }
    };
    let proof_endpoints = if app_config.proof_rpc_pool.is_empty() {
        app_config.state_rpc_url.iter().cloned().collect::<Vec<_>>()
    } else {
        app_config.proof_rpc_pool.clone()
    }
    .into_iter()
    .map(|url| proof_rpc::EndpointConfig { url })
    .collect();
    let [jitter_low, jitter_high] = app_config.miss_jitter_ms_range;
    let mut proofs = proof_rpc::ProofRpc::new(
        proof_endpoints,
        // Short per-request timeout: a slow endpoint is skipped, not waited on.
        egress.client(net::Purpose::Provider, PROOF_TIMEOUT).hedged(PROOF_HEDGE_AFTER, PROOF_LIMIT),
        chain_id,
        (jitter_low, jitter_high),
    )?;
    if app_config.snap_enabled {
        let transport = Arc::new(snap::RethTransport {
            network: network_handle.clone(),
            peers: peers.clone(),
            v1: snap1_sessions,
        });
        let snap = Arc::new(snap::Snap::new(transport, &app_config.good_peers_path));
        // Session lifetimes, outages and recovery for the availability tests,
        // and redials of saved SNAP peers when too few sessions are up.
        executor.spawn_task(snap::track_sessions(snap.clone(), network_handle.clone()));
        executor.spawn_task(snap.clone().maintain());
        proofs = proofs.with_snap(snap);
    }
    let proofs = Arc::new(proofs);
    let prober = proofs.clone();
    let mut tor = egress.tor_watch();
    executor.spawn_task(async move {
        loop {
            prober.probe().await;
            // Probing again when Tor returns also reopens the node's circuits.
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(600)) => {}
                _ = tor.returned() => {}
            }
        }
    });
    // Layered verified state: diff layers over a flat SQLite disk layer that
    // shares the database (and its write lock) with the watch list.
    let head_buffer = app_config.bal_head_buffer.clamp(2, 256);
    let state_store = Arc::new(state_store::StateStore::open(&app_config.bal_store_path, chain_id).await?);
    let flat_state = Arc::new(
        flat_store::FlatStore::open(
            state_store.pool(),
            state_store.writer(),
            chain_id,
            app_config.flat_state_budget_bytes,
            Default::default(),
        )
        .await?,
    );
    let tree = Arc::new(layers::LayerTree::new(flat_state.clone(), head_buffer as usize));
    {
        let tree = tree.clone();
        proofs.set_known_block(move |hash| tree.heads().iter().any(|head| head.hash == hash));
    }
    // Diff layers saved at the last shutdown, if they sit on this disk block.
    let journal = tree.load_journal(&app_config.layers_journal_path).await;
    info!(?journal, "Layers journal");
    let journal_tree = tree.clone();
    let state_view = Arc::new(bal::StateView::new(
        state_store,
        tree,
        flat_state,
        proofs.clone(),
        app_config.serving_lag(),
    ));
    state_view.set_journal_outcome(format!("{journal:?}"));
    // Plan 5.4 (N8): every current-state answer passes the consensus checks.
    if let bal::HeadSource::Beacon(oracle) = &head_source {
        let oracle = oracle.clone();
        state_view.install_consensus(bal::ConsensusGate::new(Box::new(move || oracle.clock.check())));
    }
    let bal_sync = Arc::new(
        bal::BalSync::new(
            state_view.clone(),
            network_handle.clone(),
            peers.clone(),
            rpc::provider_client(&egress),
            app_config.state_rpc_url.clone(),
            chain_id,
            head_buffer,
            &watched_addresses,
            head_source,
            Arc::new(good_peers::GoodPeers::load(&app_config.good_peers_path)),
        )
        .await?
        .with_limits(
            app_config.catch_up_limit_blocks,
            Duration::from_secs(app_config.audit_interval_secs),
        )
        .with_provisional(app_config.provisional_tip)
        .with_chain_spec(chain_spec.clone())
        .with_history(app_config.history_header_blocks, app_config.history_max_blocks)
        .with_coverage(
            app_config.auto_complete_storage_slots,
            app_config.auto_complete_after_misses,
            preload_contracts,
        ),
    );
    // Plan C-5: the saved journal's size counts as unfinalized data.
    bal_sync.set_journal_path(app_config.layers_journal_path.clone());
    executor.spawn_task(bal_sync.clone().run());
    executor.spawn_task(bal_sync.clone().activity_worker());
    if let Some(participants) = &participants {
        bal_sync.set_participants(participants.clone());
        executor.spawn_task(bal_sync.clone().serve_participants(participant_requests));
    }
    if app_config.evidence_renewal_blocks > 0 && app_config.beacon_api_url.is_some() {
        executor.spawn_task(bal_sync.clone().evidence_loop(app_config.evidence_renewal_blocks));
    }
    let local_evm = app_config.local_execution.then(|| {
        Arc::new(evm::LocalEvm::new(
            state_view.clone(),
            bal_sync.clone(),
            chain_spec.clone(),
            chain_id,
            app_config.estimate_gas_buffer_bps,
            Duration::from_millis(app_config.local_execution_budget_ms),
            app_config.forward_over_budget,
        ))
    });
    let strict_registry = if app_config.strict_review_enabled {
        let wallets = app_config
            .strict_policy_wallets
            .iter()
            .map(|address| address.parse::<alloy_primitives::Address>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| anyhow::anyhow!("invalid strict_policy_wallets entry: {error}"))?;
        let registry = evm::operations::Registry::with_policy_wallets(chain_id, wallets);
        Some(match &app_config.strict_policy_wallets_file {
            Some(path) => registry.with_wallet_file(path.into()),
            None => registry,
        })
    } else {
        anyhow::ensure!(app_config.strict_policy_wallets.is_empty() && app_config.strict_policy_wallets_file.is_none(),
            "strict_policy_wallets and strict_policy_wallets_file require strict_review_enabled");
        None
    };
    let app_state = Arc::new(AppState {
        tx_broadcaster: tx_broadcaster.clone(),
        db_pool: db_pool.clone(),
        gas_oracle: gas_oracle.clone(),
        rpc: Arc::new(
            rpc::RpcState::new(
                network_handle.clone(),
                peers.clone(),
                decoded_tx_sender.clone(),
                app_config.state_rpc_url.clone(),
                app_config.simulation_rpc_url.as_deref()
                    .map(|url| rpc::SimulationBackend::new(url, app_config.rpc_listen_addr.port()))
                    .transpose()?,
                chain_id,
                app_config.network_id.unwrap_or(chain_id),
                peer_telemetry.clone(),
                transaction_relay.clone(),
                bal_sync,
                local_evm,
                strict_registry,
                &app_config.transaction_journal_path,
                egress.clone(),
            )
            .await?,
        ),
    });
    // Which web pages may use the local RPC; checked before anything starts.
    let guard = api::Guard::new(&app_config.rpc_allowed_origins, app_config.rpc_listen_addr)?;
    // Bind before spawning so address conflicts are reported at startup.
    let rpc_listener = tokio::net::TcpListener::bind(app_config.rpc_listen_addr).await?;
    println!("RPC URL: http://{}/rpc", app_config.rpc_listen_addr);
    let handoff_recorder = app_state.rpc.clone();
    executor.spawn_task(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        loop {
            timer.tick().await;
            if let Err(error) = handoff_recorder.persist_handoffs().await {
                tracing::warn!(%error, "Could not record strict relay handoff");
            }
        }
    });
    footprint::install(footprint::Footprint::new(vec![
        ("state_and_header_archive", app_config.bal_store_path.clone()),
        ("layers_journal", app_config.layers_journal_path.clone()),
        ("transaction_journal", app_config.transaction_journal_path.clone()),
        ("peer_book", app_config.good_peers_path.clone()),
        ("snap_peer_book", app_config.good_peers_path.with_extension("snap.json")),
        ("known_peers", app_config.known_peers_path.clone()),
        ("beacon_checkpoint", app_config.beacon_checkpoint_path.clone()),
    ]));
    executor.spawn_task(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(10));
        loop {
            timer.tick().await;
            if footprint::sample().is_some_and(|report| report["over_budget"] == true) {
                tracing::warn!("State directory exceeds the 1 GiB footprint budget");
            }
        }
    });
    if !app_config.strict_watch.is_empty() {
        let mut watched = Vec::new();
        for watch in &app_config.strict_watch {
            let parse = |text: &str| text.parse::<alloy_primitives::Address>()
                .map_err(|error| anyhow::anyhow!("invalid strict_watch address {text}: {error}"));
            let recipient = watch.recipient.as_deref().map(parse).transpose()?;
            watched.push((parse(&watch.sender)?, evm::operations::watch_draft(chain_id, parse(&watch.to)?, recipient)));
        }
        app_state.rpc.set_watch(watched);
        let warmer = app_state.rpc.clone();
        executor.spawn_task(async move {
            let mut timer = tokio::time::interval(Duration::from_secs(6));
            loop {
                timer.tick().await;
                warmer.run_watch_cycle().await;
            }
        });
    }
    let availability_sampler = app_state.rpc.clone();
    executor.spawn_task(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        loop {
            timer.tick().await;
            availability_sampler.sample_availability(Duration::from_secs(1));
        }
    });
    let submission_tracker = app_state.rpc.clone();
    executor.spawn_task(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(15));
        loop {
            timer.tick().await;
            if let Err(error) = submission_tracker.refresh_submissions().await {
                tracing::warn!(%error,"External transaction status refresh failed");
            }
            if let Err(error) = submission_tracker.reconcile_reservations().await {
                tracing::warn!(%error, "Nonce reservation reconciliation failed");
            }
        }
    });

    // Plan A8: participants are dialed directly and kept as trusted peers.
    if let Some(participants) = &participants {
        for (peer, addr) in participants.configured() {
            network_handle.add_trusted_peer(peer, addr);
        }
        // A participant without a session is dialed again, with a doubling pause (plan E-6).
        let dialer = network_handle.clone();
        executor.spawn_task(participants.clone().redial(move |peer, addr| {
            dialer.add_trusted_peer(peer, addr);
            dialer.connect_peer(peer, addr);
        }));
        // The node record's own form: hex node id without a prefix, then the TCP address.
        let enode = reth_discv4::NodeRecord::new(app_config.p2p_listen_addr, *network_handle.peer_id()).to_string();
        println!("🧊 Iceberg participant: {enode} ({} configured participant(s))", participants.configured().len());
        participants.set_local_enode(enode);
    }
    // Force immediate TCP RLPx dialing to all seed nodes without waiting for UDP Pong
    for node in &bootnodes {
        if node.tcp_port != 0 {
            network_handle.add_peer(node.id, node.tcp_addr());
        }
    }

    println!(
        "📡 Listening  : RLPx TCP on {} | Discv4 UDP on {}",
        app_config.p2p_listen_addr, app_config.discv4_listen_addr
    );

    let mut events = network_handle.event_listener();

    let event_handler = EthP2PHandler::new(
        chain_spec.clone(),
        network_handle.clone(),
        peers.clone(),
        initial_head,
        decoded_tx_sender.clone(),
        ui_tx.clone(),
        peer_telemetry.clone(),
        transaction_relay.clone(),
    );
    let handler_arc = Arc::new(event_handler);

    let relay_network = network_handle.clone();
    let relay_peers = peers.clone();
    let relay_telemetry = peer_telemetry.clone();
    let relay_decoded = decoded_tx_sender.clone();
    executor.spawn_task(async move {
        use rand::{Rng, seq::SliceRandom};
        use alloy_eips::eip2718::Encodable2718;
        let mut next_probe = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            // Random timing is shared by local and remote transactions.
            let delay = rand::rng().random_range(750..=1500);
            tokio::time::sleep(Duration::from_millis(delay)).await;
            let mut connected: Vec<_> = relay_peers
                .iter()
                .map(|peer| (*peer.key(), peer.session_info.version as u8))
                .collect();
            connected.shuffle(&mut rand::rng());
            if std::time::Instant::now() >= next_probe && !connected.is_empty() {
                let hashes = transaction_relay.probe_batch();
                network::request_transactions(relay_network.clone(),transaction_relay.clone(),relay_telemetry.clone(),
                    relay_decoded.clone(),connected[0].0,hashes);
                next_probe = std::time::Instant::now() + Duration::from_secs(rand::rng().random_range(3..=7));
            }
            let full_count = (connected.len() as f64).sqrt().ceil() as usize;
            for (index, (peer, version)) in connected.into_iter().enumerate() {
                let mut batch = transaction_relay.batch(peer);
                transaction_relay.retain_releasable(&mut batch);
                if batch.is_empty() {
                    continue;
                }
                transaction_relay.note_sent(&batch);
                if index < full_count {
                    relay_telemetry.sent(peer,"gossip_transactions",format!("Gossiped {} full transactions",batch.len()),
                        serde_json::json!({"hashes":batch.iter().map(|tx|tx.tx_hash().to_string()).collect::<Vec<_>>(),
                            "body_bytes":batch.iter().map(|tx|tx.encode_2718_len()).sum::<usize>()}),batch.len());
                    relay_network.send_transactions(peer, batch);
                } else {
                    relay_telemetry.sent(peer,"gossip_hashes",format!("Announced {} transaction hashes",batch.len()),
                        serde_json::json!({"hashes":batch.iter().map(|tx|tx.tx_hash().to_string()).collect::<Vec<_>>()}),0);
                    relay_network
                        .send_transactions_hashes(peer, relay::announcement(&batch, version));
                }
            }
        }
    });

    let total_tx_counter = Arc::new(AtomicU64::new(0));
    let task_executor = &executor;

    // 1. Heartbeat Status Task (prints every 5 seconds so you always know it's alive)
    let status_net_handle = network_handle.clone();
    let status_tx_counter = total_tx_counter.clone();
    task_executor.spawn_task(Box::pin(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            interval.tick().await;
            let peer_count = status_net_handle.num_connected_peers();
            let tx_count = status_tx_counter.load(Ordering::Relaxed);
            println!(
                "💓 [HEARTBEAT] Connected Peers: {} | Total Txs Received: {}",
                peer_count, tx_count
            );
        }
    }));

    // 2. Network Event Listener Task
    let handler_clone_for_events = Arc::clone(&handler_arc);
    task_executor.spawn_task(Box::pin(async move {
        while let Some(event) = events.next().await {
            trace!(target: "crawler::events", ?event, "Received network event object.");
            if let Err(e) = handler_clone_for_events
                .handle_network_event_wrapper(event)
                .await
            {
                error!(target: "crawler::events", "Error handling network event: {}", e);
            }
        }
    }));

    // 3. Incoming P2P Transactions Handler Task
    let handler_clone_for_tx = Arc::clone(&handler_arc);
    task_executor.spawn_task(Box::pin(async move {
        while let Some(event) = tx_event_receiver.recv().await {
            if let Err(e) = handler_clone_for_tx.handle_transaction_event(event).await {
                error!(target: "crawler::tx", "Error handling transaction event: {}", e);
            }
        }
    }));

    // 4. Decoded Mempool Transaction Printer & Processor Task
    let cache_clone = public_tx_cache.clone();
    let mempool_tx_counter = total_tx_counter.clone();
    task_executor.spawn_task(Box::pin(async move {
        while let Some(tx_signed_arc) = decoded_tx_receiver.recv().await {
            // Deduplicate so we only print and process each unique transaction once
            let is_new = {
                let mut cache = cache_clone.write().await;
                let hash = *tx_signed_arc.hash();
                if cache.contains_key(&hash) {
                    false
                } else {
                    if cache.len() >= 50_000 {
                        cache.retain(|_, seen| seen.elapsed() < SEEN_FOR);
                    }
                    cache.insert(hash, Instant::now());
                    true
                }
            };

            if !is_new {
                continue;
            }

            let count = mempool_tx_counter.fetch_add(1, Ordering::Relaxed) + 1;
            let analysis_result = analysis::analyze_transaction(&tx_signed_arc);

            // Full details on stdout only when asked for (print_transactions):
            // formatting every gossiped transaction is slow.
            if print_transactions {
                print_full_transaction(&tx_signed_arc, &analysis_result, None, count);
            }

            if db_writer_tx.send(analysis_result).is_err() {
                break;
            }
        }
    }));

    // 5. DB & WebSocket Broadcaster Task
    let writer_ui_tx = ui_tx.clone();
    let db_pool_clone = db_pool.clone();
    let broadcaster = tx_broadcaster.clone();
    task_executor.spawn_task(Box::pin(async move {
        while let Some(tx) = db_writer_rx.recv().await {
            let api_tx = ApiTransaction {
                hash: tx.hash.to_string(),
                tx_type: tx.tx_type as i16,
                sender: tx.sender.map(|s| s.to_string()),
                receiver: tx.receiver.map(|r| r.to_string()),
                value_wei: tx.value.to_string(),
                gas_limit: tx.gas_limit as i64,
                gas_price_or_max_fee_wei: tx.gas_price_or_max_fee.map(|p| p.to_string()),
                max_priority_fee_wei: tx.max_priority_fee.map(|p| p.to_string()),
                input_len: tx.input_len as i32,
                first_seen_at: tx.first_seen_at,
                is_private: tx.is_private,
            };

            if ENABLE_DB_WRITES {
                let query_result = sqlx::query(
                    r#"
                    INSERT INTO transactions (
                        hash, tx_type, sender, receiver, value_wei, gas_limit,
                        gas_price_or_max_fee_wei, max_priority_fee_wei, input_len,
                        first_seen_at, is_private
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                    ON CONFLICT (hash) DO NOTHING
                    "#,
                )
                .bind(&api_tx.hash)
                .bind(&api_tx.tx_type)
                .bind(&api_tx.sender)
                .bind(&api_tx.receiver)
                .bind(&api_tx.value_wei)
                .bind(&api_tx.gas_limit)
                .bind(&api_tx.gas_price_or_max_fee_wei)
                .bind(&api_tx.max_priority_fee_wei)
                .bind(&api_tx.input_len)
                .bind(&api_tx.first_seen_at)
                .bind(&api_tx.is_private)
                .execute(&db_pool_clone)
                .await;

                if let Err(e) = query_result {
                    warn!(target: "crawler::db-writer", "Failed to write tx {} to DB: {}", api_tx.hash, e);
                }
            }

            if let Ok(tx_json) = serde_json::to_string(&api_tx) {
                let _ = broadcaster.send(tx_json);
            }

            if writer_ui_tx.send(UiUpdate::NewTx(Box::new(tx))).is_err() {
                break;
            }
        }
    }));

    // 6. Core Reth Network Manager Task. The peer book is saved every 10
    // minutes and on shutdown, from inside the task that owns the manager.
    let peer_book = app_config.known_peers_path.clone();
    let (stop_network, mut network_stop) = tokio::sync::oneshot::channel::<()>();
    let network_manager_handle = task_executor.spawn_task(Box::pin(async move {
        let mut manager = network_manager;
        let save = |manager: &NetworkManager<EthNetworkPrimitives>| {
            if let Err(error) = manager.write_peers_to_file(&peer_book) {
                warn!(%error, "Could not save the peer book");
            }
        };
        let mut every = tokio::time::interval(Duration::from_secs(600));
        every.tick().await;
        loop {
            tokio::select! {
                _ = &mut manager => break,
                _ = every.tick() => save(&manager),
                _ = &mut network_stop => {
                    save(&manager);
                    break;
                }
            }
        }
    }));

    // 7. Console Peer Update Logger (Replaces TUI so terminal stdout works normally)
    let ui_task_handle = task_executor.spawn_task(Box::pin(async move {
        while let Some(update) = ui_rx.recv().await {
            match update {
                UiUpdate::PeerUpdate(peer_data) => {
                    println!(
                        "🤝 [PEER HANDSHAKE] Active Validated Peers: {}",
                        peer_data.connected_peers.len()
                    );
                }
                UiUpdate::Shutdown => break,
                _ => {}
            }
        }
    }));

    // 8. Gas Oracle Tasks
    let oracle_collector_rx = tx_broadcaster.subscribe();
    let collector_oracle_instance = gas_oracle.clone();
    task_executor.spawn_task(Box::pin(async move {
        collector_oracle_instance
            .run_collector(oracle_collector_rx)
            .await;
    }));

    let calculator_oracle_instance = gas_oracle.clone();
    task_executor.spawn_task(Box::pin(async move {
        calculator_oracle_instance.run_calculator().await;
    }));

    // // 9. Block Poller & Block Transaction Printer
    // spawn_block_poller(
    //     &executor,
    //     network_handle.clone(),
    //     peers.clone(),
    //     block_sender.clone(),
    // );

    let block_processor_cache = public_tx_cache.clone();
    let block_tx_counter = total_tx_counter.clone();
    task_executor.spawn_task(Box::pin(async move {
        while let Some(block) = block_receiver.recv().await {
            let block_num = block.header.number;
            println!(
                "\n🧱 [NEW BLOCK MINED] Block #{} ({} transactions)",
                block_num,
                block.body.transactions.len()
            );

            let mut cache = block_processor_cache.write().await;
            let now = Instant::now();
            let stale_threshold = Duration::from_secs(60);
            cache.retain(|_hash, seen_at| now.duration_since(*seen_at) < stale_threshold);

            for tx in block.body.transactions {
                let is_private = !cache.contains_key(tx.hash());
                let mut analysis_result = analysis::analyze_transaction(&tx);
                analysis_result.is_private = is_private;

                let count = block_tx_counter.fetch_add(1, Ordering::Relaxed) + 1;
                if print_transactions {
                    print_full_transaction(&tx, &analysis_result, Some(block_num), count);
                }

                if is_private {
                    let _ = block_db_writer_tx.send(analysis_result);
                }
            }
        }
    }));

    // 10. Axum HTTP/WebSocket API Server
    task_executor.spawn_task(Box::pin(async move {
        let app_router = create_router(app_state, guard);
        if let Err(error) = axum::serve(rpc_listener, app_router).await {
            error!(%error, "HTTP/RPC server stopped");
        }
    }));

    tokio::select! {
        result = shutdown_signal() => {
            result?;
            println!("\n🛑 Shutdown requested, shutting down...");
        }
        _ = owner::gone(app_config.owner_pid) => {
            println!("\n🛑 The process that started the crawler has exited, shutting down...");
        }
    }

    let _ = ui_tx.send(UiUpdate::Shutdown);
    // The diff layers (and what was proven at each) survive the restart.
    match journal_tree.journal(&app_config.layers_journal_path) {
        Ok(layers) => info!(layers, "Saved the layers journal"),
        Err(error) => warn!(%error, "Could not save the layers journal"),
    }
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    drop(db_pool);
    // The network manager runs until it is dropped, and the executor wraps
    // the existing runtime, so its shutdown does not stop it: ask its task
    // to save the peer book and stop, and bound the wait for both tasks.
    let _ = stop_network.send(());
    let joined = tokio::time::timeout(Duration::from_secs(3), async {
        let _ = tokio::join!(ui_task_handle, network_manager_handle);
    })
    .await;
    if joined.is_err() {
        warn!("Shutdown: tasks did not stop within 3 s; exiting anyway");
    }
    executor.shutdown_timeout(Duration::from_secs(2));

    Ok(())
}
