use crate::types::UiUpdate;
use alloy_consensus::Transaction;
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::B256;
use anyhow::Result;
use dashmap::DashMap;
use reth_chainspec::ChainSpec;
use reth_chainspec::Head;
use reth_eth_wire::{
    GetPooledTransactions, NewPooledTransactionHashes,
    PooledTransactions, UnifiedStatus,
};
use reth_network::p2p::error::RequestError;
use reth_network::transactions::NetworkTransactionEvent;
use reth_network::{NetworkHandle, PeerRequest};
use reth_network_api::{
    NetworkEvent, PeerId, Peers,
    events::{PeerEvent, SessionInfo},
};
use reth_primitives::TransactionSigned;
use reth_primitives_traits::SignerRecoverable;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::spawn;
use tokio::sync::{mpsc::UnboundedSender, oneshot};
use tracing::info;

#[derive(Debug, Clone)]
pub struct PeerSessionInfo {
    #[allow(dead_code)]
    pub status: Arc<UnifiedStatus>,
    pub connected_at: Instant,
    pub session_info: Arc<SessionInfo>,
}

#[derive(Debug)]
pub struct EthP2PHandler {
    relay: Arc<crate::relay::Relay>,
    telemetry: Arc<crate::telemetry::PeerTelemetry>,
    #[allow(dead_code)]
    chain_spec: Arc<ChainSpec>,
    network_handle: NetworkHandle,
    pub peers: Arc<DashMap<PeerId, PeerSessionInfo>>,
    #[allow(dead_code)]
    current_head: Head,
    decoded_tx_sender: UnboundedSender<Arc<TransactionSigned>>,
    ui_tx: UnboundedSender<UiUpdate>,
}

impl EthP2PHandler {
    pub fn new(
        chain_spec: Arc<ChainSpec>,
        network_handle: NetworkHandle,
        peers: Arc<DashMap<PeerId, PeerSessionInfo>>,
        initial_head: Head,
        decoded_tx_sender: UnboundedSender<Arc<TransactionSigned>>,
        ui_tx: UnboundedSender<UiUpdate>,
        telemetry: Arc<crate::telemetry::PeerTelemetry>,
        relay: Arc<crate::relay::Relay>,
    ) -> Self {
        info!(target: "crawler::network", "Initializing EthP2PHandler.");
        Self {
            relay,
            telemetry,
            chain_spec,
            network_handle,
            peers,
            current_head: initial_head,
            decoded_tx_sender,
            ui_tx,
        }
    }

    fn on_session_established(&self, session_info: Arc<SessionInfo>) {
        let peer_id = session_info.peer_id;
        if is_discovery_probe(&session_info.client_version) {
            self.network_handle.disconnect_peer(peer_id);
            self.network_handle.ban_peer(peer_id);
            info!(target: "crawler::network", %peer_id, "Excluded discovery-only probe from broadcast peers");
            return;
        }
        info!(target: "crawler::network", %peer_id, client=%session_info.client_version, "Session established...");
        self.relay.disconnected(peer_id); // A new session has a fresh knowledge set.
        self.telemetry.record(peer_id,"connected",session_info.client_version.to_string(),
            serde_json::json!({"address":session_info.remote_addr.to_string(),"protocol":format!("{:?}",session_info.version)}),0);

        let peer_info_struct = PeerSessionInfo {
            connected_at: Instant::now(),
            status: session_info.status.clone(),
            session_info: Arc::clone(&session_info),
        };
        self.peers.insert(peer_id, peer_info_struct);

        let _ = self.ui_tx.send(UiUpdate::PeerUpdate(self.peers.len()));
    }

    pub async fn handle_network_event_wrapper(&self, event: NetworkEvent) -> Result<()> {
        match event {
            NetworkEvent::Peer(peer_event) => {
                self.handle_peer_event(peer_event).await?;
            }
            NetworkEvent::ActivePeerSession { info, .. } => {
                self.on_session_established(info.into());
            }
        }
        Ok(())
    }

    pub async fn handle_peer_event(&self, event: PeerEvent) -> Result<()> {
        match event {
            PeerEvent::SessionEstablished(session_info) => {
                self.on_session_established(Arc::new(session_info));
            }
            PeerEvent::SessionClosed { peer_id, reason } => {
                self.relay.disconnected(peer_id);
                self.telemetry.record(
                    peer_id,
                    "disconnected",
                    format!("{reason:?}"),
                    serde_json::json!({}),
                    0,
                );
                info!(target: "crawler::network", %peer_id, ?reason, "Session closed");
                if let Some((_, peer)) = self.peers.remove(&peer_id) {
                    info!(target: "crawler::network", %peer_id, alive_seconds = peer.connected_at.elapsed().as_secs(), ?reason, "Execution peer disconnected");
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub async fn handle_transaction_event(&self, event: NetworkTransactionEvent) -> Result<()> {
        match event {
            NetworkTransactionEvent::IncomingTransactions { peer_id, msg } => {
                self.telemetry.record(peer_id,"transactions",format!("{} full transactions",msg.0.len()),
                    serde_json::json!({"hashes":msg.0.iter().map(|tx|tx.hash().to_string()).collect::<Vec<_>>(),
                        "transactions":msg.0.iter().take(8).map(describe_transaction).collect::<Vec<_>>(),
                        "body_sample_limit":8,"body_bytes":msg.0.iter().map(|tx|tx.encode_2718_len()).sum::<usize>()}),msg.0.len());
                let signed_transactions = msg.0;
                let sender_clone = self.decoded_tx_sender.clone();
                for tx_signed in signed_transactions {
                    let tx = Arc::new(tx_signed);
                    let _ = self.relay.insert(tx.clone(), Some(peer_id));
                    let _ = sender_clone.send(tx);
                }
            }
            NetworkTransactionEvent::IncomingPooledTransactionHashes { peer_id, msg } => {
                let hashes: Vec<B256> = match msg {
                    NewPooledTransactionHashes::Eth66(h) => h.0,
                    NewPooledTransactionHashes::Eth68(h) => h.hashes,
                    NewPooledTransactionHashes::Eth72(h) => h.hashes,
                };
                self.telemetry.record(peer_id,"hashes",format!("{} pooled transaction hashes",hashes.len()),
                    serde_json::json!({"hashes":hashes.iter().map(ToString::to_string).collect::<Vec<_>>()}),0);
                let hashes = self.relay.unknown(peer_id, hashes);
                for chunk in hashes.chunks(64) {
                    request_transactions(
                        self.network_handle.clone(),
                        self.relay.clone(),
                        self.telemetry.clone(),
                        self.decoded_tx_sender.clone(),
                        peer_id,
                        chunk.to_vec(),
                    );
                }
            }
            NetworkTransactionEvent::GetPooledTransactions {
                peer_id,
                request,
                response,
            } => {
                self.telemetry.record(peer_id,"pooled_request",format!("Requested {} transactions",request.0.len()),
                    serde_json::json!({"hashes":request.0.iter().map(ToString::to_string).collect::<Vec<_>>()}),0);
                let bodies = self.relay.serve(peer_id, &request.0);
                let count = bodies.len();
                let details = serde_json::json!({"hashes":bodies.iter().map(|tx|tx.tx_hash().to_string()).collect::<Vec<_>>(),
                    "body_bytes":bodies.iter().map(|tx|tx.encode_2718_len()).sum::<usize>(),
                    "requested":request.0.len(),"missing":request.0.len().saturating_sub(count)});
                if response.send(Ok(PooledTransactions(bodies))).is_ok() {
                    self.telemetry.sent(
                        peer_id,
                        "pooled_response",
                        format!("Served {count} cached transaction bodies"),
                        details,
                        count,
                    );
                }
            }
            _ => {}
        }
        Ok(())
    }
}

pub fn is_discovery_probe(client: &str) -> bool {
    client.to_ascii_lowercase().contains("enrscout")
}

pub fn request_transactions(
    network: NetworkHandle,
    relay: Arc<crate::relay::Relay>,
    telemetry: Arc<crate::telemetry::PeerTelemetry>,
    decoded: UnboundedSender<Arc<TransactionSigned>>,
    peer: PeerId,
    hashes: Vec<B256>,
) {
    if hashes.is_empty() {
        return;
    }
    let (send, receive) = oneshot::channel::<
        Result<PooledTransactions<reth_primitives::PooledTransactionVariant>, RequestError>,
    >();
    telemetry.sent(
        peer,
        "pooled_request",
        format!("Requested {} transaction bodies", hashes.len()),
        serde_json::json!({"hashes":hashes.iter().map(ToString::to_string).collect::<Vec<_>>()}),
        0,
    );
    network.send_request(
        peer,
        PeerRequest::GetPooledTransactions {
            request: GetPooledTransactions(hashes.clone()),
            response: send,
        },
    );
    spawn(async move {
        match tokio::time::timeout(Duration::from_secs(10),receive).await {
            Ok(Ok(Ok(response))) => {
                let transactions: Vec<TransactionSigned> = response.0.into_iter().map(Into::into).collect();
                telemetry.record(peer,"pooled_response",format!("Received {} / {} requested bodies",transactions.len(),hashes.len()),
                    serde_json::json!({"hashes":transactions.iter().map(|tx|tx.tx_hash().to_string()).collect::<Vec<_>>(),
                        "transactions":transactions.iter().take(8).map(describe_transaction).collect::<Vec<_>>(),
                        "body_bytes":transactions.iter().map(|tx|tx.encode_2718_len()).sum::<usize>(),
                        "requested":hashes.len(),"body_sample_limit":8}),transactions.len());
                for tx in transactions {
                    if !hashes.contains(tx.tx_hash()) { continue; }
                    let tx = Arc::new(tx);
                    let _ = relay.insert(tx.clone(),Some(peer));
                    let _ = decoded.send(tx);
                }
            }
            _ => telemetry.note(peer,"request_failed","Transaction body request failed or timed out".into(),
                serde_json::json!({"hashes":hashes.iter().map(ToString::to_string).collect::<Vec<_>>()})),
        }
    });
}

fn describe_transaction(tx: &TransactionSigned) -> serde_json::Value {
    serde_json::json!({"hash":tx.hash().to_string(),
        "sender":tx.recover_signer().ok().map(|address|address.to_string()),
        "to":tx.to().map(|address|address.to_string()),"value_wei":tx.value().to_string(),
        "nonce":tx.nonce(),"gas":tx.gas_limit(),"input_bytes":tx.input().len(),
        "raw":if tx.input().len() <= 2048 { Some(format!("0x{}",hex::encode(tx.encoded_2718()))) } else { None },
        "raw_omitted":tx.input().len() > 2048})
}
