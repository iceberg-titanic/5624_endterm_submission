//! SNAP reads over Tor: a `snap::Transport` whose peers are the standby Tor
//! sessions (`tor_broadcast`) leased to the wallet whose request is running.
//!
//! - A wallet leases at most LEASES_PER_WALLET sessions, each for LEASE_FOR,
//!   and never one another wallet holds, so two wallets' reads never share a
//!   node ID or circuit. A request without a wallet (BAL sync, background
//!   work for an unclaimed address) gets no Tor peers and stays on the main
//!   node's direct SNAP peers.
//! - The wallet comes from `net::lease_wallet`, which every request and its
//!   spawned lookups carry (`net::spawn`).
//! - Answers are verified by `snap::Snap` exactly as direct ones are.

// TUNABLE PARAMETERS
use std::time::Duration;
/// How long a wallet keeps a leased session before it is closed.
const LEASE_FOR: Duration = Duration::from_secs(600);
/// Sessions one wallet may hold at once.
const LEASES_PER_WALLET: usize = 2;
/// Sessions leased across all wallets at once.
const MAX_LEASES: usize = 8;
/// One request's time on a Tor session, sending included (Sepolia probe:
/// SNAP round trips 0.8-1.8 s over Tor once a session is open).
pub const TOR_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

use crate::{
    snap::{Failure, Transport},
    snap_wire::Command,
    tor_broadcast::{Broadcaster, Leased},
};
use futures_util::{FutureExt, future::BoxFuture};
use reth_eth_wire::snap::SnapProtocolMessage;
use reth_network_api::PeerId;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::sync::oneshot;

/// Where leased sessions come from (the broadcaster's pool; a fake in tests).
pub trait SessionSource: Send + Sync + 'static {
    fn lease(&self, until: Instant) -> Option<Leased>;
}

impl SessionSource for Broadcaster {
    fn lease(&self, until: Instant) -> Option<Leased> {
        self.lease_snap(until)
    }
}

#[derive(Default)]
struct Leases {
    by_wallet: HashMap<Arc<str>, Vec<Leased>>,
    granted: u64,
    expired: u64,
}

impl Leases {
    fn prune(&mut self) {
        let now = Instant::now();
        let mut expired = 0;
        for sessions in self.by_wallet.values_mut() {
            let before = sessions.len();
            sessions.retain(|lease| lease.until > now && !lease.commands.is_closed());
            expired += (before - sessions.len()) as u64;
        }
        self.by_wallet.retain(|_, sessions| !sessions.is_empty());
        self.expired += expired;
    }

    fn total(&self) -> usize {
        self.by_wallet.values().map(Vec::len).sum()
    }

    fn find(&self, peer: PeerId) -> Option<&Leased> {
        self.by_wallet.values().flatten().find(|lease| lease.peer == peer)
    }
}

pub struct TorSnapTransport {
    source: Arc<dyn SessionSource>,
    leases: Mutex<Leases>,
}

impl TorSnapTransport {
    pub fn new(source: Arc<dyn SessionSource>) -> Self {
        Self { source, leases: Default::default() }
    }

    /// The current wallet's sessions, leasing more while it holds fewer than
    /// LEASES_PER_WALLET (and fewer than MAX_LEASES are out overall).
    fn wallet_sessions(&self, wallet: &Arc<str>) -> Vec<(PeerId, u8)> {
        let mut leases = self.leases.lock().unwrap();
        leases.prune();
        while leases.by_wallet.get(wallet).map_or(0, Vec::len) < LEASES_PER_WALLET && leases.total() < MAX_LEASES {
            let Some(lease) = self.source.lease(Instant::now() + LEASE_FOR) else { break };
            leases.granted += 1;
            leases.by_wallet.entry(wallet.clone()).or_default().push(lease);
        }
        leases.by_wallet.get(wallet).map_or_else(Vec::new, |sessions| {
            sessions.iter().map(|lease| (lease.peer, lease.version)).collect()
        })
    }

    pub fn status(&self) -> Value {
        let mut leases = self.leases.lock().unwrap();
        leases.prune();
        json!({"leased_sessions": leases.total(), "wallets_with_sessions": leases.by_wallet.len(),
            "leases_granted": leases.granted, "leases_ended": leases.expired,
            "per_wallet": LEASES_PER_WALLET, "lease_s": LEASE_FOR.as_secs()})
    }
}

impl Transport for TorSnapTransport {
    fn peers(&self) -> Vec<(PeerId, u8)> {
        match crate::net::lease_wallet() {
            Some(wallet) => self.wallet_sessions(&wallet),
            None => Vec::new(),
        }
    }

    fn send(&self, peer: PeerId, request: SnapProtocolMessage) -> BoxFuture<'static, Result<SnapProtocolMessage, Failure>> {
        // Only the requesting wallet's own sessions: a peer ID of another
        // wallet's lease is refused even if it were asked for.
        let sender = crate::net::lease_wallet().and_then(|wallet| {
            let leases = self.leases.lock().unwrap();
            leases.by_wallet.get(&wallet)?.iter().find(|lease| lease.peer == peer).map(|lease| lease.commands.clone())
        });
        async move {
            let sender = sender.ok_or_else(|| Failure::Transport("no Tor SNAP session for this wallet".into()))?;
            let (response, receive) = oneshot::channel();
            sender
                .send(Command { request, response, deadline: Instant::now() + TOR_REQUEST_TIMEOUT })
                .await
                .map_err(|_| Failure::Transport("Tor SNAP session closed".into()))?;
            receive.await.map_err(|_| Failure::Transport("Tor SNAP session closed".into()))?
        }
        .boxed()
    }

    fn outgoing_address(&self, _peer: PeerId) -> BoxFuture<'static, Option<SocketAddr>> {
        // Tor peers are never saved or redialed directly.
        async { None }.boxed()
    }

    fn keep(&self, _peer: PeerId, _address: SocketAddr) {}

    /// A peer that keeps failing loses its lease; the wallet leases another.
    fn forget(&self, peer: PeerId) {
        let mut leases = self.leases.lock().unwrap();
        for sessions in leases.by_wallet.values_mut() {
            sessions.retain(|lease| lease.peer != peer);
        }
    }

    fn dial(&self, _peer: PeerId, _address: SocketAddr) {}

    fn client(&self, peer: PeerId) -> Option<String> {
        self.leases.lock().unwrap().find(peer).map(|lease| lease.client.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reth_eth_wire::snap::{AccountRangeMessage, GetAccountRangeMessage};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::mpsc;

    /// Hands out sessions that answer every request with an empty range,
    /// and counts the leases.
    #[derive(Default)]
    struct FakePool {
        leased: AtomicUsize,
        limit: usize,
    }

    impl SessionSource for FakePool {
        fn lease(&self, until: Instant) -> Option<Leased> {
            if self.leased.fetch_add(1, Ordering::SeqCst) >= self.limit {
                return None;
            }
            let (commands, mut receiver) = mpsc::channel::<Command>(4);
            tokio::spawn(async move {
                while let Some(command) = receiver.recv().await {
                    let id = command.request.request_id();
                    let _ = command.response.send(Ok(SnapProtocolMessage::AccountRange(AccountRangeMessage {
                        request_id: id, accounts: vec![], proof: vec![],
                    })));
                }
            });
            let peer = PeerId::random();
            Some(Leased { peer, version: 2, client: "Nethermind".into(), commands, until })
        }
    }

    fn request() -> SnapProtocolMessage {
        SnapProtocolMessage::GetAccountRange(GetAccountRangeMessage {
            request_id: 3, root_hash: Default::default(), starting_hash: Default::default(),
            limit_hash: Default::default(), response_bytes: 1,
        })
    }

    #[tokio::test]
    async fn requests_without_a_wallet_get_no_tor_peers() {
        let transport = TorSnapTransport::new(Arc::new(FakePool { limit: 8, ..Default::default() }));
        assert!(transport.peers().is_empty());
        assert_eq!(transport.status()["leases_granted"], 0);
        // Background work for an unclaimed address is not a wallet either.
        let key = crate::net::background_key(None, Default::default());
        assert!(crate::net::with_wallet(key, async { transport.peers() }).await.is_empty());
    }

    #[tokio::test]
    async fn a_status_report_inside_a_wallets_request_leases_nothing() {
        // crawler_balStatus runs as the default wallet; its report must not
        // take the sessions it describes.
        let transport = TorSnapTransport::new(Arc::new(FakePool { limit: 8, ..Default::default() }));
        let peers = crate::net::with_wallet("default".into(), async { crate::net::without_leases(|| transport.peers()) }).await;
        assert!(peers.is_empty());
        assert_eq!(transport.status()["leases_granted"], 0);
    }

    #[tokio::test]
    async fn each_wallet_gets_its_own_sessions_and_cannot_use_another_wallets() {
        let transport = Arc::new(TorSnapTransport::new(Arc::new(FakePool { limit: 8, ..Default::default() })));
        let a = crate::net::with_wallet("a".into(), async { transport.peers() }).await;
        let b = crate::net::with_wallet("b".into(), async { transport.peers() }).await;
        assert_eq!((a.len(), b.len()), (LEASES_PER_WALLET, LEASES_PER_WALLET));
        assert!(a.iter().all(|(peer, _)| b.iter().all(|(other, _)| other != peer)));
        // Asking again keeps the same sessions.
        let again = crate::net::with_wallet("a".into(), async { transport.peers() }).await;
        assert_eq!(again, a);
        // Wallet b cannot send on wallet a's session; a can.
        let (peer_a, _) = a[0];
        let refused = crate::net::with_wallet("b".into(), async { transport.send(peer_a, request()).await }).await;
        assert!(matches!(refused, Err(Failure::Transport(_))), "{refused:?}");
        let answered = crate::net::with_wallet("a".into(), async { transport.send(peer_a, request()).await }).await;
        assert!(matches!(answered, Ok(SnapProtocolMessage::AccountRange(_))), "{answered:?}");
    }

    #[tokio::test]
    async fn leases_stop_at_the_global_limit() {
        let transport = TorSnapTransport::new(Arc::new(FakePool { limit: 100, ..Default::default() }));
        for wallet in 0..10 {
            crate::net::with_wallet(format!("w{wallet}").into(), async { transport.peers() }).await;
        }
        assert_eq!(transport.status()["leased_sessions"], MAX_LEASES);
    }

    #[tokio::test]
    async fn a_forgotten_peer_loses_its_lease_and_another_is_taken() {
        let transport = TorSnapTransport::new(Arc::new(FakePool { limit: 8, ..Default::default() }));
        let first = crate::net::with_wallet("a".into(), async { transport.peers() }).await;
        transport.forget(first[0].0);
        let next = crate::net::with_wallet("a".into(), async { transport.peers() }).await;
        assert_eq!(next.len(), LEASES_PER_WALLET);
        assert!(!next.iter().any(|(peer, _)| *peer == first[0].0));
    }
}
