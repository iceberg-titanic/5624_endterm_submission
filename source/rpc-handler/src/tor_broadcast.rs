//! Broadcasts locally signed transactions to Ethereum peers through Tor, so
//! the peers that first receive a transaction do not see this computer's IP.
//!
//! A small pool of eth sessions is kept open in the background, each dialed
//! over its own Tor circuit with a fresh node key, separate from the main
//! node's peers. A transaction is announced (`NewPooledTransactionHashes` in
//! the negotiated eth version) on two sessions; a peer that wants it asks for
//! the body (`GetPooledTransactions`) and gets the exact signed bytes. A
//! session that does not ask within the pull timeout is sent the body anyway.
//! Each session carries one transaction and is then closed, so two
//! transactions never share a node ID; the pool refills itself.
//!
//! The main node never stages, gossips or asks for these transactions (see
//! `Relay::keep_quiet`). Dialing on demand fails too often (about 4 % of
//! Sepolia peers accept a new session), so sessions are opened ahead of time:
//! a 30-minute test kept one ready 99 % of the time.
//!
//! The same standby sessions also negotiate snap (1 or 2). A session that
//! did may instead be leased to one wallet for its SNAP reads (`lease_snap`,
//! used by `tor_snap`) for a bounded time, and is then closed; a lease never
//! takes the last BROADCAST_RESERVE ready sessions. Either way a session
//! serves one purpose once.
//!
//! Candidates come from the signed DNS peer lists (fetched over Tor when
//! `tor_for_discovery`) and the saved good peers, not from the main node's
//! discv4 book. A failed Tor connect is retried once on a fresh circuit
//! before the peer is backed off (`dial_backoff`).

// TUNABLE PARAMETERS
use std::time::Duration;
/// Dials in flight while the pool is not full, and how long one may take.
const DIALS_IN_FLIGHT: usize = 12;
const DIAL_TIMEOUT: Duration = Duration::from_secs(40);
/// Before the same peer is dialed again (at least; failures back off longer).
const REDIAL_AFTER: Duration = Duration::from_secs(120);
/// Tor circuits tried per dial: about a quarter of first circuits failed in
/// the Sepolia probe (timeouts, exit refusals) where a second one connected.
const CONNECT_ATTEMPTS: u32 = 2;
/// A session counts as ready once open this long (peers that are about to
/// refuse with "too many peers" usually do so within a second).
const SETTLE: Duration = Duration::from_secs(3);
/// reth's stream sends a queued reply to a keep-alive ping only when flushed:
/// without this, peers drop the session after about two minutes.
const FLUSH_EVERY: Duration = Duration::from_millis(200);
/// A header request that keeps the session in use and shows it still works.
const PROBE_EVERY: Duration = Duration::from_secs(30);
const MAINTAIN_EVERY: Duration = Duration::from_millis(250);
/// Sessions a transaction is announced on.
const SESSIONS_PER_TRANSACTION: usize = 2;
/// Time to announce on a session before it is given up and another is tried.
const ANNOUNCE_TIMEOUT: Duration = Duration::from_secs(5);
/// After the body was sent, before the session is closed.
const SERVED_GRACE: Duration = Duration::from_millis(500);
/// How often the candidate list is read again from the peer books.
const CANDIDATES_REFRESH: Duration = Duration::from_secs(600);
/// Sooner while the pool is short of sessions: at startup the DNS book is
/// still filling, and the first read finds only the saved good peers.
const CANDIDATES_RETRY: Duration = Duration::from_secs(15);
/// Clients that never relay transactions (discovery crawlers).
const NOT_RELAYING: [&str; 1] = ["enrscout"];
/// Ready sessions a SNAP lease may never take: transactions always find these.
const BROADCAST_RESERVE: usize = 2;
/// SNAP requests a leased session holds in flight at once.
const LEASE_IN_FLIGHT: usize = 16;

use crate::dial_backoff::DialBook;
use crate::net::{Egress, Mode};
use crate::snap::Failure;
use crate::snap_wire::Command;
use crate::tor_wire::{Incoming, Session};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::keccak256;
use dashmap::DashMap;
use reth_chainspec::{ChainSpec, Head};
use reth_eth_wire::{
    BlockBodies, BlockHeaders, EthMessage, GetBlockHeaders, HeadersDirection, PooledTransactions, Transactions,
    message::RequestPair,
    snap::{AccountRangeMessage, ByteCodesMessage, SnapProtocolMessage, StorageRangesMessage},
};
use crate::network::PeerSessionInfo;
use reth_network_api::PeerId;
use reth_primitives::{PooledTransactionVariant, TransactionSigned};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use tokio::sync::{mpsc, oneshot};

pub type Candidates = Arc<dyn Fn() -> Vec<(PeerId, SocketAddr)> + Send + Sync>;
pub type HeadSource = Arc<dyn Fn() -> futures_util::future::BoxFuture<'static, Option<Head>> + Send + Sync>;

/// What happened on one session to one transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A peer asked for the body and was sent it.
    Pulled,
    /// Nobody asked in time; the body was sent anyway.
    Pushed,
    /// The session ended before the body could be sent.
    Failed,
}

/// Asked right before the body leaves (served on request or pushed): `false`
/// withholds it and the session counts as failed. Strict mode passes the
/// review's validity, so an expired or orphaned review releases nothing.
pub type ReleaseGuard = Arc<dyn Fn() -> bool + Send + Sync>;

/// The transaction prepared for the wire: announced and served exactly so.
#[derive(Clone)]
struct Prepared {
    tx: Arc<TransactionSigned>,
    pooled: PooledTransactionVariant,
    guard: Option<ReleaseGuard>,
}

impl Prepared {
    fn releasable(&self) -> bool {
        self.guard.as_ref().is_none_or(|guard| guard())
    }
}

struct Job {
    prepared: Prepared,
    pull_timeout: Duration,
    announced: oneshot::Sender<bool>,
    done: mpsc::UnboundedSender<Outcome>,
}

/// What a ready session is handed: one transaction, or one wallet's SNAP reads.
enum Work {
    Broadcast(Job),
    Lease(Lease),
}

struct Lease {
    commands: mpsc::Receiver<Command>,
    until: Instant,
}

/// A session leased for SNAP: requests go on `commands` until `until`, or
/// until the sender is dropped; the session is then closed.
pub struct Leased {
    pub peer: PeerId,
    pub version: u8,
    pub client: String,
    pub commands: mpsc::Sender<Command>,
    pub until: Instant,
}

struct Ready {
    id: u64,
    peer: PeerId,
    opened: Instant,
    snap: Option<u8>,
    client: String,
    jobs: mpsc::Sender<Work>,
}

#[derive(Default)]
struct Pool {
    ready: Vec<Ready>,
    dialing: HashSet<PeerId>,
    last_dial: HashMap<PeerId, Instant>,
    candidates: Vec<(PeerId, SocketAddr)>,
    loaded: Option<Instant>,
    next: usize,
}

#[derive(Default)]
struct Counters {
    dials: AtomicU64,
    second_circuits: AtomicU64,
    opened_on_second_circuit: AtomicU64,
    opened_with_snap: AtomicU64,
    leased: AtomicU64,
    leases_refused_for_reserve: AtomicU64,
    opened: AtomicU64,
    refused: AtomicU64,
    announced: AtomicU64,
    pulled: AtomicU64,
    pushed: AtomicU64,
    failed: AtomicU64,
}

pub struct Broadcaster {
    egress: Arc<Egress>,
    spec: Arc<ChainSpec>,
    head: HeadSource,
    candidates: Candidates,
    /// The main node's sessions: their peers are not dialed, so a peer does
    /// not see this node and the broadcaster at once.
    main_peers: Arc<DashMap<PeerId, PeerSessionInfo>>,
    target: usize,
    pool: Mutex<Pool>,
    /// Backoff of peers that failed over Tor, kept apart from the main node's.
    dials: DialBook,
    counters: Counters,
    next_id: AtomicU64,
}

/// An announced transaction; the sessions finish on their own.
pub struct Broadcast {
    pub sessions: usize,
    outcomes: mpsc::UnboundedReceiver<Outcome>,
}

impl Broadcast {
    /// Waits for the first session to deliver the body, and returns how. The
    /// other session keeps going; `rest` reports it.
    pub async fn first(&mut self) -> Outcome {
        let mut failed = 0;
        while let Some(outcome) = self.outcomes.recv().await {
            match outcome {
                Outcome::Failed => {
                    failed += 1;
                    if failed == self.sessions {
                        return Outcome::Failed;
                    }
                }
                delivered => return delivered,
            }
        }
        Outcome::Failed
    }

    /// The outcomes still to come.
    pub async fn rest(mut self) -> Vec<Outcome> {
        let mut outcomes = Vec::new();
        while let Some(outcome) = self.outcomes.recv().await {
            outcomes.push(outcome);
        }
        outcomes
    }
}

impl Broadcaster {
    pub fn new(
        egress: Arc<Egress>,
        spec: Arc<ChainSpec>,
        head: HeadSource,
        candidates: Candidates,
        main_peers: Arc<DashMap<PeerId, PeerSessionInfo>>,
        target: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            egress,
            spec,
            head,
            candidates,
            main_peers,
            target: target.max(SESSIONS_PER_TRANSACTION),
            pool: Default::default(),
            dials: Default::default(),
            counters: Default::default(),
            next_id: Default::default(),
        })
    }

    /// Sessions open long enough to be used.
    #[cfg(test)]
    pub fn ready(&self) -> usize {
        self.pool.lock().unwrap().ready.iter().filter(|session| session.opened.elapsed() >= SETTLE).count()
    }

    pub fn status(&self) -> Value {
        let count = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let pool = self.pool.lock().unwrap();
        json!({
            "enabled": true,
            "ready": pool.ready.iter().filter(|session| session.opened.elapsed() >= SETTLE).count(),
            "open": pool.ready.len(),
            "dialing": pool.dialing.len(),
            "candidates": pool.candidates.len(),
            "ready_with_snap": pool.ready.iter().filter(|s| s.opened.elapsed() >= SETTLE && s.snap.is_some()).count(),
            "dials": count(&self.counters.dials),
            "second_circuits": count(&self.counters.second_circuits),
            "opened_on_second_circuit": count(&self.counters.opened_on_second_circuit),
            "sessions_opened": count(&self.counters.opened),
            "sessions_with_snap": count(&self.counters.opened_with_snap),
            "snap_leases": count(&self.counters.leased),
            "snap_leases_refused_for_reserve": count(&self.counters.leases_refused_for_reserve),
            "dial_backoff": self.dials.status(Instant::now()),
            "refused_sessions": count(&self.counters.refused),
            "announced": count(&self.counters.announced),
            "bodies_pulled": count(&self.counters.pulled),
            "bodies_pushed_unasked": count(&self.counters.pushed),
            "failed_sessions": count(&self.counters.failed),
        })
    }

    /// Keeps the pool full while Tor is in use.
    pub async fn maintain(self: Arc<Self>) {
        loop {
            if self.egress.mode() == Mode::Tor {
                self.fill().await;
            }
            tokio::time::sleep(MAINTAIN_EVERY).await;
        }
    }

    async fn fill(self: &Arc<Self>) {
        let refresh = {
            let pool = self.pool.lock().unwrap();
            let short = pool.ready.len() + pool.dialing.len() < self.target;
            pool.loaded.is_none_or(|at| {
                at.elapsed() >= CANDIDATES_REFRESH || (short && at.elapsed() >= CANDIDATES_RETRY)
            })
        };
        if refresh {
            let candidates = (self.candidates)();
            let mut pool = self.pool.lock().unwrap();
            pool.candidates = candidates;
            pool.loaded = Some(Instant::now());
        }
        let picks = {
            let mut pool = self.pool.lock().unwrap();
            let mut picks = Vec::new();
            let mut looked = 0;
            while pool.ready.len() + picks.len() < self.target
                && pool.dialing.len() + picks.len() < DIALS_IN_FLIGHT
                && looked < pool.candidates.len()
            {
                looked += 1;
                let index = pool.next % pool.candidates.len();
                pool.next += 1;
                let (peer, address) = pool.candidates[index];
                let busy = pool.dialing.contains(&peer) || pool.ready.iter().any(|session| session.peer == peer);
                let recent = pool.last_dial.get(&peer).is_some_and(|at| at.elapsed() < REDIAL_AFTER);
                let backed_off = !self.dials.due(peer, Instant::now());
                if busy || recent || backed_off || self.main_peers.contains_key(&peer) {
                    continue;
                }
                picks.push((peer, address));
            }
            for (peer, _) in &picks {
                pool.dialing.insert(*peer);
                pool.last_dial.insert(*peer, Instant::now());
                self.dials.dialed(*peer, Instant::now());
            }
            if pool.last_dial.len() > 4 * pool.candidates.len().max(256) {
                pool.last_dial.retain(|_, at| at.elapsed() < REDIAL_AFTER);
            }
            picks
        };
        if picks.is_empty() {
            return;
        }
        let head = (self.head)().await.unwrap_or_else(|| self.fallback_head());
        for (peer, address) in picks {
            let this = self.clone();
            crate::net::spawn(async move {
                this.counters.dials.fetch_add(1, Ordering::Relaxed);
                this.run(peer, address, head).await;
                this.pool.lock().unwrap().dialing.remove(&peer);
            });
        }
    }

    fn fallback_head(&self) -> Head {
        fallback_head(&self.spec)
    }

    /// Dials one peer over its own circuit and serves the session until it
    /// has carried one transaction or ends.
    async fn run(self: &Arc<Self>, peer: PeerId, address: SocketAddr, head: Head) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut session = match tokio::time::timeout(DIAL_TIMEOUT, self.open(peer, address, head, id)).await {
            Ok(Ok(session)) => session,
            Ok(Err(error)) => {
                self.dials.closed(peer, &format!("{error:#}"), Duration::ZERO, Instant::now());
                return;
            }
            Err(_) => {
                self.dials.closed(peer, "dial timed out", Duration::ZERO, Instant::now());
                return;
            }
        };
        self.dials.connected(peer);
        self.counters.opened.fetch_add(1, Ordering::Relaxed);
        let snap = session.snap_version();
        if snap.is_some() {
            self.counters.opened_with_snap.fetch_add(1, Ordering::Relaxed);
        }
        let (jobs, mut receiver) = mpsc::channel(1);
        let opened = Instant::now();
        let client = session.client().to_owned();
        self.pool.lock().unwrap().ready.push(Ready { id, peer, opened, snap, client, jobs });
        let ended = serve(&mut session, &head, &mut receiver, &self.counters).await;
        self.pool.lock().unwrap().ready.retain(|session| session.id != id);
        match ended {
            Ended::Refused => {
                self.counters.refused.fetch_add(1, Ordering::Relaxed);
                self.dials.closed(peer, "too many peers", opened.elapsed(), Instant::now());
            }
            Ended::Closed => self.dials.closed(peer, "closed", opened.elapsed(), Instant::now()),
            Ended::Used => {}
        }
    }

    /// The Tor connect (on a second circuit if the first fails), then ECIES,
    /// hello and status with a node key of the session's own.
    async fn open(&self, peer: PeerId, address: SocketAddr, head: Head, id: u64) -> anyhow::Result<Session> {
        let mut attempt = 0;
        let stream = loop {
            attempt += 1;
            if attempt > 1 {
                self.counters.second_circuits.fetch_add(1, Ordering::Relaxed);
            }
            // Every call is a new circuit (a new SOCKS password).
            match self.egress.tor_stream(address, &format!("broadcast/{id}")).await {
                Ok(stream) => break stream,
                Err(error) if attempt >= CONNECT_ATTEMPTS => return Err(error),
                Err(_) => {}
            }
        };
        if attempt > 1 {
            self.counters.opened_on_second_circuit.fetch_add(1, Ordering::Relaxed);
        }
        Session::open(stream, peer, &self.spec, &head, |hello| {
            let client = hello.client.to_ascii_lowercase();
            anyhow::ensure!(!NOT_RELAYING.iter().any(|name| client.contains(name)), "peer does not relay transactions");
            Ok(())
        })
        .await
    }

    /// Takes a settled session that negotiated snap, for one wallet's SNAP
    /// reads until `until`. `None` when Tor is not in use, no such session is
    /// ready, or taking one would leave fewer than BROADCAST_RESERVE ready
    /// sessions for transactions.
    pub fn lease_snap(&self, until: Instant) -> Option<Leased> {
        if self.egress.mode() != Mode::Tor {
            return None;
        }
        let session = {
            let mut pool = self.pool.lock().unwrap();
            let settled = pool.ready.iter().filter(|s| s.opened.elapsed() >= SETTLE).count();
            let index = pool.ready.iter().position(|s| s.opened.elapsed() >= SETTLE && s.snap.is_some())?;
            if settled <= BROADCAST_RESERVE {
                self.counters.leases_refused_for_reserve.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            pool.ready.remove(index)
        };
        let version = session.snap?;
        let (commands, receiver) = mpsc::channel(LEASE_IN_FLIGHT);
        session.jobs.try_send(Work::Lease(Lease { commands: receiver, until })).ok()?;
        self.counters.leased.fetch_add(1, Ordering::Relaxed);
        Some(Leased { peer: session.peer, version, client: session.client, commands, until })
    }

    /// Announces `tx` on up to two ready sessions, which are then out of the
    /// pool. `None`: no session could announce it (none ready, or Tor not in
    /// use), so nothing was sent.
    pub async fn announce(&self, tx: Arc<TransactionSigned>, pull_timeout: Duration) -> anyhow::Result<Option<Broadcast>> {
        self.announce_guarded(tx, pull_timeout, None).await
    }

    /// `announce`, with `guard` asked again right before the body is sent.
    pub async fn announce_guarded(&self, tx: Arc<TransactionSigned>, pull_timeout: Duration, guard: Option<ReleaseGuard>)
        -> anyhow::Result<Option<Broadcast>> {
        let mut prepared = prepare(tx)?;
        prepared.guard = guard;
        if !prepared.releasable() {
            return Ok(None);
        }
        if self.egress.mode() != Mode::Tor {
            return Ok(None);
        }
        let (done, outcomes) = mpsc::unbounded_channel();
        let mut sessions = 0;
        loop {
            let session = {
                let mut pool = self.pool.lock().unwrap();
                let index = pool.ready.iter().position(|session| session.opened.elapsed() >= SETTLE);
                index.map(|index| pool.ready.remove(index))
            };
            let Some(session) = session else { break };
            let (announced, confirmed) = oneshot::channel();
            let job = Job { prepared: prepared.clone(), pull_timeout, announced, done: done.clone() };
            if session.jobs.try_send(Work::Broadcast(job)).is_err() {
                continue;
            }
            if matches!(tokio::time::timeout(ANNOUNCE_TIMEOUT, confirmed).await, Ok(Ok(true))) {
                self.counters.announced.fetch_add(1, Ordering::Relaxed);
                sessions += 1;
                if sessions == SESSIONS_PER_TRANSACTION {
                    break;
                }
            }
        }
        Ok((sessions > 0).then_some(Broadcast { sessions, outcomes }))
    }
}

/// Before a head is verified: the current fork schedule, from a block past
/// every block-numbered fork and the current time. A lower number leaves those
/// forks out of the fork ID, and peers refuse the session as outdated.
pub fn fallback_head(spec: &ChainSpec) -> Head {
    let last_block_fork = spec
        .hardforks
        .forks_iter()
        .filter_map(|(_, condition)| match condition {
            reth_chainspec::ForkCondition::Block(number) => Some(number),
            // Sepolia's merge is announced at a block too (FORK_NEXT).
            reth_chainspec::ForkCondition::TTD { fork_block, .. } => fork_block,
            _ => None,
        })
        .max()
        .unwrap_or(0);
    Head {
        number: last_block_fork + 1,
        hash: spec.genesis_hash(),
        timestamp: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs()),
        total_difficulty: spec.paris_block_and_final_difficulty.map_or(spec.genesis().difficulty, |(_, total)| total),
        ..Default::default()
    }
}

/// Checks that the bytes peers will receive are exactly the signed
/// transaction: their hash and size are what the announcement states.
fn prepare(tx: Arc<TransactionSigned>) -> anyhow::Result<Prepared> {
    let pooled = PooledTransactionVariant::try_from((*tx).clone())
        .map_err(|_| anyhow::anyhow!("this transaction type cannot be broadcast without its blobs"))?;
    let bytes = pooled.encoded_2718();
    anyhow::ensure!(
        keccak256(&bytes) == *tx.tx_hash() && bytes.len() == tx.encode_2718_len(),
        "the encoded transaction does not match its hash"
    );
    Ok(Prepared { tx, pooled, guard: None })
}

#[derive(Debug, PartialEq, Eq)]
enum Ended {
    Used,
    Refused,
    Closed,
}

/// Keeps one session alive (answering requests, flushing pong replies, an
/// occasional header request) until it receives work, then does it.
async fn serve(session: &mut Session, head: &Head, jobs: &mut mpsc::Receiver<Work>, counters: &Counters) -> Ended {
    let mut flush = tokio::time::interval(FLUSH_EVERY);
    let mut probe = tokio::time::interval_at(tokio::time::Instant::now() + PROBE_EVERY, PROBE_EVERY);
    let mut request = 0u64;
    let started = Instant::now();
    let closed = |started: Instant| if started.elapsed() < SETTLE { Ended::Refused } else { Ended::Closed };
    loop {
        tokio::select! {
            work = jobs.recv() => {
                match work {
                    None => return Ended::Closed,
                    Some(Work::Broadcast(job)) => {
                        let outcome = deliver(session, job, counters).await;
                        if outcome == Outcome::Failed {
                            counters.failed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Some(Work::Lease(lease)) => serve_lease(session, head, lease).await,
                }
                session.close().await;
                return Ended::Used;
            }
            message = session.next() => match message {
                Some(Ok(message)) => {
                    if answer(session, message, None).await.is_err() {
                        return closed(started);
                    }
                }
                _ => return closed(started),
            },
            _ = flush.tick() => {
                if session.flush().await.is_err() {
                    return closed(started);
                }
            }
            _ = probe.tick() => {
                request += 1;
                let ask = EthMessage::GetBlockHeaders(RequestPair { request_id: request, message: GetBlockHeaders {
                    start_block: head.hash.into(), limit: 1, skip: 0, direction: HeadersDirection::Rising } });
                if session.send(ask).await.is_err() {
                    return closed(started);
                }
            }
        }
    }
}

/// Announces the job's transaction, serves its body when asked, or sends it
/// unasked once the pull timeout passes.
async fn deliver(session: &mut Session, job: Job, counters: &Counters) -> Outcome {
    let Job { prepared, pull_timeout, announced, done } = job;
    let version = session.version() as u8;
    let announcement = EthMessage::from(crate::relay::announcement(std::slice::from_ref(&prepared.tx), version));
    if session.send(announcement).await.is_err() {
        let _ = announced.send(false);
        let _ = done.send(Outcome::Failed);
        return Outcome::Failed;
    }
    let _ = announced.send(true);
    let deadline = tokio::time::Instant::now() + pull_timeout;
    let mut flush = tokio::time::interval(FLUSH_EVERY);
    let outcome = loop {
        tokio::select! {
            message = session.next() => match message {
                Some(Ok(message)) => match answer(session, message, Some(&prepared)).await {
                    Ok(true) => break Outcome::Pulled,
                    Ok(false) => {}
                    Err(()) => break Outcome::Failed,
                },
                _ => break Outcome::Failed,
            },
            _ = flush.tick() => {
                if session.flush().await.is_err() {
                    break Outcome::Failed;
                }
            }
            () = tokio::time::sleep_until(deadline) => {
                if !prepared.releasable() {
                    break Outcome::Failed;
                }
                let body = EthMessage::Transactions(Transactions(vec![(*prepared.tx).clone()]));
                break if session.send(body).await.is_ok() { Outcome::Pushed } else { Outcome::Failed };
            }
        }
    };
    if outcome != Outcome::Failed {
        // Delivered once flushed; the grace lets it leave before closing.
        let flushed = session.flush().await.is_ok();
        tokio::time::sleep(SERVED_GRACE).await;
        if !flushed {
            let _ = done.send(Outcome::Failed);
            return Outcome::Failed;
        }
        match outcome {
            Outcome::Pulled => counters.pulled.fetch_add(1, Ordering::Relaxed),
            _ => counters.pushed.fetch_add(1, Ordering::Relaxed),
        };
    }
    let _ = done.send(outcome);
    outcome
}

/// Answers a peer's request: empty for anything but the transaction being
/// delivered, which is sent only for its exact hash. True when it was sent.
/// SNAP requests are answered as unavailable: this side serves no state.
async fn answer(session: &mut Session, message: Incoming, delivering: Option<&Prepared>) -> Result<bool, ()> {
    let message = match message {
        Incoming::Eth(message) => message,
        Incoming::Snap(request) => {
            if let Some(reply) = unavailable(&request) {
                session.send_snap(&reply).await.map_err(|_| ())?;
            }
            return Ok(false);
        }
        Incoming::Ignored => return Ok(false),
    };
    let (reply, sent_body) = match message {
        EthMessage::GetBlockHeaders(pair) => {
            (EthMessage::BlockHeaders(RequestPair { request_id: pair.request_id, message: BlockHeaders(Vec::new()) }), false)
        }
        EthMessage::GetBlockBodies(pair) => {
            (EthMessage::BlockBodies(RequestPair { request_id: pair.request_id, message: BlockBodies(Vec::new()) }), false)
        }
        EthMessage::GetPooledTransactions(pair) => {
            let wanted: Option<&Prepared> = delivering.filter(|prepared| pair.message.0.contains(prepared.tx.tx_hash()));
            if wanted.is_some_and(|prepared| !prepared.releasable()) {
                // Asked for, but no longer authorized: nothing is sent and the delivery fails.
                return Err(());
            }
            let bodies = wanted.map(|prepared| vec![prepared.pooled.clone()]).unwrap_or_default();
            let sent = !bodies.is_empty();
            (EthMessage::PooledTransactions(RequestPair { request_id: pair.request_id, message: PooledTransactions(bodies) }), sent)
        }
        _ => return Ok(false),
    };
    session.send(reply).await.map_err(|_| ())?;
    Ok(sent_body)
}

/// The empty answer to a peer's SNAP request.
fn unavailable(request: &SnapProtocolMessage) -> Option<SnapProtocolMessage> {
    let request_id = request.request_id();
    match request {
        SnapProtocolMessage::GetAccountRange(_) => {
            Some(SnapProtocolMessage::AccountRange(AccountRangeMessage { request_id, accounts: vec![], proof: vec![] }))
        }
        SnapProtocolMessage::GetStorageRanges(_) => {
            Some(SnapProtocolMessage::StorageRanges(StorageRangesMessage { request_id, slots: vec![], proof: vec![] }))
        }
        SnapProtocolMessage::GetByteCodes(_) => {
            Some(SnapProtocolMessage::ByteCodes(ByteCodesMessage { request_id, codes: vec![] }))
        }
        _ => None,
    }
}

/// Serves one wallet's SNAP requests on a leased session until the lease
/// ends (its time is up or its holder dropped it) or the session does.
/// Replies are matched to requests by request id; a request past its
/// deadline is answered with a timeout, so a silent peer cannot hold it.
async fn serve_lease(session: &mut Session, head: &Head, mut lease: Lease) {
    let mut pending: HashMap<u64, Command> = HashMap::new();
    let mut flush = tokio::time::interval(FLUSH_EVERY);
    let mut probe = tokio::time::interval_at(tokio::time::Instant::now() + PROBE_EVERY, PROBE_EVERY);
    let until = tokio::time::Instant::from_std(lease.until);
    let mut header_request = 0u64;
    loop {
        pending.retain(|_, command| !command.response.is_closed());
        let next_deadline = pending.values().map(|command| command.deadline).min();
        tokio::select! {
            command = lease.commands.recv(), if pending.len() < LEASE_IN_FLIGHT => {
                let Some(command) = command else { break };
                if command.response.is_closed() || command.deadline <= Instant::now() {
                    continue;
                }
                if session.send_snap(&command.request).await.is_err() {
                    let _ = command.response.send(Err(Failure::Transport("Tor SNAP session closed".into())));
                    break;
                }
                pending.insert(command.request.request_id(), command);
            }
            message = session.next() => match message {
                Some(Ok(Incoming::Snap(message))) => {
                    if let Some(reply) = unavailable(&message) {
                        if session.send_snap(&reply).await.is_err() { break; }
                        continue;
                    }
                    if let Some(command) = pending.remove(&message.request_id()) {
                        if command.request.message_id().response() != Some(message.message_id()) {
                            let _ = command.response.send(Err(Failure::Invalid("SNAP response type mismatch".into())));
                            break;
                        }
                        let _ = command.response.send(Ok(message));
                    }
                }
                Some(Ok(other)) => {
                    if answer(session, other, None).await.is_err() { break; }
                }
                _ => break,
            },
            _ = flush.tick() => {
                if session.flush().await.is_err() { break; }
            }
            _ = probe.tick() => {
                header_request += 1;
                let ask = EthMessage::GetBlockHeaders(RequestPair { request_id: header_request, message: GetBlockHeaders {
                    start_block: head.hash.into(), limit: 1, skip: 0, direction: HeadersDirection::Rising } });
                if session.send(ask).await.is_err() { break; }
            }
            () = tokio::time::sleep_until(until) => break,
            () = sleep_until_some(next_deadline) => {
                let now = Instant::now();
                let expired: Vec<u64> = pending.iter().filter(|(_, c)| c.deadline <= now).map(|(id, _)| *id).collect();
                for id in expired {
                    if let Some(command) = pending.remove(&id) {
                        let _ = command.response.send(Err(Failure::Timeout));
                    }
                }
            }
        }
    }
    for (_, command) in pending {
        let _ = command.response.send(Err(Failure::Transport("Tor SNAP session closed".into())));
    }
}

async fn sleep_until_some(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
        None => std::future::pending().await,
    }
}

/// The Tor sessions' candidates: SNAP servers only, so every session can
/// serve wallet SNAP reads (and, like any eth peer, take a transaction).
/// Saved SNAP servers first (`good_peers.snap.json`, written by snap.rs), then
/// the peers of the signed lists whose records advertise snap (`dns`, filled
/// by discovery), deduplicated. Left out: the saved eth peers, mostly clients
/// without snap (none of 13 Tor sessions to them negotiated it, 2026-12-04),
/// and the main node's discv4 book: peers found by this computer's own UDP
/// discovery could tie its IP to the Tor sessions.
pub fn peer_books(dns: crate::discovery::DnsBook, good: std::path::PathBuf) -> Candidates {
    Arc::new(move || {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for (peer, entry) in crate::good_peers::GoodPeers::load(&good.with_extension("snap.json")).best() {
            if seen.insert(peer) {
                out.push((peer, entry.address));
            }
        }
        for (peer, address) in dns.lock().unwrap().iter() {
            if seen.insert(*peer) {
                out.push((*peer, *address));
            }
        }
        out
    })
}

#[cfg(test)]
#[path = "tor_broadcast_tests.rs"]
mod tests;
