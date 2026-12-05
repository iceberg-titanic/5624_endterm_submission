//! Untrusted SNAP acquisition (snap/1 and snap/2). Only authenticated values
//! leave this module: accounts and slots are range-proven against the
//! commitment they were requested at, bytecode is checked against its hash.
//! No execution RPC client is held here.
//!
//! - Failures are classified ([`Failure`]). A peer that does not serve a root
//!   is not a peer that lies: an invalid answer excludes the peer from SNAP
//!   for a while, an unavailable root only counts toward its statistics.
//! - Requests are hedged across at most three peers at once (six in total);
//!   the first answer that verifies wins.
//! - Concurrency is bounded per peer and in total; identical account and
//!   bytecode acquisitions in flight are shared.
//! - Keys are hashed trie paths, so audits can re-verify stored rows whose
//!   preimages (addresses, slots) are not known.
use crate::{dial_backoff::DialBook, good_peers::GoodPeers, network::PeerSessionInfo, proof_rpc::StateBlock, snap_wire::{self, Sessions}};
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, keccak256};
use alloy_trie::{EMPTY_ROOT_HASH, TrieAccount};
use dashmap::DashMap;
use futures_util::{FutureExt, StreamExt, future::{BoxFuture, Shared}, stream::FuturesUnordered};
use reth_eth_wire::snap::*;
use reth_network::{NetworkHandle, PeerRequest};
use reth_network_api::{PeerId, PeerKind, Peers};
use reth_trie_common::range_proof::verify_range_proof;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    net::SocketAddr,
    sync::{Arc, Mutex, atomic::{AtomicU64, Ordering}},
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

pub const REQUEST_BYTES: u64 = 128 * 1024;
/// One peer's answer, including transfer.
pub const TIMEOUT: Duration = Duration::from_secs(3);
/// Verified accounts kept per (block, account) for later storage lookups.
const CACHED_ACCOUNTS: usize = 4096;
/// Most slots one complete-storage acquisition may hold.
pub const MAX_STORAGE: usize = 16_384;
const MAX_IN_FLIGHT: usize = 48;
const PER_PEER_IN_FLIGHT: usize = 4;
const PEERS_PER_REQUEST: usize = 6;
const PARALLEL: usize = 3;
/// A peer that answered with an invalid proof is not asked for this long.
const INVALID_EXCLUSION: Duration = Duration::from_secs(1800);
const DEFAULT_HEDGE: Duration = Duration::from_millis(500);
/// Block depths the availability probe measures.
pub const PROBE_DEPTHS: [u64; 10] = [0, 1, 2, 4, 8, 16, 32, 64, 100, 127];
/// Saved SNAP peers dialed in one maintenance round.
const MAX_DIALS_PER_ROUND: usize = 4;
/// Saved SNAP peers are redialed while fewer than this many are connected.
const MIN_PEERS: usize = 2;
/// After this many requests in a row without any answer (timeouts, closed
/// sessions), SNAP is considered unresponsive for a while. Whoever has
/// another source uses it meanwhile; the next request after the pause tries
/// the peers again.
const UNANSWERED_LIMIT: u64 = 4;
const UNRESPONSIVE_PAUSE: Duration = Duration::from_secs(30);
/// A peer whose SNAP requests go unanswered this many times in a row is
/// skipped for SNAP (it stays connected for everything else), first for
/// SILENT_EXCLUSION, doubling each time, at most MAX_SILENT_EXCLUSION.
const SILENT_LIMIT: u32 = 3;
const SILENT_EXCLUSION: Duration = Duration::from_secs(300);
const MAX_SILENT_EXCLUSION: Duration = Duration::from_secs(3600);
const SAMPLES: usize = 1024;
/// Peers probed at once by an availability probe.
const PROBE_PEERS: usize = 16;
/// Masked account reads ask for a range of about this many accounts around
/// the target instead of the target's own hashed key.
const BUCKET_ACCOUNTS: u32 = 256;
const BUCKET_RESPONSE_BYTES: u64 = 64 * 1024;
/// Low key bits left out before the account density has been measured:
/// 2^236 of the key space holds about 256 accounts at 2^28 accounts, fewer
/// on a smaller state (never a large answer before the first measurement).
const INITIAL_BUCKET_BITS: u32 = 236;
const MIN_BUCKET_BITS: u32 = 200;
const MAX_BUCKET_BITS: u32 = 252;
/// Masked ranges asked per account (the first may end before the target);
/// after these the exact key is asked.
const BUCKET_PAGES: usize = 2;
const MAX_BUCKET_ENTRIES: usize = 8192;
/// Replies with at least this many accounts update the density estimate.
const DENSITY_SAMPLE: usize = 16;

/// Why a SNAP acquisition gave no authenticated value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The answer failed verification or was malformed: the peer served
    /// false data. Never accepted, and the peer is excluded for a while.
    Invalid(String),
    /// The peer does not serve this state root or bytecode (an empty answer).
    /// This never establishes absence.
    Unavailable(String),
    Timeout,
    /// No usable peer, a closed session, or a local limit.
    Transport(String),
}

impl Failure {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "invalid",
            Self::Unavailable(_) => "unavailable",
            Self::Timeout => "timeout",
            Self::Transport(_) => "transport",
        }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(reason) => write!(f, "invalid SNAP answer: {reason}"),
            Self::Unavailable(reason) => write!(f, "SNAP state unavailable: {reason}"),
            Self::Timeout => f.write_str("SNAP peer timed out"),
            Self::Transport(reason) => write!(f, "SNAP transport: {reason}"),
        }
    }
}

impl std::error::Error for Failure {}

/// A complete-storage acquisition exceeded its slot budget.
#[derive(Debug)]
pub struct TooLarge(pub usize);

impl std::fmt::Display for TooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "contract storage exceeds the budget of {} slots", self.0)
    }
}

impl std::error::Error for TooLarge {}

fn invalid(reason: impl std::fmt::Display) -> Failure {
    Failure::Invalid(reason.to_string())
}

/// One verified storage range: the slots in it, and a lower bound for the
/// next key (`None`: the range reaches the end of the storage trie).
#[derive(Debug, Clone, PartialEq)]
pub struct Page {
    pub slots: Vec<(B256, U256)>,
    pub next: Option<B256>,
    /// Bytes the verified reply carried (slot hashes and values, and the proof nodes).
    pub bytes: usize,
}

/// Bytes one complete-storage acquisition may receive before it stops, so that a peer sending
/// large proofs for few slots cannot make it work without bound. (Smaller under test.)
pub const MAX_STAGED_BYTES: usize = if cfg!(test) { 64 * 1024 } else { 8 * 1024 * 1024 };

/// An acquisition received more than [`MAX_STAGED_BYTES`].
#[derive(Debug)]
pub struct StagedBytesExceeded(pub usize);

impl std::fmt::Display for StagedBytesExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "storage acquisition exceeded {} staged bytes", self.0)
    }
}

impl std::error::Error for StagedBytesExceeded {}

/// Verifies an exact-key account range. `Ok(None)` is proven absence.
pub fn verify_account(root: B256, key: B256, reply: AccountRangeMessage) -> Result<Option<TrieAccount>, Failure> {
    // An empty answer means the peer does not serve the root; it proves nothing.
    if reply.accounts.is_empty() && reply.proof.is_empty() {
        return Err(Failure::Unavailable("empty account range".into()));
    }
    if reply.accounts.len() > 2 { return Err(invalid("oversized exact-account response")); }
    if reply.accounts.iter().filter(|a| a.hash > key).count() > 1 { return Err(invalid("too many boundary accounts")); }
    let entries: Vec<_> = reply.accounts.into_iter().map(AccountData::into_trie_entry).collect();
    let leaves = entries.iter().map(|(key, account)| (*key, alloy_rlp::encode(account)));
    verify_range_proof(root, key, key, leaves, &reply.proof)
        .map_err(|e| invalid(format!("account proof: {e}")))?;
    Ok(entries.into_iter().find(|(hash, _)| *hash == key).map(|(_, account)| account))
}

/// The result of one masked account range.
#[derive(Debug, Clone, PartialEq)]
pub enum Bucket {
    /// The range covers the key: its account, or `None` for proven absence.
    Decided(Option<TrieAccount>),
    /// The verified range ended before the key; the rest starts at this key.
    Continue(B256),
}

/// The masked range `[origin, limit]` around `key`, `bits` low bits wide.
pub fn bucket_range(key: B256, bits: u32) -> (B256, B256) {
    let low = (U256::from(1) << bits) - U256::from(1);
    let key = U256::from_be_bytes(key.0);
    (B256::from(key & !low), B256::from(key | low))
}

/// Mask width that would hold about BUCKET_ACCOUNTS accounts, from the key
/// spacing of a verified consecutive run (`None` when the run is too short).
pub fn density_bits(keys: &[B256]) -> Option<u32> {
    if keys.len() < DENSITY_SAMPLE {
        return None;
    }
    let first = U256::from_be_bytes(keys[0].0);
    let last = U256::from_be_bytes(keys[keys.len() - 1].0);
    let gap = last.checked_sub(first)? / U256::from(keys.len() - 1);
    let span = gap.saturating_mul(U256::from(BUCKET_ACCOUNTS));
    if span.is_zero() {
        return Some(MIN_BUCKET_BITS);
    }
    Some((span.bit_len() as u32 - 1).clamp(MIN_BUCKET_BITS, MAX_BUCKET_BITS))
}

/// Verifies a masked account range `[origin, limit]` that contains `key`.
/// Also returns the keys of the verified run, for the density estimate.
pub fn verify_bucket(root: B256, origin: B256, limit: B256, key: B256, reply: AccountRangeMessage)
    -> Result<(Bucket, Vec<B256>), Failure> {
    if reply.accounts.is_empty() && reply.proof.is_empty() {
        return Err(Failure::Unavailable("empty account range".into()));
    }
    if reply.accounts.len() > MAX_BUCKET_ENTRIES { return Err(invalid("oversized account range")); }
    if reply.accounts.iter().filter(|a| a.hash > limit).count() > 1 {
        return Err(invalid("accounts run past the requested limit"));
    }
    let entries: Vec<_> = reply.accounts.into_iter().map(AccountData::into_trie_entry).collect();
    let leaves = entries.iter().map(|(key, account)| (*key, alloy_rlp::encode(account)));
    let next = verify_range_proof(root, origin, limit, leaves, &reply.proof)
        .map_err(|e| invalid(format!("account range proof: {e}")))?;
    let keys: Vec<B256> = entries.iter().map(|(hash, _)| *hash).collect();
    if let Some((_, account)) = entries.iter().find(|(hash, _)| *hash == key) {
        return Ok((Bucket::Decided(Some(*account)), keys));
    }
    // The verified run is every key from `origin` to its last one (or, when
    // empty, every key up to `limit`): a key inside it that is not listed is absent.
    let decided = match (entries.last(), next) {
        (None, _) => Bucket::Decided(None),
        (Some((last, _)), _) if *last > key => Bucket::Decided(None),
        (Some(_), None) => Bucket::Decided(None),
        (Some(_), Some(next)) if next > key => Bucket::Decided(None),
        (Some(_), Some(next)) => Bucket::Continue(next),
    };
    Ok((decided, keys))
}

/// Verifies one account's storage range `[origin, limit]` against `root`.
pub fn verify_storage(root: B256, origin: B256, limit: B256, reply: StorageRangesMessage) -> Result<Page, Failure> {
    // A missing outer list, or nothing at all, is unavailability.
    let unproven_empty = reply.slots.len() == 1 && reply.slots[0].is_empty() && reply.proof.is_empty();
    if reply.slots.is_empty() || (unproven_empty && root != EMPTY_ROOT_HASH) {
        return Err(Failure::Unavailable("empty storage range".into()));
    }
    if reply.slots.len() != 1 { return Err(invalid("wrong storage account count")); }
    let slots = reply.slots.into_iter().next().unwrap();
    if slots.len() > MAX_STORAGE { return Err(invalid("too many storage entries")); }
    if slots.iter().filter(|s| s.hash > limit).count() > 1 { return Err(invalid("storage runs past requested limit")); }
    let bytes = slots.iter().map(|slot| 32 + slot.data.len()).sum::<usize>() + reply.proof.iter().map(|node| node.len()).sum::<usize>();
    let mut values = Vec::with_capacity(slots.len());
    for slot in &slots {
        let value = slot.value().map_err(|e| invalid(format!("storage value: {e}")))?;
        if value.is_zero() { return Err(invalid("zero storage trie leaf is noncanonical")); }
        values.push((slot.hash, value));
    }
    let next = verify_range_proof(root, origin, limit, slots.iter().map(|s| (s.hash, s.data.to_vec())), &reply.proof)
        .map_err(|e| invalid(format!("storage proof: {e}")))?;
    Ok(Page { slots: values, next, bytes })
}

/// The value of `key` in a verified exact-key page (absent: zero).
pub fn page_value(page: &Page, key: B256) -> U256 {
    page.slots.iter().find(|(slot, _)| *slot == key).map_or(U256::ZERO, |(_, value)| *value)
}

/// Verifies bytecodes for `requested` hashes: a subsequence, in request
/// order, each matching a requested hash.
pub fn verify_codes(requested: &[B256], reply: ByteCodesMessage) -> Result<Vec<(B256, Bytes)>, Failure> {
    if reply.codes.is_empty() { return Err(Failure::Unavailable("no bytecode returned".into())); }
    if reply.codes.len() > requested.len() { return Err(invalid("more bytecodes than requested")); }
    let mut next = 0;
    let mut found = Vec::with_capacity(reply.codes.len());
    for code in reply.codes {
        let hash = keccak256(&code);
        let position = requested[next..].iter().position(|wanted| *wanted == hash)
            .ok_or_else(|| invalid("SNAP bytecode hash mismatch"))?;
        next += position + 1;
        found.push((hash, code));
    }
    Ok(found)
}

/// Checks that `slots` (sorted, nonzero) is the complete content of a storage
/// trie with root `root`.
pub fn verify_complete(root: B256, slots: &BTreeMap<B256, U256>) -> Result<(), String> {
    if slots.is_empty() {
        return if root == EMPTY_ROOT_HASH { Ok(()) } else { Err("empty slot set does not match the storage root".into()) };
    }
    if slots.values().any(U256::is_zero) { return Err("zero value in a complete slot set".into()); }
    match verify_range_proof(root, B256::ZERO, B256::repeat_byte(0xff), slots.iter().map(|(k, v)| (*k, alloy_rlp::encode(v))), &[]) {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err("complete slot set left a gap".into()),
        Err(error) => Err(format!("complete storage commitment mismatch: {error}")),
    }
}

/// The Merkle path to `key` (root first, as `eth_getProof` lists it) taken
/// from `nodes`, any superset such as the boundary proof of an exact-key
/// SNAP range. Embedded short nodes are part of their parent and are not
/// listed. The path is checked with `verify_proof` against `expected`
/// (`None`: proven absent) before it is returned.
pub fn path_proof(root: B256, key: B256, nodes: &[Bytes], expected: Option<Vec<u8>>) -> Result<Vec<Bytes>, Failure> {
    use alloy_rlp::Decodable;
    use alloy_trie::{Nibbles, nodes::TrieNode, proof::verify_proof};
    if root == EMPTY_ROOT_HASH {
        return if expected.is_none() { Ok(Vec::new()) } else { Err(invalid("value in an empty trie")) };
    }
    let by_hash: HashMap<B256, &Bytes> = nodes.iter().map(|node| (keccak256(node), node)).collect();
    let path = Nibbles::unpack(key);
    let root_node = by_hash.get(&root).ok_or_else(|| invalid("proof lacks the root node"))?;
    let mut proof = vec![(*root_node).clone()];
    let mut current: Vec<u8> = root_node.to_vec();
    let mut depth = 0usize;
    // At most one branch per nibble, plus extensions between them.
    for _ in 0..2 * 64 + 2 {
        let node = TrieNode::decode(&mut current.as_slice()).map_err(|e| invalid(format!("trie node: {e}")))?;
        let child = match node {
            TrieNode::EmptyRoot | TrieNode::Leaf(_) => None,
            TrieNode::Extension(extension) => {
                if depth <= path.len() && path.slice(depth..).starts_with(&extension.key) {
                    depth += extension.key.len();
                    Some(extension.child)
                } else {
                    None
                }
            }
            TrieNode::Branch(branch) => match path.get(depth) {
                Some(nibble) => {
                    depth += 1;
                    branch.as_ref().children().find(|(n, _)| *n == nibble).and_then(|(_, child)| child.cloned())
                }
                None => None,
            },
        };
        let Some(child) = child else { break };
        match child.as_hash() {
            Some(hash) => {
                let node = by_hash.get(&hash).ok_or_else(|| invalid("proof lacks a node on the key's path"))?;
                proof.push((*node).clone());
                current = node.to_vec();
            }
            None => current = child.to_vec(),
        }
    }
    verify_proof(root, path, expected, &proof).map_err(|e| invalid(format!("extracted path: {e}")))?;
    Ok(proof)
}

/// How SNAP requests reach peers (the network in production, mocks in tests).
pub trait Transport: Send + Sync + 'static {
    /// Connected peers with a SNAP session, and its version (1 or 2).
    fn peers(&self) -> Vec<(PeerId, u8)>;
    fn send(&self, peer: PeerId, request: SnapProtocolMessage) -> BoxFuture<'static, Result<SnapProtocolMessage, Failure>>;
    /// The dialable address of an outgoing session, for saving the peer.
    fn outgoing_address(&self, peer: PeerId) -> BoxFuture<'static, Option<SocketAddr>>;
    /// Keeps a peer connected (trusted), or stops doing so.
    fn keep(&self, peer: PeerId, address: SocketAddr);
    fn forget(&self, peer: PeerId);
    fn dial(&self, peer: PeerId, address: SocketAddr);
    /// The client a peer announced, for status and logs.
    fn client(&self, _peer: PeerId) -> Option<String> { None }
}

/// SNAP over Reth: native snap/2 sessions and the snap/1 satellite.
pub struct RethTransport {
    pub network: NetworkHandle,
    pub peers: Arc<DashMap<PeerId, PeerSessionInfo>>,
    pub v1: Sessions,
}

/// The SNAP version a session negotiates: the highest one both sides
/// announce (we announce 1 and 2).
pub fn negotiated_version(capabilities: &[(String, usize)]) -> Option<u8> {
    capabilities.iter().filter(|(name, version)| name == "snap" && (1..=2).contains(version))
        .map(|(_, version)| *version as u8).max()
}

impl Transport for RethTransport {
    fn peers(&self) -> Vec<(PeerId, u8)> {
        self.peers.iter().filter_map(|peer| {
            let id = *peer.key();
            if self.v1.contains_key(&id) { return Some((id, 1)); }
            peer.session_info.capabilities.capabilities().iter()
                .any(|cap| cap.name == "snap" && cap.version == 2).then_some((id, 2))
        }).collect()
    }
    fn send(&self, peer: PeerId, request: SnapProtocolMessage) -> BoxFuture<'static, Result<SnapProtocolMessage, Failure>> {
        if let Some(sender) = self.v1.get(&peer).map(|s| s.clone()) {
            return async move {
                let (response, receive) = oneshot::channel();
                sender.send(snap_wire::Command { request, response, deadline: Instant::now() + TIMEOUT }).await
                    .map_err(|_| Failure::Transport("SNAP session closed".into()))?;
                receive.await.map_err(|_| Failure::Transport("SNAP session closed".into()))?
            }.boxed();
        }
        let network = self.network.clone();
        async move {
            let (response, receive) = oneshot::channel();
            network.send_request(peer, PeerRequest::GetSnap { request, response });
            use reth_network::p2p::error::RequestError;
            match receive.await {
                Err(_) => Err(Failure::Transport("SNAP session closed".into())),
                Ok(Err(RequestError::Timeout)) => Err(Failure::Timeout),
                Ok(Err(RequestError::BadResponse)) => Err(invalid("bad SNAP response")),
                Ok(Err(error)) => Err(Failure::Transport(error.to_string())),
                Ok(Ok(answer)) => Ok(answer.into()),
            }
        }.boxed()
    }
    fn outgoing_address(&self, peer: PeerId) -> BoxFuture<'static, Option<SocketAddr>> {
        let network = self.network.clone();
        async move {
            let info = network.get_peer_by_id(peer).await.ok()??;
            matches!(info.direction, reth_network_api::Direction::Outgoing(_)).then_some(info.remote_addr)
        }.boxed()
    }
    fn keep(&self, peer: PeerId, address: SocketAddr) { self.network.add_trusted_peer(peer, address); }
    fn forget(&self, peer: PeerId) { self.network.remove_peer(peer, PeerKind::Trusted); }
    fn dial(&self, peer: PeerId, address: SocketAddr) {
        self.network.add_peer(peer, address);
        self.network.connect_peer(peer, address);
    }
    fn client(&self, peer: PeerId) -> Option<String> {
        self.peers.get(&peer).map(|info| info.session_info.client_version.to_string())
    }
}

/// Outcomes of requests of one kind (all requests, or one probe depth).
#[derive(Default, Clone)]
struct Outcomes {
    verified: u64,
    unavailable: u64,
    invalid: u64,
    timeouts: u64,
    transport: u64,
    latencies: VecDeque<u64>,
}

impl Outcomes {
    fn record(&mut self, result: Result<(), &Failure>, elapsed: Duration) {
        match result {
            Ok(()) => {
                self.verified += 1;
                self.latencies.push_back(elapsed.as_millis() as u64);
                if self.latencies.len() > SAMPLES { self.latencies.pop_front(); }
            }
            Err(Failure::Invalid(_)) => self.invalid += 1,
            Err(Failure::Unavailable(_)) => self.unavailable += 1,
            Err(Failure::Timeout) => self.timeouts += 1,
            Err(Failure::Transport(_)) => self.transport += 1,
        }
    }
    fn json(&self) -> Value {
        let answered = self.verified + self.unavailable + self.invalid + self.timeouts;
        json!({"verified": self.verified, "unavailable": self.unavailable, "invalid": self.invalid,
            "timeouts": self.timeouts, "transport": self.transport,
            "availability": (answered > 0).then(|| self.verified as f64 / answered as f64),
            "latency_ms": percentiles(&self.latencies)})
    }
}

pub fn percentiles(samples: &VecDeque<u64>) -> Value {
    let mut sorted: Vec<u64> = samples.iter().copied().collect();
    sorted.sort_unstable();
    let at = |p: f64| sorted.get(((sorted.len().saturating_sub(1)) as f64 * p).round() as usize).copied();
    json!({"samples": sorted.len(), "p50": at(0.50), "p95": at(0.95), "p99": at(0.99)})
}

#[derive(Default)]
struct PeerState {
    version: u8,
    outcomes: Outcomes,
    excluded_until: Option<Instant>,
    /// Requests in a row this peer did not answer, and how often it was
    /// skipped for that.
    silent: u32,
    silent_exclusions: u32,
    /// Probe results by depth.
    depths: BTreeMap<u64, Outcomes>,
    /// When the peer was last offered to the saved set.
    recorded: Option<Instant>,
}

/// SNAP sessions over time: what availability and recovery tests measure.
#[derive(Default)]
struct SessionLog {
    connected: HashMap<PeerId, (Instant, u8)>,
    established: [u64; 3],
    closed: u64,
    durations_s: VecDeque<u64>,
    reasons: BTreeMap<String, u64>,
    first_peer_s: Option<f64>,
    /// Since when no SNAP session was up (after the first one).
    empty_since: Option<Instant>,
    outages: u64,
    recoveries_ms: VecDeque<u64>,
    redials: u64,
}

#[derive(Default)]
struct Counters {
    requests: u64,
    all: Outcomes,
    bytes: u64,
    hedges: u64,
    shared: u64,
    cache_hits: u64,
    no_peers: u64,
    first_usable_s: Option<f64>,
    /// Masked account reads that ended with an exact-key request.
    exact_after_buckets: u64,
}

type SharedAccount = Shared<BoxFuture<'static, Result<Option<TrieAccount>, Failure>>>;
type SharedCode = Shared<BoxFuture<'static, Result<Bytes, Failure>>>;

/// Anchored account commitments never follow BAL execution fields implicitly:
/// every block hash has its own account proofs and storage roots.
pub struct Snap {
    transport: Arc<dyn Transport>,
    scores: GoodPeers,
    ids: AtomicU64,
    permits: Arc<Semaphore>,
    per_peer: Mutex<HashMap<PeerId, Arc<Semaphore>>>,
    peers: Mutex<HashMap<PeerId, PeerState>>,
    accounts: Mutex<HashMap<(B256, B256), Option<TrieAccount>>>,
    inflight_accounts: Mutex<HashMap<(B256, B256), SharedAccount>>,
    inflight_codes: Mutex<HashMap<B256, SharedCode>>,
    counters: Mutex<Counters>,
    probe_depths: Mutex<BTreeMap<u64, Outcomes>>,
    sessions: Mutex<SessionLog>,
    dials: DialBook,
    started: Instant,
    /// Requests in a row no peer answered, and until when SNAP is paused.
    unanswered: AtomicU64,
    paused_until: Mutex<Option<Instant>>,
    /// One request's time, and the hedge delay before a peer has a score.
    timeout: Duration,
    default_hedge: Duration,
    /// Account reads name a range around the account, not its key.
    masked: bool,
    bucket_bits: std::sync::atomic::AtomicU32,
}

impl Snap {
    pub fn new(transport: Arc<dyn Transport>, path: &std::path::Path) -> Self {
        // The same persisted scoring format, with a sidecar so SNAP and BAL
        // latency/failure observations do not overwrite one another.
        let scores = GoodPeers::load(&path.with_extension("snap.json"));
        let dials = DialBook::default();
        for (peer, entry) in scores.best().into_iter().take(8) {
            transport.dial(peer, entry.address);
            transport.keep(peer, entry.address);
            dials.dialed(peer, Instant::now());
        }
        Self {
            dials,
            transport, scores, ids: AtomicU64::new(1), permits: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
            per_peer: Default::default(), peers: Default::default(), accounts: Default::default(),
            inflight_accounts: Default::default(), inflight_codes: Default::default(),
            counters: Default::default(), probe_depths: Default::default(), sessions: Default::default(),
            started: Instant::now(), unanswered: Default::default(), paused_until: Default::default(),
            timeout: TIMEOUT, default_hedge: DEFAULT_HEDGE, masked: false,
            bucket_bits: std::sync::atomic::AtomicU32::new(INITIAL_BUCKET_BITS),
        }
    }

    /// Account reads ask for a range of about BUCKET_ACCOUNTS accounts
    /// around the account (a peer learns the range, not the account).
    /// Storage and bytecode requests still name their account or code hash.
    pub fn masking_accounts(mut self) -> Self {
        self.masked = true;
        self
    }

    /// Request time and first hedge for peers reached over Tor.
    pub fn with_timing(mut self, timeout: Duration, default_hedge: Duration) -> Self {
        self.timeout = timeout;
        self.default_hedge = default_hedge;
        self
    }

    /// Whether asking SNAP peers is worthwhile right now: some are connected
    /// and they have not just stopped answering. An "unavailable" answer
    /// counts as answering (the peer simply lacks that root).
    pub fn responsive(&self) -> bool {
        !self.peers().is_empty() && !self.paused_until.lock().unwrap().is_some_and(|until| Instant::now() < until)
    }

    /// Connected SNAP peers that are not excluded.
    pub fn peers(&self) -> Vec<PeerId> {
        let now = Instant::now();
        let connected = self.transport.peers();
        let mut states = self.peers.lock().unwrap();
        connected.into_iter().filter_map(|(peer, version)| {
            let state = states.entry(peer).or_default();
            state.version = version;
            (!state.excluded_until.is_some_and(|until| until > now)).then_some(peer)
        }).collect()
    }

    pub fn status(&self) -> Value {
        let responsive = self.responsive();
        let connected = self.transport.peers();
        let c = self.counters.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        let now = Instant::now();
        let peers = self.peers.lock().unwrap();
        let table: Vec<Value> = connected.iter().map(|(peer, version)| {
            let state = peers.get(peer);
            let stats = self.scores.stats(*peer);
            json!({"peer": peer.to_string(), "version": version, "client": self.transport.client(*peer),
                "excluded": state.and_then(|s| s.excluded_until).is_some_and(|until| until > now),
                "skipped_for_silence": state.map_or(0, |s| s.silent_exclusions),
                "score": stats.as_ref().map(|s| s.score()), "ewma_ms": stats.and_then(|s| s.ewma_ms),
                "outcomes": state.map(|s| s.outcomes.json()),
                "probe_depths": state.map(|s| s.depths.iter().map(|(d, o)| (d.to_string(), o.json())).collect::<serde_json::Map<_, _>>())})
        }).collect();
        let v1 = connected.iter().filter(|(_, v)| *v == 1).count();
        json!({"enabled": true, "versions": [1, 2], "connected": connected.len(),
            "snap1_sessions": v1, "snap2_sessions": connected.len() - v1,
            "excluded_for_invalid_proofs": peers.values().filter(|s| s.excluded_until.is_some_and(|u| u > now)).count(),
            "requests": c.requests, "verified": c.all.verified, "invalid": c.all.invalid,
            "unavailable": c.all.unavailable, "timeouts": c.all.timeouts, "transport_failures": c.all.transport,
            "no_usable_peers": c.no_peers, "response_bytes": c.bytes, "hedges": c.hedges,
            "shared_in_flight": c.shared, "account_cache_hits": c.cache_hits,
            "masked_account_reads": self.masked, "account_bucket_bits": self.bucket_bits.load(Ordering::Relaxed),
            "exact_after_buckets": c.exact_after_buckets,
            "first_usable_s": c.first_usable_s, "latency_ms": percentiles(&c.all.latencies),
            "anchored_accounts": self.accounts.lock().unwrap().len(),
            "responsive": responsive,
            "probe_depths": self.probe_depths.lock().unwrap().iter().map(|(d, o)| (d.to_string(), o.json())).collect::<serde_json::Map<_, _>>(),
            "sessions": {"current": sessions.connected.len(), "established_snap1": sessions.established[1],
                "established_snap2": sessions.established[2], "closed": sessions.closed,
                "duration_s": percentiles(&sessions.durations_s), "disconnect_reasons": sessions.reasons,
                "first_snap_peer_s": sessions.first_peer_s, "outages": sessions.outages,
                "currently_without_peers_s": sessions.empty_since.map(|at| at.elapsed().as_secs()),
                "recovery_ms": percentiles(&sessions.recoveries_ms), "redials": sessions.redials,
                "dial_backoff": self.dials.status(now)},
            "peers": table, "execution_rpc_calls": 0})
    }

    /// A session with `peer` began; `capabilities` are those it announced.
    pub fn session_established(&self, peer: PeerId, capabilities: &[(String, usize)]) {
        let Some(version) = negotiated_version(capabilities) else { return };
        let mut log = self.sessions.lock().unwrap();
        log.first_peer_s.get_or_insert(self.started.elapsed().as_secs_f64());
        if let Some(since) = log.empty_since.take() {
            log.recoveries_ms.push_back(since.elapsed().as_millis() as u64);
            if log.recoveries_ms.len() > SAMPLES { log.recoveries_ms.pop_front(); }
        }
        self.dials.connected(peer);
        log.established[version as usize] += 1;
        log.connected.insert(peer, (Instant::now(), version));
    }

    pub fn session_closed(&self, peer: PeerId, reason: String) {
        let mut log = self.sessions.lock().unwrap();
        let Some((since, _)) = log.connected.remove(&peer) else { return };
        self.dials.closed(peer, &reason, since.elapsed(), Instant::now());
        log.closed += 1;
        log.durations_s.push_back(since.elapsed().as_secs());
        if log.durations_s.len() > SAMPLES { log.durations_s.pop_front(); }
        *log.reasons.entry(reason).or_default() += 1;
        if log.connected.is_empty() {
            log.empty_since = Some(Instant::now());
            log.outages += 1;
        }
        drop(log);
        self.per_peer.lock().unwrap().remove(&peer);
    }

    /// Keeps SNAP peers connected: redials the best saved ones while fewer
    /// than MIN_PEERS sessions are up (recovery after losing all peers).
    pub async fn maintain(self: Arc<Self>) {
        let mut every = tokio::time::interval(Duration::from_secs(15));
        loop {
            every.tick().await;
            let connected: Vec<PeerId> = self.transport.peers().into_iter().map(|(peer, _)| peer).collect();
            if connected.len() >= MIN_PEERS { continue; }
            let mut dialed = 0;
            let now = Instant::now();
            // Only peers whose backoff has passed, and a bounded number per round.
            let due = self.scores.best().into_iter()
                .filter(|(peer, _)| !connected.contains(peer) && self.dials.due(*peer, now))
                .take(MAX_DIALS_PER_ROUND);
            for (peer, entry) in due {
                self.transport.dial(peer, entry.address);
                self.dials.dialed(peer, now);
                dialed += 1;
            }
            if dialed > 0 {
                self.sessions.lock().unwrap().redials += dialed;
                tracing::info!(connected = connected.len(), dialed, "Few SNAP sessions: redialing saved SNAP peers");
            }
        }
    }

    fn peer_permits(&self, peer: PeerId) -> Arc<Semaphore> {
        self.per_peer.lock().unwrap().entry(peer).or_insert_with(|| Arc::new(Semaphore::new(PER_PEER_IN_FLIGHT))).clone()
    }

    /// The first peer of `remaining` with a free request slot.
    fn next_peer(&self, remaining: &mut VecDeque<PeerId>) -> Option<(PeerId, OwnedSemaphorePermit)> {
        for index in 0..remaining.len() {
            if let Ok(permit) = self.peer_permits(remaining[index]).try_acquire_owned() {
                return remaining.remove(index).map(|peer| (peer, permit));
            }
        }
        None
    }

    /// One request to one peer, bounded by TIMEOUT once it is sent.
    async fn exchange(&self, peer: PeerId, mut request: SnapProtocolMessage, _peer_permit: OwnedSemaphorePermit)
        -> Result<SnapProtocolMessage, Failure> {
        let _permit = self.permits.clone().acquire_owned().await.map_err(|_| Failure::Transport("SNAP stopped".into()))?;
        request.set_request_id(self.ids.fetch_add(1, Ordering::Relaxed));
        let expected = request.message_id().response();
        self.counters.lock().unwrap().requests += 1;
        let answer = tokio::time::timeout(self.timeout, self.transport.send(peer, request)).await.map_err(|_| Failure::Timeout)??;
        let size = answer.encode().len();
        if size > snap_wire::MAX_FRAME { return Err(invalid("SNAP response exceeds hard size limit")); }
        if expected != Some(answer.message_id()) { return Err(invalid("SNAP response type mismatch")); }
        self.counters.lock().unwrap().bytes += size as u64;
        Ok(answer)
    }

    fn record_success(self: &Arc<Self>, peer: PeerId, elapsed: Duration) {
        self.unanswered.store(0, Ordering::Relaxed);
        self.peers.lock().unwrap().entry(peer).or_default().silent = 0;
        self.scores.success(peer, elapsed);
        let (version, record) = {
            let mut peers = self.peers.lock().unwrap();
            let state = peers.entry(peer).or_default();
            state.outcomes.record(Ok(()), elapsed);
            let record = state.recorded.is_none_or(|at| at.elapsed() >= Duration::from_secs(300));
            if record { state.recorded = Some(Instant::now()); }
            (state.version, record)
        };
        {
            let mut c = self.counters.lock().unwrap();
            c.all.record(Ok(()), elapsed);
            c.first_usable_s.get_or_insert(self.started.elapsed().as_secs_f64());
        }
        if !record {
            return;
        }
        // Peers that serve verified state are kept connected across restarts.
        let this = self.clone();
        crate::net::spawn(async move {
            if let Some(address) = this.transport.outgoing_address(peer).await {
                if this.scores.record(peer, address, version) {
                    this.transport.keep(peer, address);
                    tracing::info!(%peer, %address, version, "Saved SNAP peer that served verified state");
                }
            }
        });
    }

    fn record_failure(&self, peer: PeerId, failure: &Failure, elapsed: Duration) {
        match failure {
            Failure::Timeout | Failure::Transport(_) => {
                if self.unanswered.fetch_add(1, Ordering::Relaxed) + 1 >= UNANSWERED_LIMIT {
                    // One unanswered request after the pause starts the next one.
                    self.unanswered.store(UNANSWERED_LIMIT - 1, Ordering::Relaxed);
                    *self.paused_until.lock().unwrap() = Some(Instant::now() + UNRESPONSIVE_PAUSE);
                }
            }
            Failure::Invalid(_) | Failure::Unavailable(_) => self.unanswered.store(0, Ordering::Relaxed),
        }
        {
            let mut peers = self.peers.lock().unwrap();
            let state = peers.entry(peer).or_default();
            if matches!(failure, Failure::Timeout) {
                state.silent += 1;
                if state.silent >= SILENT_LIMIT {
                    let pause = SILENT_EXCLUSION.saturating_mul(1 << state.silent_exclusions.min(4)).min(MAX_SILENT_EXCLUSION);
                    state.silent = 0;
                    state.silent_exclusions += 1;
                    state.excluded_until = Some(Instant::now() + pause);
                    let (version, client) = (state.version, self.transport.client(peer));
                    tracing::warn!(%peer, version, client = client.as_deref().unwrap_or("unknown"), pause_s = pause.as_secs(),
                        "SNAP peer left requests unanswered; skipped for SNAP for a while");
                }
            } else {
                state.silent = 0;
            }
        }
        self.peers.lock().unwrap().entry(peer).or_default().outcomes.record(Err(failure), elapsed);
        self.counters.lock().unwrap().all.record(Err(failure), elapsed);
        let penalize = match failure {
            Failure::Invalid(reason) => {
                tracing::warn!(%peer, %reason, "SNAP peer served an invalid answer; excluded from SNAP");
                self.peers.lock().unwrap().entry(peer).or_default().excluded_until = Some(Instant::now() + INVALID_EXCLUSION);
                true
            }
            // Not serving a root is a statement about the peer's history,
            // not its honesty: it only lowers that depth's availability.
            Failure::Unavailable(_) => false,
            Failure::Timeout | Failure::Transport(_) => true,
        };
        if penalize && self.scores.failure(peer) {
            self.transport.forget(peer);
        }
    }

    /// Hedged acquisition: the best-scored peer first, another once its hedge
    /// delay passes, at most PARALLEL at once and PEERS_PER_REQUEST in total.
    /// The first answer that verifies wins.
    async fn acquire<T: Send + 'static>(self: &Arc<Self>, request: SnapProtocolMessage,
        verify: impl Fn(SnapProtocolMessage) -> Result<T, Failure> + Send + Sync + 'static) -> Result<T, Failure> {
        let order = self.scores.order(self.peers());
        if order.is_empty() {
            self.counters.lock().unwrap().no_peers += 1;
            return Err(Failure::Transport("no usable SNAP peers".into()));
        }
        let verify = Arc::new(verify);
        let mut remaining: VecDeque<PeerId> = order.into_iter().take(PEERS_PER_REQUEST).collect();
        let mut pending = FuturesUnordered::new();
        let mut hedge = tokio::time::Instant::now();
        let mut failures: Vec<Failure> = Vec::new();
        loop {
            if pending.len() < PARALLEL {
                let mut launch = self.next_peer(&mut remaining);
                if launch.is_none() && pending.is_empty() {
                    // Every remaining peer is busy: wait for the best one.
                    if let Some(peer) = remaining.pop_front() {
                        match tokio::time::timeout(TIMEOUT, self.peer_permits(peer).acquire_owned()).await {
                            Ok(Ok(permit)) => launch = Some((peer, permit)),
                            _ => failures.push(Failure::Transport("SNAP peers busy".into())),
                        }
                    }
                }
                if let Some((peer, permit)) = launch {
                    let this = self.clone();
                    let request = request.clone();
                    let verify = verify.clone();
                    pending.push(async move {
                        let started = Instant::now();
                        let result = match this.exchange(peer, request, permit).await {
                            // Expensive hashing never occupies the async runtime or the state writer.
                            Ok(answer) => tokio::task::spawn_blocking(move || verify(answer)).await
                                .unwrap_or_else(|error| Err(Failure::Transport(format!("verification task: {error}")))),
                            Err(failure) => Err(failure),
                        };
                        (peer, started.elapsed(), result)
                    });
                    let delay = self.scores.stats(peer).map_or(self.default_hedge, |_| self.scores.hedge_delay(peer));
                    hedge = tokio::time::Instant::now() + delay;
                }
            }
            if pending.is_empty() {
                if !remaining.is_empty() { continue; }
                return Err(summarize(failures));
            }
            let can_hedge = pending.len() < PARALLEL && !remaining.is_empty();
            tokio::select! {
                Some((peer, elapsed, result)) = pending.next() => match result {
                    Ok(value) => {
                        self.record_success(peer, elapsed);
                        return Ok(value);
                    }
                    Err(failure) => {
                        self.record_failure(peer, &failure, elapsed);
                        failures.push(failure);
                    }
                },
                _ = tokio::time::sleep_until(hedge), if can_hedge => {
                    self.counters.lock().unwrap().hedges += 1;
                    // Re-armed by the next launch.
                    hedge = tokio::time::Instant::now() + Duration::from_secs(3600);
                }
            }
        }
    }

    // --- Accounts ---------------------------------------------------------

    fn account_request(key: B256, block: &StateBlock) -> SnapProtocolMessage {
        SnapProtocolMessage::GetAccountRange(GetAccountRangeMessage {
            request_id: 0, root_hash: block.state_root, starting_hash: key, limit_hash: key, response_bytes: REQUEST_BYTES,
        })
    }

    fn account_verifier(key: B256, root: B256) -> impl Fn(SnapProtocolMessage) -> Result<Option<TrieAccount>, Failure> + Send + Sync + 'static {
        move |answer| match answer {
            SnapProtocolMessage::AccountRange(reply) => verify_account(root, key, reply),
            _ => Err(invalid("SNAP response type mismatch")),
        }
    }

    /// One account, by exact key or (masked) by the range around it.
    async fn fetch_account(self: &Arc<Self>, key: B256, block: StateBlock) -> Result<Option<TrieAccount>, Failure> {
        if !self.masked {
            return self.acquire(Self::account_request(key, &block), Self::account_verifier(key, block.state_root)).await;
        }
        let (mut origin, limit) = bucket_range(key, self.bucket_bits.load(Ordering::Relaxed));
        for _ in 0..BUCKET_PAGES {
            let request = SnapProtocolMessage::GetAccountRange(GetAccountRangeMessage {
                request_id: 0, root_hash: block.state_root, starting_hash: origin, limit_hash: limit,
                response_bytes: BUCKET_RESPONSE_BYTES,
            });
            let root = block.state_root;
            let (bucket, keys) = self.acquire(request, move |answer| match answer {
                SnapProtocolMessage::AccountRange(reply) => verify_bucket(root, origin, limit, key, reply),
                _ => Err(invalid("SNAP response type mismatch")),
            }).await?;
            if let Some(bits) = density_bits(&keys) {
                let old = self.bucket_bits.load(Ordering::Relaxed);
                self.bucket_bits.store((old * 3 + bits) / 4, Ordering::Relaxed);
            }
            match bucket {
                Bucket::Decided(account) => return Ok(account),
                Bucket::Continue(next) => origin = next,
            }
        }
        self.counters.lock().unwrap().exact_after_buckets += 1;
        self.acquire(Self::account_request(key, &block), Self::account_verifier(key, block.state_root)).await
    }

    fn cache_account(&self, block: &StateBlock, key: B256, account: Option<TrieAccount>) {
        let mut cache = self.accounts.lock().unwrap();
        if cache.len() >= CACHED_ACCOUNTS { cache.clear(); }
        cache.insert((block.hash, key), account);
    }

    /// The account at hashed key `key` and `block`; `None` is proven absence.
    pub async fn account_by_key(self: &Arc<Self>, key: B256, block: StateBlock) -> Result<Option<TrieAccount>, Failure> {
        if let Some(found) = self.accounts.lock().unwrap().get(&(block.hash, key)).copied() {
            self.counters.lock().unwrap().cache_hits += 1;
            return Ok(found);
        }
        let lookup = {
            let mut inflight = self.inflight_accounts.lock().unwrap();
            match inflight.get(&(block.hash, key)) {
                Some(lookup) => {
                    self.counters.lock().unwrap().shared += 1;
                    lookup.clone()
                }
                None => {
                    let this = self.clone();
                    // Its own task: a requester that gives up never stalls the others.
                    let task = crate::net::spawn(async move {
                        let result = this.fetch_account(key, block).await;
                        if let Ok(account) = &result { this.cache_account(&block, key, *account); }
                        this.inflight_accounts.lock().unwrap().remove(&(block.hash, key));
                        result
                    });
                    let lookup = async move { task.await.unwrap_or_else(|e| Err(Failure::Transport(e.to_string()))) }.boxed().shared();
                    inflight.insert((block.hash, key), lookup.clone());
                    lookup
                }
            }
        };
        lookup.await
    }

    /// A new proof, bypassing the cache and shared lookups (audits).
    pub async fn fresh_account_by_key(self: &Arc<Self>, key: B256, block: StateBlock) -> Result<Option<TrieAccount>, Failure> {
        let account = self.fetch_account(key, block).await?;
        self.cache_account(&block, key, account);
        Ok(account)
    }

    /// The account; proven absence is the empty account.
    pub async fn account(self: &Arc<Self>, address: Address, block: StateBlock) -> anyhow::Result<TrieAccount> {
        Ok(self.account_by_key(keccak256(address), block).await?.unwrap_or_default())
    }

    pub async fn fresh_account(self: &Arc<Self>, address: Address, block: StateBlock) -> anyhow::Result<TrieAccount> {
        Ok(self.fresh_account_by_key(keccak256(address), block).await?.unwrap_or_default())
    }

    // --- Storage ----------------------------------------------------------

    async fn storage_range(self: &Arc<Self>, account: B256, storage_root: B256, origin: B256, limit: B256, block: StateBlock)
        -> Result<Page, Failure> {
        self.acquire(SnapProtocolMessage::GetStorageRanges(GetStorageRangesMessage {
            request_id: 0, root_hash: block.state_root, account_hashes: vec![account],
            starting_hash: origin.into(), limit_hash: limit.into(), response_bytes: REQUEST_BYTES,
        }), move |answer| match answer {
            SnapProtocolMessage::StorageRanges(reply) => verify_storage(storage_root, origin, limit, reply),
            _ => Err(invalid("SNAP response type mismatch")),
        }).await
    }

    /// One slot (hashed) of an account whose storage root at `block` is
    /// `storage_root`, verified against that root.
    pub async fn storage_by_key(self: &Arc<Self>, account: B256, storage_root: B256, slot: B256, block: StateBlock)
        -> Result<U256, Failure> {
        if storage_root == EMPTY_ROOT_HASH { return Ok(U256::ZERO); }
        let page = self.storage_range(account, storage_root, slot, slot, block).await?;
        Ok(page_value(&page, slot))
    }

    /// The storage range from `origin` to the end, as far as one answer goes.
    pub async fn storage_page(self: &Arc<Self>, account: B256, storage_root: B256, origin: B256, block: StateBlock)
        -> Result<Page, Failure> {
        self.storage_range(account, storage_root, origin, B256::repeat_byte(0xff), block).await
    }

    /// The account (its storage root proven at `block`) and one slot.
    pub async fn storage(self: &Arc<Self>, address: Address, slot: U256, block: StateBlock) -> anyhow::Result<(TrieAccount, U256)> {
        let account = self.account(address, block).await?;
        let value = self.storage_by_key(keccak256(address), account.storage_root, keccak256(B256::from(slot)), block).await?;
        Ok((account, value))
    }

    pub async fn fresh_storage(self: &Arc<Self>, address: Address, slot: U256, block: StateBlock) -> anyhow::Result<(TrieAccount, U256)> {
        let account = self.fresh_account(address, block).await?;
        let value = self.storage_by_key(keccak256(address), account.storage_root, keccak256(B256::from(slot)), block).await?;
        Ok((account, value))
    }

    /// Complete storage at one block: every page range-proven at the same
    /// root, then the whole set checked against the storage root before
    /// coverage may be granted. Fails with [`TooLarge`] past `budget` slots.
    /// (Production acquisitions go through `StateView::acquire_complete_storage`,
    /// which also moves the pivot.)
    #[cfg(test)]
    pub async fn complete_storage(self: &Arc<Self>, address: Address, block: StateBlock, budget: usize)
        -> anyhow::Result<(TrieAccount, BTreeMap<B256, U256>)> {
        let key = keccak256(address);
        let account = self.account_by_key(key, block).await?.unwrap_or_default();
        let slots = self.complete_storage_at(key, account.storage_root, block, budget).await?;
        Ok((account, slots))
    }

    pub async fn complete_storage_at(self: &Arc<Self>, key: B256, root: B256, block: StateBlock, budget: usize)
        -> anyhow::Result<BTreeMap<B256, U256>> {
        let mut all = BTreeMap::new();
        if root == EMPTY_ROOT_HASH { return Ok(all); }
        let mut origin = B256::ZERO;
        let mut pages = 0;
        let mut received = 0usize;
        loop {
            pages += 1;
            anyhow::ensure!(pages <= budget.min(MAX_STORAGE) + 1, "storage page budget exhausted");
            let page = self.storage_page(key, root, origin, block).await?;
            received += page.bytes;
            if received > MAX_STAGED_BYTES { return Err(StagedBytesExceeded(MAX_STAGED_BYTES).into()); }
            merge_page(&mut all, origin, page.slots)?;
            if all.len() > budget.min(MAX_STORAGE) { return Err(TooLarge(budget.min(MAX_STORAGE)).into()); }
            match page.next {
                Some(next) => { anyhow::ensure!(next > origin, "nonadvancing storage cursor"); origin = next; }
                None => break,
            }
        }
        verify_complete(root, &all).map_err(anyhow::Error::msg)?;
        Ok(all)
    }

    // --- eth_getProof ------------------------------------------------------

    /// The account at `block` with its Merkle path (eth_getProof's
    /// `accountProof`), from one exact-key range answer.
    pub async fn account_proof(self: &Arc<Self>, address: Address, block: StateBlock) -> anyhow::Result<(Option<TrieAccount>, Vec<Bytes>)> {
        let key = keccak256(address);
        let root = block.state_root;
        Ok(self.acquire(Self::account_request(key, &block), move |answer| match answer {
            SnapProtocolMessage::AccountRange(reply) => {
                let nodes = reply.proof.clone();
                let account = verify_account(root, key, reply)?;
                let path = path_proof(root, key, &nodes, account.map(|a| alloy_rlp::encode(a)))?;
                Ok((account, path))
            }
            _ => Err(invalid("SNAP response type mismatch")),
        }).await?)
    }

    /// One slot with its Merkle path in the account's storage trie.
    pub async fn storage_proof(self: &Arc<Self>, account: B256, storage_root: B256, slot: B256, block: StateBlock)
        -> anyhow::Result<(U256, Vec<Bytes>)> {
        if storage_root == EMPTY_ROOT_HASH { return Ok((U256::ZERO, Vec::new())); }
        Ok(self.acquire(SnapProtocolMessage::GetStorageRanges(GetStorageRangesMessage {
            request_id: 0, root_hash: block.state_root, account_hashes: vec![account],
            starting_hash: slot.into(), limit_hash: slot.into(), response_bytes: REQUEST_BYTES,
        }), move |answer| match answer {
            SnapProtocolMessage::StorageRanges(reply) => {
                let nodes = reply.proof.clone();
                let page = verify_storage(storage_root, slot, slot, reply)?;
                let value = page_value(&page, slot);
                // A proof-less answer is the whole trie: rebuild the path.
                let nodes = if nodes.is_empty() { all_nodes(&page.slots) } else { nodes };
                let path = path_proof(storage_root, slot, &nodes, (!value.is_zero()).then(|| alloy_rlp::encode(value)))?;
                Ok((value, path))
            }
            _ => Err(invalid("SNAP response type mismatch")),
        }).await?)
    }

    // --- Bytecode ---------------------------------------------------------

    /// Bytecode by its authenticated hash.
    pub async fn code(self: &Arc<Self>, hash: B256) -> anyhow::Result<Bytes> {
        if hash == KECCAK256_EMPTY { return Ok(Bytes::new()); }
        let lookup = {
            let mut inflight = self.inflight_codes.lock().unwrap();
            match inflight.get(&hash) {
                Some(lookup) => {
                    self.counters.lock().unwrap().shared += 1;
                    lookup.clone()
                }
                None => {
                    let this = self.clone();
                    let task = crate::net::spawn(async move {
                        let result = this.acquire(SnapProtocolMessage::GetByteCodes(GetByteCodesMessage {
                            request_id: 0, hashes: vec![hash], response_bytes: REQUEST_BYTES,
                        }), move |answer| match answer {
                            SnapProtocolMessage::ByteCodes(reply) => verify_codes(&[hash], reply)
                                .map(|mut codes| codes.remove(0).1),
                            _ => Err(invalid("SNAP response type mismatch")),
                        }).await;
                        this.inflight_codes.lock().unwrap().remove(&hash);
                        result
                    });
                    let lookup = async move { task.await.unwrap_or_else(|e| Err(Failure::Transport(e.to_string()))) }.boxed().shared();
                    inflight.insert(hash, lookup.clone());
                    lookup
                }
            }
        };
        Ok(lookup.await?)
    }

    // --- Availability probes ----------------------------------------------

    /// Asks one specific peer, without hedging, and records the outcome by
    /// depth. Used only by availability probes.
    async fn probe_once<T: Send + 'static>(self: &Arc<Self>, peer: PeerId, depth: u64, request: SnapProtocolMessage,
        verify: impl FnOnce(SnapProtocolMessage) -> Result<T, Failure> + Send + 'static) -> (Result<T, Failure>, Duration) {
        let started = Instant::now();
        let result = match tokio::time::timeout(TIMEOUT, self.peer_permits(peer).acquire_owned()).await {
            Ok(Ok(permit)) => match self.exchange(peer, request, permit).await {
                Ok(answer) => tokio::task::spawn_blocking(move || verify(answer)).await
                    .unwrap_or_else(|error| Err(Failure::Transport(error.to_string()))),
                Err(failure) => Err(failure),
            },
            _ => Err(Failure::Transport("SNAP peer busy".into())),
        };
        let elapsed = started.elapsed();
        match &result {
            Ok(_) => self.record_success(peer, elapsed),
            Err(failure) => self.record_failure(peer, failure, elapsed),
        }
        let outcome = result.as_ref().map(|_| ());
        self.peers.lock().unwrap().entry(peer).or_default().depths.entry(depth).or_default().record(outcome, elapsed);
        self.probe_depths.lock().unwrap().entry(depth).or_default().record(outcome, elapsed);
        (result, elapsed)
    }

    /// Measures which state roots each connected SNAP peer actually serves:
    /// for every peer and block, each target account (existing and absent)
    /// and, when it has storage, one slot. Nothing is cached or published.
    pub async fn probe_peers(self: &Arc<Self>, targets: Vec<(Address, U256)>, blocks: Vec<(u64, StateBlock)>) -> Value {
        let peers: Vec<(PeerId, u8)> = self.transport.peers().into_iter().take(PROBE_PEERS).collect();
        let probes = peers.into_iter().map(|(peer, version)| {
            let targets = targets.clone();
            let blocks = blocks.clone();
            async move {
                let mut results = Vec::new();
                for (depth, block) in &blocks {
                    for (address, slot) in &targets {
                        let key = keccak256(address);
                        let (account, elapsed) = self.probe_once(peer, *depth, Self::account_request(key, block),
                            Self::account_verifier(key, block.state_root)).await;
                        let mut result = json!({"depth": depth, "number": block.number, "address": address.to_string(),
                            "account": outcome_json(&account.as_ref().map(|a| json!({"exists": a.is_some()})), elapsed)});
                        if let Ok(Some(account)) = account {
                            if account.storage_root != EMPTY_ROOT_HASH {
                                let slot_key = keccak256(B256::from(*slot));
                                let root = account.storage_root;
                                let (storage, elapsed) = self.probe_once(peer, *depth,
                                    SnapProtocolMessage::GetStorageRanges(GetStorageRangesMessage {
                                        request_id: 0, root_hash: block.state_root, account_hashes: vec![key],
                                        starting_hash: slot_key.into(), limit_hash: slot_key.into(), response_bytes: REQUEST_BYTES,
                                    }), move |answer| match answer {
                                        SnapProtocolMessage::StorageRanges(reply) => verify_storage(root, slot_key, slot_key, reply),
                                        _ => Err(invalid("SNAP response type mismatch")),
                                    }).await;
                                result["storage"] = outcome_json(&storage.as_ref().map(|page| json!({"nonzero": !page_value(page, slot_key).is_zero()})), elapsed);
                            }
                        }
                        results.push(result);
                    }
                }
                json!({"peer": peer.to_string(), "version": version, "results": results})
            }
        });
        let per_peer = futures_util::future::join_all(probes).await;
        json!({"peers": per_peer, "depths": self.probe_depths.lock().unwrap().iter()
            .map(|(d, o)| (d.to_string(), o.json())).collect::<serde_json::Map<_, _>>()})
    }
}

fn outcome_json(result: &Result<Value, &Failure>, elapsed: Duration) -> Value {
    match result {
        Ok(value) => json!({"outcome": "verified", "ms": elapsed.as_millis() as u64, "value": value}),
        Err(failure) => json!({"outcome": failure.kind(), "ms": elapsed.as_millis() as u64, "error": failure.to_string()}),
    }
}

/// Every node of the trie holding `slots` (a complete, proof-less answer).
fn all_nodes(slots: &[(B256, U256)]) -> Vec<Bytes> {
    use alloy_trie::{HashBuilder, Nibbles, proof::ProofRetainer};
    let mut sorted = slots.to_vec();
    sorted.sort();
    let targets = sorted.iter().map(|(key, _)| Nibbles::unpack(key)).collect();
    let mut builder = HashBuilder::default().with_proof_retainer(ProofRetainer::new(targets));
    for (key, value) in &sorted {
        builder.add_leaf(Nibbles::unpack(key), &alloy_rlp::encode(value));
    }
    builder.root();
    builder.take_proof_nodes().into_nodes_sorted().into_iter().map(|(_, node)| node).collect()
}

/// Adds a verified page that started at `origin` to `all`.
pub fn merge_page(all: &mut BTreeMap<B256, U256>, origin: B256, slots: Vec<(B256, U256)>) -> anyhow::Result<()> {
    for (key, value) in slots {
        anyhow::ensure!(key >= origin, "storage page precedes its origin");
        anyhow::ensure!(all.insert(key, value).is_none(), "overlapping storage pages");
    }
    Ok(())
}

/// The failure reported when every asked peer failed: unavailability first
/// (the root may have expired), then timeouts, then the rest.
fn summarize(failures: Vec<Failure>) -> Failure {
    let pick = |kind: &str| failures.iter().find(|f| f.kind() == kind).cloned();
    pick("unavailable").or_else(|| pick("timeout")).or_else(|| pick("invalid")).or_else(|| pick("transport"))
        .unwrap_or_else(|| Failure::Transport("no SNAP answer".into()))
}

/// Feeds SNAP session events from the network to `snap`.
pub async fn track_sessions(snap: Arc<Snap>, network: NetworkHandle) {
    use reth_network::NetworkEventListenerProvider;
    use reth_network_api::{NetworkEvent, events::PeerEvent};
    let mut events = network.event_listener();
    while let Some(event) = events.next().await {
        let caps = |info: &reth_network_api::events::SessionInfo| -> Vec<(String, usize)> {
            info.capabilities.capabilities().iter().map(|cap| (cap.name.to_string(), cap.version)).collect()
        };
        match event {
            NetworkEvent::ActivePeerSession { info, .. } => snap.session_established(info.peer_id, &caps(&info)),
            NetworkEvent::Peer(PeerEvent::SessionEstablished(info)) => snap.session_established(info.peer_id, &caps(&info)),
            NetworkEvent::Peer(PeerEvent::SessionClosed { peer_id, reason }) => {
                snap.session_closed(peer_id, reason.map_or_else(|| "none".into(), |r| format!("{r:?}")));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::proof_rpc::tests::trie;

    fn account(n: u64) -> TrieAccount { TrieAccount { nonce: n, balance: U256::from(n + 7), ..Default::default() } }
    fn key(n: u8) -> B256 { B256::repeat_byte(n) }

    #[test]
    fn exact_account_presence_absence_neighbour_and_tampering() {
        let a = account(3); let b = account(4);
        let (root, proofs) = trie(vec![(key(20), alloy_rlp::encode(a)), (key(80), alloy_rlp::encode(b))], &[key(20), key(40), key(80), key(90)]);
        let make = |origin, returned, value| AccountRangeMessage { request_id: 1,
            accounts: vec![AccountData::from_trie_account(returned, &value)],
            proof: proofs[&origin].iter().chain(proofs[&returned].iter()).cloned().collect() };
        assert_eq!(verify_account(root, key(20), make(key(20), key(20), a)).unwrap(), Some(a));
        assert_eq!(verify_account(root, key(40), make(key(40), key(80), b)).unwrap(), None);
        let tail = AccountRangeMessage { request_id: 1, accounts: vec![], proof: proofs[&key(90)].clone() };
        assert_eq!(verify_account(root, key(90), tail).unwrap(), None);
        assert!(matches!(verify_account(root, key(20), make(key(20), key(20), b)), Err(Failure::Invalid(_))));
        let empty = AccountRangeMessage { request_id: 1, accounts: vec![], proof: vec![] };
        assert!(matches!(verify_account(root, key(20), empty), Err(Failure::Unavailable(_))), "empty response cannot prove absence");
        let skipped = make(key(20), key(80), b);
        assert!(matches!(verify_account(root, key(20), skipped), Err(Failure::Invalid(_))), "a neighbour must not conceal an existing key");
        // A proof for another root is invalid, never absence.
        assert!(matches!(verify_account(key(55), key(40), make(key(40), key(80), b)), Err(Failure::Invalid(_))));
    }

    #[test]
    fn storage_presence_absence_complete_and_wrong_root() {
        let entries = vec![(key(10), U256::from(42)), (key(90), U256::from(99))];
        let (root, proofs) = trie(entries.iter().map(|(k, v)| (*k, alloy_rlp::encode(v))).collect(), &[key(10), key(40), key(90)]);
        let reply = |origin, k, value| StorageRangesMessage { request_id: 2,
            slots: vec![vec![StorageData::from_value(k, value)]],
            proof: proofs[&origin].iter().chain(proofs[&k].iter()).cloned().collect() };
        assert_eq!(page_value(&verify_storage(root, key(10), key(10), reply(key(10), key(10), U256::from(42))).unwrap(), key(10)), U256::from(42));
        assert!(page_value(&verify_storage(root, key(40), key(40), reply(key(40), key(90), U256::from(99))).unwrap(), key(40)).is_zero());
        assert!(matches!(verify_storage(key(55), key(10), key(10), reply(key(10), key(10), U256::from(42))), Err(Failure::Invalid(_))));
        let complete = StorageRangesMessage { request_id: 2, slots: vec![entries.iter().map(|(k, v)| StorageData::from_value(*k, *v)).collect()], proof: vec![] };
        assert_eq!(verify_storage(root, B256::ZERO, B256::repeat_byte(255), complete).unwrap().next, None);
        // An empty inner list without proof, or no list at all: unavailable.
        assert!(matches!(verify_storage(root, key(40), key(40), StorageRangesMessage { request_id: 2, slots: vec![vec![]], proof: vec![] }), Err(Failure::Unavailable(_))));
        assert!(matches!(verify_storage(root, key(40), key(40), StorageRangesMessage { request_id: 2, slots: vec![], proof: vec![] }), Err(Failure::Unavailable(_))));
        // A zero leaf is noncanonical.
        let zero = StorageRangesMessage { request_id: 2, slots: vec![vec![StorageData::from_value(key(10), U256::ZERO)]], proof: proofs[&key(10)].clone() };
        assert!(matches!(verify_storage(root, key(10), key(10), zero), Err(Failure::Invalid(_))));
        // The complete set matches its root; a changed or missing value does not.
        let set: BTreeMap<B256, U256> = entries.iter().copied().collect();
        assert!(verify_complete(root, &set).is_ok());
        let mut changed = set.clone(); changed.insert(key(10), U256::from(43));
        assert!(verify_complete(root, &changed).is_err());
        let mut missing = set.clone(); missing.remove(&key(90));
        assert!(verify_complete(root, &missing).is_err());
        assert!(verify_complete(EMPTY_ROOT_HASH, &BTreeMap::new()).is_ok());
        assert!(verify_complete(root, &BTreeMap::new()).is_err());
    }

    #[test]
    fn slim_encoding_and_code_integrity() {
        let a = account(1);
        let wire = AccountRangeMessage { request_id: 1, accounts: vec![AccountData::from_trie_account(key(1), &a)], proof: vec![] };
        let encoded = alloy_rlp::encode(&wire);
        let decoded: AccountRangeMessage = alloy_rlp::decode_exact(encoded).unwrap();
        assert_eq!(decoded.accounts[0].trie_account(), a);
        let code = Bytes::from_static(&[0x60, 0x00]);
        let other = Bytes::from_static(&[0x60, 0x01]);
        let (h1, h2) = (keccak256(&code), keccak256(&other));
        assert_eq!(verify_codes(&[h1], ByteCodesMessage { request_id: 1, codes: vec![code.clone()] }).unwrap()[0].1, code);
        assert!(matches!(verify_codes(&[key(1)], ByteCodesMessage { request_id: 1, codes: vec![code.clone()] }), Err(Failure::Invalid(_))));
        assert!(matches!(verify_codes(&[key(1)], ByteCodesMessage { request_id: 1, codes: vec![] }), Err(Failure::Unavailable(_))));
        // A subsequence in request order is accepted; out of order is not.
        assert_eq!(verify_codes(&[h1, h2], ByteCodesMessage { request_id: 1, codes: vec![other.clone()] }).unwrap().len(), 1);
        assert!(verify_codes(&[h1, h2], ByteCodesMessage { request_id: 1, codes: vec![other, code] }).is_err());
    }

    #[test]
    fn negotiation_picks_the_highest_shared_snap_version() {
        let caps = |list: &[(&str, usize)]| list.iter().map(|(n, v)| (n.to_string(), *v)).collect::<Vec<_>>();
        assert_eq!(negotiated_version(&caps(&[("eth", 71), ("snap", 1), ("snap", 2)])), Some(2));
        assert_eq!(negotiated_version(&caps(&[("eth", 69), ("snap", 1)])), Some(1));
        assert_eq!(negotiated_version(&caps(&[("eth", 71)])), None);
        assert_eq!(negotiated_version(&caps(&[("snap", 3)])), None);
    }

    // --- Acquisition against mock peers --------------------------------------

    /// A peer's behaviour for one request.
    pub type Behaviour = Arc<dyn Fn(PeerId, &SnapProtocolMessage) -> (Duration, Result<SnapProtocolMessage, Failure>) + Send + Sync>;

    pub struct MockTransport {
        pub peers: Vec<(PeerId, u8)>,
        pub behaviour: Behaviour,
        pub log: Mutex<Vec<(PeerId, SnapProtocolMessage)>>,
        pub forgotten: Mutex<Vec<PeerId>>,
    }

    impl Transport for MockTransport {
        fn peers(&self) -> Vec<(PeerId, u8)> { self.peers.clone() }
        fn send(&self, peer: PeerId, request: SnapProtocolMessage) -> BoxFuture<'static, Result<SnapProtocolMessage, Failure>> {
            self.log.lock().unwrap().push((peer, request.clone()));
            let (delay, mut answer) = (self.behaviour)(peer, &request);
            if let Ok(answer) = answer.as_mut() { answer.set_request_id(request.request_id()); }
            async move { tokio::time::sleep(delay).await; answer }.boxed()
        }
        fn outgoing_address(&self, _: PeerId) -> BoxFuture<'static, Option<SocketAddr>> { async { None }.boxed() }
        fn keep(&self, _: PeerId, _: SocketAddr) {}
        fn forget(&self, peer: PeerId) { self.forgotten.lock().unwrap().push(peer); }
        fn dial(&self, _: PeerId, _: SocketAddr) {}
    }

    pub fn peer(n: u8) -> PeerId { PeerId::repeat_byte(n) }

    #[tokio::test]
    async fn a_silent_peer_is_skipped_and_the_others_answer() {
        let block = StateBlock { number: 1, hash: B256::repeat_byte(1), state_root: B256::repeat_byte(2) };
        // Peer 1 never answers; peer 2 answers "root not served" at once.
        let (snap, transport) = snap_with(vec![(peer(1), 2), (peer(2), 1)], Arc::new(|peer, _| {
            if peer == super::tests::peer(1) { (Duration::from_secs(10), Err(Failure::Timeout)) }
            else { (Duration::ZERO, Err(Failure::Unavailable("root not served".into()))) }
        }));
        for n in 0..6u8 {
            assert!(snap.account(Address::repeat_byte(n), block).await.is_err());
        }
        assert_eq!(snap.peers(), vec![peer(2)], "the silent peer is still asked");
        assert!(snap.responsive(), "one answering peer keeps SNAP in use");
        let asked_silent = transport.log.lock().unwrap().iter().filter(|(p, _)| *p == peer(1)).count();
        for n in 6..10u8 {
            let _ = snap.account(Address::repeat_byte(n), block).await;
        }
        assert_eq!(transport.log.lock().unwrap().iter().filter(|(p, _)| *p == peer(1)).count(), asked_silent);
    }

    #[tokio::test]
    async fn peers_that_stop_answering_are_left_alone_for_a_while() {
        let block = StateBlock { number: 1, hash: B256::repeat_byte(1), state_root: B256::repeat_byte(2) };
        let (snap, _) = snap_with(vec![(peer(1), 2)], Arc::new(|_, _| (Duration::ZERO, Err(Failure::Timeout))));
        assert!(snap.responsive());
        for n in 0..UNANSWERED_LIMIT as u8 {
            assert!(snap.account(Address::repeat_byte(n), block).await.is_err());
        }
        assert!(!snap.responsive(), "still asked after {UNANSWERED_LIMIT} requests without an answer");
        assert_eq!(snap.status()["responsive"], false);
        // A peer that answers "root not served" is answering.
        let (snap, _) = snap_with(vec![(peer(1), 2)], Arc::new(|_, _| (Duration::ZERO, Err(Failure::Unavailable("root not served".into())))));
        for n in 0..2 * UNANSWERED_LIMIT as u8 {
            assert!(snap.account(Address::repeat_byte(n), block).await.is_err());
        }
        assert!(snap.responsive());
        // Without a peer there is nobody to ask.
        let (snap, _) = snap_with(vec![], Arc::new(|_, _| (Duration::ZERO, Err(Failure::Timeout))));
        assert!(!snap.responsive());
    }

    pub fn snap_with(peers: Vec<(PeerId, u8)>, behaviour: Behaviour) -> (Arc<Snap>, Arc<MockTransport>) {
        let transport = Arc::new(MockTransport { peers, behaviour, log: Default::default(), forgotten: Default::default() });
        let path = std::env::temp_dir().join(format!("snap-scores-{}.json", rand::random::<u64>()));
        (Arc::new(Snap::new(transport.clone(), &path)), transport)
    }

    /// A state trie with one account (`TOKEN`) holding `slots`, and an
    /// honest SNAP server for it at `block`.
    pub struct Server {
        pub block: StateBlock,
        pub account: TrieAccount,
        pub key: B256,
        pub slots: Vec<(B256, U256)>,
        accounts: Vec<(B256, TrieAccount)>,
        storage: Vec<(B256, Vec<u8>)>,
        code: Bytes,
    }

    /// Proof nodes for `targets`, without duplicates (as peers send them).
    fn proof_for(leaves: Vec<(B256, Vec<u8>)>, targets: &[B256]) -> Vec<Bytes> {
        let (_, proofs) = trie(leaves, targets);
        let mut unique = Vec::new();
        for node in targets.iter().flat_map(|t| proofs[t].clone()) {
            if !unique.contains(&node) { unique.push(node); }
        }
        unique
    }

    impl Server {
        pub fn with_contract(mut self, balance: U256, code: Bytes) -> Self {
            self.account.balance = balance;
            self.account.code_hash = keccak256(&code);
            self.accounts.iter_mut().find(|(key, _)| *key == self.key).unwrap().1 = self.account;
            self.block.state_root = trie(Self::encoded(&self.accounts), &[]).0;
            self.code = code;
            self
        }

        pub fn with_accounts(mut self, accounts: impl IntoIterator<Item = (B256, TrieAccount)>) -> Self {
            self.accounts.extend(accounts);
            self.accounts.sort_by_key(|(key, _)| *key);
            self.block.state_root = trie(Self::encoded(&self.accounts), &[]).0;
            self
        }

        pub fn new(address: Address, slots: Vec<(B256, U256)>, number: u64) -> Self {
            let mut slots = slots;
            slots.sort();
            let storage: Vec<(B256, Vec<u8>)> = slots.iter().map(|(k, v)| (*k, alloy_rlp::encode(v))).collect();
            let storage_root = if storage.is_empty() { EMPTY_ROOT_HASH } else { trie(storage.clone(), &[]).0 };
            let account = TrieAccount { nonce: 1, balance: U256::from(5), storage_root, code_hash: KECCAK256_EMPTY };
            let hashed = keccak256(address);
            let mut accounts = vec![(hashed, account), (B256::repeat_byte(0x01), TrieAccount::default())];
            accounts.sort_by_key(|(k, _)| *k);
            let state_root = trie(Self::encoded(&accounts), &[]).0;
            Self { block: StateBlock { number, hash: B256::with_last_byte(number as u8), state_root }, account, key: hashed, slots, accounts, storage, code: Bytes::new() }
        }

        fn encoded(accounts: &[(B256, TrieAccount)]) -> Vec<(B256, Vec<u8>)> {
            accounts.iter().map(|(k, a)| (*k, alloy_rlp::encode(a))).collect()
        }

        /// An honest answer; storage pages hold at most `page` slots.
        pub fn answer(&self, request: &SnapProtocolMessage, page: usize) -> Result<SnapProtocolMessage, Failure> {
            match request {
                SnapProtocolMessage::GetAccountRange(r) => {
                    if r.root_hash != self.block.state_root { return Ok(SnapProtocolMessage::AccountRange(AccountRangeMessage { request_id: 0, accounts: vec![], proof: vec![] })); }
                    let returned: Vec<_> = self.accounts.iter().filter(|(k, _)| *k >= r.starting_hash).take(1).collect();
                    let mut targets = vec![r.starting_hash];
                    targets.extend(returned.iter().map(|(k, _)| *k));
                    let accounts = returned.iter().map(|(k, a)| AccountData::from_trie_account(*k, a)).collect();
                    let proof = proof_for(Self::encoded(&self.accounts), &targets);
                    Ok(SnapProtocolMessage::AccountRange(AccountRangeMessage { request_id: 0, accounts, proof }))
                }
                SnapProtocolMessage::GetStorageRanges(r) => {
                    if r.root_hash != self.block.state_root { return Ok(SnapProtocolMessage::StorageRanges(StorageRangesMessage { request_id: 0, slots: vec![], proof: vec![] })); }
                    let origin = r.starting_hash.clone().unwrap_or(B256::ZERO);
                    let limit = r.limit_hash.clone().unwrap_or(B256::repeat_byte(0xff));
                    let mut returned = Vec::new();
                    for (k, v) in &self.slots {
                        if *k < origin { continue; }
                        returned.push((*k, *v));
                        if *k >= limit || returned.len() >= page { break; }
                    }
                    let whole = origin == B256::ZERO && returned.len() == self.slots.len();
                    let proof = if whole { vec![] } else {
                        let mut targets = vec![origin];
                        targets.extend(returned.last().map(|(k, _)| *k));
                        proof_for(self.storage.clone(), &targets)
                    };
                    Ok(SnapProtocolMessage::StorageRanges(StorageRangesMessage { request_id: 0,
                        slots: vec![returned.into_iter().map(|(k, v)| StorageData::from_value(k, v)).collect()], proof }))
                }
                SnapProtocolMessage::GetByteCodes(r) => Ok(SnapProtocolMessage::ByteCodes(ByteCodesMessage {
                    request_id: 0,
                    codes: if !self.code.is_empty() && r.hashes.contains(&self.account.code_hash) {
                        vec![self.code.clone()]
                    } else {
                        vec![]
                    },
                })),
                _ => Err(Failure::Transport("unexpected".into())),
            }
        }
    }

    pub const TOKEN: Address = Address::repeat_byte(0x70);

    fn slots(n: u8) -> Vec<(B256, U256)> {
        (1..=n).map(|i| (keccak256(B256::from(U256::from(i))), U256::from(i as u64 * 10))).collect()
    }

    #[tokio::test]
    async fn an_invalid_peer_is_excluded_and_an_honest_one_answers() {
        let server = Arc::new(Server::new(TOKEN, slots(3), 9));
        let honest = server.clone();
        let (snap, transport) = snap_with(vec![(peer(1), 2), (peer(2), 2)], Arc::new(move |peer, request| {
            let mut answer = honest.answer(request, 64);
            if peer == self::peer(1) {
                if let Ok(SnapProtocolMessage::AccountRange(reply)) = answer.as_mut() {
                    reply.accounts[0] = AccountData::from_trie_account(reply.accounts[0].hash, &account(99));
                }
            }
            (Duration::ZERO, answer)
        }));
        // Peer order is randomized at times: repeat until the liar was asked.
        for _ in 0..50 {
            let found = snap.fresh_account(TOKEN, server.block).await.unwrap();
            assert_eq!(found, server.account, "only the verified answer is returned");
            if snap.status()["invalid"] == 1 { break; }
        }
        assert_eq!(snap.status()["invalid"], 1);
        assert_eq!(snap.peers(), vec![peer(2)]);
        let asked = |log: &Vec<(PeerId, SnapProtocolMessage)>| log.iter().filter(|(p, _)| *p == peer(1)).count();
        let before = asked(&transport.log.lock().unwrap());
        for _ in 0..5 { snap.fresh_account(TOKEN, server.block).await.unwrap(); }
        assert_eq!(asked(&transport.log.lock().unwrap()), before, "an excluded peer is not asked again");
    }

    #[tokio::test]
    async fn unavailable_roots_are_not_penalized_and_are_reported_as_unavailable() {
        let server = Arc::new(Server::new(TOKEN, slots(1), 9));
        let (snap, transport) = snap_with(vec![(peer(1), 1), (peer(2), 2)], Arc::new(move |_, _| {
            (Duration::ZERO, Ok(SnapProtocolMessage::AccountRange(AccountRangeMessage { request_id: 0, accounts: vec![], proof: vec![] })))
        }));
        let error = snap.account_by_key(server.key, server.block).await.unwrap_err();
        assert!(matches!(error, Failure::Unavailable(_)), "{error}");
        assert!(transport.forgotten.lock().unwrap().is_empty());
        assert_eq!(snap.peers().len(), 2, "unavailability never excludes a peer");
        assert!(snap.scores.stats(peer(1)).is_none_or(|s| s.failures == 0));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn identical_account_lookups_share_one_request() {
        let server = Arc::new(Server::new(TOKEN, slots(2), 9));
        let honest = server.clone();
        let (snap, transport) = snap_with(vec![(peer(1), 2)], Arc::new(move |_, request| (Duration::from_millis(200), honest.answer(request, 64))));
        let lookups = (0..8).map(|_| snap.account_by_key(server.key, server.block));
        for result in futures_util::future::join_all(lookups).await {
            assert_eq!(result.unwrap(), Some(server.account));
        }
        assert_eq!(transport.log.lock().unwrap().len(), 1);
        // Slots of the same contract reuse the account proof.
        let (_, value) = snap.storage(TOKEN, U256::from(1), server.block).await.unwrap();
        assert_eq!(value, U256::from(10));
        assert_eq!(transport.log.lock().unwrap().len(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_peer_is_hedged_and_the_first_valid_answer_wins() {
        let server = Arc::new(Server::new(TOKEN, slots(1), 9));
        let honest = server.clone();
        let (snap, transport) = snap_with(vec![(peer(1), 2), (peer(2), 2)], Arc::new(move |peer, request| {
            let delay = if peer == self::peer(1) { Duration::from_millis(2500) } else { Duration::from_millis(100) };
            (delay, honest.answer(request, 64))
        }));
        // Rank peer 1 first (its hedge delay is the 250 ms floor).
        for _ in 0..30 { snap.scores.success(peer(1), Duration::from_millis(50)); }
        let started = Instant::now();
        assert_eq!(snap.account_by_key(server.key, server.block).await.unwrap(), Some(server.account));
        assert!(started.elapsed() < Duration::from_millis(1500), "{:?}", started.elapsed());
        let log = transport.log.lock().unwrap();
        // Unless exploration asked the fast peer first, the slow one was hedged.
        if log[0].0 == peer(1) {
            assert_eq!(log.len(), 2);
            assert_eq!(snap.status()["hedges"], 1);
        }
    }

    #[tokio::test]
    async fn complete_storage_pages_are_proven_and_checked_against_the_root() {
        let server = Arc::new(Server::new(TOKEN, slots(40), 9));
        let honest = server.clone();
        let (snap, transport) = snap_with(vec![(peer(1), 2)], Arc::new(move |_, request| (Duration::ZERO, honest.answer(request, 7))));
        let (account, all) = snap.complete_storage(TOKEN, server.block, 1000).await.unwrap();
        assert_eq!(account, server.account);
        assert_eq!(all.len(), 40);
        assert!(all.iter().zip(server.slots.iter()).all(|((k, v), (sk, sv))| k == sk && v == sv));
        assert!(transport.log.lock().unwrap().len() >= 1 + 40 / 7);
        // Over budget: refused, never partially granted.
        let error = snap.complete_storage(TOKEN, server.block, 10).await.unwrap_err();
        assert!(error.downcast_ref::<TooLarge>().is_some(), "{error}");
    }

    #[tokio::test]
    async fn a_dropped_slot_is_rejected() {
        let server = Arc::new(Server::new(TOKEN, slots(20), 9));
        let honest = server.clone();
        // A peer that omits one slot from a proof-less "whole trie" answer.
        let (snap, _) = snap_with(vec![(peer(1), 2)], Arc::new(move |_, request| {
            let mut answer = honest.answer(request, 64);
            if let Ok(SnapProtocolMessage::StorageRanges(reply)) = answer.as_mut() {
                if reply.proof.is_empty() && !reply.slots.is_empty() { reply.slots[0].remove(3); }
            }
            (Duration::ZERO, answer)
        }));
        assert!(snap.complete_storage(TOKEN, server.block, 1000).await.is_err());
    }

    #[tokio::test]
    async fn eth_get_proof_paths_are_extracted_from_range_proofs_and_verify() {
        use alloy_trie::{Nibbles, proof::verify_proof};
        let server = Arc::new(Server::new(TOKEN, slots(30), 9));
        let honest = server.clone();
        let (snap, _) = snap_with(vec![(peer(1), 2)], Arc::new(move |_, request| (Duration::ZERO, honest.answer(request, 64))));
        let (account, path) = snap.account_proof(TOKEN, server.block).await.unwrap();
        assert_eq!(account, Some(server.account));
        verify_proof(server.block.state_root, Nibbles::unpack(server.key), Some(alloy_rlp::encode(server.account)), &path).unwrap();
        // An absent account gets an exclusion path.
        let (absent, path) = snap.account_proof(Address::repeat_byte(0x99), server.block).await.unwrap();
        assert_eq!(absent, None);
        verify_proof(server.block.state_root, Nibbles::unpack(keccak256(Address::repeat_byte(0x99))), None, &path).unwrap();
        // Present and absent slots.
        let (slot, value) = server.slots[4];
        let (proven, path) = snap.storage_proof(server.key, server.account.storage_root, slot, server.block).await.unwrap();
        assert_eq!(proven, value);
        verify_proof(server.account.storage_root, Nibbles::unpack(slot), Some(alloy_rlp::encode(value)), &path).unwrap();
        let missing = B256::repeat_byte(0x42);
        let (zero, path) = snap.storage_proof(server.key, server.account.storage_root, missing, server.block).await.unwrap();
        assert!(zero.is_zero());
        verify_proof(server.account.storage_root, Nibbles::unpack(missing), None, &path).unwrap();
        // A path cannot be built from nodes that do not reach the key.
        assert!(path_proof(server.block.state_root, server.key, &[], None).is_err());
    }

    #[test]
    fn sessions_measure_outages_and_recovery() {
        let (snap, _) = snap_with(vec![], Arc::new(|_, _| (Duration::ZERO, Err(Failure::Timeout))));
        let snap2 = vec![("eth".to_string(), 71), ("snap".to_string(), 2)];
        snap.session_established(peer(1), &snap2);
        snap.session_established(peer(2), &[("eth".to_string(), 69)]);
        snap.session_closed(peer(2), "none".into());
        snap.session_closed(peer(1), "TooManyPeers".into());
        snap.session_established(peer(3), &[("snap".to_string(), 1)]);
        let status = snap.status();
        let sessions = &status["sessions"];
        assert_eq!(sessions["established_snap2"], 1);
        assert_eq!(sessions["established_snap1"], 1);
        assert_eq!(sessions["closed"], 1, "non-SNAP sessions are not counted");
        assert_eq!(sessions["outages"], 1);
        assert_eq!(sessions["recovery_ms"]["samples"], 1);
        assert_eq!(sessions["disconnect_reasons"]["TooManyPeers"], 1);
    }

    // --- Masked account reads ----------------------------------------------

    /// `n` accounts spread over the key space, sorted.
    fn spread(n: usize) -> Vec<(B256, TrieAccount)> {
        let mut accounts: Vec<_> = (0..n as u64).map(|i| (keccak256(i.to_be_bytes()), account(i))).collect();
        accounts.sort_by_key(|(key, _)| *key);
        accounts
    }

    fn encoded(accounts: &[(B256, TrieAccount)]) -> Vec<(B256, Vec<u8>)> {
        accounts.iter().map(|(k, a)| (*k, alloy_rlp::encode(a))).collect()
    }

    /// An honest answer to an account range, at most `max` accounts.
    fn range_answer(accounts: &[(B256, TrieAccount)], origin: B256, limit: B256, max: usize) -> AccountRangeMessage {
        let returned: Vec<_> = accounts.iter().filter(|(k, _)| *k >= origin && *k <= limit).take(max).collect();
        let last = returned.last().map_or(limit, |(k, _)| *k);
        let proof = proof_for(encoded(accounts), &[origin, last]);
        AccountRangeMessage { request_id: 0, accounts: returned.iter().map(|(k, a)| AccountData::from_trie_account(*k, a)).collect(), proof }
    }

    #[test]
    fn a_bucket_holds_its_key_and_spans_the_masked_bits() {
        let key = B256::repeat_byte(0xab);
        let (origin, limit) = bucket_range(key, 8);
        assert!(origin <= key && key <= limit);
        assert_eq!(origin.0[31], 0);
        assert_eq!(limit.0[31], 0xff);
        assert_eq!(origin.0[..31], key.0[..31]);
    }

    #[test]
    fn masked_ranges_prove_presence_absence_and_where_to_continue() {
        let accounts = spread(400);
        let root = trie(encoded(&accounts), &[]).0;
        let (present, present_account) = accounts[200];
        // A wide range around a present key: found.
        let (origin, limit) = bucket_range(present, 250);
        let reply = range_answer(&accounts, origin, limit, 10_000);
        let (bucket, keys) = verify_bucket(root, origin, limit, present, reply).unwrap();
        assert_eq!(bucket, Bucket::Decided(Some(present_account)));
        assert!(keys.len() > 1, "the peer was asked for more than the key");
        // An absent key between two accounts: proven absent.
        let absent = B256::from(U256::from_be_bytes(present.0) + U256::from(1));
        let (origin, limit) = bucket_range(absent, 250);
        let reply = range_answer(&accounts, origin, limit, 10_000);
        assert_eq!(verify_bucket(root, origin, limit, absent, reply).unwrap().0, Bucket::Decided(None));
        // A reply cut short before the key: continue after its last account.
        let (late, _) = accounts[350];
        let (origin, limit) = bucket_range(late, 255);
        let reply = range_answer(&accounts, origin, limit, 3);
        let last = reply.accounts.last().unwrap().hash;
        assert!(last < late);
        match verify_bucket(root, origin, limit, late, reply).unwrap().0 {
            Bucket::Continue(next) => assert!(next > last && next <= late),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_range_that_leaves_out_the_key_is_rejected() {
        let accounts = spread(64);
        let root = trie(encoded(&accounts), &[]).0;
        let (target, _) = accounts[30];
        let (origin, limit) = bucket_range(target, 254);
        let mut reply = range_answer(&accounts, origin, limit, 10_000);
        reply.accounts.retain(|a| a.hash != target);
        assert!(matches!(verify_bucket(root, origin, limit, target, reply), Err(Failure::Invalid(_))));
    }

    #[test]
    fn the_density_estimate_targets_the_bucket_size() {
        // 2^20 evenly spaced keys: 256 of them span 2^244.
        let keys: Vec<B256> = (0..64u64).map(|i| B256::from(U256::from(i) << 236)).collect();
        assert_eq!(density_bits(&keys), Some(244));
        assert_eq!(density_bits(&keys[..4]), None);
    }

    #[tokio::test]
    async fn masked_account_reads_never_name_the_account() {
        let accounts = spread(300);
        let root = trie(encoded(&accounts), &[]).0;
        let block = StateBlock { number: 1, hash: B256::repeat_byte(1), state_root: root };
        let served = accounts.clone();
        let transport = Arc::new(MockTransport {
            peers: vec![(peer(1), 2)],
            behaviour: Arc::new(move |_, request| match request {
                SnapProtocolMessage::GetAccountRange(r) => (Duration::ZERO, Ok(SnapProtocolMessage::AccountRange(
                    range_answer(&served, r.starting_hash, r.limit_hash, 10_000)))),
                _ => (Duration::ZERO, Err(Failure::Transport("unexpected".into()))),
            }),
            log: Default::default(),
            forgotten: Default::default(),
        });
        let path = std::env::temp_dir().join(format!("snap-scores-{}.json", rand::random::<u64>()));
        let snap = Arc::new(Snap::new(transport.clone(), &path).masking_accounts());
        for (key, expected) in accounts.iter().step_by(37) {
            assert_eq!(snap.account_by_key(*key, block).await.unwrap(), Some(*expected));
        }
        let absent = B256::repeat_byte(0x42);
        assert_eq!(snap.account_by_key(absent, block).await.unwrap(), None);
        for (_, request) in transport.log.lock().unwrap().iter() {
            let SnapProtocolMessage::GetAccountRange(r) = request else { panic!("{request:?}") };
            assert_ne!(r.starting_hash, r.limit_hash, "an exact-key request was sent");
        }
        assert_eq!(snap.status()["exact_after_buckets"], 0);
    }
}
