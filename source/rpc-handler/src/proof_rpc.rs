//! Verified state lookups through a pool of keyless RPC endpoints.
//!
//! Used for baselines of watched addresses, for state reads and for misses
//! during local execution. Every answer is a Merkle proof checked against the
//! state root of the block it is requested at, so a provider can withhold
//! data but cannot change it. Each lookup is one request for one account,
//! slot or bytecode (no batches, no decoys).
//!
//! Lookups run concurrently (at most MAX_IN_FLIGHT at once) and rotate across
//! the endpoints, so consecutive lookups go to different ones. Identical
//! lookups (same block, account and slot) share one request, also when they
//! come from different wallet requests. Endpoints are tried healthiest first;
//! one that refuses a block (for example outside its proof window) is skipped
//! for that block and older ones, but not demoted for newer blocks.
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, keccak256};
use alloy_trie::{EMPTY_ROOT_HASH, Nibbles, TrieAccount, proof::verify_proof};
use futures_util::{
    FutureExt,
    future::{BoxFuture, Shared},
};
use rand::Rng;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const DEMOTE_FOR: Duration = Duration::from_secs(120);
/// Error text of a lookup stopped by its session deadline.
pub const BUDGET_EXHAUSTED: &str = "lookup time budget exhausted";
const PROBE_ADDRESS: Address = Address::ZERO;
/// Lookups in flight at once, across all requests (a pass of a heavy
/// contract can need 50+ keys; at 12 they went out in five waves).
const MAX_IN_FLIGHT: usize = 32;
/// Size of the shared-lookup table at which finished entries are dropped.
/// With proof endpoints to fall back on, a caller waits this long for SNAP
/// peers (their lookup keeps running and is kept if it succeeds).
pub const PEERS_FIRST: Duration = Duration::from_millis(1500);
/// A wallet's lookup waits this long for its Tor SNAP sessions before the
/// direct SNAP peers are asked (the Tor lookup keeps running and is kept).
pub const TOR_SNAP_FIRST: Duration = Duration::from_millis(2500);
const SHARED_PRUNE: usize = 512;
/// An endpoint whose average answer is over twice the fastest one's (and at
/// least this much slower) is used only after the faster ones.
const SLOW_MARGIN_MS: u64 = 500;
/// Answers needed before an endpoint's speed counts.
const SLOW_AFTER_ANSWERS: u64 = 5;

/// The block every lookup is pinned to and verified against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateBlock {
    pub number: u64,
    pub hash: B256,
    pub state_root: B256,
}

#[derive(Debug, Clone)]
pub struct EndpointConfig {
    pub url: String,
}

#[derive(Default)]
struct Health {
    /// `None` until probed; a failed probe or wrong chain disables the endpoint.
    usable: Option<bool>,
    demoted_until: Option<Instant>,
    /// Refused a lookup at this block (an RPC error such as "outside the
    /// proof window"): skipped for it and older blocks.
    refused_up_to: Option<u64>,
    refusals: u64,
    calls: u64,
    failures: u64,
    last_error: Option<String>,
    /// Round trips that produced an answer, and their total time.
    answered: u64,
    answered_ms: u64,
    /// Time spent on attempts that failed (error, timeout, refusal).
    failed_ms: u64,
}

struct Endpoint {
    config: EndpointConfig,
    health: Mutex<Health>,
}

#[derive(Default)]
struct Counters {
    verified: AtomicU64,
    rejected: AtomicU64,
    /// Lookups abandoned because their block left the verified state.
    stale_block: AtomicU64,
    failures: AtomicU64,
    /// Lookups answered by an identical one already in flight (or done).
    shared: AtomicU64,
    jitter_ms: AtomicU64,
    lookup_ms: AtomicU64,
    /// Time requests waited before their deadline cut a lookup short.
    budget_cut_ms: AtomicU64,
    /// Wallet lookups answered over Tor SNAP, and those passed on.
    tor_snap_answers: AtomicU64,
    tor_snap_misses: AtomicU64,
    /// Wallet lookups that had no Tor SNAP session to ask.
    tor_snap_unavailable: AtomicU64,
}

/// What a lookup asks for.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Kind {
    Account,
    Storage(U256),
    /// Bytecode, checked against the hash when it is known.
    Code(Option<B256>),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    block: B256,
    root: B256,
    address: Address,
    kind: Kind,
    /// Asked of the proof endpoints even though SNAP peers are in use.
    endpoints: bool,
}

/// A verified answer.
#[derive(Clone, Debug)]
enum Proven {
    Account(TrieAccount),
    Storage(TrieAccount, U256),
    Code(Bytes),
}

type SharedLookup = Shared<BoxFuture<'static, Result<Proven, String>>>;

/// Why an endpoint gave no answer.
enum Failure {
    /// An RPC error: the endpoint cannot serve this block (proof window,
    /// unknown block, rate limit). Not held against it for newer blocks.
    Refused(String),
    /// No usable response (connection, timeout, HTTP status).
    Transport(String),
}

pub struct ProofRpc {
    snap: Option<Arc<crate::snap::Snap>>,
    /// SNAP over the wallet's leased Tor sessions, asked before `snap`.
    tor_snap: std::sync::OnceLock<(Arc<crate::snap::Snap>, Arc<crate::tor_snap::TorSnapTransport>)>,
    /// When Tor SNAP does not answer a wallet's lookup, go to the proof
    /// endpoints (over Tor) instead of the direct SNAP peers.
    skip_direct_for_wallets: std::sync::atomic::AtomicBool,
    endpoints: Vec<Endpoint>,
    client: crate::net::Outbound,
    chain_id: u64,
    jitter_ms: (u64, u64),
    cursor: AtomicUsize,
    counters: Counters,
    /// Whether a block hash is still in the verified state. A proof for a
    /// block that is no longer there (reorged out) cannot be blamed on the
    /// endpoint, which answers for its own block at that number.
    known_block: std::sync::OnceLock<Box<dyn Fn(B256) -> bool + Send + Sync>>,
    shared: Mutex<HashMap<Key, (SharedLookup, Arc<AtomicBool>)>>,
    permits: Arc<tokio::sync::Semaphore>,
}

enum Probe {
    /// Answered, but cannot serve verified lookups for this chain.
    Unusable(String),
    /// Did not answer; may be temporary.
    Unreachable(String),
}

impl ProofRpc {
    pub fn new(
        endpoints: Vec<EndpointConfig>,
        client: crate::net::Outbound,
        chain_id: u64,
        jitter_ms: (u64, u64),
    ) -> anyhow::Result<Self> {
        // An empty pool is allowed: lookups then fail and reads stay forwarded.
        for endpoint in &endpoints {
            let url = reqwest::Url::parse(&endpoint.url)?;
            anyhow::ensure!(
                matches!(url.scheme(), "http" | "https"),
                "proof RPC endpoints must use HTTP(S)"
            );
        }
        let (low, high) = jitter_ms;
        Ok(Self {
            snap: None,
            tor_snap: Default::default(),
            skip_direct_for_wallets: Default::default(),
            endpoints: endpoints
                .into_iter()
                .map(|config| Endpoint {
                    config,
                    health: Default::default(),
                })
                .collect(),
            client,
            chain_id,
            jitter_ms: (low.min(high), low.max(high)),
            cursor: AtomicUsize::new(rand::rng().random_range(0..usize::MAX / 2)),
            counters: Default::default(),
            known_block: Default::default(),
            shared: Default::default(),
            permits: Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT)),
        })
    }

    /// Acquires lookups through SNAP peers, keeping this type's sessions,
    /// deadlines and sharing. Proof endpoints that are configured as well are
    /// asked only through [`ProofRpc::endpoint_session_until`], after peers
    /// could not serve a value; with none configured no execution RPC is
    /// ever contacted.
    pub fn with_snap(mut self, snap: Arc<crate::snap::Snap>) -> Self {
        self.snap = Some(snap);
        self
    }

    pub fn snap(&self) -> Option<&Arc<crate::snap::Snap>> { self.snap.as_ref() }

    /// Wallet lookups (those run under `net::lease_wallet`) ask `tor_snap`
    /// first. `skip_direct`: if it does not answer, the proof endpoints are
    /// asked next instead of the direct SNAP peers (only when endpoints exist,
    /// so a profile without them still has the direct peers).
    pub fn set_tor_snap(&self, tor_snap: Arc<crate::snap::Snap>, sessions: Arc<crate::tor_snap::TorSnapTransport>, skip_direct: bool) {
        let _ = self.tor_snap.set((tor_snap, sessions));
        self.skip_direct_for_wallets.store(skip_direct, Ordering::Relaxed);
    }
    pub fn has_endpoints(&self) -> bool {
        !self.endpoints.is_empty()
    }

    /// The endpoints' host names, in configured order, each once: the third
    /// parties a lookup that peers did not answer can reach. Host only, since
    /// an endpoint URL may carry an API key in its path or query.
    pub fn hosts(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for endpoint in &self.endpoints {
            let name = host(&endpoint.config.url);
            if !out.contains(&name) {
                out.push(name);
            }
        }
        out
    }

    /// Whether lookups may have to wait for endpoints reached over Tor.
    pub fn over_tor(&self) -> bool {
        self.has_endpoints() && self.client.over_tor()
    }

    /// A session that asks the proof endpoints, not SNAP peers.
    pub fn endpoint_session_until(self: &Arc<Self>, deadline: Instant) -> Session {
        let mut session = self.session_until(deadline);
        session.endpoints = true;
        session
    }

    /// Sets the check for blocks still in the verified state (issue 14).
    pub fn set_known_block(&self, check: impl Fn(B256) -> bool + Send + Sync + 'static) {
        let _ = self.known_block.set(Box::new(check));
    }

    fn block_left(&self, block: &StateBlock) -> bool {
        self.known_block.get().is_some_and(|known| !known(block.hash))
    }

    pub fn session(self: &Arc<Self>) -> Session {
        self.session_with(None)
    }

    /// Integrity checks must bypass both shared answers and account commitments.
    pub fn audit_session(self: &Arc<Self>) -> Session {
        let mut session = self.session_until(Instant::now() + Duration::from_secs(15));
        session.fresh = true;
        session
    }

    /// A session whose lookups (including retries on other endpoints and
    /// jitter) all end by `deadline`.
    pub fn session_until(self: &Arc<Self>, deadline: Instant) -> Session {
        self.session_with(Some(deadline))
    }

    fn session_with(self: &Arc<Self>, deadline: Option<Instant>) -> Session {
        Session {
            deadline,
            fresh: false,
            endpoints: false,
            rpc: self.clone(),
        }
    }

    pub fn status(&self) -> Value {
        let count = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        json!({
            "endpoints": self.endpoints.iter().map(|endpoint| {
                let health = endpoint.health.lock().unwrap();
                json!({"host": host(&endpoint.config.url), "usable": health.usable,
                    "demoted": health.demoted_until.is_some_and(|until| until > Instant::now()),
                    "calls": health.calls, "failures": health.failures,
                    "refusals": health.refusals,
                    "refuses_blocks_up_to": health.refused_up_to,
                    "answered": health.answered,
                    "avg_answer_ms": health.answered_ms.checked_div(health.answered),
                    "failed_ms_total": health.failed_ms,
                    "last_error": health.last_error})
            }).collect::<Vec<_>>(),
            "verified_lookups": count(&self.counters.verified),
            "shared_lookups": count(&self.counters.shared),
            "rejected_proofs": count(&self.counters.rejected),
            "stale_block_lookups": count(&self.counters.stale_block),
            "failed_lookups": count(&self.counters.failures),
            "max_in_flight": MAX_IN_FLIGHT,
            "timing": {"lookup_ms_total": count(&self.counters.lookup_ms),
                "jitter_ms_total": count(&self.counters.jitter_ms),
                "cut_by_budget_ms": count(&self.counters.budget_cut_ms)},
            "tor_snap": {"enabled": self.tor_snap.get().is_some(),
                // Not leased by the caller: the peers are reported as none.
                "peers": self.tor_snap.get().map(|(snap, _)| crate::net::without_leases(|| snap.status())),
                "sessions": self.tor_snap.get().map(|(_, sessions)| sessions.status()),
                "answered": count(&self.counters.tor_snap_answers),
                "passed_on": count(&self.counters.tor_snap_misses),
                "no_session": count(&self.counters.tor_snap_unavailable),
                "direct_snap_skipped_for_wallets": self.skip_direct_for_wallets.load(Ordering::Relaxed) && self.has_endpoints()},
        })
    }

    /// Checks chain ID and `eth_getProof` support of every endpoint.
    /// Only a definite answer (wrong chain, no proofs) disables an endpoint;
    /// an unreachable one is demoted and probed again next round.
    pub async fn probe(&self) {
        for (index, endpoint) in self.endpoints.iter().enumerate() {
            let result = self.probe_one(index).await;
            match result {
                Ok(()) => {
                    let mut health = endpoint.health.lock().unwrap();
                    health.usable = Some(true);
                    health.demoted_until = None;
                    health.last_error = None;
                }
                Err(Probe::Unusable(error)) => {
                    tracing::warn!(endpoint = %host(&endpoint.config.url), %error, "Proof RPC endpoint disabled");
                    let mut health = endpoint.health.lock().unwrap();
                    health.usable = Some(false);
                    health.last_error = Some(error);
                }
                Err(Probe::Unreachable(error)) => {
                    tracing::debug!(endpoint = %host(&endpoint.config.url), %error, "Proof RPC endpoint unreachable during probe");
                    self.demote(index, &error);
                }
            }
        }
    }

    async fn probe_one(&self, index: usize) -> Result<(), Probe> {
        let unreachable = |error: anyhow::Error| Probe::Unreachable(error.to_string());
        let chain = self
            .post(index, &json!({"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}))
            .await
            .map_err(unreachable)?;
        if chain["result"].as_str().and_then(quantity) != Some(self.chain_id) {
            return Err(Probe::Unusable("wrong chain".into()));
        }
        let proof = self
            .post(index, &json!({"jsonrpc":"2.0","id":1,"method":"eth_getProof",
                "params":[PROBE_ADDRESS.to_string(), [], "latest"]}))
            .await
            .map_err(unreachable)?;
        if !proof["result"]["accountProof"].is_array() {
            return Err(Probe::Unusable("eth_getProof unsupported".into()));
        }
        Ok(())
    }

    /// Endpoint order for one lookup at block `number`: healthy endpoints
    /// first, then slow ones (fallbacks), then unprobed and demoted ones,
    /// rotating within each group so consecutive lookups start at different
    /// endpoints. Disabled endpoints and those that refused this block are
    /// left out.
    fn order(&self, number: u64) -> Vec<usize> {
        let count = self.endpoints.len();
        if count == 0 {
            return Vec::new();
        }
        let start = self.cursor.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let average = |health: &Health| {
            (health.answered >= SLOW_AFTER_ANSWERS).then(|| health.answered_ms / health.answered)
        };
        let fastest = self
            .endpoints
            .iter()
            .filter_map(|endpoint| average(&endpoint.health.lock().unwrap()))
            .min();
        let mut order: Vec<usize> = (0..count).map(|offset| (start + offset) % count).collect();
        order.retain(|index| {
            let health = self.endpoints[*index].health.lock().unwrap();
            health.usable != Some(false) && !health.refused_up_to.is_some_and(|refused| number <= refused)
        });
        // Stable: the rotation is kept within each group.
        order.sort_by_key(|index| {
            let health = self.endpoints[*index].health.lock().unwrap();
            let slow = match (average(&health), fastest) {
                (Some(own), Some(fastest)) => own > (2 * fastest).max(fastest + SLOW_MARGIN_MS),
                _ => false,
            };
            (health.demoted_until.is_some_and(|until| until > now), health.usable.is_none(), slow)
        });
        order
    }

    fn demote(&self, index: usize, error: &str) {
        let mut health = self.endpoints[index].health.lock().unwrap();
        health.failures += 1;
        health.demoted_until = Some(Instant::now() + DEMOTE_FOR);
        health.last_error = Some(error.to_owned());
    }

    fn refuse(&self, index: usize, number: u64, error: &str) {
        let mut health = self.endpoints[index].health.lock().unwrap();
        health.refusals += 1;
        health.refused_up_to = Some(health.refused_up_to.map_or(number, |refused| refused.max(number)));
        health.last_error = Some(error.to_owned());
    }

    async fn post(&self, index: usize, body: &Value) -> anyhow::Result<Value> {
        self.endpoints[index].health.lock().unwrap().calls += 1;
        let url = &self.endpoints[index].config.url;
        let answer = self.client.fetch(url, |http| http.post(url).json(body)).await?;
        Ok(serde_json::from_slice(&answer)?)
    }

    /// Opens this wallet's cold connections to the usable endpoints (over Tor
    /// only). `eth_chainId` names no account.
    fn prewarm(&self) {
        for endpoint in &self.endpoints {
            if endpoint.health.lock().unwrap().usable == Some(false) {
                continue;
            }
            let url = endpoint.config.url.clone();
            let target = url.clone();
            self.client.prewarm(&url, move |http| {
                http.post(&target).json(&json!({"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}))
            });
        }
    }

    /// Sends the single lookup request and returns its result.
    async fn exchange(&self, index: usize, key: &Key, number: u64) -> Result<Value, Failure> {
        let body = request(1, key.address, key.kind, number);
        let response = self
            .post(index, &body)
            .await
            .map_err(|error| Failure::Transport(error.to_string()))?;
        if let Some(error) = response.get("error") {
            return Err(Failure::Refused(
                error["message"].as_str().unwrap_or("RPC error").to_owned(),
            ));
        }
        response
            .get("result")
            .cloned()
            .ok_or_else(|| Failure::Transport("response without result".into()))
    }

    /// One lookup shared by everyone asking for `key` while it runs (and,
    /// once answered, for later lookups of the same block). It runs on its
    /// own task, so a requester that gives up never stalls the others.
    fn shared(self: &Arc<Self>, key: Key, block: StateBlock) -> SharedLookup {
        let mut shared = self.shared.lock().unwrap();
        if let Some((found, _)) = shared.get(&key) {
            if !matches!(found.peek(), Some(Err(_))) {
                self.counters.shared.fetch_add(1, Ordering::Relaxed);
                return found.clone();
            }
        }
        if shared.len() >= SHARED_PRUNE {
            shared.retain(|_, (_, finished)| !finished.load(Ordering::Acquire));
            if shared.len() >= SHARED_PRUNE {
                return async { Err("state acquisition queue is full".to_owned()) }.boxed().shared();
            }
        }
        let rpc = self.clone();
        let finished = Arc::new(AtomicBool::new(false));
        let done = finished.clone();
        // Sent as the first requester's work, on that wallet's circuit.
        let task = crate::net::spawn(async move {
            let result = tokio::time::timeout(Duration::from_secs(15), rpc.lookup(key, block))
                .await.unwrap_or_else(|_| Err(BUDGET_EXHAUSTED.to_owned()));
            done.store(true, Ordering::Release);
            result
        });
        let lookup = async move {
            task.await
                .unwrap_or_else(|error| Err(format!("lookup task failed: {error}")))
        }
        .boxed()
        .shared();
        shared.insert(key, (lookup.clone(), finished));
        lookup
    }

    async fn lookup(self: Arc<Self>, key: Key, block: StateBlock) -> Result<Proven, String> {
        let _permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| "proof lookups stopped".to_string())?;
        let started = Instant::now();
        let result = self.lookup_inner(&key, &block).await;
        self.counters
            .lookup_ms
            .fetch_add(started.elapsed().as_millis() as u64, Ordering::Relaxed);
        result.map_err(|error| format!("{error:#}"))
    }

    async fn lookup_inner(&self, key: &Key, block: &StateBlock) -> anyhow::Result<Proven> {
        if let Some(snap) = self.snap.as_ref().filter(|_| !key.endpoints) {
            return match key.kind {
                Kind::Account => snap.account(key.address, *block).await.map(Proven::Account),
                Kind::Storage(slot) => snap.storage(key.address, slot, *block).await.map(|(a,v)| Proven::Storage(a,v)),
                Kind::Code(Some(hash)) => snap.code(hash).await.map(Proven::Code),
                Kind::Code(None) => anyhow::bail!("SNAP bytecode requires an authenticated hash"),
            };
        }
        let order = self.order(block.number);
        if order.is_empty() {
            self.counters.failures.fetch_add(1, Ordering::Relaxed);
            anyhow::bail!("no usable proof RPC endpoint for block {}", block.number);
        }
        let mut failure = String::from("no endpoint answered");
        for index in order {
            let attempt_started = Instant::now();
            let outcome = self.exchange(index, key, block.number).await;
            let spent = attempt_started.elapsed().as_millis() as u64;
            let name = host(&self.endpoints[index].config.url);
            let response = match outcome {
                Ok(response) => {
                    let mut health = self.endpoints[index].health.lock().unwrap();
                    health.answered += 1;
                    health.answered_ms += spent;
                    response
                }
                Err(error) => {
                    self.endpoints[index].health.lock().unwrap().failed_ms += spent;
                    // Our block was reorged out: not the endpoint's fault.
                    if self.block_left(block) {
                        self.counters.stale_block.fetch_add(1, Ordering::Relaxed);
                        anyhow::bail!("block {} left the verified state", block.number);
                    }
                    match error {
                        Failure::Refused(error) => {
                            failure = format!("{name}: {error}");
                            tracing::debug!(endpoint = %name, block = block.number, %error, "Proof endpoint refused a block");
                            self.refuse(index, block.number, &failure);
                        }
                        Failure::Transport(error) => {
                            failure = format!("{name}: {error}");
                            self.demote(index, &failure);
                        }
                    }
                    continue;
                }
            };
            match verify(key, block, &response) {
                Ok(value) => {
                    self.counters.verified.fetch_add(1, Ordering::Relaxed);
                    return Ok(value);
                }
                Err(error) => {
                    // Our block was reorged out: the endpoint answered for the
                    // block it has at that number. Not its fault; stop here.
                    if self.block_left(block) {
                        self.counters.stale_block.fetch_add(1, Ordering::Relaxed);
                        anyhow::bail!("block {} left the verified state", block.number);
                    }
                    // A wrong answer is discarded and asked of another endpoint.
                    self.counters.rejected.fetch_add(1, Ordering::Relaxed);
                    failure = format!("{name}: {error}");
                    tracing::warn!(endpoint = %name, %error, "Rejected unverifiable proof");
                    self.demote(index, &failure);
                }
            }
        }
        self.counters.failures.fetch_add(1, Ordering::Relaxed);
        anyhow::bail!("verified lookup failed: {failure}")
    }
}

/// Checks one response for `key` against the block's state root.
fn verify(key: &Key, block: &StateBlock, response: &Value) -> Result<Proven, String> {
    let root = block.state_root;
    match key.kind {
        Kind::Account => verify_account(root, key.address, response).map(Proven::Account),
        Kind::Storage(slot) => {
            let account = verify_account(root, key.address, response)?;
            let value = verify_storage(account.storage_root, slot, response)?;
            Ok(Proven::Storage(account, value))
        }
        Kind::Code(expected) => {
            let code: Bytes = response
                .as_str()
                .and_then(|hex| hex.parse().ok())
                .ok_or("invalid code")?;
            match expected {
                Some(hash) if keccak256(&code) != hash => {
                    Err("code does not match the proven code hash".into())
                }
                _ => Ok(Proven::Code(code)),
            }
        }
    }
}

/// One lookup on the Tor SNAP instance (verified there like any SNAP answer).
async fn tor_lookup(tor: &Arc<crate::snap::Snap>, address: Address, kind: Kind, block: StateBlock) -> anyhow::Result<Proven> {
    match kind {
        Kind::Account => tor.account(address, block).await.map(Proven::Account),
        Kind::Storage(slot) => tor.storage(address, slot, block).await.map(|(a, v)| Proven::Storage(a, v)),
        Kind::Code(Some(hash)) => tor.code(hash).await.map(Proven::Code),
        Kind::Code(None) => anyhow::bail!("SNAP bytecode requires an authenticated hash"),
    }
}

/// The lookups of one task (a baseline, a read or a simulation). Its methods
/// take `&self`, so a task can run several lookups at once.
pub struct Session {
    deadline: Option<Instant>,
    fresh: bool,
    endpoints: bool,
    rpc: Arc<ProofRpc>,
}

impl Session {
    async fn get(&self, address: Address, kind: Kind, block: &StateBlock) -> anyhow::Result<Proven> {
        let left = self
            .deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()));
        if left == Some(Duration::ZERO) {
            self.rpc.counters.failures.fetch_add(1, Ordering::Relaxed);
            anyhow::bail!("{BUDGET_EXHAUSTED}");
        }
        // A wallet's reads go to its leased Tor SNAP sessions first.
        if !self.endpoints && !self.fresh && crate::net::lease_wallet().is_some() {
            if let Some((tor, _)) = self.rpc.tor_snap.get() {
                let counters = &self.rpc.counters;
                if tor.responsive() {
                    let wait = left.map_or(TOR_SNAP_FIRST, |left| left.min(TOR_SNAP_FIRST));
                    match tokio::time::timeout(wait, tor_lookup(tor, address, kind, *block)).await {
                        Ok(Ok(proven)) => {
                            counters.tor_snap_answers.fetch_add(1, Ordering::Relaxed);
                            return Ok(proven);
                        }
                        Ok(Err(error)) => {
                            tracing::debug!(%error, "Tor SNAP lookup failed; trying the next source");
                            counters.tor_snap_misses.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => { counters.tor_snap_misses.fetch_add(1, Ordering::Relaxed); }
                    }
                } else {
                    counters.tor_snap_unavailable.fetch_add(1, Ordering::Relaxed);
                }
                if self.rpc.skip_direct_for_wallets.load(Ordering::Relaxed) && self.rpc.has_endpoints() {
                    anyhow::bail!("Tor SNAP peers did not answer; direct SNAP is skipped for wallet reads");
                }
            }
        }
        // Jitter spaces out requests to endpoints; peers are not delayed.
        let to_peers = self.rpc.snap.is_some() && !self.endpoints;
        // With endpoints to fall back on, unresponsive peers are not waited for.
        let peers_first = to_peers && self.rpc.has_endpoints() && !self.fresh;
        // The endpoints may be asked in 1.5 s: open cold connections meanwhile.
        if peers_first {
            self.rpc.prewarm();
        }
        if peers_first && !self.rpc.snap.as_ref().is_some_and(|snap| snap.responsive()) {
            anyhow::bail!("SNAP peers are not answering");
        }
        let (low, high) = self.rpc.jitter_ms;
        if high > 0 && !to_peers {
            let delay = Duration::from_millis(rand::rng().random_range(low..=high));
            if left.is_some_and(|left| delay >= left) {
                self.rpc.counters.failures.fetch_add(1, Ordering::Relaxed);
                anyhow::bail!("{BUDGET_EXHAUSTED}");
            }
            tokio::time::sleep(delay).await;
            self.rpc
                .counters
                .jitter_ms
                .fetch_add(delay.as_millis() as u64, Ordering::Relaxed);
        }
        let key = Key { block: block.hash, root: block.state_root, address, kind, endpoints: self.endpoints };
        let lookup = if self.fresh {
            let rpc = self.rpc.clone();
            let block = *block;
            async move {
                if let Some(snap) = &rpc.snap {
                    match kind {
                        Kind::Account => snap.fresh_account(address, block).await.map(Proven::Account),
                        Kind::Storage(slot) => snap.fresh_storage(address, slot, block).await.map(|(a,v)| Proven::Storage(a,v)),
                        _ => rpc.lookup_inner(&key, &block).await,
                    }.map_err(|e| e.to_string())
                } else { rpc.lookup(key, block).await }
            }.boxed().shared()
        } else { self.rpc.shared(key, *block) };
        let result = match self.deadline {
            None => lookup.await,
            Some(deadline) => {
                let waited = Instant::now();
                let left = deadline.saturating_duration_since(waited);
                if peers_first && left > PEERS_FIRST {
                    return match tokio::time::timeout(PEERS_FIRST, lookup).await {
                        Ok(result) => result.map_err(anyhow::Error::msg),
                        // Not the request's budget: the endpoints are asked next.
                        Err(_) => Err(anyhow::anyhow!("SNAP peers did not answer in time")),
                    };
                }
                match tokio::time::timeout(left, lookup).await {
                    Ok(result) => result,
                    // Our budget ran out: not the endpoint's fault, no demotion.
                    Err(_) => {
                        let counters = &self.rpc.counters;
                        counters.budget_cut_ms.fetch_add(waited.elapsed().as_millis() as u64, Ordering::Relaxed);
                        counters.failures.fetch_add(1, Ordering::Relaxed);
                        anyhow::bail!("{BUDGET_EXHAUSTED}");
                    }
                }
            }
        };
        result.map_err(anyhow::Error::msg)
    }

    /// The account at `block`; a proven-absent account is returned empty.
    pub async fn account(&self, address: Address, block: &StateBlock) -> anyhow::Result<TrieAccount> {
        match self.get(address, Kind::Account, block).await? {
            Proven::Account(account) => Ok(account),
            other => anyhow::bail!("unexpected lookup result {other:?}"),
        }
    }

    /// The account and one storage slot at `block`.
    pub async fn storage(
        &self,
        address: Address,
        slot: U256,
        block: &StateBlock,
    ) -> anyhow::Result<(TrieAccount, U256)> {
        match self.get(address, Kind::Storage(slot), block).await? {
            Proven::Storage(account, value) => Ok((account, value)),
            other => anyhow::bail!("unexpected lookup result {other:?}"),
        }
    }

    /// Bytecode whose hash was proven in the account.
    pub async fn code(
        &self,
        address: Address,
        code_hash: B256,
        block: &StateBlock,
    ) -> anyhow::Result<Bytes> {
        if code_hash == KECCAK256_EMPTY || code_hash == B256::ZERO {
            return Ok(Bytes::new());
        }
        match self.get(address, Kind::Code(Some(code_hash)), block).await? {
            Proven::Code(code) => Ok(code),
            other => anyhow::bail!("unexpected lookup result {other:?}"),
        }
    }

    /// The account and its bytecode, both requested at once; the code is
    /// checked against the proven hash (and asked again if it does not match).
    pub async fn account_with_code(
        &self,
        address: Address,
        block: &StateBlock,
    ) -> anyhow::Result<(TrieAccount, Bytes)> {
        if self.rpc.snap.is_some() && !self.endpoints {
            let account = self.account(address, block).await?;
            let code = self.code(address, account.code_hash, block).await?;
            return Ok((account, code));
        }
        let (account, code) = futures_util::join!(
            self.account(address, block),
            self.get(address, Kind::Code(None), block)
        );
        let account = account?;
        if account.code_hash == KECCAK256_EMPTY || account.code_hash == B256::ZERO {
            return Ok((account, Bytes::new()));
        }
        if let Ok(Proven::Code(code)) = code {
            if keccak256(&code) == account.code_hash {
                return Ok((account, code));
            }
        }
        let code = self.code(address, account.code_hash, block).await?;
        Ok((account, code))
    }
}

fn request(id: u64, address: Address, kind: Kind, block: u64) -> Value {
    let block = format!("{block:#x}");
    match kind {
        Kind::Account => json!({"jsonrpc":"2.0","id":id,"method":"eth_getProof","params":[address.to_string(),[],block]}),
        Kind::Storage(slot) => json!({"jsonrpc":"2.0","id":id,"method":"eth_getProof",
            "params":[address.to_string(),[B256::from(slot).to_string()],block]}),
        Kind::Code(_) => json!({"jsonrpc":"2.0","id":id,"method":"eth_getCode","params":[address.to_string(),block]}),
    }
}

fn nodes(value: &Value) -> Result<Vec<Bytes>, String> {
    value
        .as_array()
        .ok_or("missing proof")?
        .iter()
        .map(|node| node.as_str().and_then(|hex| hex.parse().ok()).ok_or_else(|| "invalid proof node".to_owned()))
        .collect()
}

fn word(value: &Value) -> Result<U256, String> {
    value
        .as_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| "invalid quantity".to_owned())
}

fn hash_or(value: &Value, empty: B256) -> Result<B256, String> {
    let hash: B256 = value
        .as_str()
        .and_then(|text| text.parse().ok())
        .ok_or("invalid hash")?;
    // Some clients report zero hashes for accounts that do not exist.
    Ok(if hash == B256::ZERO { empty } else { hash })
}

/// Checks an `eth_getProof` account against `state_root`.
pub fn verify_account(state_root: B256, address: Address, response: &Value) -> Result<TrieAccount, String> {
    let claimed: Address = response["address"]
        .as_str()
        .and_then(|text| text.parse().ok())
        .ok_or("missing address")?;
    if claimed != address {
        return Err("proof is for another address".into());
    }
    let account = TrieAccount {
        nonce: u64::try_from(word(&response["nonce"])?).map_err(|_| "nonce too large")?,
        balance: word(&response["balance"])?,
        storage_root: hash_or(&response["storageHash"], EMPTY_ROOT_HASH)?,
        code_hash: hash_or(&response["codeHash"], KECCAK256_EMPTY)?,
        ..Default::default()
    };
    let proof = nodes(&response["accountProof"])?;
    let key = Nibbles::unpack(keccak256(address));
    if verify_proof(state_root, key, Some(alloy_rlp::encode(account)), &proof).is_ok() {
        return Ok(account);
    }
    let empty = TrieAccount {
        storage_root: EMPTY_ROOT_HASH,
        code_hash: KECCAK256_EMPTY,
        ..Default::default()
    };
    // An absent account must be proven absent, and only reported as empty.
    if account == empty && verify_proof(state_root, key, None, &proof).is_ok() {
        return Ok(empty);
    }
    Err("account proof does not match the state root".into())
}

/// Checks the single storage proof in an `eth_getProof` response.
pub fn verify_storage(storage_root: B256, slot: U256, response: &Value) -> Result<U256, String> {
    let entry = response["storageProof"]
        .as_array()
        .and_then(|entries| entries.first())
        .ok_or("missing storage proof")?;
    if word(&entry["key"])? != slot {
        return Err("storage proof is for another slot".into());
    }
    let value = word(&entry["value"])?;
    let expected = (!value.is_zero()).then(|| alloy_rlp::encode(value));
    let key = Nibbles::unpack(keccak256(B256::from(slot)));
    verify_proof(storage_root, key, expected, &nodes(&entry["proof"])?)
        .map_err(|_| "storage proof does not match the storage root".to_owned())?;
    Ok(value)
}

fn quantity(text: &str) -> Option<u64> {
    u64::from_str_radix(text.strip_prefix("0x")?, 16).ok()
}

fn host(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| "invalid".into())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use alloy_trie::{HashBuilder, proof::ProofRetainer};
    use std::collections::HashMap;

    /// Builds a trie over `(hashed key, value)` leaves and returns its root
    /// and a proof for every key in `targets`.
    pub(crate) fn trie(mut leaves: Vec<(B256, Vec<u8>)>, targets: &[B256]) -> (B256, HashMap<B256, Vec<Bytes>>) {
        leaves.sort_by_key(|(key, _)| *key);
        let retainer = ProofRetainer::new(targets.iter().map(Nibbles::unpack).collect());
        let mut builder = HashBuilder::default().with_proof_retainer(retainer);
        for (key, value) in &leaves {
            builder.add_leaf(Nibbles::unpack(key), value);
        }
        let root = builder.root();
        let nodes = builder.take_proof_nodes();
        let proofs = targets
            .iter()
            .map(|key| {
                let path = nodes
                    .matching_nodes_sorted(&Nibbles::unpack(key))
                    .into_iter()
                    .map(|(_, node)| node)
                    .collect();
                (*key, path)
            })
            .collect();
        (root, proofs)
    }

    pub struct Account {
        pub balance: u64,
        pub nonce: u64,
        pub code: Bytes,
        pub storage: Vec<(U256, U256)>,
    }

    /// A synthetic state with real Merkle proofs.
    pub struct World {
        pub state_root: B256,
        responses: HashMap<(Address, Option<U256>), Value>,
        codes: HashMap<Address, Bytes>,
    }

    impl World {
        pub fn new(accounts: Vec<(Address, Account)>, absent: &[Address]) -> Self {
            let mut leaves = Vec::new();
            let mut storage_proofs = HashMap::new();
            let mut infos = HashMap::new();
            // Slots 0..16 that hold nothing get exclusion proofs, as nodes return.
            let empty_slots = |account: &Account| -> Vec<U256> {
                (0..16u64)
                    .map(U256::from)
                    .filter(|slot| !account.storage.iter().any(|(key, _)| key == slot))
                    .collect()
            };
            for (address, account) in &accounts {
                let slots: Vec<B256> = account
                    .storage
                    .iter()
                    .map(|(slot, _)| *slot)
                    .chain(empty_slots(account))
                    .map(|slot| keccak256(B256::from(slot)))
                    .collect();
                let storage_leaves = account
                    .storage
                    .iter()
                    .map(|(slot, value)| (keccak256(B256::from(*slot)), alloy_rlp::encode(*value)))
                    .collect();
                let (storage_root, proofs) = if account.storage.is_empty() {
                    (EMPTY_ROOT_HASH, HashMap::new())
                } else {
                    trie(storage_leaves, &slots)
                };
                storage_proofs.insert(*address, proofs);
                let info = TrieAccount {
                    nonce: account.nonce,
                    balance: U256::from(account.balance),
                    storage_root,
                    code_hash: keccak256(&account.code),
                    ..Default::default()
                };
                leaves.push((keccak256(address), alloy_rlp::encode(info)));
                infos.insert(*address, info);
            }
            let targets: Vec<B256> = accounts
                .iter()
                .map(|(address, _)| keccak256(address))
                .chain(absent.iter().map(keccak256))
                .collect();
            let (state_root, proofs) = trie(leaves, &targets);
            let mut responses = HashMap::new();
            for (address, account) in &accounts {
                let info = infos[address];
                let base = json!({"address": address.to_string(), "balance": format!("{:#x}", info.balance),
                    "nonce": format!("{:#x}", info.nonce), "codeHash": info.code_hash.to_string(),
                    "storageHash": info.storage_root.to_string(),
                    "accountProof": proofs[&keccak256(address)], "storageProof": []});
                responses.insert((*address, None), base.clone());
                let present = account.storage.iter().copied();
                let absent = empty_slots(account).into_iter().map(|slot| (slot, U256::ZERO));
                for (slot, value) in present.chain(absent) {
                    let proof = storage_proofs[address]
                        .get(&keccak256(B256::from(slot)))
                        .cloned()
                        .unwrap_or_default();
                    let mut with_slot = base.clone();
                    with_slot["storageProof"] = json!([{"key": B256::from(slot).to_string(),
                        "value": format!("{value:#x}"), "proof": proof}]);
                    responses.insert((*address, Some(slot)), with_slot);
                }
            }
            for address in absent {
                responses.insert((*address, None), json!({"address": address.to_string(), "balance": "0x0",
                    "nonce": "0x0", "codeHash": B256::ZERO.to_string(), "storageHash": B256::ZERO.to_string(),
                    "accountProof": proofs[&keccak256(address)], "storageProof": []}));
            }
            Self {
                state_root,
                responses,
                codes: accounts
                    .into_iter()
                    .map(|(address, account)| (address, account.code))
                    .collect(),
            }
        }

        pub fn block(&self) -> StateBlock {
            StateBlock {
                number: 7,
                hash: B256::repeat_byte(7),
                state_root: self.state_root,
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    pub enum Lie {
        None,
        Balance,
        Storage,
        Code,
    }

    pub struct Mock {
        pub world: Arc<World>,
        pub lie: Lie,
        pub chain_id: u64,
        pub log: Mutex<Vec<Value>>,
        pub delay: Mutex<Duration>,
        /// Answers every proof with an RPC error (as outside a proof window).
        pub refuse: Mutex<bool>,
    }

    impl Mock {
        fn answer(&self, request: &Value) -> Value {
            let id = request["id"].clone();
            let params = &request["params"];
            let address: Option<Address> = params[0].as_str().and_then(|text| text.parse().ok());
            let result = match request["method"].as_str() {
                Some("eth_chainId") => json!(format!("{:#x}", self.chain_id)),
                Some("eth_getProof") if *self.refuse.lock().unwrap() => {
                    return json!({"jsonrpc":"2.0","id":id,"error":{"code":4444,
                        "message":"distance to target block exceeds maximum proof window"}});
                }
                Some("eth_getProof") => {
                    let slot = params[1][0].as_str().and_then(|text| text.parse::<U256>().ok());
                    match address.and_then(|address| self.world.responses.get(&(address, slot))) {
                        Some(found) => {
                            let mut found = found.clone();
                            if self.lie == Lie::Balance {
                                found["balance"] = json!("0xdeadbeef");
                            }
                            if self.lie == Lie::Storage && slot.is_some() {
                                found["storageProof"][0]["value"] = json!("0x2a2a");
                            }
                            found
                        }
                        // Addresses outside the synthetic state (e.g. probes).
                        None => json!({"address": params[0], "accountProof": []}),
                    }
                }
                Some("eth_getCode") => {
                    let code = address
                        .and_then(|address| self.world.codes.get(&address))
                        .cloned()
                        .unwrap_or_default();
                    if self.lie == Lie::Code {
                        json!("0x6001")
                    } else {
                        json!(code.to_string())
                    }
                }
                _ => {
                    return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"unsupported"}});
                }
            };
            json!({"jsonrpc":"2.0","id":id,"result":result})
        }
    }

    pub async fn serve(mock: Arc<Mock>) -> String {
        use axum::{Json, Router, extract::State, routing::post};
        async fn handle(State(mock): State<Arc<Mock>>, Json(body): Json<Value>) -> Json<Value> {
            mock.log.lock().unwrap().push(body.clone());
            let delay = *mock.delay.lock().unwrap();
            tokio::time::sleep(delay).await;
            Json(match &body {
                Value::Array(items) => Value::Array(items.iter().map(|item| mock.answer(item)).collect()),
                single => mock.answer(single),
            })
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().route("/", post(handle)).with_state(mock);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }

    pub fn mock(world: &Arc<World>, lie: Lie) -> Arc<Mock> {
        Arc::new(Mock {
            world: world.clone(),
            lie,
            chain_id: 11155111,
            log: Default::default(),
            delay: Default::default(),
            refuse: Default::default(),
        })
    }

    pub const TOKEN: Address = Address::repeat_byte(0x70);
    pub const WALLET: Address = Address::repeat_byte(0x11);
    pub const GHOST: Address = Address::repeat_byte(0x99);

    pub fn world() -> Arc<World> {
        let others = (0..6u8).map(|byte| {
            (
                Address::repeat_byte(0x20 + byte),
                Account {
                    balance: byte as u64,
                    nonce: 0,
                    code: Bytes::from(vec![0x60, byte]),
                    storage: vec![(U256::from(byte), U256::from(100 + byte as u64))],
                },
            )
        });
        let accounts = vec![
            (
                WALLET,
                Account { balance: 5_000_000, nonce: 3, code: Bytes::new(), storage: vec![] },
            ),
            (
                TOKEN,
                Account {
                    balance: 0,
                    nonce: 1,
                    code: Bytes::from_static(&[0x60, 0x00, 0x54]),
                    storage: vec![(U256::from(1), U256::from(42)), (U256::from(2), U256::from(7))],
                },
            ),
        ];
        Arc::new(World::new(accounts.into_iter().chain(others).collect(), &[GHOST]))
    }

    pub fn test_client() -> crate::net::Outbound {
        crate::net::Egress::direct().client(crate::net::Purpose::Provider, Duration::from_secs(30))
    }

    pub fn rpc(urls: &[String]) -> Arc<ProofRpc> {
        let endpoints = urls.iter().map(|url| EndpointConfig { url: url.clone() }).collect();
        Arc::new(ProofRpc::new(endpoints, test_client(), 11155111, (0, 0)).unwrap())
    }

    #[test]
    fn hosts_name_each_endpoint_once_without_its_path_or_key() {
        let pool = rpc(&["https://proof.example/v2/SECRETKEY".into(), "https://other.example?key=SECRET".into(),
            "https://proof.example/".into()]);
        assert_eq!(pool.hosts(), ["proof.example", "other.example"]);
        assert!(rpc(&[]).hosts().is_empty());
    }

    #[test]
    fn proofs_verify_and_tampering_is_detected() {
        let world = world();
        let response = |key| world.responses[&key].clone();
        let slot_one = response((TOKEN, Some(U256::from(1))));
        let account = verify_account(world.state_root, TOKEN, &slot_one).unwrap();
        assert_eq!(account.nonce, 1);
        assert_eq!(verify_storage(account.storage_root, U256::from(1), &slot_one).unwrap(), U256::from(42));
        // An absent account is proven absent and reported empty.
        let ghost = verify_account(world.state_root, GHOST, &response((GHOST, None))).unwrap();
        assert_eq!((ghost.code_hash, ghost.balance), (KECCAK256_EMPTY, U256::ZERO));

        let mut forged = response((WALLET, None));
        forged["balance"] = json!("0x1");
        assert!(verify_account(world.state_root, WALLET, &forged).is_err());
        let mut forged = slot_one.clone();
        forged["storageProof"][0]["value"] = json!("0x43");
        assert!(verify_storage(account.storage_root, U256::from(1), &forged).is_err());
        // A proof for one slot cannot answer for another.
        assert!(verify_storage(account.storage_root, U256::from(2), &slot_one).is_err());
        // An existing account cannot be passed off as absent.
        let mut hidden = response((WALLET, None));
        hidden["balance"] = json!("0x0");
        hidden["nonce"] = json!("0x0");
        hidden["codeHash"] = json!(B256::ZERO.to_string());
        hidden["storageHash"] = json!(B256::ZERO.to_string());
        assert!(verify_account(world.state_root, WALLET, &hidden).is_err());
        // A proof is valid only against the verified block's state root.
        assert!(verify_account(B256::repeat_byte(1), WALLET, &response((WALLET, None))).is_err());
        // A proof for another address is refused.
        assert!(verify_account(world.state_root, TOKEN, &response((WALLET, None))).is_err());
    }

    #[tokio::test]
    async fn a_block_that_left_the_verified_state_does_not_demote_endpoints() {
        let world = world();
        let urls = [serve(mock(&world, Lie::Balance)).await, serve(mock(&world, Lie::None)).await];
        let rpc = rpc(&urls);
        let block = world.block();
        // The block was reorged out: the first answer fails verification,
        // the lookup stops without blaming (or demoting) anyone.
        rpc.set_known_block(|_| false);
        let mut found_stale = false;
        // Distinct accounts: answers are shared per block and key.
        let addresses = [WALLET, TOKEN].into_iter().chain((0..4u8).map(|byte| Address::repeat_byte(0x20 + byte)));
        for address in addresses {
            match rpc.session().account(address, &block).await {
                Err(error) => {
                    assert!(error.to_string().contains("left the verified state"), "{error}");
                    found_stale = true;
                }
                Ok(_) => {} // the honest endpoint answered first
            }
        }
        assert!(found_stale);
        let status = rpc.status();
        assert_eq!(status["rejected_proofs"], 0);
        assert!(status["stale_block_lookups"].as_u64().unwrap() >= 1);
        assert!(status["endpoints"].as_array().unwrap().iter().all(|e| e["demoted"] == false));
    }

    #[tokio::test]
    async fn wrong_answers_are_rejected_and_retried_on_another_provider() {
        let world = world();
        for lie in [Lie::Balance, Lie::Storage, Lie::Code] {
            let urls = [
                serve(mock(&world, lie)).await,
                serve(mock(&world, Lie::None)).await,
            ];
            let rpc = rpc(&urls);
            for round in 0..3u8 {
                // A new block each round: answers are shared per block and key.
                let block = StateBlock { hash: B256::with_last_byte(round), ..world.block() };
                let session = rpc.session();
                let (account, value) = session.storage(TOKEN, U256::from(1), &block).await.unwrap();
                assert_eq!((account.nonce, value), (1, U256::from(42)));
                let code = session.code(TOKEN, account.code_hash, &block).await.unwrap();
                assert_eq!(code, Bytes::from_static(&[0x60, 0x00, 0x54]));
                let wallet = session.account(WALLET, &block).await.unwrap();
                assert_eq!(wallet.balance, U256::from(5_000_000));
            }
            let status = rpc.status();
            assert!(status["rejected_proofs"].as_u64().unwrap() >= 1, "{lie:?} not detected");
            assert_eq!(status["failed_lookups"], 0);
        }
    }

    #[tokio::test]
    async fn a_session_deadline_bounds_retries_and_jitter() {
        let world = world();
        let slow = [mock(&world, Lie::None), mock(&world, Lie::None)];
        for server in &slow {
            *server.delay.lock().unwrap() = Duration::from_secs(2);
        }
        let urls = [serve(slow[0].clone()).await, serve(slow[1].clone()).await];
        let rpc = rpc(&urls);
        let started = Instant::now();
        let error = rpc
            .session_until(Instant::now() + Duration::from_millis(400))
            .account(WALLET, &world.block())
            .await
            .unwrap_err();
        assert!(error.to_string().contains(BUDGET_EXHAUSTED));
        assert!(started.elapsed() < Duration::from_millis(900));
        // Running out of our own time does not demote the endpoints.
        assert!(rpc.status()["endpoints"].as_array().unwrap().iter().all(|e| e["demoted"] == false));
    }

    #[tokio::test]
    async fn every_provider_lying_fails_the_lookup() {
        let world = world();
        let urls = [
            serve(mock(&world, Lie::Balance)).await,
            serve(mock(&world, Lie::Balance)).await,
        ];
        let rpc = rpc(&urls);
        assert!(rpc.session().account(WALLET, &world.block()).await.is_err());
        assert_eq!(rpc.status()["failed_lookups"], 1);
        assert_eq!(rpc.status()["rejected_proofs"], 2);
    }

    #[tokio::test]
    async fn each_lookup_is_one_request_and_lookups_rotate_providers() {
        let world = world();
        let first = mock(&world, Lie::None);
        let second = mock(&world, Lie::None);
        let urls = [serve(first.clone()).await, serve(second.clone()).await];
        let rpc = rpc(&urls);
        let session = rpc.session();
        let mut seen = Vec::new();
        for slot in 3..9u64 {
            let before = first.log.lock().unwrap().len();
            let (_, value) = session.storage(TOKEN, U256::from(slot), &world.block()).await.unwrap();
            assert_eq!(value, U256::ZERO);
            seen.push(first.log.lock().unwrap().len() > before);
        }
        // Consecutive lookups start at different providers.
        assert!(seen.windows(2).all(|pair| pair[0] != pair[1]), "{seen:?}");
        // Every request is a single eth_getProof for one real slot: no batch,
        // no other addresses.
        for log in [&first.log, &second.log] {
            for request in log.lock().unwrap().iter() {
                assert!(request.is_object(), "batched request sent");
                assert_eq!(request["method"], "eth_getProof");
                assert_eq!(request["params"][0], TOKEN.to_string());
                assert_eq!(request["params"][1].as_array().unwrap().len(), 1);
            }
        }
        assert_eq!(first.log.lock().unwrap().len() + second.log.lock().unwrap().len(), 6);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn identical_lookups_share_one_request_and_others_run_at_once() {
        let world = world();
        let server = mock(&world, Lie::None);
        *server.delay.lock().unwrap() = Duration::from_millis(300);
        let rpc = rpc(&[serve(server.clone()).await]);
        let block = world.block();
        // Two requests asking for the same slot at the same block.
        let (first, second) = (rpc.session(), rpc.session());
        let (a, b) = tokio::join!(
            first.storage(TOKEN, U256::from(1), &block),
            second.storage(TOKEN, U256::from(1), &block)
        );
        assert_eq!((a.unwrap().1, b.unwrap().1), (U256::from(42), U256::from(42)));
        assert_eq!(server.log.lock().unwrap().len(), 1, "one request for both");
        assert!(rpc.status()["shared_lookups"].as_u64().unwrap() >= 1);
        // Different keys run concurrently: six 300 ms lookups well under 6 x 300 ms.
        let started = Instant::now();
        let session = rpc.session();
        let lookups = (3..9u64).map(|slot| session.storage(TOKEN, U256::from(slot), &block));
        for result in futures_util::future::join_all(lookups).await {
            assert_eq!(result.unwrap().1, U256::ZERO);
        }
        assert!(started.elapsed() < Duration::from_millis(1_200), "{:?}", started.elapsed());
        // The code and the account are requested together and checked.
        let (account, code) = session.account_with_code(TOKEN, &block).await.unwrap();
        assert_eq!((account.nonce, code), (1, Bytes::from_static(&[0x60, 0x00, 0x54])));
    }

    #[tokio::test]
    async fn an_endpoint_that_refuses_a_block_is_skipped_for_it_but_not_demoted() {
        let world = world();
        let refusing = mock(&world, Lie::None);
        *refusing.refuse.lock().unwrap() = true;
        let honest = mock(&world, Lie::None);
        let urls = [serve(refusing.clone()).await, serve(honest.clone()).await];
        let rpc = rpc(&urls);
        let block = world.block();
        let session = rpc.session();
        for slot in 3..9u64 {
            session.storage(TOKEN, U256::from(slot), &block).await.unwrap();
        }
        // Asked once at most, then skipped for this block.
        assert!(refusing.log.lock().unwrap().len() <= 1);
        let status = rpc.status();
        assert_eq!(status["endpoints"][0]["demoted"], false);
        assert_eq!(status["endpoints"][0]["refuses_blocks_up_to"], block.number);
        assert_eq!(status["failed_lookups"], 0);
        // A newer block is asked of it again.
        let newer = StateBlock { number: block.number + 1, ..block };
        *refusing.refuse.lock().unwrap() = false;
        let before = refusing.log.lock().unwrap().len();
        for slot in 9..13u64 {
            session.storage(TOKEN, U256::from(slot), &newer).await.unwrap();
        }
        assert!(refusing.log.lock().unwrap().len() > before);
        // Every endpoint refusing fails the lookup at once.
        *refusing.refuse.lock().unwrap() = true;
        *honest.refuse.lock().unwrap() = true;
        let newest = StateBlock { number: block.number + 2, ..block };
        assert!(session.account(WALLET, &newest).await.is_err());
        assert!(session.account(GHOST, &newest).await.unwrap_err().to_string().contains("no usable proof RPC endpoint"));
    }

    #[tokio::test]
    async fn probing_disables_endpoints_on_another_chain() {
        let world = world();
        let other = Arc::new(Mock {
            world: world.clone(),
            lie: Lie::None,
            chain_id: 1,
            log: Default::default(),
            delay: Default::default(),
            refuse: Default::default(),
        });
        let urls = [serve(other).await, serve(mock(&world, Lie::None)).await];
        let rpc = rpc(&urls);
        rpc.probe().await;
        let status = rpc.status();
        assert_eq!(status["endpoints"][0]["usable"], false);
        assert_eq!(status["endpoints"][1]["usable"], true);
        for _ in 0..3 {
            rpc.session().account(WALLET, &world.block()).await.unwrap();
        }
        // Only the chain ID probe ever reached the wrong-chain endpoint.
        assert_eq!(rpc.status()["endpoints"][0]["calls"], 1);
    }
}
