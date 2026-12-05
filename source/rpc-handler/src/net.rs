//! Outbound HTTP. This is the only module that builds HTTP clients (a test
//! below enforces it), so no request can bypass the Tor routing by accident.
//!
//! [`Egress`] decides per request whether it goes over Tor or directly, and
//! lends the matching client. Callers hold an [`Outbound`] handle, never a
//! client, so a mode switch can drop every cached client and connection.
//!
//! Over Tor each isolation key (wallet and host, node and host, Beacon, DNS)
//! has its own client with its own SOCKS credentials, so Tor gives it its own
//! circuit and it shares no connection or TLS session ticket with another key.
//!
//! Direct clients avoid unreachable addresses of multi-address hosts. Some
//! networks drop connections to individual addresses (measured here: one of
//! publicnode's two IPv4 addresses never accepts a connection, while the host
//! is reachable from elsewhere). The default resolver returns DNS order, so a
//! fresh connection that tries the dead address first stalls.
//! [`ReachabilityResolver`] test-connects each new address once (in parallel),
//! caches the result, and lists reachable addresses first. It is never used
//! over Tor: it would resolve names and connect from this machine's address.

// TUNABLE PARAMETERS
use std::time::Duration;
/// Resolver: time for one test connection, and how long its result is kept.
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const REMEMBER_FOR: Duration = Duration::from_secs(300);
/// Connect timeout of direct connections: room for one retransmitted SYN.
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// How often Tor is checked, while waiting for it at startup and afterwards.
const TOR_STARTUP_CHECK_EVERY: Duration = Duration::from_secs(1);
const TOR_CHECK_EVERY: Duration = Duration::from_secs(10);
/// Time allowed for each local step of a check (SOCKS port, control port).
const TOR_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// Attempts of a request over Tor, each on another circuit, when it times
/// out, is refused with HTTP 429 or 403, or (hedged requests) is slow.
const TOR_ATTEMPTS: u32 = 2;
/// A further attempt is not started with less than this left of its deadline.
const MIN_ATTEMPT: Duration = Duration::from_millis(200);
/// Statuses that depend on the exit relay's address: a rate limit or a block.
/// A 403 carrying a JSON-RPC error is excepted: it is the service refusing the
/// request itself (e.g. an old block without an API token), on any circuit.
/// Blocks of an address come as HTML or text. Rate limits are per address even
/// when their body is JSON-RPC.
const EXIT_REFUSALS: [u16; 2] = [429, 403];
/// HTTP/2 pings that keep a Tor connection open and notice a dead circuit.
const TOR_PING_EVERY: Duration = Duration::from_secs(30);
const TOR_PING_TIMEOUT: Duration = Duration::from_secs(20);
/// Cached clients; the cache is emptied beyond this.
const MAX_CLIENTS: usize = 256;
/// Request header naming the wallet a JSON-RPC request belongs to, the key
/// used without one, and the longest key accepted.
pub const WALLET_HEADER: &str = "x-iceberg-wallet";
const DEFAULT_WALLET: &str = "default";
/// Isolation keys of background work for an address no wallet claimed.
const ADDRESS_KEY_PREFIX: &str = "address-";
const MAX_WALLET_KEY_LEN: usize = 64;
/// Generic on purpose: it must not single out users of this software.
const USER_AGENT: &str = "Mozilla/5.0";
/// SOCKS5 limits a username to this many bytes.
const MAX_SOCKS_USERNAME: usize = 255;

use alloy_primitives::Address;
use futures_util::stream::{FuturesUnordered, StreamExt};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::watch,
    task::JoinHandle,
};

// ------------------------------------------------------------- wallet keys

tokio::task_local! {
    /// The wallet whose request the current task is serving.
    static WALLET: Arc<str>;
}

/// The isolation key for a request's wallet header. Anything that is not a
/// short identifier counts as absent.
pub fn wallet_key(header: Option<&str>) -> Arc<str> {
    header
        .filter(|key| {
            !key.is_empty()
                && key.len() <= MAX_WALLET_KEY_LEN
                && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        .unwrap_or(DEFAULT_WALLET)
        .into()
}

/// Runs `future` as `wallet`'s work.
pub async fn with_wallet<F: Future>(wallet: Arc<str>, future: F) -> F::Output {
    WALLET.scope(wallet, future).await
}

fn current_wallet() -> Option<Arc<str>> {
    WALLET.try_with(Arc::clone).ok()
}

/// The wallet the current request named; `None` without one.
pub fn named_wallet() -> Option<Arc<str>> {
    current_wallet().filter(|wallet| &**wallet != DEFAULT_WALLET)
}

/// The key for background work about `address` (a baseline, a receipt check):
/// the wallet that asked for it to be followed, or else a key of the address's
/// own, so unrelated addresses are never linked by sharing a circuit.
pub fn background_key(wallet: Option<&str>, address: Address) -> Arc<str> {
    match wallet {
        Some(wallet) => wallet.into(),
        None => format!("{ADDRESS_KEY_PREFIX}{address:x}").into(),
    }
}

/// The wallet that may hold Tor SNAP sessions for the current task: a
/// request's wallet (named or the default one) or the wallet behind
/// background work. Work keyed by an unclaimed address, or with no key, gets
/// none, so it cannot use up the sessions.
pub fn lease_wallet() -> Option<Arc<str>> {
    current_wallet().filter(|wallet| !wallet.starts_with(ADDRESS_KEY_PREFIX))
}

/// Runs `work` with no wallet that may lease Tor SNAP sessions: for status
/// reports, which would otherwise lease sessions for the wallet polling them.
pub fn without_leases<R>(work: impl FnOnce() -> R) -> R {
    WALLET.sync_scope(format!("{ADDRESS_KEY_PREFIX}status").into(), work)
}

tokio::task_local! {
    /// When the requests of the current task must have ended.
    static DEADLINE: Instant;
}

/// Runs `future` with every outbound request in it ending by `deadline`, so
/// several requests made for one answer share its time. Not carried by `spawn`.
pub async fn with_deadline<F: Future>(deadline: Instant, future: F) -> F::Output {
    DEADLINE.scope(deadline, future).await
}

/// `tokio::spawn` that keeps the caller's wallet key. Task-locals do not
/// follow a task onto another one, so the key is read here, before spawning.
pub fn spawn<F>(future: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    match current_wallet() {
        Some(wallet) => tokio::spawn(WALLET.scope(wallet, future)),
        None => tokio::spawn(future),
    }
}

/// The same for `spawn_blocking` closures that run async lookups.
pub fn carry_wallet<R>(work: impl FnOnce() -> R) -> impl FnOnce() -> R {
    let wallet = current_wallet();
    move || match wallet {
        Some(wallet) => WALLET.sync_scope(wallet, work),
        None => work(),
    }
}

// ------------------------------------------------------------------ egress

/// What an outbound request is for. It selects the isolation key and whether
/// the request is routed over Tor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Purpose {
    /// Execution endpoints: requests that can name a wallet.
    Provider,
    Beacon,
    Discovery,
}

#[derive(Clone, Debug)]
pub struct TorSettings {
    pub socks: SocketAddr,
    pub control: SocketAddr,
    /// While Tor is unavailable: send directly (true) or fail (false).
    pub fallback_direct: bool,
    /// How long requests wait for Tor at startup before that applies.
    pub startup_wait: Duration,
    pub connect_timeout: Duration,
    pub keepalive: Duration,
    pub beacon: bool,
    pub discovery: bool,
    /// Open a wallet's cold connection while a lookup still waits for peers.
    pub prewarm: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// Tor is not configured.
    Off,
    /// Waiting for Tor at startup; routed requests wait.
    Starting,
    Tor,
    /// Tor is unavailable and requests are sent directly.
    Direct,
    /// Tor is unavailable and routed requests fail.
    Blocked,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Starting => "starting",
            Self::Tor => "tor",
            Self::Direct => "direct",
            Self::Blocked => "blocked",
        }
    }
}

#[derive(Clone, Debug)]
struct State {
    mode: Mode,
    /// Raised on every mode change; clients and streams of an older one are
    /// not used again.
    generation: u64,
    since: u64,
    reason: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Route {
    Tor,
    Direct {
        /// The request should have used Tor.
        fallback: bool,
    },
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct ClientKey {
    isolation: String,
    tor: bool,
    loopback: bool,
    /// Set for event streams: their idle timeout.
    idle: Option<Duration>,
    /// A second circuit, for a hedged attempt while the first is slow.
    spare: bool,
}

#[derive(Default)]
struct Cache {
    /// Each client with the circuit number its SOCKS password carries.
    clients: HashMap<ClientKey, (reqwest::Client, u64)>,
    /// Current circuit number per isolation key.
    circuits: HashMap<String, u64>,
    /// When each isolation key's connection over Tor was last used or opened.
    warm: HashMap<String, Instant>,
}

/// A client lent for one attempt.
struct Lease {
    client: reqwest::Client,
    key: ClientKey,
    circuit: u64,
}

/// Why one attempt got no answer.
struct Failed {
    error: reqwest::Error,
    /// The service itself refused this request; another circuit changes nothing.
    by_service: bool,
}

impl From<reqwest::Error> for Failed {
    fn from(error: reqwest::Error) -> Self {
        Self { error, by_service: false }
    }
}

/// Whether `body` is a JSON-RPC error reply.
fn is_rpc_error(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body)
        .is_ok_and(|reply| reply["jsonrpc"] == "2.0" && reply["error"]["code"].is_i64())
}

/// The body of a successful answer to `request`.
async fn answer(request: reqwest::RequestBuilder) -> Result<Vec<u8>, Failed> {
    let response = request.send().await?;
    if response.status() == reqwest::StatusCode::FORBIDDEN {
        if let Err(error) = response.error_for_status_ref() {
            let by_service = response.bytes().await.is_ok_and(|body| is_rpc_error(&body));
            return Err(Failed { error, by_service });
        }
    }
    Ok(response.error_for_status()?.bytes().await?.to_vec())
}

/// How the attempts of one request are made.
#[derive(Clone, Copy, Default)]
struct Attempts {
    /// Set for event streams: their idle timeout.
    idle: Option<Duration>,
    /// Nothing is sent unless it goes over Tor.
    tor_only: bool,
    /// Of each attempt.
    timeout: Option<Duration>,
    /// Over Tor: start a second attempt if the first is silent this long.
    hedge_after: Option<Duration>,
    /// All attempts end by this.
    deadline: Option<Instant>,
}

#[derive(Debug)]
pub enum SendError {
    /// Not sent: the current mode does not allow it.
    Refused(String),
    Http(reqwest::Error),
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(reason) => f.write_str(reason),
            Self::Http(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for SendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Refused(_) => None,
            Self::Http(error) => error.source(),
        }
    }
}

impl SendError {
    /// The server answered with an error status.
    pub fn is_status(&self) -> bool {
        matches!(self, Self::Http(error) if error.is_status())
    }
}

pub struct Egress {
    tor: Option<TorSettings>,
    state: watch::Sender<State>,
    /// Also held while the mode changes, so no client of the old mode can be
    /// lent afterwards.
    cache: Mutex<Cache>,
    /// Serializes checks, so an older result cannot overwrite a newer one.
    checking: tokio::sync::Mutex<()>,
    started: Instant,
    /// Keeps SOCKS passwords, and so circuits, distinct between runs.
    salt: u64,
    resolver: ReachabilityResolver,
    direct_requests: AtomicU64,
    direct_provider_requests: AtomicU64,
    rotations: AtomicU64,
    prewarms: AtomicU64,
    hedges: AtomicU64,
    /// Source of circuit numbers; none is used twice.
    next_circuit: AtomicU64,
    control_error: Mutex<Option<String>>,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

/// Whether the URL points at this computer.
pub fn is_loopback(url: &reqwest::Url) -> bool {
    url.host_str().is_some_and(|host| {
        host == "localhost"
            || host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    })
}

pub fn is_onion(url: &reqwest::Url) -> bool {
    url.host_str().is_some_and(|host| host.ends_with(".onion"))
}

impl Egress {
    /// With Tor settings, [`Egress::monitor`] must be running: routed
    /// requests wait for its first decision.
    pub fn new(tor: Option<TorSettings>) -> Arc<Self> {
        let mode = if tor.is_some() { Mode::Starting } else { Mode::Off };
        Arc::new(Self {
            tor,
            state: watch::Sender::new(State { mode, generation: 0, since: unix_now(), reason: None }),
            cache: Default::default(),
            checking: Default::default(),
            started: Instant::now(),
            salt: rand::random(),
            resolver: ReachabilityResolver::new(443),
            direct_requests: Default::default(),
            direct_provider_requests: Default::default(),
            rotations: Default::default(),
            prewarms: Default::default(),
            hedges: Default::default(),
            next_circuit: Default::default(),
            control_error: Default::default(),
        })
    }

    /// Every request goes directly.
    pub fn direct() -> Arc<Self> {
        Self::new(None)
    }

    pub fn client(self: &Arc<Self>, purpose: Purpose, timeout: Duration) -> Outbound {
        Outbound { egress: self.clone(), purpose, timeout, hedge_after: None, limit: None }
    }

    /// A TCP stream to `target` through Tor, on circuits of its own for
    /// `isolation`. Refused unless requests currently go over Tor.
    pub async fn tor_stream(&self, target: SocketAddr, isolation: &str) -> anyhow::Result<TcpStream> {
        let tor = self.tor.as_ref().ok_or_else(|| anyhow::anyhow!("Tor is not configured"))?;
        anyhow::ensure!(self.mode() == Mode::Tor, "Tor is not in use");
        let password = format!("{:x}-{}", self.salt, self.new_circuit());
        let stream = tokio::time::timeout(
            tor.connect_timeout,
            tokio_socks::tcp::Socks5Stream::connect_with_password(tor.socks, target, isolation, &password),
        )
        .await
        .map_err(|_| anyhow::anyhow!("Tor did not connect in time"))??;
        Ok(stream.into_inner())
    }

    /// Follows the returns of Tor, e.g. to warm the node's own circuits.
    pub fn tor_watch(&self) -> TorWatch {
        let state = self.state.subscribe();
        let seen = state.borrow().generation;
        TorWatch { state, seen }
    }

    /// Whether requests for `purpose` are meant to use Tor.
    pub fn routes_over_tor(&self, purpose: Purpose) -> bool {
        self.tor.as_ref().is_some_and(|tor| match purpose {
            Purpose::Provider => true,
            Purpose::Beacon => tor.beacon,
            Purpose::Discovery => tor.discovery,
        })
    }

    pub fn mode(&self) -> Mode {
        self.state.borrow().mode
    }

    pub fn status(&self) -> Value {
        let state = self.state.borrow().clone();
        json!({
            "tor_enabled": self.tor.is_some(),
            "mode": state.mode.as_str(),
            "since": state.since,
            "reason": state.reason,
            // Requests that should have used Tor but were sent directly.
            "direct_requests": self.direct_requests.load(Ordering::Relaxed),
            // Those of them to execution endpoints, which can tie a wallet to
            // this IP address (the rest are Beacon and discovery requests).
            "direct_provider_requests": self.direct_provider_requests.load(Ordering::Relaxed),
            "circuit_rotations": self.rotations.load(Ordering::Relaxed),
            // Connections opened ahead of a lookup that might need them.
            "prewarms": self.prewarms.load(Ordering::Relaxed),
            // Second attempts started because the first was slow.
            "hedges": self.hedges.load(Ordering::Relaxed),
            "control_port_error": self.control_error.lock().unwrap().clone(),
        })
    }

    /// Follows Tor's availability and switches the mode of the whole process.
    pub async fn monitor(self: Arc<Self>) {
        if self.tor.is_none() {
            return;
        }
        loop {
            self.check().await;
            let wait = if self.mode() == Mode::Starting { TOR_STARTUP_CHECK_EVERY } else { TOR_CHECK_EVERY };
            tokio::time::sleep(wait).await;
        }
    }

    /// One check of Tor, applied to the mode.
    pub async fn check(&self) {
        let Some(tor) = &self.tor else { return };
        let _checking = self.checking.lock().await;
        let health = self.health(tor).await;
        let waiting = self.started.elapsed() < tor.startup_wait;
        match health {
            Ok(()) => self.switch(Mode::Tor, None),
            Err(reason) if self.mode() == Mode::Starting && waiting => {
                self.state.send_if_modified(|state| {
                    state.reason = Some(reason);
                    false
                });
            }
            Err(reason) => {
                let mode = if tor.fallback_direct { Mode::Direct } else { Mode::Blocked };
                self.switch(mode, Some(reason));
            }
        }
    }

    fn switch(&self, mode: Mode, reason: Option<String>) {
        let mut cache = self.cache.lock().unwrap();
        if self.mode() == mode {
            // Only the cause changed: record it and keep the clients.
            self.state.send_if_modified(|state| {
                state.reason = reason;
                false
            });
            return;
        }
        // Dropping the clients closes their idle connections: nothing warm
        // from the old mode can be reused.
        cache.clients.clear();
        cache.warm.clear();
        match mode {
            Mode::Tor => tracing::info!("Outbound requests use Tor"),
            Mode::Direct => tracing::warn!(
                reason = reason.as_deref().unwrap_or(""),
                "Tor unavailable: outbound requests are sent DIRECTLY and expose this IP address"
            ),
            _ => tracing::warn!(reason = reason.as_deref().unwrap_or(""), "Tor unavailable: outbound requests fail"),
        }
        self.state.send_modify(|state| {
            *state = State { mode, generation: state.generation + 1, since: unix_now(), reason };
        });
    }

    /// Tor is unavailable when its SOCKS port does not accept connections or
    /// the control port says it is not bootstrapped. A control port that
    /// cannot be queried is reported but decides nothing.
    async fn health(&self, tor: &TorSettings) -> Result<(), String> {
        match tokio::time::timeout(TOR_PROBE_TIMEOUT, TcpStream::connect(tor.socks)).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => return Err(format!("Tor SOCKS port {} unreachable: {error}", tor.socks)),
            Err(_) => return Err(format!("Tor SOCKS port {} did not answer", tor.socks)),
        }
        let progress = tokio::time::timeout(TOR_PROBE_TIMEOUT, bootstrap_progress(tor.control))
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("no answer")));
        match progress {
            Ok(progress) => {
                *self.control_error.lock().unwrap() = None;
                if progress < 100 {
                    return Err(format!("Tor is bootstrapping ({progress}%)"));
                }
            }
            Err(error) => *self.control_error.lock().unwrap() = Some(error.to_string()),
        }
        Ok(())
    }

    /// The route for one attempt, and the mode generation it holds for.
    async fn route(&self, purpose: Purpose, url: &reqwest::Url) -> Result<(Route, u64), SendError> {
        let local = is_loopback(url);
        let routed = !local && self.routes_over_tor(purpose);
        let (mode, generation) = {
            let mut state = self.state.subscribe();
            if routed {
                // The sender lives in `self`, so this cannot fail.
                let _ = state.wait_for(|state| state.mode != Mode::Starting).await;
            }
            let state = state.borrow();
            (state.mode, state.generation)
        };
        let route = match mode {
            Mode::Tor if routed => Route::Tor,
            Mode::Blocked if routed => {
                return Err(SendError::Refused("Tor is unavailable and direct requests are disabled".into()));
            }
            _ => Route::Direct { fallback: routed },
        };
        // Resolving the name here would reveal it to the local DNS resolver.
        if route != Route::Tor && is_onion(url) {
            return Err(SendError::Refused("an .onion endpoint is reachable only over Tor".into()));
        }
        Ok((route, generation))
    }

    fn isolation(purpose: Purpose, url: &reqwest::Url) -> String {
        let host = url.host_str().unwrap_or("");
        let key = match purpose {
            Purpose::Provider => match current_wallet() {
                Some(wallet) => format!("wallet:{wallet}/{host}"),
                None => format!("node/{host}"),
            },
            Purpose::Beacon => "beacon".into(),
            Purpose::Discovery => "dns".into(),
        };
        key.chars().take(MAX_SOCKS_USERNAME).collect()
    }

    /// The client for one attempt, or `None` if the mode changed since
    /// `generation` and the route must be chosen again.
    fn lease(&self, purpose: Purpose, url: &reqwest::Url, route: Route, generation: u64, idle: Option<Duration>,
        spare: bool) -> Result<Option<Lease>, SendError> {
        let key = ClientKey {
            isolation: Self::isolation(purpose, url),
            tor: route == Route::Tor,
            loopback: is_loopback(url),
            idle,
            spare,
        };
        let mut cache = self.cache.lock().unwrap();
        if self.state.borrow().generation != generation {
            return Ok(None);
        }
        let (client, circuit) = match cache.clients.get(&key) {
            Some((client, circuit)) => (client.clone(), *circuit),
            None => {
                if cache.clients.len() >= MAX_CLIENTS {
                    cache.clients.clear();
                }
                let circuit = if spare {
                    self.new_circuit()
                } else {
                    cache.circuits.get(&key.isolation).copied().unwrap_or(0)
                };
                let client = self.build(&key, circuit).map_err(SendError::Http)?;
                cache.clients.insert(key.clone(), (client.clone(), circuit));
                (client, circuit)
            }
        };
        Ok(Some(Lease { client, key, circuit }))
    }

    fn new_circuit(&self) -> u64 {
        self.next_circuit.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn build(&self, key: &ClientKey, circuit: u64) -> reqwest::Result<reqwest::Client> {
        let mut builder = reqwest::Client::builder()
            // Proxy settings from the environment or the system are ignored.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(USER_AGENT);
        match &self.tor {
            Some(tor) if key.tor => {
                // socks5h: names are resolved by the exit relay, not here.
                let proxy = reqwest::Proxy::all(format!("socks5h://{}", tor.socks))?
                    .basic_auth(&key.isolation, &format!("{:x}-{circuit}", self.salt));
                builder = builder
                    .proxy(proxy)
                    .connect_timeout(tor.connect_timeout)
                    .pool_idle_timeout(tor.keepalive)
                    .http2_keep_alive_interval(TOR_PING_EVERY)
                    .http2_keep_alive_timeout(TOR_PING_TIMEOUT)
                    .http2_keep_alive_while_idle(true);
            }
            _ => {
                builder = builder.connect_timeout(DIRECT_CONNECT_TIMEOUT);
                if !key.loopback {
                    builder = builder.dns_resolver(Arc::new(self.resolver.clone()));
                }
            }
        }
        if let Some(idle) = key.idle {
            builder = builder.read_timeout(idle);
        }
        builder.build()
    }

    /// Stops using the lease's circuit: later attempts get another one.
    fn discard(&self, lease: &Lease) {
        let mut cache = self.cache.lock().unwrap();
        let isolation = &lease.key.isolation;
        if lease.key.spare {
            if cache.clients.get(&lease.key).is_some_and(|(_, circuit)| *circuit == lease.circuit) {
                cache.clients.remove(&lease.key);
                self.rotations.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        // Requests that failed together rotate once, not once each.
        if cache.circuits.get(isolation).copied().unwrap_or(0) != lease.circuit {
            return;
        }
        let next = self.new_circuit();
        cache.circuits.insert(isolation.clone(), next);
        cache.clients.retain(|key, _| key.isolation != *isolation || key.spare);
        cache.warm.remove(isolation);
        self.rotations.fetch_add(1, Ordering::Relaxed);
    }

    /// The spare circuit answered first: it becomes the key's circuit.
    fn adopt(&self, lease: &Lease) {
        let mut cache = self.cache.lock().unwrap();
        let isolation = &lease.key.isolation;
        if cache.circuits.get(isolation) == Some(&lease.circuit) {
            return;
        }
        cache.circuits.insert(isolation.clone(), lease.circuit);
        cache.clients.retain(|key, _| key.isolation != *isolation);
        let key = ClientKey { spare: false, ..lease.key.clone() };
        cache.clients.insert(key, (lease.client.clone(), lease.circuit));
        self.rotations.fetch_add(1, Ordering::Relaxed);
    }

    /// Sends one request and returns the first answer. Over Tor it is tried
    /// once more, on another circuit, when it times out, is refused with HTTP
    /// 429 or 403 (see EXIT_REFUSALS), or (with `hedge_after`) is slow, in which case the first
    /// attempt keeps running. A connection failure makes Tor be checked, and
    /// if it is unavailable the request follows the new mode. Any other failure
    /// is returned as it is.
    async fn send<T, F>(
        &self,
        purpose: Purpose,
        url: &str,
        how: Attempts,
        exchange: impl Fn(reqwest::Client, Option<Duration>) -> F,
    ) -> Result<(T, Option<u64>), SendError>
    where
        F: Future<Output = Result<T, Failed>>,
    {
        let url = reqwest::Url::parse(url).map_err(|error| SendError::Refused(format!("invalid URL: {error}")))?;
        let left = || how.deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
        let bounded = || match (how.timeout, left()) {
            (Some(timeout), Some(left)) => Some(timeout.min(left)),
            (timeout, left) => timeout.or(left),
        };
        let attempt = |lease: Lease, route: Route, generation: u64| {
            if route == (Route::Direct { fallback: true }) {
                self.direct_requests.fetch_add(1, Ordering::Relaxed);
                if purpose == Purpose::Provider {
                    self.direct_provider_requests.fetch_add(1, Ordering::Relaxed);
                }
            }
            let answer = exchange(lease.client.clone(), bounded());
            async move { (lease, route, generation, answer.await) }
        };
        let mut running = FuturesUnordered::new();
        let mut started = 0;
        let mut rechecked = false;
        // When a slow first attempt gets company.
        let mut hedge_at = None;
        let mut failed = None;
        loop {
            if running.is_empty() {
                if left().is_some_and(|left| left.is_zero() || (started > 0 && left < MIN_ATTEMPT)) {
                    return Err(failed.unwrap_or_else(|| SendError::Refused("the request's time ran out".into())));
                }
                let (route, generation) = self.route(purpose, &url).await?;
                if how.tor_only && route != Route::Tor {
                    return Err(SendError::Refused("Tor is not in use".into()));
                }
                let Some(lease) = self.lease(purpose, &url, route, generation, how.idle, false)? else {
                    continue;
                };
                started += 1;
                hedge_at = how
                    .hedge_after
                    .filter(|_| route == Route::Tor && started < TOR_ATTEMPTS)
                    .map(|after| tokio::time::Instant::now() + after);
                running.push(attempt(lease, route, generation));
            }
            let hedge = async {
                match hedge_at {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                Some((lease, route, generation, result)) = running.next() => {
                    let Failed { error, by_service } = match result {
                        Ok(value) => {
                            if route == Route::Tor {
                                if lease.key.spare {
                                    self.adopt(&lease);
                                }
                                self.cache.lock().unwrap().warm.insert(lease.key.isolation.clone(), Instant::now());
                            }
                            let routed = !is_loopback(&url) && self.routes_over_tor(purpose);
                            return Ok((value, routed.then_some(generation)));
                        }
                        Err(failed) => failed,
                    };
                    hedge_at = None;
                    if route == Route::Tor {
                        let refused = !by_service
                            && error.status().is_some_and(|status| EXIT_REFUSALS.contains(&status.as_u16()));
                        let timed_out = !error.is_status() && error.is_timeout();
                        // A timeout condemns the circuit; a refusal only when
                        // there is an attempt left to make on another one.
                        if timed_out || (refused && started < TOR_ATTEMPTS) {
                            self.discard(&lease);
                        }
                        if (timed_out || refused) && started < TOR_ATTEMPTS {
                            failed = Some(SendError::Http(error));
                            continue;
                        }
                        if !error.is_status() && !error.is_timeout() && error.is_connect() && !rechecked
                            && running.is_empty()
                        {
                            rechecked = true;
                            self.check().await;
                            if self.mode() != Mode::Tor {
                                continue;
                            }
                        }
                    }
                    // The other attempt may still answer.
                    if running.is_empty() {
                        return Err(SendError::Http(error));
                    }
                    failed = Some(SendError::Http(error));
                }
                () = hedge => {
                    hedge_at = None;
                    if left().is_some_and(|left| left < MIN_ATTEMPT) {
                        continue;
                    }
                    let (route, generation) = self.route(purpose, &url).await?;
                    if route != Route::Tor {
                        continue;
                    }
                    if let Some(lease) = self.lease(purpose, &url, route, generation, how.idle, true)? {
                        started += 1;
                        self.hedges.fetch_add(1, Ordering::Relaxed);
                        running.push(attempt(lease, route, generation));
                    }
                }
            }
        }
    }
}

pub struct TorWatch {
    state: watch::Receiver<State>,
    seen: u64,
}

impl TorWatch {
    /// Waits until requests start using Tor again (never, with Tor off).
    pub async fn returned(&mut self) {
        let seen = self.seen;
        // The generation is copied out: the read guard must not outlive this line.
        let returned = self
            .state
            .wait_for(|state| state.mode == Mode::Tor && state.generation != seen)
            .await
            .ok()
            .map(|state| state.generation);
        match returned {
            Some(generation) => self.seen = generation,
            None => std::future::pending().await,
        }
    }
}

/// A handle for one kind of outbound request.
#[derive(Clone)]
pub struct Outbound {
    egress: Arc<Egress>,
    purpose: Purpose,
    /// Of each attempt, from connecting to the last byte of the answer.
    timeout: Duration,
    /// Over Tor: when a slow first attempt gets a second one beside it.
    hedge_after: Option<Duration>,
    /// Of all attempts of one request together.
    limit: Option<Duration>,
}

impl Outbound {
    /// All attempts of one request end within `limit`.
    pub fn within(mut self, limit: Duration) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Over Tor, an attempt silent for `after` gets a second one on another
    /// circuit, and the first answer wins; both end within `limit`. The server
    /// then receives the request twice.
    pub fn hedged(mut self, after: Duration, limit: Duration) -> Self {
        self.hedge_after = Some(after);
        self.within(limit)
    }

    /// Whether these requests currently go over Tor.
    pub fn over_tor(&self) -> bool {
        self.egress.mode() == Mode::Tor && self.egress.routes_over_tor(self.purpose)
    }

    /// The body of a successful answer to the request `build` describes. It
    /// may be sent twice, so it must be safe to repeat.
    pub async fn fetch(
        &self,
        url: &str,
        build: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
    ) -> Result<Vec<u8>, SendError> {
        self.exchange(url, false, build).await
    }

    async fn exchange(
        &self,
        url: &str,
        tor_only: bool,
        build: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
    ) -> Result<Vec<u8>, SendError> {
        let own = self.limit.map(|limit| Instant::now() + limit);
        let shared = DEADLINE.try_with(|deadline| *deadline).ok();
        let how = Attempts {
            idle: None,
            tor_only,
            timeout: Some(self.timeout),
            // Opening a connection ahead needs one circuit, not two.
            hedge_after: self.hedge_after.filter(|_| !tor_only),
            deadline: own.into_iter().chain(shared).min(),
        };
        let (body, _) = self
            .egress
            .send(self.purpose, url, how, |client, timeout| {
                let mut request = build(&client);
                if let Some(timeout) = timeout {
                    request = request.timeout(timeout);
                }
                answer(request)
            })
            .await?;
        Ok(body)
    }

    /// While Tor is in use, opens the current wallet's connection to `url` in
    /// the background if it is cold, by sending `build`'s request and ignoring
    /// the answer. The request must say nothing about any wallet: the endpoint
    /// learns only that this circuit became active. Never sent directly.
    pub fn prewarm(
        &self,
        url: &str,
        build: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder + Send + Sync + 'static,
    ) -> Option<JoinHandle<()>> {
        let tor = self.egress.tor.as_ref().filter(|tor| tor.prewarm)?;
        let parsed = reqwest::Url::parse(url).ok()?;
        if self.egress.mode() != Mode::Tor || is_loopback(&parsed) || !self.egress.routes_over_tor(self.purpose) {
            return None;
        }
        let isolation = Egress::isolation(self.purpose, &parsed);
        {
            let mut cache = self.egress.cache.lock().unwrap();
            if cache.warm.get(&isolation).is_some_and(|used| used.elapsed() < tor.keepalive) {
                return None;
            }
            // Marked at once, so lookups arriving together open it once.
            cache.warm.insert(isolation.clone(), Instant::now());
        }
        self.egress.prewarms.fetch_add(1, Ordering::Relaxed);
        let (this, url) = (self.clone(), url.to_owned());
        Some(spawn(async move {
            if let Err(error) = this.exchange(&url, true, build).await {
                tracing::debug!(%error, "Could not open a connection ahead of time");
                this.egress.cache.lock().unwrap().warm.remove(&isolation);
            }
        }))
    }

    /// A long-lived stream: no total timeout, but one that sends nothing for
    /// `idle` fails.
    pub async fn stream(
        &self,
        url: &str,
        idle: Duration,
        build: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
    ) -> Result<EventStream, SendError> {
        let (response, generation) = self
            .egress
            .send(self.purpose, url, Attempts { idle: Some(idle), ..Default::default() }, |client, _| {
                let request = build(&client);
                async move { Ok(request.send().await?.error_for_status()?) }
            })
            .await?;
        Ok(EventStream { response, state: self.egress.state.subscribe(), generation })
    }
}

pub struct EventStream {
    response: reqwest::Response,
    state: watch::Receiver<State>,
    /// Set for streams routed by mode: they end when it changes.
    generation: Option<u64>,
}

impl EventStream {
    /// The next piece, or `None` once the stream ends or the mode changes (a
    /// direct stream must not outlive the return to Tor).
    pub async fn chunk(&mut self) -> Result<Option<Vec<u8>>, SendError> {
        let Self { response, state, generation } = self;
        let changed = async {
            match *generation {
                Some(expected) => {
                    let _ = state.wait_for(|state| state.generation != expected).await;
                }
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            _ = changed => Ok(None),
            chunk = response.chunk() => Ok(chunk.map_err(SendError::Http)?.map(|bytes| bytes.to_vec())),
        }
    }
}

// ------------------------------------------------------------ control port

/// Sends one control-port command and collects its reply lines.
async fn command(stream: &mut BufReader<TcpStream>, line: &str) -> anyhow::Result<Vec<String>> {
    stream.get_mut().write_all(format!("{line}\r\n").as_bytes()).await?;
    let mut reply = Vec::new();
    loop {
        let mut text = String::new();
        anyhow::ensure!(stream.read_line(&mut text).await? > 0, "control port closed the connection");
        let text = text.trim_end().to_owned();
        anyhow::ensure!(text.starts_with("250"), "control port refused: {text}");
        let last = text.as_bytes().get(3) == Some(&b' ');
        reply.push(text);
        if last {
            return Ok(reply);
        }
    }
}

/// The `COOKIEFILE="..."` path of a PROTOCOLINFO reply, unescaped.
fn cookie_path(reply: &[String]) -> Option<String> {
    let quoted = reply.iter().find_map(|line| line.split_once("COOKIEFILE=\"").map(|(_, rest)| rest))?;
    let mut path = String::new();
    let mut characters = quoted.chars();
    while let Some(next) = characters.next() {
        match next {
            '"' => return Some(path),
            '\\' => path.push(characters.next()?),
            other => path.push(other),
        }
    }
    None
}

/// Tor's bootstrap progress in percent, asked over the control port with
/// cookie authentication.
async fn bootstrap_progress(control: SocketAddr) -> anyhow::Result<u8> {
    let mut stream = BufReader::new(TcpStream::connect(control).await?);
    let info = command(&mut stream, "PROTOCOLINFO 1").await?;
    let open = info.iter().any(|line| {
        line.split_once("METHODS=")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .is_some_and(|methods| methods.split(',').any(|method| method == "NULL"))
    });
    let authenticate = if open {
        "AUTHENTICATE".to_owned()
    } else {
        let path = cookie_path(&info).ok_or_else(|| anyhow::anyhow!("control port offers no cookie file"))?;
        let cookie = tokio::fs::read(&path)
            .await
            .map_err(|error| anyhow::anyhow!("cannot read the control cookie: {error}"))?;
        // A cookie is 32 bytes: never send the contents of any other file.
        anyhow::ensure!(cookie.len() == 32, "control cookie has the wrong size");
        format!("AUTHENTICATE {}", hex::encode(cookie))
    };
    command(&mut stream, &authenticate).await?;
    let reply = command(&mut stream, "GETINFO status/bootstrap-phase").await?;
    reply
        .iter()
        .find_map(|line| {
            let (_, rest) = line.split_once("PROGRESS=")?;
            rest.split_whitespace().next()?.parse().ok()
        })
        .ok_or_else(|| anyhow::anyhow!("control port reported no bootstrap progress"))
}

// ---------------------------------------------------------------- resolver

struct Inner {
    /// Port test connections use; the endpoints here are all HTTPS.
    probe_port: u16,
    seen: Mutex<HashMap<IpAddr, (bool, Instant)>>,
}

#[derive(Clone)]
pub struct ReachabilityResolver(Arc<Inner>);

impl ReachabilityResolver {
    pub fn new(probe_port: u16) -> Self {
        Self(Arc::new(Inner {
            probe_port,
            seen: Default::default(),
        }))
    }

    /// Only the known-reachable addresses when there are any; otherwise all,
    /// untested before known-unreachable, in DNS order. New addresses are
    /// test-connected in parallel; this returns as soon as one answers (or all
    /// fail), and the remaining probes finish in the background.
    ///
    /// Returning only reachable addresses matters because hyper divides the
    /// connect timeout evenly across the addresses of a family: with a dead
    /// address listed, the live one gets half the time, and one lost SYN
    /// (retransmitted after 1 s) is enough to fail the connection.
    pub async fn order(&self, addresses: Vec<IpAddr>) -> Vec<IpAddr> {
        let unknown: Vec<IpAddr> = {
            let seen = self.0.seen.lock().unwrap();
            addresses
                .iter()
                .copied()
                .filter(|ip| !seen.get(ip).is_some_and(|(_, at)| at.elapsed() < REMEMBER_FOR))
                .collect()
        };
        if !unknown.is_empty() {
            let (done, mut results) = tokio::sync::mpsc::unbounded_channel();
            for ip in unknown.iter().copied() {
                let inner = self.0.clone();
                let done = done.clone();
                spawn(async move {
                    let target = SocketAddr::new(ip, inner.probe_port);
                    let reachable = matches!(
                        tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(target)).await,
                        Ok(Ok(_))
                    );
                    if !reachable {
                        tracing::debug!(%ip, "Address unreachable; it will be tried last");
                    }
                    inner.seen.lock().unwrap().insert(ip, (reachable, Instant::now()));
                    let _ = done.send(reachable);
                });
            }
            drop(done);
            while let Some(reachable) = results.recv().await {
                if reachable {
                    break;
                }
            }
        }
        let seen = self.0.seen.lock().unwrap();
        let rank = |ip: &IpAddr| match seen.get(ip) {
            Some((true, _)) => 0,
            None => 1,
            Some((false, _)) => 2,
        };
        let mut ordered = addresses;
        // Stable: DNS order is kept within each rank.
        ordered.sort_by_key(rank);
        if ordered.first().is_some_and(|ip| rank(ip) == 0) {
            ordered.retain(|ip| rank(ip) == 0);
        }
        ordered
    }
}

impl Resolve for ReachabilityResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.clone();
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let mut addresses: Vec<IpAddr> = Vec::new();
            for address in tokio::net::lookup_host((host.as_str(), 0)).await? {
                if !addresses.contains(&address.ip()) {
                    addresses.push(address.ip());
                }
            }
            let ordered = resolver.order(addresses).await;
            // Port 0: the connector fills in the URL's port.
            let addrs: Addrs = Box::new(ordered.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

#[cfg(test)]
#[path = "net_tests.rs"]
pub(crate) mod tests;
