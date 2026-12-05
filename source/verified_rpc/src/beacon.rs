//! Consensus-verified execution head from the beacon light-client protocol.
//!
//! Light-client updates are fetched from a beacon API and checked with
//! `helios-consensus-core`: sync-committee BLS signatures, committee hand-overs
//! and Merkle branches. Only the verified execution block hash leaves this
//! module. The beacon API sees global light-client requests only, never
//! addresses or wallet traffic.
use alloy_primitives::B256;
use helios_consensus_core::{
    apply_bootstrap, apply_finality_update, apply_optimistic_update, apply_update,
    calc_sync_period,
    consensus_spec::MainnetConsensusSpec,
    expected_current_slot, get_bits,
    types::{
        Bootstrap, FinalityUpdate, Fork, Forks, LightClientHeader, LightClientStore,
        OptimisticUpdate, SyncAggregate, Update,
    },
    verify_bootstrap, verify_finality_update, verify_optimistic_update, verify_update,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::Mutex,
    time::{Duration, SystemTime},
};

type Spec = MainnetConsensusSpec;
type Store = LightClientStore<Spec>;

/// Fallback poll; new heads normally arrive through the event stream.
const POLL_INTERVAL: Duration = Duration::from_secs(4);
/// After a failed step the next one waits twice as long, up to this. A
/// rate-limited endpoint is then asked about once a minute instead of every
/// few seconds, and serving stops by head age meanwhile (fail closed).
const MAX_ERROR_BACKOFF: Duration = Duration::from_secs(64);
/// Finality advances once per epoch (6.4 minutes): asked for this often.
const FINALITY_POLL: Duration = Duration::from_secs(30);
/// An optimistic update for the previous slot exists this long into a slot.
const UPDATE_DELAY_IN_SLOT: Duration = Duration::from_secs(5);
/// The stream sends an event per slot (12 s) plus keep-alives.
const EVENT_IDLE: Duration = Duration::from_secs(60);
const EVENT_TOPIC: &str = "light_client_optimistic_update";
/// The verified head counts as current while its slot is at most this many
/// slots behind the wall clock (Gloas proves the parent payload, one slot back).
const MAX_HEAD_LAG_SLOTS: u64 = 4;
const MAX_UPDATES_PER_REQUEST: u64 = 16;
/// N8 (plan 5.4, FR3): how far an authenticated object's slot may lie ahead
/// of the local clock before the clock is taken to be behind.
pub const CLOCK_TOLERANCE: Duration = Duration::from_millis(500);
/// A wall-clock step against monotonic time larger than this between two
/// checks is a jump (FR3); the clock is then re-established by consensus.
pub const CLOCK_JUMP: Duration = Duration::from_millis(500);
/// Oldest trust anchor accepted (plan section 3, amendment A8; approved by the
/// owner): 256 epochs, MIN_VALIDATOR_WITHDRAWABILITY_DELAY, the floor of the
/// weak-subjectivity period. It applies to a checkpoint at bootstrap and to a
/// running light client's newest verified header alike. Sepolia's full period
/// was 279 epochs on 4 December 2026 (60,918 ETH active stake, 128 ETH churn);
/// the extra 23 epochs depend on the validator set, which a light client cannot
/// verify, so they are not used. See `docs/checkpoint-recovery.md`.
pub const MAX_CHECKPOINT_AGE: Duration = Duration::from_secs(256 * 32 * 12);
/// Consensus objects whose provenance is kept for the status report.
const PROVENANCE_KEPT: usize = 64;
/// Explicit recovery of an expired anchor (owner decision, 4 December): this
/// many declared endpoints from different operators must all name the same
/// finalized root, and the operator authorizes it. Never automatic.
pub const RECOVERY_OPERATORS: usize = 3;
/// A recovery candidate must be authorized within this time.
const CANDIDATE_TTL: Duration = Duration::from_secs(600);
/// Rounds of asking the recovery endpoints when their answers differ
/// (finality moves once per epoch, so two may briefly name different roots).
const RECOVERY_ROUNDS: u32 = 3;
const RECOVERY_ROUND_PAUSE: Duration = if cfg!(test) { Duration::from_millis(20) } else { Duration::from_secs(15) };
/// Longest provenance text a caller may attach to a candidate root.
const MAX_PROVENANCE_CHARS: usize = 200;
const SLOT_SECONDS: u64 = 12;

/// Whether at least two thirds of the sync committee signed (plan section 3,
/// N8: authentication strength). helios rejects only updates with no
/// signature at all, so every update is checked here first.
pub fn has_supermajority(aggregate: &SyncAggregate<Spec>) -> bool {
    let size = aggregate.sync_committee_bits.len() as u64;
    get_bits::<Spec>(&aggregate.sync_committee_bits) * 3 >= size * 2
}

fn require_supermajority(aggregate: &SyncAggregate<Spec>, context: &str) -> anyhow::Result<()> {
    if has_supermajority(aggregate) {
        return Ok(());
    }
    let size = aggregate.sync_committee_bits.len();
    Err(rejected(context, format!("only {} of {size} sync-committee members signed; two thirds are required",
        get_bits::<Spec>(&aggregate.sync_committee_bits))))
}

/// Whether the local clock may be used for current-state operations (plan
/// 5.4, FR3). It is established when an authenticated update shows it is not
/// behind consensus, and lost when the wall clock jumps against monotonic
/// time or an authenticated block's slot has not started by it.
pub struct Clock {
    state: Mutex<ClockState>,
    genesis_time: u64,
}

struct ClockState {
    established: bool,
    reason: String,
    /// The last check: (wall clock, monotonic).
    anchor: (SystemTime, std::time::Instant),
    jumps: u64,
    behind: u64,
}

impl Clock {
    pub fn new(genesis_time: u64) -> Self {
        Self {
            state: Mutex::new(ClockState {
                established: false,
                reason: "not yet confirmed by an authenticated update".into(),
                anchor: (SystemTime::now(), std::time::Instant::now()),
                jumps: 0,
                behind: 0,
            }),
            genesis_time,
        }
    }

    /// Detects a wall-clock jump since the last check, then reports whether
    /// the clock is established.
    pub fn check(&self) -> Result<(), String> {
        self.check_at(SystemTime::now(), std::time::Instant::now())
    }

    fn check_at(&self, wall: SystemTime, mono: std::time::Instant) -> Result<(), String> {
        let mut state = self.state.lock().unwrap();
        let (last_wall, last_mono) = state.anchor;
        let elapsed = mono.saturating_duration_since(last_mono);
        let stepped = match wall.duration_since(last_wall) {
            Ok(forward) => forward.abs_diff(elapsed),
            Err(backward) => backward.duration() + elapsed,
        };
        state.anchor = (wall, mono);
        if stepped > CLOCK_JUMP {
            state.jumps += 1;
            state.established = false;
            state.reason = format!("the wall clock jumped by {} ms against monotonic time", stepped.as_millis());
        }
        if state.established { Ok(()) } else { Err(state.reason.clone()) }
    }

    /// An authenticated block exists at `attested_slot`, so that slot has
    /// started: a local clock that says otherwise is behind.
    pub fn observe(&self, attested_slot: u64) {
        self.observe_at(attested_slot, SystemTime::now());
    }

    fn observe_at(&self, attested_slot: u64, wall: SystemTime) {
        let start = std::time::UNIX_EPOCH + Duration::from_secs(self.genesis_time + attested_slot * SLOT_SECONDS);
        let mut state = self.state.lock().unwrap();
        if wall + CLOCK_TOLERANCE < start {
            let behind = start.duration_since(wall).unwrap_or_default();
            state.behind += 1;
            state.established = false;
            state.reason = format!("the local clock is {} ms behind an authenticated block's slot", behind.as_millis());
        } else if !state.established {
            // Consistent with consensus: established (again, after a jump).
            state.established = true;
            state.reason.clear();
        }
    }

    pub fn status(&self) -> Value {
        let state = self.state.lock().unwrap();
        json!({"established": state.established, "reason": (!state.reason.is_empty()).then(|| state.reason.clone()),
            "jumps": state.jumps, "behind": state.behind, "tolerance_ms": CLOCK_TOLERANCE.as_millis() as u64})
    }
}

/// Where one consensus object came from (plan R7: provenance recorded per
/// object, whatever the source; every source passes the same verification).
#[derive(Debug, Clone, serde::Serialize)]
pub struct Provenance {
    pub kind: &'static str,
    pub source: String,
    pub attested_slot: u64,
    pub signature_slot: u64,
    pub participation: u64,
    pub unix: u64,
}

/// Consensus parameters of the network the light client follows.
#[derive(Clone)]
pub struct Network {
    pub genesis_root: B256,
    pub genesis_time: u64,
    pub forks: Forks,
}

impl Network {
    /// Sepolia, with the fork schedule used by Helios 0.12.1.
    pub fn sepolia() -> Self {
        let fork = |epoch: u64, version: u32| Fork {
            epoch,
            fork_version: version.to_be_bytes().into(),
        };
        Self {
            genesis_root: "0xd8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078"
                .parse()
                .expect("constant"),
            genesis_time: 1_655_733_600,
            forks: Forks {
                genesis: fork(0, 0x9000_0069),
                altair: fork(50, 0x9000_0070),
                bellatrix: fork(100, 0x9000_0071),
                capella: fork(56_832, 0x9000_0072),
                deneb: fork(132_608, 0x9000_0073),
                electra: fork(222_464, 0x9000_0074),
                fulu: fork(272_640, 0x9000_0075),
                gloas: fork(353_024, 0x9000_0076),
            },
        }
    }
}

/// A declared consensus endpoint for explicit recovery: who operates it, and
/// its Beacon API. Contacted only when the operator asks for a candidate.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct RecoveryEndpoint {
    pub operator: String,
    pub url: String,
}

/// A root offered as the new trust anchor, verified (its bootstrap matches it
/// and it is within the age limit) and waiting for the operator's authorization.
struct Candidate {
    token: String,
    root: B256,
    slot: u64,
    source: &'static str,
    provenance: String,
    answers: Value,
    store: Store,
    created: std::time::Instant,
}

/// An execution block hash proven by the sync committee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedHead {
    pub block_hash: B256,
    pub beacon_slot: u64,
}

fn execution_hash(header: &LightClientHeader) -> Option<B256> {
    // Gloas headers commit to the execution block hash directly; earlier forks
    // commit to a payload header root, which is not a block hash.
    matches!(header, LightClientHeader::Gloas(_)).then(|| header.execution_root())
}

fn beacon_root(header: &LightClientHeader) -> B256 {
    tree_hash::TreeHash::tree_hash_root(header.beacon())
}

fn error(context: &str, error: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!("{context}: {error}")
}

/// Other participants, as a source of light-client objects (plan E-4).
/// What they send is verified exactly like an endpoint's answer: from this
/// participant's own checkpoint. Relaying confers no trust, and does not show
/// where the object first came from.
pub trait ConsensusRelay: Send + Sync {
    /// Each ready participant's newest objects: `{"finality", "optimistic"}`.
    fn fetch(&self) -> futures_util::future::BoxFuture<'_, Vec<(String, Value)>>;
}

/// The wait before the next step after `failed` consecutive failed ones.
fn step_pause(failed: u32) -> Duration {
    (POLL_INTERVAL * 2u32.saturating_pow(failed.min(8))).min(MAX_ERROR_BACKOFF).max(POLL_INTERVAL)
}

/// The newest slot an optimistic update can attest, `into_slot` after the
/// start of slot `now`: the previous slot once its update had time to be
/// published, the one before until then.
fn newest_update_slot(now: u64, into_slot: Duration) -> u64 {
    now.saturating_sub(if into_slot >= UPDATE_DELAY_IN_SLOT { 1 } else { 2 })
}

/// A saved checkpoint file: the root, then the lineage on the next line.
fn parse_saved_checkpoint(text: &str) -> Option<(B256, String)> {
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    let root = lines.next()?.parse().ok()?;
    let lineage = lines.next().unwrap_or("unknown (saved before lineage was recorded)").to_owned();
    Some((root, lineage))
}

/// The slot a light-client store is anchored at: the newest header it
/// verified. Every header it can still accept is signed by the committee of
/// that header's period or the next, so this is how old the committees it
/// trusts are.
pub fn anchor_slot(store: &Store) -> u64 {
    store.optimistic_header.beacon().slot.max(store.finalized_header.beacon().slot)
}

/// A trust checkpoint older than [`MAX_CHECKPOINT_AGE`].
#[derive(Debug)]
struct StaleCheckpoint(Duration);

impl std::fmt::Display for StaleCheckpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let split = |age: Duration| (age.as_secs_f64() / 3600.0, age.as_secs() / (32 * SLOT_SECONDS));
        let ((age_h, age_epochs), (limit_h, limit_epochs)) = (split(self.0), split(MAX_CHECKPOINT_AGE));
        write!(f, "trust checkpoint is {age_h:.1} h ({age_epochs} epochs) old; the limit is {limit_h:.1} h \
            ({limit_epochs} epochs): set a recent beacon_checkpoint")
    }
}

impl std::error::Error for StaleCheckpoint {}

/// An object arrived before the light client was bootstrapped.
#[derive(Debug)]
struct NotBootstrapped;

impl std::fmt::Display for NotBootstrapped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("light client not bootstrapped")
    }
}

impl std::error::Error for NotBootstrapped {}

#[derive(Debug)]
struct RejectedUpdate(String);

impl std::fmt::Display for RejectedUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RejectedUpdate {}

fn rejected(context: &str, reason: impl std::fmt::Display) -> anyhow::Error {
    RejectedUpdate(format!("{context}: {reason}")).into()
}

/// Verifies a bootstrap against the trusted checkpoint and starts a store.
pub fn bootstrap_store(
    bootstrap: &Bootstrap<Spec>,
    checkpoint: B256,
    network: &Network,
) -> anyhow::Result<Store> {
    verify_bootstrap(bootstrap, checkpoint, &network.forks)
        .map_err(|e| rejected("light-client bootstrap rejected", e))?;
    let mut store = Store::default();
    apply_bootstrap(&mut store, bootstrap);
    Ok(store)
}

pub fn apply_period_update(
    store: &mut Store,
    update: &Update<Spec>,
    current_slot: u64,
    network: &Network,
) -> anyhow::Result<()> {
    require_supermajority(update.sync_aggregate(), "light-client update rejected")?;
    // The clock is judged separately (`Clock`), so a slow local clock is
    // reported, not mistaken for a future update.
    let current_slot = current_slot.max(*update.signature_slot());
    verify_update(update, current_slot, store, network.genesis_root, &network.forks)
        .map_err(|e| rejected("light-client update rejected", e))?;
    apply_update(store, update);
    Ok(())
}

pub fn apply_finality(
    store: &mut Store,
    update: &FinalityUpdate<Spec>,
    current_slot: u64,
    network: &Network,
) -> anyhow::Result<()> {
    require_supermajority(update.sync_aggregate(), "light-client finality update rejected")?;
    let current_slot = current_slot.max(*update.signature_slot());
    verify_finality_update(update, current_slot, store, network.genesis_root, &network.forks)
        .map_err(|e| rejected("light-client finality update rejected", e))?;
    apply_finality_update(store, update);
    Ok(())
}

pub fn apply_optimistic(
    store: &mut Store,
    update: &OptimisticUpdate<Spec>,
    current_slot: u64,
    network: &Network,
) -> anyhow::Result<()> {
    require_supermajority(update.sync_aggregate(), "light-client optimistic update rejected")?;
    let current_slot = current_slot.max(*update.signature_slot());
    verify_optimistic_update(update, current_slot, store, network.genesis_root, &network.forks)
        .map_err(|e| rejected("light-client optimistic update rejected", e))?;
    apply_optimistic_update(store, update);
    Ok(())
}

/// The newest verified execution head in `store`.
pub fn store_head(store: &Store) -> Option<VerifiedHead> {
    let header = &store.optimistic_header;
    Some(VerifiedHead {
        block_hash: execution_hash(header)?,
        beacon_slot: header.beacon().slot,
    })
}

/// Whether period updates must be fetched. With the next committee known, a
/// finality update signed one period ahead performs the hand-over itself, so
/// only a store more than one period behind needs them.
pub fn needs_period_updates(has_next_committee: bool, store_period: u64, current_period: u64) -> bool {
    !has_next_committee || store_period + 1 < current_period
}

/// Whether a period update can still advance the store (the light-client
/// spec's relevance rule): without a next committee the store needs it, with
/// one it must attest a slot newer than the store's finalized slot.
pub fn is_relevant_update(has_next_committee: bool, attested_slot: u64, finalized_slot: u64) -> bool {
    !has_next_committee || attested_slot > finalized_slot
}

#[derive(Default)]
struct Status {
    head: Option<VerifiedHead>,
    finalized: Option<VerifiedHead>,
    /// When the current head was first verified.
    head_verified_at: Option<std::time::Instant>,
    finalized_slot: Option<u64>,
    checkpoint: Option<B256>,
    last_error: Option<String>,
    updates_applied: u64,
    rejected_updates: u64,
    transport_errors: u64,
    /// Requests an endpoint refused with 429 or 503.
    rate_limited: u64,
    /// Objects from other participants: applied after verification, and rejected by it.
    relay_applied: u64,
    relay_rejected: u64,
    /// Consecutive failed steps, and the wait before the next one.
    failed_steps: u32,
    /// Requests not made because nothing newer could exist yet.
    polls_skipped: u64,
    invalid_responses: u64,
    last_response_endpoint: Option<usize>,
    events_connected: bool,
    events_received: u64,
    /// Events whose update was applied as sent, without fetching it again.
    events_applied: u64,
    events_reconnects: u64,
    /// Newest consensus objects applied, with their source (plan R7).
    provenance: std::collections::VecDeque<Provenance>,
    provenance_counts: std::collections::BTreeMap<String, u64>,
    /// When a consensus update was last applied (monotonic).
    last_update_at: Option<std::time::Instant>,
    /// When the finalized slot last advanced (monotonic).
    finality_advanced_at: Option<std::time::Instant>,
    /// How this run's trust checkpoint was established, and the beacon slot
    /// of the newest locally verified checkpoint.
    checkpoint_origin: Option<String>,
    checkpoint_slot: Option<u64>,
    /// Where the chain of verified checkpoints began: "configured", or "first
    /// use of <host>". Saved with every renewal, so it survives restarts.
    checkpoint_lineage: Option<String>,
    /// Why the light client has no usable anchor: ("expired" | "none", reason).
    /// Cleared by a bootstrap.
    anchor_problem: Option<(&'static str, String)>,
}

/// Splits complete server-sent events off `buffer` and returns the data of
/// each `topic` event (its `data:` lines joined). An incomplete trailing
/// event stays in `buffer`.
pub fn take_events(buffer: &mut String, topic: &str) -> Vec<String> {
    let normalized = buffer.replace("\r\n", "\n");
    let Some(end) = normalized.rfind("\n\n") else {
        *buffer = normalized;
        return Vec::new();
    };
    let events = normalized[..end]
        .split("\n\n")
        .filter(|event| event.lines().any(|line| line.trim() == format!("event: {topic}")))
        .map(|event| {
            event
                .lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .map(str::trim_start)
                .collect::<Vec<_>>()
                .join("\n")
        })
        .collect();
    *buffer = normalized[end + 2..].to_owned();
    events
}

/// How long an endpoint that failed is tried only after the healthy ones.
const ENDPOINT_COOLDOWN: Duration = Duration::from_secs(30);

pub struct BeaconOracle {
    urls: Vec<String>,
    /// Per endpoint: failed recently, so it is tried last until this passes.
    cooldown: Mutex<Vec<Option<std::time::Instant>>>,
    /// When the finality update was last fetched.
    finality_polled: Mutex<Option<std::time::Instant>>,
    client: crate::net::Outbound,
    network: Network,
    checkpoint: Option<B256>,
    checkpoint_path: PathBuf,
    store: tokio::sync::Mutex<Option<Store>>,
    status: Mutex<Status>,
    /// Woken by the event stream: a new update is available now.
    wake: tokio::sync::Notify,
    /// Other participants to ask while no endpoint answers (plan E-4).
    relay: std::sync::OnceLock<std::sync::Arc<dyn ConsensusRelay>>,
    /// The newest finality and optimistic objects this participant applied,
    /// as received, for other participants.
    relayed: Mutex<(Option<Value>, Option<Value>)>,
    /// The newest sync-committee period update this participant applied, as received.
    relayed_period: Mutex<Option<Value>>,
    /// The event-stream object waiting in `pending`, as received.
    pending_raw: Mutex<Option<Value>>,
    /// The newest optimistic update the event stream carried, applied as
    /// sent (it is verified like any other) instead of fetched again.
    pending: Mutex<Option<OptimisticUpdate<Spec>>>,
    /// Notified when a new head is verified (wakes the BAL sync).
    pub head_changed: tokio::sync::Notify,
    /// FR3: whether the local clock may be used.
    pub clock: Clock,
    /// Whether a first start may trust the primary endpoint's finalized block.
    first_use: bool,
    /// Oldest checkpoint accepted ([`MAX_CHECKPOINT_AGE`]; lifted by tests
    /// that bootstrap from recorded fixtures).
    checkpoint_age_limit: Duration,
    /// The anchor slot, when it was last verified (monotonic), and its
    /// wall-clock age then. The anchor's age is also measured on the monotonic
    /// clock, so setting the wall clock back cannot hide a stale anchor.
    anchor_clock: Mutex<Option<(u64, std::time::Instant, Duration)>>,
    /// Declared endpoints for explicit recovery, and the candidate waiting for authorization.
    recovery: Mutex<Vec<RecoveryEndpoint>>,
    candidate: Mutex<Option<Candidate>>,
    /// Set by an authorization: the next loop turn takes a step at once.
    step_now: std::sync::atomic::AtomicBool,
    /// A fixed wall clock, for tests that replay recorded objects at the time
    /// they were current.
    #[cfg(test)]
    fixed_now: Mutex<Option<SystemTime>>,
}

impl BeaconOracle {
    pub fn finalized_head(&self) -> Option<VerifiedHead> {
        self.status.lock().unwrap().finalized
    }
    pub fn new(
        url: String,
        fallbacks: &[String],
        client: crate::net::Outbound,
        network: Network,
        checkpoint: Option<B256>,
        checkpoint_path: PathBuf,
        first_use: bool,
    ) -> anyhow::Result<Self> {
        let mut urls = Vec::new();
        for raw in std::iter::once(&url).chain(fallbacks) {
            let parsed = reqwest::Url::parse(raw)?;
            anyhow::ensure!(matches!(parsed.scheme(), "http" | "https"), "Beacon APIs must use HTTP(S)");
            let normalized = raw.trim_end_matches('/').to_owned();
            if !urls.contains(&normalized) {
                urls.push(normalized);
            }
        }
        Ok(Self {
            cooldown: Mutex::new(vec![None; urls.len()]),
            finality_polled: Mutex::new(None),
            urls,
            client,
            clock: Clock::new(network.genesis_time),
            network,
            checkpoint,
            checkpoint_path,
            store: Default::default(),
            status: Default::default(),
            wake: Default::default(),
            relay: Default::default(),
            relayed: Default::default(),
            relayed_period: Default::default(),
            pending_raw: Default::default(),
            pending: Default::default(),
            head_changed: Default::default(),
            first_use,
            checkpoint_age_limit: MAX_CHECKPOINT_AGE,
            anchor_clock: Mutex::new(None),
            recovery: Mutex::new(Vec::new()),
            candidate: Mutex::new(None),
            step_now: Default::default(),
            #[cfg(test)]
            fixed_now: Mutex::new(None),
        })
    }

    /// Accepts checkpoints of any age (recorded fixtures only).
    #[cfg(test)]
    pub fn with_any_checkpoint_age(mut self) -> Self {
        self.checkpoint_age_limit = Duration::MAX;
        self
    }

    /// Runs the light client as if the wall clock read `now`.
    #[cfg(test)]
    fn set_now(&self, now: SystemTime) {
        *self.fixed_now.lock().unwrap() = Some(now);
    }

    fn now(&self) -> SystemTime {
        #[cfg(test)]
        if let Some(now) = *self.fixed_now.lock().unwrap() {
            return now;
        }
        SystemTime::now()
    }

    fn current_slot(&self) -> u64 {
        expected_current_slot(self.now(), self.network.genesis_time)
    }

    /// The age of anchor `slot`: by the wall clock, or, if larger, by the
    /// monotonic time since it was verified plus its wall-clock age then.
    fn anchor_age(&self, slot: u64) -> Duration {
        let wall = self.slot_age(slot);
        let monotonic = self.anchor_clock.lock().unwrap()
            .filter(|(anchored, ..)| *anchored == slot)
            .map_or(Duration::ZERO, |(_, at, age_then)| age_then + at.elapsed());
        wall.max(monotonic)
    }

    /// Notes when the anchor advanced to `slot` (bootstrap or a newer verified header).
    fn note_anchor(&self, slot: u64) {
        let mut clock = self.anchor_clock.lock().unwrap();
        if clock.is_none_or(|(anchored, ..)| anchored != slot) {
            *clock = Some((slot, std::time::Instant::now(), self.slot_age(slot)));
        }
    }

    /// Amendment A8 for a running light client. When it has verified nothing
    /// newer than its anchor for longer than the checkpoint age limit (every
    /// endpoint and participant silent, or a finality stall past a committee
    /// period), walking forward would accept committee hand-overs signed by
    /// committees that old: what the limit refuses at bootstrap. The store is
    /// dropped, so the next step must bootstrap again, from a checkpoint that
    /// passes the limit (a stale saved one is refused there, never replaced).
    ///
    /// Callers hold the store lock from this check until they finish applying,
    /// so a step, a relayed object and an event cannot interleave between the
    /// check and the walk.
    fn require_recent_anchor(&self, guard: &mut Option<Store>) -> anyhow::Result<()> {
        let Some(store) = guard.as_ref() else { return Ok(()) };
        let slot = anchor_slot(store);
        let age = self.anchor_age(slot);
        if age <= self.checkpoint_age_limit {
            return Ok(());
        }
        *guard = None;
        *self.anchor_clock.lock().unwrap() = None;
        self.status.lock().unwrap().anchor_problem = Some(("expired", format!(
            "nothing newer than slot {slot} was verified for longer than the checkpoint age limit")));
        tracing::warn!(slot, age_h = age.as_secs() / 3600, "Light client verified nothing newer within the checkpoint age limit; stopped");
        Err(anyhow::Error::from(StaleCheckpoint(age)).context(format!(
            "the light client verified nothing newer than slot {slot} for longer than the checkpoint age limit; \
             it stopped and starts again only from a sufficiently recent trusted checkpoint")))
    }

    /// The verified head, if it is recent enough to be the chain tip.
    pub fn verified_head(&self) -> Option<VerifiedHead> {
        let head = self.status.lock().unwrap().head?;
        (self.current_slot().saturating_sub(head.beacon_slot) <= MAX_HEAD_LAG_SLOTS).then_some(head)
    }

    /// Timestamp of the verified head's execution block: the block of the
    /// slot before the attested one (Gloas proves the parent payload), so an
    /// empty slot makes it an upper bound.
    pub fn verified_head_time(&self) -> Option<u64> {
        self.verified_head()
            .map(|head| self.network.genesis_time + head.beacon_slot.saturating_sub(1) * 12)
    }

    /// When the light client verified `block_hash`, while it is the head.
    pub fn verified_at(&self, block_hash: B256) -> Option<std::time::Instant> {
        let status = self.status.lock().unwrap();
        status
            .head
            .filter(|head| head.block_hash == block_hash)
            .and(status.head_verified_at)
    }

    pub fn status(&self) -> Value {
        let status = self.status.lock().unwrap();
        let current = self.current_slot();
        json!({
            "source": self.url_host(),
            "fresh": status.head.is_some_and(|head| current.saturating_sub(head.beacon_slot) <= MAX_HEAD_LAG_SLOTS),
            "verified_block_hash": status.head.map(|head| head.block_hash.to_string()),
            "verified_beacon_slot": status.head.map(|head| head.beacon_slot),
            "current_slot": current,
            "finalized_slot": status.finalized_slot,
            "checkpoint": status.checkpoint.map(|root| root.to_string()),
            "updates_applied": status.updates_applied,
            "rejected_updates": status.rejected_updates,
            "transport_errors": status.transport_errors,
            "rate_limited": status.rate_limited,
            "relay": {"configured": self.relay.get().is_some(), "applied": status.relay_applied, "rejected": status.relay_rejected},
            "failed_steps": status.failed_steps,
            "poll_backoff_s": step_pause(status.failed_steps).as_secs(),
            "polls_skipped": status.polls_skipped,
            "invalid_responses": status.invalid_responses,
            "last_response_endpoint": status.last_response_endpoint,
            "clock": self.clock.status(),
            "consensus_update_age_s": status.last_update_at.map(|at| at.elapsed().as_secs_f64()),
            "since_finality_advanced_s": status.finality_advanced_at.map(|at| at.elapsed().as_secs_f64()),
            "checkpoint_origin": status.checkpoint_origin,
            "checkpoint_lineage": status.checkpoint_lineage,
            "checkpoint_age_s": status.checkpoint_slot.map(|slot| self.slot_age(slot).as_secs()),
            "provenance": {"by_kind_and_source": status.provenance_counts, "recent": status.provenance.iter().rev().take(8).collect::<Vec<_>>()},
            "events": {"connected": status.events_connected, "received": status.events_received,
                "applied_as_sent": status.events_applied, "reconnects": status.events_reconnects},
            "last_error": status.last_error,
        })
    }

    fn url_host(&self) -> Option<String> {
        reqwest::Url::parse(&self.urls[0])
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
    }

    pub fn set_relay(&self, relay: std::sync::Arc<dyn ConsensusRelay>) {
        let _ = self.relay.set(relay);
    }

    /// The newest objects this participant applied, for another participant.
    pub fn relay_objects(&self) -> Value {
        let relayed = self.relayed.lock().unwrap();
        json!({"finality": relayed.0, "optimistic": relayed.1, "period": *self.relayed_period.lock().unwrap()})
    }

    /// Verifies and applies light-client objects another participant relayed
    /// (plan E-4), from this participant's own store: the same checks as for
    /// an endpoint's answer, with the participant recorded as the source.
    /// Needs a bootstrapped store, so the trust checkpoint is always this
    /// participant's own. Returns how many objects were applied.
    pub async fn apply_relayed(&self, objects: &Value, participant: &str) -> anyhow::Result<u64> {
        let mut guard = self.store.lock().await;
        self.require_recent_anchor(&mut guard)?;
        let store = guard.as_mut().ok_or_else(|| anyhow::anyhow!("light client not bootstrapped from this participant's own checkpoint"))?;
        let current = self.current_slot() + 1;
        let source = format!("relay:{participant}");
        let finalized_before = store.finalized_header.beacon().slot;
        let mut applied = 0;
        let outcome = (|| -> anyhow::Result<()> {
            // A sync-committee period update: applied only while this store needs one, so a
            // receiver can cross a period boundary on relayed objects (never a bootstrap: the
            // trust checkpoint stays this participant's own).
            if !objects["period"].is_null() {
                let update: Versioned<Update<Spec>> = serde_json::from_value(objects["period"].clone())
                    .map_err(|e| RejectedUpdate(format!("relayed period update does not parse: {e}")))?;
                let store_period = calc_sync_period::<Spec>(store.finalized_header.beacon().slot);
                let has_next = store.next_sync_committee.is_some();
                if needs_period_updates(has_next, store_period, calc_sync_period::<Spec>(current))
                    && is_relevant_update(has_next, update.data.attested_header().beacon().slot, store.finalized_header.beacon().slot)
                {
                    apply_period_update(store, &update.data, current, &self.network)?;
                    self.record("period", source.clone(), update.data.attested_header().beacon().slot,
                        *update.data.signature_slot(), update.data.sync_aggregate());
                    *self.relayed_period.lock().unwrap() = Some(objects["period"].clone());
                    applied += 1;
                }
            }
            if !objects["finality"].is_null() {
                let finality: Versioned<FinalityUpdate<Spec>> = serde_json::from_value(objects["finality"].clone())
                    .map_err(|e| RejectedUpdate(format!("relayed finality update does not parse: {e}")))?;
                if finality.data.finalized_header().beacon().slot > finalized_before {
                    apply_finality(store, &finality.data, current, &self.network)?;
                    self.record("finality", source.clone(), finality.data.attested_header().beacon().slot,
                        *finality.data.signature_slot(), finality.data.sync_aggregate());
                    self.relayed.lock().unwrap().0 = Some(objects["finality"].clone());
                    applied += 1;
                }
            }
            if !objects["optimistic"].is_null() {
                let optimistic: Versioned<OptimisticUpdate<Spec>> = serde_json::from_value(objects["optimistic"].clone())
                    .map_err(|e| RejectedUpdate(format!("relayed optimistic update does not parse: {e}")))?;
                if optimistic.data.attested_header().beacon().slot > store.optimistic_header.beacon().slot {
                    apply_optimistic(store, &optimistic.data, current, &self.network)?;
                    self.record("optimistic", source.clone(), optimistic.data.attested_header().beacon().slot,
                        *optimistic.data.signature_slot(), optimistic.data.sync_aggregate());
                    self.relayed.lock().unwrap().1 = Some(objects["optimistic"].clone());
                    applied += 1;
                }
            }
            Ok(())
        })();
        let finalized_slot = store.finalized_header.beacon().slot;
        if finalized_slot > finalized_before {
            self.persist_checkpoint(beacon_root(&store.finalized_header), finalized_slot);
        }
        {
            let mut status = self.status.lock().unwrap();
            status.relay_applied += applied;
            if outcome.is_err() {
                status.relay_rejected += 1;
            }
        }
        if applied > 0 {
            self.note_head(store, applied);
        }
        outcome.map(|()| applied)
    }

    /// Asks the other participants for their newest objects and applies what verifies.
    async fn relay_step(&self) {
        let Some(relay) = self.relay.get() else { return };
        for (participant, objects) in relay.fetch().await {
            if let Err(error) = self.apply_relayed(&objects, &participant).await {
                tracing::debug!(%participant, %error, "Relayed consensus objects not applied");
            }
        }
    }

    pub async fn run(self: std::sync::Arc<Self>) {
        let mut failed_steps = 0u32;
        // While the endpoints fail they are asked again only after a growing
        // pause; events and relayed objects are applied meanwhile.
        let mut endpoint_due = std::time::Instant::now();
        loop {
            // An update from the event stream is verified and applied as it
            // came (one BLS check, no requests); anything else, or a failure,
            // takes the full step.
            let event = self.pending.lock().unwrap().take();
            let event_raw = self.pending_raw.lock().unwrap().take();
            let endpoint_turn = std::time::Instant::now() >= endpoint_due
                || self.step_now.swap(false, std::sync::atomic::Ordering::SeqCst);
            let mut asked_endpoint = false;
            let result = match event {
                Some(update) => match self.apply_event(update).await {
                    Ok(()) => {
                        if let Some(raw) = event_raw {
                            self.relayed.lock().unwrap().1 = Some(raw);
                        }
                        Ok(())
                    }
                    // Before a bootstrap (for example while a stale checkpoint is
                    // refused) an event changes nothing; reporting it would hide
                    // why the light client is not running.
                    Err(error) if !endpoint_turn && error.is::<NotBootstrapped>() => Ok(()),
                    // While backing off, an event that cannot be applied does
                    // not trigger requests: the next due step does.
                    Err(error) if !endpoint_turn => Err(error),
                    Err(error) => {
                        if error.is::<RejectedUpdate>() {
                            self.status.lock().unwrap().rejected_updates += 1;
                        }
                        tracing::debug!(%error, "Event update not applied directly; fetching updates");
                        asked_endpoint = true;
                        self.tick().await
                    }
                },
                None if endpoint_turn => {
                    asked_endpoint = true;
                    self.tick().await
                }
                None => Ok(()),
            };
            if asked_endpoint {
                failed_steps = if result.is_ok() { 0 } else { failed_steps.saturating_add(1) };
                endpoint_due = std::time::Instant::now() + if result.is_ok() { Duration::ZERO } else { step_pause(failed_steps) };
                self.status.lock().unwrap().failed_steps = failed_steps;
            }
            if failed_steps > 0 {
                // No endpoint answers: other participants may hold newer objects (plan E-4).
                self.relay_step().await;
            }
            if let Err(error) = result {
                let message = format!("{error:#}");
                let mut status = self.status.lock().unwrap();
                if status.last_error.as_deref() != Some(&message) {
                    tracing::warn!(error = %message, "Beacon light client could not advance; BAL sync waits for a verified head");
                }
                if error.is::<RejectedUpdate>() {
                    status.rejected_updates += 1;
                }
                status.last_error = Some(message);
            }
            // Bounded backoff: a failing endpoint (rate limit, outage) is not
            // asked again before `endpoint_due`. The loop itself keeps its
            // pace, for events and relayed objects, which need no endpoint.
            tokio::select! {
                _ = tokio::time::sleep(POLL_INTERVAL) => {}
                _ = self.wake.notified() => {}
            }
        }
    }

    /// Follows the beacon API's light-client event stream and wakes the
    /// verification loop as soon as an update is published (it still fetches
    /// and verifies the update itself). Polling continues as the fallback.
    pub async fn run_events(self: std::sync::Arc<Self>) {
        let mut backoff = Duration::from_secs(5);
        let mut index = 0;
        loop {
            let url = format!("{}/eth/v1/events?topics={EVENT_TOPIC}", self.urls[index]);
            match self.follow_events(&url).await {
                Ok(()) => backoff = Duration::from_secs(5),
                Err(error) => tracing::debug!(%error, "Beacon event stream ended; polling continues"),
            }
            index = (index + 1) % self.urls.len();
            {
                let mut status = self.status.lock().unwrap();
                status.events_connected = false;
                status.events_reconnects += 1;
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(60));
        }
    }

    async fn follow_events(&self, url: &str) -> anyhow::Result<()> {
        let mut response = self
            .client
            .stream(url, EVENT_IDLE, |http| http.get(url).header("accept", "text/event-stream"))
            .await?;
        self.status.lock().unwrap().events_connected = true;
        let mut buffer = String::new();
        while let Some(chunk) = response.chunk().await? {
            buffer.push_str(&String::from_utf8_lossy(&chunk));
            let events = take_events(&mut buffer, EVENT_TOPIC);
            if !events.is_empty() {
                self.status.lock().unwrap().events_received += events.len() as u64;
                // The newest one that parses; the loop verifies it.
                let update = events.iter().rev().find_map(|data| {
                    // Kept as received too, in the envelope form, for relaying.
                    let raw: Value = serde_json::from_str(data).ok()?;
                    let raw = if raw.get("data").is_some() { raw } else { json!({"data": raw}) };
                    serde_json::from_value::<Versioned<OptimisticUpdate<Spec>>>(raw.clone()).ok().map(|versioned| (versioned.data, raw))
                });
                if let Some((update, raw)) = update {
                    *self.pending.lock().unwrap() = Some(update);
                    *self.pending_raw.lock().unwrap() = Some(raw);
                }
                self.wake.notify_one();
            }
            anyhow::ensure!(buffer.len() < 1 << 20, "event stream sent an oversized event");
        }
        Ok(())
    }

    async fn tick(&self) -> anyhow::Result<()> {
        let mut guard = self.store.lock().await;
        self.require_recent_anchor(&mut guard)?;
        if guard.is_none() {
            *guard = Some(self.bootstrap().await?);
        }
        let store = guard.as_mut().expect("bootstrapped");
        let mut applied = 0;

        // Catch up on sync-committee periods, one verified hand-over at a time.
        // One slot of tolerance: a local clock slightly behind the network
        // would otherwise reject fresh, correctly signed updates.
        let current = self.current_slot() + 1;
        let store_period = calc_sync_period::<Spec>(store.finalized_header.beacon().slot);
        let current_period = calc_sync_period::<Spec>(current);
        if needs_period_updates(store.next_sync_committee.is_some(), store_period, current_period) {
            let count = (current_period - store_period + 1).min(MAX_UPDATES_PER_REQUEST);
            let raw_updates: Vec<Value> = self
                .get(&format!(
                    "/eth/v1/beacon/light_client/updates?start_period={store_period}&count={count}"
                ))
                .await?;
            for raw in raw_updates {
                let update: Versioned<Update<Spec>> = serde_json::from_value(raw.clone())
                    .map_err(|e| RejectedUpdate(format!("period update does not parse: {e}")))?;
                // The best update of a period the store is already in usually
                // attests an older slot than the store finalized. Verifying it
                // fails as "not relevant", which would stop every later tick.
                if !is_relevant_update(
                    store.next_sync_committee.is_some(),
                    update.data.attested_header().beacon().slot,
                    store.finalized_header.beacon().slot,
                ) {
                    continue;
                }
                apply_period_update(store, &update.data, current, &self.network)?;
                self.record("period", self.endpoint_source(), update.data.attested_header().beacon().slot,
                    *update.data.signature_slot(), update.data.sync_aggregate());
                // Kept as received, for relaying (plan E-4).
                *self.relayed_period.lock().unwrap() = Some(raw);
                applied += 1;
            }
        }

        let finalized_before = store.finalized_header.beacon().slot;
        // Finality moves once per epoch, so it is not asked for at every step.
        let finality_due = self.finality_polled.lock().unwrap().is_none_or(|at| at.elapsed() >= FINALITY_POLL);
        if finality_due {
            let finality_raw: Value = self.get("/eth/v1/beacon/light_client/finality_update").await?;
            let finality: Versioned<FinalityUpdate<Spec>> = serde_json::from_value(finality_raw.clone())
                .map_err(|e| error("beacon API returned an unexpected response", e))?;
            *self.finality_polled.lock().unwrap() = Some(std::time::Instant::now());
            // A finality update that is not newer than the store is not an error.
            if finality.data.finalized_header().beacon().slot > finalized_before {
                apply_finality(store, &finality.data, current, &self.network)?;
                self.record("finality", self.endpoint_source(), finality.data.attested_header().beacon().slot,
                    *finality.data.signature_slot(), finality.data.sync_aggregate());
                self.relayed.lock().unwrap().0 = Some(finality_raw);
                applied += 1;
            }
        } else {
            self.status.lock().unwrap().polls_skipped += 1;
        }

        // An optimistic update is asked for only when a newer one can exist.
        let slot_now = self.current_slot();
        let newest = newest_update_slot(slot_now, self.slot_age(slot_now));
        if store.optimistic_header.beacon().slot < newest {
            let optimistic_raw: Value = self.get("/eth/v1/beacon/light_client/optimistic_update").await?;
            let optimistic: Versioned<OptimisticUpdate<Spec>> = serde_json::from_value(optimistic_raw.clone())
                .map_err(|e| error("beacon API returned an unexpected response", e))?;
            if optimistic.data.attested_header().beacon().slot > store.optimistic_header.beacon().slot {
                apply_optimistic(store, &optimistic.data, current, &self.network)?;
                self.record("optimistic", self.endpoint_source(), optimistic.data.attested_header().beacon().slot,
                    *optimistic.data.signature_slot(), optimistic.data.sync_aggregate());
                self.relayed.lock().unwrap().1 = Some(optimistic_raw);
                applied += 1;
            }
        } else {
            self.status.lock().unwrap().polls_skipped += 1;
        }

        let finalized_slot = store.finalized_header.beacon().slot;
        if finalized_slot > finalized_before {
            // Restart from the newest finalized block so the trust anchor stays
            // fresh; it is written only after the light client verified it.
            self.persist_checkpoint(beacon_root(&store.finalized_header), finalized_slot);
        }
        self.note_head(store, applied);
        Ok(())
    }

    /// Verifies and applies an optimistic update the event stream carried.
    /// Fails (and the caller fetches updates instead) when the store is not
    /// ready for it, e.g. before bootstrap or at a committee hand-over.
    async fn apply_event(&self, update: OptimisticUpdate<Spec>) -> anyhow::Result<()> {
        let mut guard = self.store.lock().await;
        self.require_recent_anchor(&mut guard)?;
        let store = guard.as_mut().ok_or(NotBootstrapped)?;
        if update.attested_header().beacon().slot <= store.optimistic_header.beacon().slot {
            return Ok(());
        }
        apply_optimistic(store, &update, self.current_slot() + 1, &self.network)?;
        let source = format!("event-stream:{}", self.url_host().unwrap_or_default());
        self.record("optimistic", source, update.attested_header().beacon().slot, *update.signature_slot(), update.sync_aggregate());
        self.status.lock().unwrap().events_applied += 1;
        self.note_head(store, 1);
        Ok(())
    }

    /// Publishes the store's head and wakes the sync when it changed.
    fn note_head(&self, store: &Store, applied: u64) {
        self.note_anchor(anchor_slot(store));
        let head = store_head(store);
        let mut status = self.status.lock().unwrap();
        if head.is_some_and(|head| status.head.map(|old| old.block_hash) != Some(head.block_hash)) {
            status.head_verified_at = Some(std::time::Instant::now());
            self.head_changed.notify_one();
        }
        status.head = head.or(status.head);
        status.finalized = execution_hash(&store.finalized_header).map(|block_hash| VerifiedHead {
            block_hash, beacon_slot: store.finalized_header.beacon().slot,
        }).or(status.finalized);
        let finalized_slot = store.finalized_header.beacon().slot;
        if status.finalized_slot != Some(finalized_slot) {
            status.finality_advanced_at = Some(std::time::Instant::now());
        }
        status.finalized_slot = Some(finalized_slot);
        status.updates_applied += applied;
        status.last_error = None;
    }

    /// Starts the light client from the participant's checkpoint (plan R7,
    /// section 3, amendment A8): a configured one, else the saved one (the
    /// newest checkpoint this participant verified, renewed at every finality
    /// advance), else, on a first start and only when the profile allows it,
    /// the primary endpoint's finalized block. Every checkpoint carries its
    /// lineage, and one older than [`MAX_CHECKPOINT_AGE`] is refused: a stale
    /// saved checkpoint is never replaced silently. Consensus, and so every
    /// answer, stays unavailable until the operator configures a checked root
    /// or removes the saved one to allow a first use again.
    async fn bootstrap(&self) -> anyhow::Result<Store> {
        let (checkpoint, origin, lineage) = if let Some(root) = self.checkpoint {
            (root, "configured".to_owned(), "configured".to_owned())
        } else if let Some((root, lineage)) = self.saved_checkpoint() {
            (root, format!("saved, verified from {lineage}"), lineage)
        } else {
            if !self.first_use {
                let reason = "no trust checkpoint: set beacon_checkpoint to a finalized block root you checked, \
                    or allow beacon_checkpoint_first_use";
                self.status.lock().unwrap().anchor_problem = Some(("none", reason.to_owned()));
                anyhow::bail!(reason);
            }
            let root = self.first_checkpoint().await?;
            let origin = format!("first use of {}", self.url_host().unwrap_or_default());
            (root, origin.clone(), origin)
        };
        match self.bootstrap_at(checkpoint).await {
            Ok(store) => Ok(self.bootstrapped(store, checkpoint, origin, lineage)),
            Err(error) if error.is::<StaleCheckpoint>() => {
                let remedy = if self.checkpoint.is_some() {
                    "set beacon_checkpoint to a recent finalized block root you checked".to_owned()
                } else {
                    format!("set beacon_checkpoint to a recent finalized block root you checked, or remove {} to trust the \
                        primary endpoint's finalized block again (first use)", self.checkpoint_path.display())
                };
                let error = error.context(format!("no sufficiently recent trusted checkpoint ({origin}); {remedy}"));
                self.status.lock().unwrap().anchor_problem = Some(("expired", format!("{error:#}")));
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    async fn bootstrap_at(&self, checkpoint: B256) -> anyhow::Result<Store> {
        let bootstrap: Versioned<Bootstrap<Spec>> = self
            .get(&format!("/eth/v1/beacon/light_client/bootstrap/{checkpoint}"))
            .await?;
        let store = bootstrap_store(&bootstrap.data, checkpoint, &self.network)?;
        let age = self.slot_age(store.finalized_header.beacon().slot);
        if age > self.checkpoint_age_limit {
            return Err(StaleCheckpoint(age).into());
        }
        Ok(store)
    }

    fn bootstrapped(&self, store: Store, checkpoint: B256, origin: String, lineage: String) -> Store {
        let slot = store.finalized_header.beacon().slot;
        self.note_anchor(anchor_slot(&store));
        tracing::info!(%checkpoint, origin = %origin, slot, "Beacon light client bootstrapped");
        {
            let mut status = self.status.lock().unwrap();
            status.checkpoint_origin = Some(origin.clone());
            status.checkpoint_lineage = Some(lineage);
            status.anchor_problem = None;
            status.provenance_counts.entry(format!("bootstrap/{origin}")).and_modify(|n| *n += 1).or_insert(1);
        }
        self.persist_checkpoint(checkpoint, slot);
        store
    }

    /// Wall-clock age of a beacon slot's start.
    fn slot_age(&self, slot: u64) -> Duration {
        let start = std::time::UNIX_EPOCH + Duration::from_secs(self.network.genesis_time + slot * SLOT_SECONDS);
        self.now().duration_since(start).unwrap_or_default()
    }

    fn endpoint_source(&self) -> String {
        let index = self.status.lock().unwrap().last_response_endpoint.unwrap_or(0);
        let host = self.urls.get(index).and_then(|url| reqwest::Url::parse(url).ok())
            .and_then(|url| url.host_str().map(str::to_owned)).unwrap_or_default();
        format!("endpoint:{host}")
    }

    /// Records an applied object's provenance, and what its authenticated
    /// slot says about the local clock (FR3).
    fn record(&self, kind: &'static str, source: String, attested_slot: u64, signature_slot: u64, aggregate: &SyncAggregate<Spec>) {
        self.clock.observe(attested_slot);
        let participation = get_bits::<Spec>(&aggregate.sync_committee_bits);
        let unix = SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default();
        let mut status = self.status.lock().unwrap();
        *status.provenance_counts.entry(format!("{kind}/{source}")).or_default() += 1;
        status.provenance.push_back(Provenance { kind, source, attested_slot, signature_slot, participation, unix });
        if status.provenance.len() > PROVENANCE_KEPT {
            status.provenance.pop_front();
        }
        status.last_update_at = Some(std::time::Instant::now());
    }

    /// The trust anchor for a first start: the beacon API's finalized block.
    async fn first_checkpoint(&self) -> anyhow::Result<B256> {
        // Preserve the configured primary as the sole trust-on-first-use source.
        let response: Value = self.get_from(0, "/eth/v1/beacon/headers/finalized").await?;
        response["data"]["root"]
            .as_str()
            .and_then(|root| root.parse().ok())
            .ok_or_else(|| anyhow::anyhow!("beacon API returned no finalized root"))
    }

    /// The saved checkpoint and its lineage. A file from before lineage was
    /// recorded (root only) reads as of unknown lineage.
    fn saved_checkpoint(&self) -> Option<(B256, String)> {
        parse_saved_checkpoint(&std::fs::read_to_string(&self.checkpoint_path).ok()?)
    }

    /// Saves a checkpoint this participant verified (or just bootstrapped
    /// from), with the lineage of the current chain of checkpoints. Written to
    /// a temporary file first, so a crash never leaves a torn checkpoint.
    fn persist_checkpoint(&self, root: B256, slot: u64) {
        let lineage = {
            let mut status = self.status.lock().unwrap();
            status.checkpoint = Some(root);
            status.checkpoint_slot = Some(slot);
            status.checkpoint_lineage.clone().unwrap_or_else(|| "unknown".into())
        };
        if let Some(parent) = self.checkpoint_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let temporary = self.checkpoint_path.with_extension("tmp");
        let written = std::fs::write(&temporary, format!("{root}\n{lineage}\n"))
            .and_then(|()| std::fs::rename(&temporary, &self.checkpoint_path));
        if let Err(error) = written {
            tracing::warn!(%error, "Could not save beacon checkpoint");
        }
    }

    /// Endpoints in the order to try them: those not cooling down first (in
    /// configured order), then the cooling ones as a last resort. A dead
    /// primary therefore costs one timeout per cooldown, not one per request.
    fn endpoint_order(&self) -> Vec<usize> {
        let now = std::time::Instant::now();
        let cooldown = self.cooldown.lock().unwrap();
        let (healthy, cooling): (Vec<usize>, Vec<usize>) =
            (0..self.urls.len()).partition(|i| cooldown[*i].is_none_or(|until| until <= now));
        healthy.into_iter().chain(cooling).collect()
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> anyhow::Result<T> {
        let mut last_error = None;
        for index in self.endpoint_order() {
            match self.get_from(index, path).await {
                Ok(value) => {
                    self.cooldown.lock().unwrap()[index] = None;
                    return Ok(value);
                }
                Err(error) => {
                    self.cooldown.lock().unwrap()[index] = Some(std::time::Instant::now() + ENDPOINT_COOLDOWN);
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.expect("primary Beacon endpoint is required"))
    }

    async fn get_from<T: DeserializeOwned>(&self, index: usize, path: &str) -> anyhow::Result<T> {
        let url = format!("{}{path}", self.urls[index]);
        let body = self.client.fetch(&url, |http| http.get(&url)).await.map_err(|e| {
            let mut status = self.status.lock().unwrap();
            status.transport_errors += 1;
            if e.is_rate_limit() {
                status.rate_limited += 1;
            }
            drop(status);
            let context = if e.is_status() { "beacon API error" } else { "beacon API unreachable" };
            error(context, e)
        })?;
        let value = serde_json::from_slice::<T>(&body).map_err(|e| {
            self.status.lock().unwrap().invalid_responses += 1;
            error("beacon API returned an unexpected response", e)
        })?;
        self.status.lock().unwrap().last_response_endpoint = Some(index);
        Ok(value)
    }
}

/// Recovery endpoints must be HTTPS (plain HTTP only on this computer, for
/// tests), each on its own host, each operator named.
pub fn validate_recovery_endpoints(endpoints: &[RecoveryEndpoint]) -> anyhow::Result<()> {
    let mut hosts = std::collections::BTreeSet::new();
    for endpoint in endpoints {
        anyhow::ensure!(!endpoint.operator.trim().is_empty(), "every beacon_recovery_endpoints entry needs its operator");
        let url = reqwest::Url::parse(&endpoint.url)?;
        let host = url.host_str().unwrap_or_default().to_lowercase();
        let loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]");
        anyhow::ensure!(url.scheme() == "https" || (url.scheme() == "http" && loopback),
            "recovery endpoint {host} must use https");
        anyhow::ensure!(hosts.insert(host.clone()), "recovery endpoint host {host} is listed twice");
    }
    Ok(())
}

impl BeaconOracle {
    /// The declared endpoints for explicit recovery (from the profile).
    pub fn set_recovery_endpoints(&self, endpoints: Vec<RecoveryEndpoint>) {
        *self.recovery.lock().unwrap() = endpoints;
    }

    /// Distinct operators among the recovery endpoints (case-insensitive).
    fn recovery_operators(&self) -> usize {
        self.recovery.lock().unwrap().iter().map(|e| e.operator.trim().to_lowercase())
            .collect::<std::collections::BTreeSet<_>>().len()
    }

    /// The anchor's state for the operator: "current" (a store is running),
    /// "expired" or "none" (nothing is served until a new anchor is
    /// authorized), or "starting"; with the waiting candidate, if any.
    pub async fn anchor_report(&self) -> Value {
        let anchor = self.store.lock().await.as_ref().map(anchor_slot);
        let candidate = self.candidate.lock().unwrap().as_ref()
            .filter(|c| c.created.elapsed() <= CANDIDATE_TTL)
            .map(|c| self.candidate_json(c));
        let operators = self.recovery_operators();
        let endpoints = self.recovery.lock().unwrap().len();
        let status = self.status.lock().unwrap();
        let (state, reason) = match (anchor, &status.anchor_problem) {
            (Some(_), _) => ("current", None),
            (None, Some((state, reason))) => (*state, Some(reason.clone())),
            (None, None) => ("starting", None),
        };
        json!({
            "state": state,
            "reason": reason,
            "anchor_slot": anchor,
            "age_s": anchor.map(|slot| self.anchor_age(slot).as_secs()),
            "limit_s": self.checkpoint_age_limit.as_secs(),
            "lineage": status.checkpoint_lineage,
            "recovery": {"operators": operators, "required": RECOVERY_OPERATORS,
                "available": operators >= RECOVERY_OPERATORS && operators == endpoints},
            "candidate": candidate,
            // The last background renewal (`--renew-checkpoint`), as it recorded itself.
            "renewal": std::fs::read(self.checkpoint_path.with_extension("renewal.json")).ok()
                .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok()),
        })
    }

    fn candidate_json(&self, c: &Candidate) -> Value {
        json!({"token": c.token, "root": c.root.to_string(), "slot": c.slot, "epoch": c.slot / 32,
            "age_s": self.slot_age(c.slot).as_secs(), "source": c.source, "provenance": c.provenance,
            "answers": c.answers, "expires_in_s": CANDIDATE_TTL.saturating_sub(c.created.elapsed()).as_secs()})
    }

    /// Recovery is for an anchor that expired or never existed: a running
    /// light client's anchor is never replaced this way.
    async fn require_recovery_needed(&self) -> anyhow::Result<()> {
        let running = self.store.lock().await.is_some();
        let problem = self.status.lock().unwrap().anchor_problem.is_some();
        anyhow::ensure!(!running && problem,
            "the light client's anchor has not expired; there is nothing to recover");
        Ok(())
    }

    /// One endpoint's finalized block root.
    async fn finalized_root_of(&self, endpoint: &RecoveryEndpoint) -> anyhow::Result<B256> {
        let url = format!("{}/eth/v1/beacon/blocks/finalized/root", endpoint.url.trim_end_matches('/'));
        let body = self.client.fetch(&url, |http| http.get(&url)).await.map_err(|e| anyhow::anyhow!("{e}"))?;
        let value: Value = serde_json::from_slice(&body)?;
        let raw = value["data"]["root"].as_str().ok_or_else(|| anyhow::anyhow!("no root in the answer"))?;
        // checkpointz answers without the 0x prefix.
        let hex = raw.strip_prefix("0x").unwrap_or(raw);
        Ok(format!("0x{hex}").parse()?)
    }

    /// Explicit recovery, step 1: every declared endpoint, from at least
    /// RECOVERY_OPERATORS different operators, must name the same finalized
    /// root. The root's bootstrap must match it and be within the age limit.
    /// Nothing changes until `authorize_candidate`.
    pub async fn candidate_from_endpoints(&self) -> anyhow::Result<Value> {
        self.require_recovery_needed().await?;
        let endpoints = self.recovery.lock().unwrap().clone();
        let operators = self.recovery_operators();
        anyhow::ensure!(operators >= RECOVERY_OPERATORS && operators == endpoints.len(),
            "recovery needs {RECOVERY_OPERATORS} declared endpoints from different operators; \
             {} endpoints from {operators} operators are configured", endpoints.len());
        let mut last = Value::Null;
        for round in 0..RECOVERY_ROUNDS {
            if round > 0 {
                tokio::time::sleep(RECOVERY_ROUND_PAUSE).await;
            }
            let answers = futures_util::future::join_all(endpoints.iter().map(|e| self.finalized_root_of(e))).await;
            last = json!(endpoints.iter().zip(&answers).map(|(endpoint, answer)| json!({
                "operator": endpoint.operator,
                "host": reqwest::Url::parse(&endpoint.url).ok().and_then(|u| u.host_str().map(str::to_owned)),
                "root": answer.as_ref().ok().map(|root| root.to_string()),
                "error": answer.as_ref().err().map(|e| format!("{e:#}")),
            })).collect::<Vec<_>>());
            let roots: std::collections::BTreeSet<B256> = answers.iter().filter_map(|a| a.as_ref().ok().copied()).collect();
            if answers.iter().all(Result::is_ok) && roots.len() == 1 {
                let root = *roots.first().expect("one root");
                let names = endpoints.iter().map(|e| e.operator.as_str()).collect::<Vec<_>>().join(", ");
                return self.offer(root, "endpoints", format!("unanimous finalized root from {names}"), last).await;
            }
        }
        Err(anyhow::anyhow!("the recovery endpoints did not all name the same finalized root, so nothing is offered: {last}"))
    }

    /// Explicit recovery from a root the operator brought (checked by hand,
    /// or signed by the paired guardian phone and verified by the app), with
    /// its provenance. Verified like any candidate; nothing changes until
    /// `authorize_candidate`.
    pub async fn candidate_from_root(&self, root: B256, provenance: &str) -> anyhow::Result<Value> {
        self.require_recovery_needed().await?;
        let provenance = provenance.trim();
        anyhow::ensure!(!provenance.is_empty() && provenance.chars().count() <= MAX_PROVENANCE_CHARS
            && !provenance.chars().any(char::is_control),
            "the root's provenance must be 1 to {MAX_PROVENANCE_CHARS} printable characters");
        self.offer(root, "operator", provenance.to_owned(), Value::Null).await
    }

    async fn offer(&self, root: B256, source: &'static str, provenance: String, answers: Value) -> anyhow::Result<Value> {
        let bootstrap: Versioned<Bootstrap<Spec>> = self
            .get(&format!("/eth/v1/beacon/light_client/bootstrap/{root}"))
            .await?;
        let store = bootstrap_store(&bootstrap.data, root, &self.network)?;
        let slot = store.finalized_header.beacon().slot;
        let age = self.slot_age(slot);
        if age > self.checkpoint_age_limit {
            return Err(anyhow::Error::from(StaleCheckpoint(age)).context("the offered root is too old to be an anchor"));
        }
        let candidate = Candidate {
            token: hex::encode(rand::random::<[u8; 16]>()), root, slot, source, provenance, answers, store,
            created: std::time::Instant::now(),
        };
        let out = self.candidate_json(&candidate);
        *self.candidate.lock().unwrap() = Some(candidate);
        Ok(out)
    }

    /// Explicit recovery, step 2: the operator authorizes the waiting
    /// candidate by its token. It must still be fresh, the anchor must still
    /// be expired, and the root must still be within the age limit. The light
    /// client then starts from it, and it is saved with its provenance.
    pub async fn authorize_candidate(&self, token: &str) -> anyhow::Result<Value> {
        let mut guard = self.store.lock().await;
        anyhow::ensure!(guard.is_none() && self.status.lock().unwrap().anchor_problem.is_some(),
            "the light client's anchor has not expired; there is nothing to authorize");
        let candidate = {
            let mut waiting = self.candidate.lock().unwrap();
            anyhow::ensure!(waiting.as_ref().is_some_and(|c| c.token == token),
                "no candidate with that token is waiting; ask for a candidate again");
            waiting.take().expect("checked")
        };
        anyhow::ensure!(candidate.created.elapsed() <= CANDIDATE_TTL, "the candidate expired; ask for a candidate again");
        let age = self.slot_age(candidate.slot);
        if age > self.checkpoint_age_limit {
            return Err(StaleCheckpoint(age).into());
        }
        let unix = SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default();
        let lineage = format!("operator-authorized {} ({}), at unix {unix}", candidate.provenance, candidate.source);
        let (root, slot) = (candidate.root, candidate.slot);
        *guard = Some(self.bootstrapped(candidate.store, root, lineage.clone(), lineage.clone()));
        drop(guard);
        self.step_now.store(true, std::sync::atomic::Ordering::SeqCst);
        self.wake.notify_one();
        tracing::warn!(%root, slot, lineage = %lineage, "Operator authorized a new trust anchor");
        Ok(json!({"root": root.to_string(), "slot": slot, "lineage": lineage}))
    }

    /// Background renewal (owner decision, 4 December: every 4 hours while
    /// the app is closed): one step from the saved or configured anchor under
    /// the same rules as a running light client, which saves the newer
    /// finalized checkpoint. A stale anchor is refused, not replaced; this
    /// mode never trusts an endpoint on first use.
    pub async fn renew_once(&self) -> anyhow::Result<Value> {
        anyhow::ensure!(!self.first_use, "renewal never trusts an endpoint on first use");
        self.tick().await?;
        let status = self.status();
        Ok(json!({"checkpoint": status["checkpoint"], "finalized_slot": status["finalized_slot"],
            "checkpoint_age_s": status["checkpoint_age_s"], "lineage": status["checkpoint_lineage"]}))
    }
}

/// Beacon API envelope: `{"version": "...", "data": {...}}`.
#[derive(serde::Deserialize)]
struct Versioned<T> {
    data: T,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_steps_back_off_to_a_bound_and_updates_are_asked_for_only_when_one_can_exist() {
        assert_eq!(step_pause(0), POLL_INTERVAL);
        assert_eq!((step_pause(1), step_pause(2), step_pause(3)), (Duration::from_secs(8), Duration::from_secs(16), Duration::from_secs(32)));
        assert_eq!(step_pause(4), MAX_ERROR_BACKOFF);
        assert_eq!(step_pause(u32::MAX), MAX_ERROR_BACKOFF);
        // Early in slot 100 the update for slot 99 is not published yet.
        assert_eq!(newest_update_slot(100, Duration::from_secs(2)), 98);
        assert_eq!(newest_update_slot(100, Duration::from_secs(5)), 99);
        assert_eq!(newest_update_slot(100, Duration::from_secs(11)), 99);
        assert_eq!(newest_update_slot(0, Duration::ZERO), 0);
    }

    /// Plan E-4: a relayed object is verified from the receiver's own store,
    /// recorded with the participant as its source, and held for relaying on.
    /// A tampered object and an object for a store that is not bootstrapped
    /// are refused.
    #[tokio::test]
    async fn relayed_objects_are_verified_from_the_receivers_own_checkpoint() {
        let network = Network::sepolia();
        let oracle = || BeaconOracle::new("http://127.0.0.1:9".into(), &[],
            crate::net::Egress::direct().client(crate::net::Purpose::Beacon, Duration::from_secs(1)),
            Network::sepolia(), Some(checkpoint()), std::env::temp_dir().join(format!("beacon-relay-{}", rand::random::<u64>())), false)
            .unwrap().with_any_checkpoint_age();
        let objects = json!({"finality": null, "optimistic": raw("optimistic")});
        let expected: B256 = raw("optimistic")["data"]["attested_header"]["execution_block_hash"].as_str().unwrap().parse().unwrap();

        // Not bootstrapped: nothing a participant sends can start the light client.
        let cold = oracle();
        assert!(cold.apply_relayed(&objects, "participant-1").await.is_err());
        assert!(cold.status()["relay"]["applied"] == 0);

        let receiver = oracle();
        *receiver.store.lock().await = Some(bootstrap_store(&fixture("bootstrap"), checkpoint(), &network).unwrap());
        // One changed signature bit: rejected, and nothing changes.
        let mut tampered = objects.clone();
        let signature = tampered["optimistic"]["data"]["sync_aggregate"]["sync_committee_signature"].as_str().unwrap().to_owned();
        let flipped = if signature.ends_with('0') { "1" } else { "0" };
        tampered["optimistic"]["data"]["sync_aggregate"]["sync_committee_signature"] = json!(format!("{}{flipped}", &signature[..signature.len() - 1]));
        assert!(receiver.apply_relayed(&tampered, "participant-1").await.is_err());
        assert_eq!(receiver.status()["relay"]["rejected"], 1);
        assert!(receiver.relay_objects()["optimistic"].is_null());

        assert_eq!(receiver.apply_relayed(&objects, "participant-1").await.unwrap(), 1);
        let status = receiver.status();
        assert_eq!(status["relay"]["applied"], 1);
        assert_eq!(status["provenance"]["recent"][0]["source"], "relay:participant-1");
        let head = store_head(receiver.store.lock().await.as_ref().unwrap()).unwrap();
        assert_eq!(head.block_hash, expected);
        // The same object again is not newer: nothing to apply, no error.
        assert_eq!(receiver.apply_relayed(&objects, "participant-2").await.unwrap(), 0);
        // What it applied is what it relays on.
        assert_eq!(receiver.relay_objects()["optimistic"], objects["optimistic"]);
    }

    #[test]
    fn saved_checkpoints_keep_their_lineage() {
        let root = checkpoint();
        assert_eq!(parse_saved_checkpoint(&format!("{root}
first use of example.org
")),
            Some((root, "first use of example.org".to_owned())));
        assert_eq!(parse_saved_checkpoint(&format!("{root}
")).unwrap().1, "unknown (saved before lineage was recorded)");
        assert_eq!(parse_saved_checkpoint("not a root
"), None);
    }

    /// Amendment A8: a saved checkpoint past the age limit fails closed even
    /// where first use is allowed; the endpoint is not asked for a new root.
    #[tokio::test]
    async fn a_stale_saved_checkpoint_fails_closed_without_first_use() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", server.local_addr().unwrap());
        let checkpoint_path = std::env::temp_dir().join(format!("beacon-checkpoint-{}", rand::random::<u64>()));
        std::fs::write(&checkpoint_path, format!("{}
first use of example.org
", checkpoint())).unwrap();
        let oracle = BeaconOracle::new(url, &[],
            crate::net::Egress::direct().client(crate::net::Purpose::Beacon, Duration::from_secs(5)),
            Network::sepolia(), None, checkpoint_path.clone(), true).unwrap();
        let served = tokio::spawn(async move {
            let mut requests = Vec::new();
            // The recorded bootstrap is months old: older than 256 epochs.
            while let Ok(Ok((mut stream, _))) = tokio::time::timeout(Duration::from_secs(2), server.accept()).await {
                let mut request = vec![0; 4096];
                let read = stream.read(&mut request).await.unwrap();
                requests.push(String::from_utf8_lossy(&request[..read]).lines().next().unwrap_or_default().to_owned());
                let body = include_str!("testdata/lc_bootstrap.json");
                let reply = format!("HTTP/1.1 200 OK
Content-Length: {}
Connection: close

{body}", body.len());
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
            requests
        });
        let error = format!("{:#}", oracle.bootstrap().await.unwrap_err());
        assert!(error.contains("no sufficiently recent trusted checkpoint (saved, verified from first use of example.org)"), "{error}");
        assert!(error.contains("remove"), "{error}");
        let requests = served.await.unwrap();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert!(requests[0].contains("/light_client/bootstrap/"), "{requests:?}");
        // The stale checkpoint is kept for the operator; nothing replaced it.
        assert_eq!(oracle.saved_checkpoint().map(|(root, _)| root), Some(checkpoint()));
        std::fs::remove_file(checkpoint_path).unwrap();
    }

    #[tokio::test]
    async fn primary_recovers_after_verified_bootstrap_from_fallback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        async fn respond(listener: &TcpListener, status: &str, body: &str) {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 4096];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            let reply = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            stream.write_all(reply.as_bytes()).await.unwrap();
        }

        let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backup = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = |listener: &TcpListener| format!("http://{}", listener.local_addr().unwrap());
        let checkpoint_path = std::env::temp_dir().join(format!("beacon-checkpoint-{}", rand::random::<u64>()));
        let oracle = BeaconOracle::new(url(&primary), &[url(&backup)],
            crate::net::Egress::direct().client(crate::net::Purpose::Beacon, Duration::from_secs(5)),
            Network::sepolia(), Some(checkpoint()), checkpoint_path.clone(), false).unwrap().with_any_checkpoint_age();
        let primary_task = tokio::spawn(async move {
            respond(&primary, "503 Unavailable", "").await;
            respond(&primary, "200 OK", "42").await;
        });
        let backup_task = tokio::spawn(async move {
            respond(&backup, "200 OK", include_str!("testdata/lc_bootstrap.json")).await;
        });
        oracle.bootstrap().await.unwrap();
        assert_eq!(oracle.saved_checkpoint(), Some((checkpoint(), "configured".to_owned())));
        assert_eq!(oracle.status()["last_response_endpoint"], 1);
        assert_eq!(oracle.get::<u64>("/probe").await.unwrap(), 42);
        let status = oracle.status();
        assert_eq!(status["last_response_endpoint"], 0);
        // The 503, then the backup (now closed) tried first while the primary cooled down.
        assert_eq!(status["transport_errors"], 2);
        assert_eq!(status["rejected_updates"], 0);
        primary_task.await.unwrap();
        backup_task.await.unwrap();
        std::fs::remove_file(checkpoint_path).unwrap();
    }

    #[tokio::test]
    async fn a_failed_primary_is_skipped_until_its_cooldown_passes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backup = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = |l: &TcpListener| format!("http://{}", l.local_addr().unwrap());
        let oracle = BeaconOracle::new(url(&primary), &[url(&backup)],
            crate::net::Egress::direct().client(crate::net::Purpose::Beacon, Duration::from_secs(5)),
            Network::sepolia(), Some(checkpoint()), std::env::temp_dir().join("beacon-cooldown-unused"), false).unwrap().with_any_checkpoint_age();
        let primary_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits = primary_hits.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = primary.accept().await.unwrap();
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = vec![0; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(b"HTTP/1.1 503 Unavailable
Content-Length: 0
Connection: close

").await;
            }
        });
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = backup.accept().await.unwrap();
                let mut buf = vec![0; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(b"HTTP/1.1 200 OK
Content-Length: 2
Connection: close

42").await;
            }
        });
        for _ in 0..5 {
            assert_eq!(oracle.get::<u64>("/probe").await.unwrap(), 42);
        }
        // Only the first request paid for the dead primary.
        assert_eq!(primary_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(oracle.status()["last_response_endpoint"], 1);
        // After the cooldown the primary is probed again.
        oracle.cooldown.lock().unwrap()[0] = Some(std::time::Instant::now());
        assert_eq!(oracle.get::<u64>("/probe").await.unwrap(), 42);
        assert_eq!(primary_hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    fn fixture<T: DeserializeOwned>(name: &str) -> T {
        let text = match name {
            "bootstrap" => include_str!("testdata/lc_bootstrap.json"),
            "optimistic" => include_str!("testdata/lc_optimistic_update.json"),
            _ => include_str!("testdata/lc_finality_update.json"),
        };
        serde_json::from_value::<Versioned<T>>(serde_json::from_str(text).unwrap())
            .unwrap()
            .data
    }

    fn checkpoint() -> B256 {
        include_str!("testdata/lc_checkpoint.txt").trim().parse().unwrap()
    }

    fn raw(name: &str) -> Value {
        let text = match name {
            "bootstrap" => include_str!("testdata/lc_bootstrap.json"),
            _ => include_str!("testdata/lc_optimistic_update.json"),
        };
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn real_sepolia_updates_yield_a_verified_execution_head() {
        let network = Network::sepolia();
        let mut store = bootstrap_store(&fixture("bootstrap"), checkpoint(), &network).unwrap();
        let optimistic: OptimisticUpdate<Spec> = fixture("optimistic");
        let expected: B256 = raw("optimistic")["data"]["attested_header"]["execution_block_hash"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let slot = optimistic.signature_slot();
        apply_optimistic(&mut store, &optimistic, *slot, &network).unwrap();
        let head = store_head(&store).unwrap();
        assert_eq!(head.block_hash, expected);
        assert_eq!(head.beacon_slot, optimistic.attested_header().beacon().slot);
    }

    #[test]
    fn bootstrap_must_match_the_trusted_checkpoint() {
        let network = Network::sepolia();
        assert!(bootstrap_store(&fixture("bootstrap"), B256::repeat_byte(1), &network).is_err());
        // A different sync committee breaks the committee branch.
        let mut tampered = raw("bootstrap");
        tampered["data"]["current_sync_committee"]["aggregate_pubkey"] =
            tampered["data"]["current_sync_committee"]["pubkeys"][0].clone();
        let bootstrap: Bootstrap<Spec> =
            serde_json::from_value(tampered["data"].clone()).unwrap();
        assert!(bootstrap_store(&bootstrap, checkpoint(), &network).is_err());
    }

    #[test]
    fn tampered_optimistic_updates_are_rejected() {
        let network = Network::sepolia();
        let store = bootstrap_store(&fixture("bootstrap"), checkpoint(), &network).unwrap();
        let reject = |edit: &dyn Fn(&mut Value)| {
            let mut value = raw("optimistic");
            edit(&mut value["data"]);
            let update: OptimisticUpdate<Spec> = serde_json::from_value(value["data"].clone()).unwrap();
            let mut copy = store.clone();
            apply_optimistic(&mut copy, &update, *update.signature_slot(), &network).is_err()
        };
        // A forged execution hash no longer matches its Merkle branch.
        assert!(reject(&|data| data["attested_header"]["execution_block_hash"] =
            json!(B256::repeat_byte(0xee).to_string())));
        // A changed beacon header no longer matches the committee signature.
        assert!(reject(&|data| data["attested_header"]["beacon"]["proposer_index"] = json!("1")));
        // A signature from elsewhere does not verify.
        assert!(reject(&|data| {
            let signature = data["sync_aggregate"]["sync_committee_signature"].as_str().unwrap();
            let mut bytes = signature.to_owned();
            let flip = if bytes.ends_with('0') { "1" } else { "0" };
            bytes.replace_range(bytes.len() - 1.., flip);
            data["sync_aggregate"]["sync_committee_signature"] = json!(bytes);
        }));
    }

    #[test]
    fn server_sent_events_are_taken_by_topic_with_their_data_and_partial_events_kept() {
        let topic = "light_client_optimistic_update";
        let mut buffer = format!(": keep-alive\n\nevent: {topic}\ndata: {{\"a\":1}}\n\nevent: other\ndata: 1\n\nevent: {topic}\r\nda");
        assert_eq!(take_events(&mut buffer, topic), vec![r#"{"a":1}"#.to_owned()]);
        // The unfinished event waits for the rest of its data.
        assert_eq!(buffer, format!("event: {topic}\nda"));
        buffer.push_str("ta: {}\r\n\r\n");
        assert_eq!(take_events(&mut buffer, topic), vec!["{}".to_owned()]);
        assert!(buffer.is_empty());
        assert!(take_events(&mut buffer, topic).is_empty());
    }

    #[test]
    fn an_event_update_parses_and_verifies_like_a_fetched_one() {
        let network = Network::sepolia();
        let mut store = bootstrap_store(&fixture("bootstrap"), checkpoint(), &network).unwrap();
        // The event stream sends the same envelope as the HTTP endpoint.
        let text = include_str!("testdata/lc_optimistic_update.json");
        let mut buffer = format!("event: {EVENT_TOPIC}\ndata: {}\n\n", text.replace('\n', ""));
        let events = take_events(&mut buffer, EVENT_TOPIC);
        let update = serde_json::from_str::<Versioned<OptimisticUpdate<Spec>>>(&events[0]).unwrap().data;
        let slot = update.signature_slot();
        apply_optimistic(&mut store, &update, *slot, &network).unwrap();
        assert!(store_head(&store).is_some());
    }

    #[test]
    fn period_updates_are_fetched_only_when_needed_and_stale_ones_skipped() {
        // Fresh bootstrap: the next committee must come from a period update.
        assert!(needs_period_updates(false, 100, 100));
        // Steady state, including the first slots of a new period: finality
        // updates carry the hand-over, so no period updates are requested.
        assert!(!needs_period_updates(true, 100, 100));
        assert!(!needs_period_updates(true, 100, 101));
        // Offline for longer than a period: catch up through period updates.
        assert!(needs_period_updates(true, 100, 102));
        // An update at or before the finalized slot is skipped, not verified
        // (verification would fail as not relevant and stall the client).
        assert!(!is_relevant_update(true, 8_000, 8_000));
        assert!(!is_relevant_update(true, 7_990, 8_000));
        assert!(is_relevant_update(true, 8_001, 8_000));
        assert!(is_relevant_update(false, 7_990, 8_000));
    }

    #[test]
    fn earlier_finality_is_verified_but_not_required() {
        let network = Network::sepolia();
        let mut store = bootstrap_store(&fixture("bootstrap"), checkpoint(), &network).unwrap();
        let finality: FinalityUpdate<Spec> = fixture("finality");
        // The fixture finalizes the bootstrap block itself, which is accepted
        // and leaves the store at that slot.
        let before = store.finalized_header.beacon().slot;
        let _ = apply_finality(&mut store, &finality, *finality.signature_slot(), &network);
        assert_eq!(store.finalized_header.beacon().slot, before);
    }

    fn aggregate_with(signers: usize) -> SyncAggregate<Spec> {
        let recorded: serde_json::Value = serde_json::from_str(include_str!("testdata/lc_optimistic_update.json")).unwrap();
        let data = recorded.get("data").unwrap_or(&recorded);
        let mut bits = [0u8; 64];
        for i in 0..signers {
            bits[i / 8] |= 1 << (i % 8);
        }
        serde_json::from_value(json!({
            "sync_committee_bits": format!("0x{}", hex::encode(bits)),
            "sync_committee_signature": data["sync_aggregate"]["sync_committee_signature"],
        })).unwrap()
    }

    #[test]
    fn authentication_needs_a_sync_committee_supermajority() {
        // Plan section 3 (N8): at least 342 of 512.
        assert!(!has_supermajority(&aggregate_with(341)));
        assert!(has_supermajority(&aggregate_with(342)));
        assert!(has_supermajority(&aggregate_with(512)));
        assert!(require_supermajority(&aggregate_with(1), "test").is_err(), "helios alone would accept one signature");
        let recorded: OptimisticUpdate<Spec> = {
            let value: serde_json::Value = serde_json::from_str(include_str!("testdata/lc_optimistic_update.json")).unwrap();
            serde_json::from_value(value.get("data").cloned().unwrap_or(value)).unwrap()
        };
        assert!(has_supermajority(recorded.sync_aggregate()), "the recorded Sepolia update has 479 of 512");
    }

    #[test]
    fn the_clock_is_established_by_consensus_and_lost_on_a_jump_or_when_behind() {
        let genesis = 1_000_000;
        let clock = Clock::new(genesis);
        assert!(clock.check().is_err(), "not established before an authenticated update");
        let slot_start = |slot: u64| std::time::UNIX_EPOCH + Duration::from_secs(genesis + slot * 12);
        // An authenticated block at slot 10, seen 3 s into the slot: consistent.
        clock.observe_at(10, slot_start(10) + Duration::from_secs(3));
        assert!(clock.check().is_ok());
        // Seen 400 ms before its slot started: within CLOCK_TOLERANCE.
        clock.observe_at(11, slot_start(11) - Duration::from_millis(400));
        assert!(clock.check().is_ok());
        // Seen 2 s before its slot started: the local clock is behind.
        clock.observe_at(12, slot_start(12) - Duration::from_secs(2));
        let reason = clock.check().unwrap_err();
        assert!(reason.contains("behind"), "{reason}");
        // A later consistent observation re-establishes it.
        clock.observe_at(13, slot_start(13) + Duration::from_secs(1));
        assert!(clock.check().is_ok());
        // A wall-clock step of 2 s against monotonic time is a jump.
        let (wall, mono) = clock.state.lock().unwrap().anchor;
        assert!(clock.check_at(wall + Duration::from_secs(2), mono).unwrap_err().contains("jumped"));
        // Steady time keeps it lost until consensus confirms it again.
        let (wall, mono) = clock.state.lock().unwrap().anchor;
        assert!(clock.check_at(wall + Duration::from_secs(4), mono + Duration::from_secs(4)).is_err());
        clock.observe_at(20, slot_start(20) + Duration::from_secs(1));
        let (wall, mono) = clock.state.lock().unwrap().anchor;
        assert!(clock.check_at(wall + Duration::from_secs(4), mono + Duration::from_secs(4)).is_ok());
    }

    // --- Offline recovery, on recorded Sepolia objects ----------------------
    //
    // `testdata/lc_recovery/` holds real light-client objects recorded from the
    // declared Beacon endpoint on 4 December 2026 (`recorded.json`;
    // `scripts/record_lc_recovery.py`): bootstraps for the finalized
    // checkpoints at epoch 230 of period 1429 and epoch 240 of period 1426, the
    // best period updates of periods 1426 to 1430, the finality and optimistic
    // updates current at recording, and the canonical block root at the
    // finalized slot. Every signature is a real sync-committee signature; the
    // tests set the light client's clock to the recording time.

    fn recorded(name: &str) -> Value {
        let text = match name {
            "bootstrap_recent" => include_str!("testdata/lc_recovery/bootstrap_recent.json"),
            "bootstrap_old" => include_str!("testdata/lc_recovery/bootstrap_old.json"),
            "update_1426" => include_str!("testdata/lc_recovery/update_1426.json"),
            "update_1427" => include_str!("testdata/lc_recovery/update_1427.json"),
            "update_1428" => include_str!("testdata/lc_recovery/update_1428.json"),
            "update_1429" => include_str!("testdata/lc_recovery/update_1429.json"),
            "update_1430" => include_str!("testdata/lc_recovery/update_1430.json"),
            "finality" => include_str!("testdata/lc_recovery/finality.json"),
            "optimistic" => include_str!("testdata/lc_recovery/optimistic.json"),
            "recorded" => include_str!("testdata/lc_recovery/recorded.json"),
            other => panic!("no recorded object {other}"),
        };
        serde_json::from_str(text).unwrap()
    }

    fn parsed<T: DeserializeOwned>(value: &Value) -> T {
        serde_json::from_value(value["data"].clone()).unwrap()
    }

    fn recorded_root(path: &[&str]) -> B256 {
        let meta = recorded("recorded");
        path.iter().fold(&meta, |value, key| &value[*key]).as_str().unwrap().parse().unwrap()
    }

    fn recorded_slot(path: &[&str]) -> u64 {
        let meta = recorded("recorded");
        path.iter().fold(&meta, |value, key| &value[*key]).as_u64().unwrap()
    }

    /// The wall clock `seconds` after the start of `slot`.
    fn at_slot(slot: u64, seconds: u64) -> SystemTime {
        std::time::UNIX_EPOCH + Duration::from_secs(Network::sepolia().genesis_time + slot * SLOT_SECONDS + seconds)
    }

    /// The recording time: just after the recorded optimistic update was signed.
    fn recording_time() -> SystemTime {
        at_slot(recorded_slot(&["optimistic", "signature_slot"]), 6)
    }

    /// A Beacon API answering from recorded objects by path prefix (404
    /// otherwise), with the path of every request it received.
    async fn recorded_beacon(routes: Vec<(String, String)>) -> (String, std::sync::Arc<Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", server.local_addr().unwrap());
        let log = std::sync::Arc::new(Mutex::new(Vec::new()));
        let seen = log.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = server.accept().await {
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => request.extend_from_slice(&buffer[..read]),
                    }
                }
                let line = String::from_utf8_lossy(&request).lines().next().unwrap_or_default().to_owned();
                let path = line.split_whitespace().nth(1).unwrap_or_default().to_owned();
                seen.lock().unwrap().push(path.clone());
                let reply = match routes.iter().find(|(prefix, _)| path.starts_with(prefix.as_str())) {
                    Some((_, body)) => format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()),
                    None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
                };
                let _ = stream.write_all(reply.as_bytes()).await;
            }
        });
        (url, log)
    }

    /// Everything a participant offline since the period-1429 checkpoint asks for.
    fn recovery_routes() -> Vec<(String, String)> {
        let recent = recorded_root(&["checkpoint_recent", "root"]);
        let updates = json!([recorded("update_1429"), recorded("update_1430")]);
        vec![
            (format!("/eth/v1/beacon/light_client/bootstrap/{recent}"), recorded("bootstrap_recent").to_string()),
            (format!("/eth/v1/beacon/light_client/bootstrap/{}", recorded_root(&["checkpoint_old", "root"])), recorded("bootstrap_old").to_string()),
            ("/eth/v1/beacon/light_client/updates".into(), updates.to_string()),
            ("/eth/v1/beacon/light_client/finality_update".into(), recorded("finality").to_string()),
            ("/eth/v1/beacon/light_client/optimistic_update".into(), recorded("optimistic").to_string()),
        ]
    }

    fn recovery_oracle(url: String, checkpoint: B256, now: SystemTime) -> (BeaconOracle, PathBuf) {
        let path = std::env::temp_dir().join(format!("beacon-recovery-{}", rand::random::<u64>()));
        let oracle = BeaconOracle::new(url, &[],
            crate::net::Egress::direct().client(crate::net::Purpose::Beacon, Duration::from_secs(5)),
            Network::sepolia(), Some(checkpoint), path.clone(), false).unwrap();
        oracle.set_now(now);
        (oracle, path)
    }

    /// A participant offline since a checkpoint in period 1429 (about 160
    /// epochs before the recording, within the limit) recovers across the
    /// committee hand-over into period 1430: bootstrap at its own checkpoint,
    /// the period updates of 1429 (next committee) and 1430 (hand-over), then
    /// finality. The verified chain ends at the canonical block, and the saved
    /// checkpoint is renewed to it.
    #[tokio::test]
    async fn an_offline_participant_recovers_across_a_committee_handover_within_the_age_limit() {
        let recent = recorded_root(&["checkpoint_recent", "root"]);
        let recent_slot = recorded_slot(&["checkpoint_recent", "block_slot"]);
        let (url, requests) = recorded_beacon(recovery_routes()).await;
        let (oracle, path) = recovery_oracle(url, recent, recording_time());
        assert!(oracle.slot_age(recent_slot) < MAX_CHECKPOINT_AGE, "the checkpoint is within the limit at the recording time");
        assert_eq!(calc_sync_period::<Spec>(recent_slot) + 1, calc_sync_period::<Spec>(oracle.current_slot()), "one committee hand-over to cross");

        oracle.tick().await.unwrap();

        assert_eq!(*requests.lock().unwrap(), vec![
            format!("/eth/v1/beacon/light_client/bootstrap/{recent}"),
            "/eth/v1/beacon/light_client/updates?start_period=1429&count=2".to_owned(),
            "/eth/v1/beacon/light_client/finality_update".to_owned(),
            "/eth/v1/beacon/light_client/optimistic_update".to_owned(),
        ]);
        let status = oracle.status();
        assert_eq!(status["provenance"]["by_kind_and_source"]["period/endpoint:127.0.0.1"], 2);
        assert_eq!(status["finalized_slot"], recorded_slot(&["finality", "finalized_slot"]));
        assert_eq!(status["rejected_updates"], 0);
        // The verified execution head is the recorded optimistic update's block.
        let head: B256 = recorded("optimistic")["data"]["attested_header"]["execution_block_hash"].as_str().unwrap().parse().unwrap();
        assert_eq!(oracle.verified_head().map(|head| head.block_hash), Some(head));
        {
            let guard = oracle.store.lock().await;
            let store = guard.as_ref().unwrap();
            // Period 1430's committee came from period 1429's verified update.
            let handed_over: Update<Spec> = parsed(&recorded("update_1429"));
            assert_eq!(&store.current_sync_committee, handed_over.next_sync_committee());
            assert_eq!(calc_sync_period::<Spec>(store.finalized_header.beacon().slot), 1430);
            // The verified finalized block is the canonical one.
            assert_eq!(beacon_root(&store.finalized_header), recorded_root(&["finality", "canonical_root_at_finalized_slot"]));
        }
        // The saved checkpoint is renewed to it, keeping its lineage.
        assert_eq!(oracle.saved_checkpoint(), Some((recorded_root(&["finality", "canonical_root_at_finalized_slot"]), "configured".to_owned())));
        let _ = std::fs::remove_file(path);
    }

    /// The age rule at its boundary, on the real period-1429 checkpoint: an
    /// anchor exactly MAX_CHECKPOINT_AGE old is accepted, one second older is
    /// refused after the bootstrap request alone (nothing is walked forward),
    /// and the refusal names the remedy.
    #[tokio::test]
    async fn the_age_limit_holds_at_its_boundary_on_a_real_checkpoint() {
        let recent = recorded_root(&["checkpoint_recent", "root"]);
        let start = at_slot(recorded_slot(&["checkpoint_recent", "block_slot"]), 0);
        let (url, requests) = recorded_beacon(recovery_routes()).await;

        let (oracle, path) = recovery_oracle(url.clone(), recent, start + MAX_CHECKPOINT_AGE);
        oracle.bootstrap().await.unwrap();
        let _ = std::fs::remove_file(path);

        let (oracle, path) = recovery_oracle(url, recent, start + MAX_CHECKPOINT_AGE + Duration::from_secs(1));
        let error = oracle.bootstrap().await.unwrap_err();
        assert!(error.is::<StaleCheckpoint>(), "{error:#}");
        let text = format!("{error:#}");
        assert!(text.contains("no sufficiently recent trusted checkpoint (configured)") && text.contains("set beacon_checkpoint"), "{text}");
        assert_eq!(requests.lock().unwrap().len(), 2, "one bootstrap request each");
        assert!(requests.lock().unwrap().iter().all(|path| path.contains("/bootstrap/")));
        assert!(!path.exists(), "a refused checkpoint is not saved");
    }

    /// The walk itself: from the checkpoint in period 1426, each period's
    /// update is verified with the committee the previous one handed over, and
    /// four hand-overs later the light client reaches the same canonical
    /// finalized block as the recovery above. The mechanism does not depend
    /// on the checkpoint's age; the age rule is what refuses this checkpoint.
    #[tokio::test]
    async fn committee_handovers_verify_period_by_period_and_the_age_rule_refuses_an_old_start() {
        let network = Network::sepolia();
        let old = recorded_root(&["checkpoint_old", "root"]);
        let mut store = bootstrap_store(&parsed(&recorded("bootstrap_old")), old, &network).unwrap();
        assert!(store.next_sync_committee.is_none());
        for period in 1426..=1430u64 {
            let update: Update<Spec> = parsed(&recorded(&format!("update_{period}")));
            let current_before = store.current_sync_committee.clone();
            let next_before = store.next_sync_committee.clone();
            apply_period_update(&mut store, &update, *update.signature_slot(), &network).unwrap();
            if period == 1426 {
                // Same period: only the next committee is learned.
                assert_eq!(store.current_sync_committee, current_before);
            } else {
                // A hand-over: the committee learned one period earlier signs from now on.
                assert_eq!(Some(store.current_sync_committee.clone()), next_before);
            }
            assert_eq!(store.next_sync_committee.as_ref(), Some(update.next_sync_committee()));
            assert_eq!(calc_sync_period::<Spec>(store.finalized_header.beacon().slot), period);
        }
        let finality: FinalityUpdate<Spec> = parsed(&recorded("finality"));
        apply_finality(&mut store, &finality, *finality.signature_slot(), &network).unwrap();
        assert_eq!(beacon_root(&store.finalized_header), recorded_root(&["finality", "canonical_root_at_finalized_slot"]));

        // At the recording time that checkpoint is about 918 epochs old: refused, nothing walked.
        let (url, requests) = recorded_beacon(recovery_routes()).await;
        let (oracle, path) = recovery_oracle(url, old, recording_time());
        assert!(oracle.slot_age(recorded_slot(&["checkpoint_old", "block_slot"])) > 3 * MAX_CHECKPOINT_AGE);
        assert!(oracle.tick().await.unwrap_err().is::<StaleCheckpoint>());
        assert_eq!(requests.lock().unwrap().len(), 1);
        assert!(oracle.store.lock().await.is_none());
        let _ = std::fs::remove_file(path);
    }

    /// Forged, weakly signed or out-of-order hand-overs are rejected and leave
    /// the store as it was; the genuine update still applies afterwards.
    #[test]
    fn forged_or_out_of_order_committee_handovers_are_rejected() {
        let network = Network::sepolia();
        let mut store = bootstrap_store(&parsed(&recorded("bootstrap_old")), recorded_root(&["checkpoint_old", "root"]), &network).unwrap();
        let rejected = |store: &Store, value: Value| -> String {
            let update: Update<Spec> = parsed(&value);
            let mut copy = store.clone();
            let error = apply_period_update(&mut copy, &update, *update.signature_slot(), &network).unwrap_err();
            assert_eq!(copy.finalized_header.beacon().slot, store.finalized_header.beacon().slot);
            assert_eq!(copy.next_sync_committee, store.next_sync_committee);
            assert_eq!(copy.current_sync_committee, store.current_sync_committee);
            format!("{error:#}")
        };
        let edited = |name: &str, edit: &dyn Fn(&mut Value)| {
            let mut value = recorded(name);
            edit(&mut value["data"]);
            value
        };

        // A substituted member of the next committee breaks its Merkle branch.
        rejected(&store, edited("update_1426", &|data| {
            data["next_sync_committee"]["pubkeys"][0] = data["next_sync_committee"]["pubkeys"][1].clone();
        }));
        // So does a substituted aggregate key.
        rejected(&store, edited("update_1426", &|data| {
            data["next_sync_committee"]["aggregate_pubkey"] = data["next_sync_committee"]["pubkeys"][7].clone();
        }));
        let genuine: Update<Spec> = parsed(&recorded("update_1426"));
        apply_period_update(&mut store, &genuine, *genuine.signature_slot(), &network).unwrap();

        // A skipped period: 1428 is signed by a committee this store has not been handed.
        assert!(rejected(&store, recorded("update_1428")).contains("rejected"));
        // Fewer than two thirds of the committee: refused before any signature check.
        let weak = rejected(&store, edited("update_1427", &|data| {
            let mut bits = [0u8; 64];
            for i in 0..341 { bits[i / 8] |= 1 << (i % 8); }
            data["sync_aggregate"]["sync_committee_bits"] = json!(format!("0x{}", hex::encode(bits)));
        }));
        assert!(weak.contains("two thirds"), "{weak}");
        // A moved finalized header breaks the finality branch.
        rejected(&store, edited("update_1427", &|data| {
            let slot = data["finalized_header"]["beacon"]["slot"].as_str().unwrap().parse::<u64>().unwrap();
            data["finalized_header"]["beacon"]["slot"] = json!((slot + 32).to_string());
        }));
        // A changed signature does not verify against the handed-over committee.
        rejected(&store, edited("update_1427", &|data| {
            let signature = data["sync_aggregate"]["sync_committee_signature"].as_str().unwrap().to_owned();
            let flipped = if signature.ends_with('0') { "1" } else { "0" };
            data["sync_aggregate"]["sync_committee_signature"] = json!(format!("{}{flipped}", &signature[..signature.len() - 1]));
        }));

        // None of that changed the store: the genuine hand-over still applies.
        let genuine: Update<Spec> = parsed(&recorded("update_1427"));
        apply_period_update(&mut store, &genuine, *genuine.signature_slot(), &network).unwrap();
        assert_eq!(calc_sync_period::<Spec>(store.finalized_header.beacon().slot), 1427);
    }

    /// Amendment A8 for a running light client: once it has verified nothing
    /// newer for longer than the limit, it stops before asking for anything,
    /// refuses relayed objects, drops its store, and restarts only from a
    /// checkpoint that passes the limit. Up to the limit it keeps running.
    #[tokio::test]
    async fn a_running_light_client_that_verified_nothing_for_longer_than_the_limit_stops() {
        let recent = recorded_root(&["checkpoint_recent", "root"]);
        let (url, requests) = recorded_beacon(recovery_routes()).await;
        let (oracle, path) = recovery_oracle(url, recent, recording_time());
        oracle.tick().await.unwrap();
        let anchor = at_slot(anchor_slot(oracle.store.lock().await.as_ref().unwrap()), 0);
        let asked = requests.lock().unwrap().len();

        // At the limit: still running (nothing newer to verify, no error).
        oracle.set_now(anchor + MAX_CHECKPOINT_AGE);
        oracle.tick().await.unwrap();
        assert!(oracle.store.lock().await.is_some());
        let asked = requests.lock().unwrap().len().max(asked);

        // One second past it: a relayed object is refused and the store dropped.
        oracle.set_now(anchor + MAX_CHECKPOINT_AGE + Duration::from_secs(1));
        let relayed = json!({"finality": recorded("finality"), "optimistic": recorded("optimistic"), "period": recorded("update_1430")});
        let error = oracle.apply_relayed(&relayed, "participant-1").await.unwrap_err();
        assert!(error.is::<StaleCheckpoint>() && format!("{error:#}").contains("verified nothing newer"), "{error:#}");
        assert!(oracle.store.lock().await.is_none());
        assert_eq!(requests.lock().unwrap().len(), asked, "nothing was asked for");
        // The next step must bootstrap again: the configured checkpoint is
        // older still, so it is refused after the bootstrap request alone.
        let error = oracle.tick().await.unwrap_err();
        assert!(error.is::<StaleCheckpoint>(), "{error:#}");
        let after: Vec<String> = requests.lock().unwrap()[asked..].to_vec();
        assert_eq!(after, vec![format!("/eth/v1/beacon/light_client/bootstrap/{recent}")]);
        assert!(oracle.verified_head().is_none());
        let _ = std::fs::remove_file(path);
    }

    /// Race check: a step, relayed objects and an event arriving together
    /// after the anchor went stale. Each takes the store lock, checks the age
    /// and acts under that lock, so whatever the order, nothing walks forward:
    /// every one is refused, the store ends dropped, no update is requested
    /// (only a bootstrap, which is refused) and the saved checkpoint stays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_steps_relays_and_events_on_a_stale_anchor_never_walk_forward() {
        let recent = recorded_root(&["checkpoint_recent", "root"]);
        let relayed = json!({"finality": recorded("finality"), "optimistic": recorded("optimistic"), "period": recorded("update_1430")});
        let event: OptimisticUpdate<Spec> = parsed(&recorded("optimistic"));
        for round in 0..12 {
            let (url, requests) = recorded_beacon(recovery_routes()).await;
            let (oracle, path) = recovery_oracle(url, recent, recording_time());
            let oracle = std::sync::Arc::new(oracle);
            oracle.tick().await.unwrap();
            let saved = oracle.saved_checkpoint();
            let asked = requests.lock().unwrap().len();
            let anchor = at_slot(anchor_slot(oracle.store.lock().await.as_ref().unwrap()), 0);
            oracle.set_now(anchor + MAX_CHECKPOINT_AGE + Duration::from_secs(1));

            let mut tasks = tokio::task::JoinSet::new();
            for kind in 0..6 {
                let (oracle, relayed, event) = (oracle.clone(), relayed.clone(), event.clone());
                tasks.spawn(async move {
                    match (kind + round) % 3 {
                        0 => oracle.tick().await.map(|_| ()),
                        1 => oracle.apply_relayed(&relayed, "participant-1").await.map(|_| ()),
                        _ => oracle.apply_event(event).await,
                    }
                });
            }
            while let Some(outcome) = tasks.join_next().await {
                assert!(outcome.unwrap().is_err(), "round {round}: something was applied on a stale anchor");
            }
            assert!(oracle.store.lock().await.is_none());
            let after = requests.lock().unwrap()[asked..].to_vec();
            assert!(after.iter().all(|path| path == &format!("/eth/v1/beacon/light_client/bootstrap/{recent}")), "round {round}: {after:?}");
            assert_eq!(oracle.saved_checkpoint(), saved);
            assert!(oracle.verified_head().is_none());
            let _ = std::fs::remove_file(path);
        }
    }

    /// The anchor's age is also kept on the monotonic clock: a wall clock set
    /// back cannot make a stale anchor look recent. An event before any
    /// bootstrap is a typed refusal (the run loop skips it without hiding the
    /// real reason in the status).
    #[tokio::test]
    async fn a_wall_clock_set_back_does_not_hide_a_stale_anchor() {
        let recent = recorded_root(&["checkpoint_recent", "root"]);
        let (url, requests) = recorded_beacon(recovery_routes()).await;
        let (oracle, path) = recovery_oracle(url, recent, recording_time());
        let event: OptimisticUpdate<Spec> = parsed(&recorded("optimistic"));
        assert!(oracle.apply_event(event).await.unwrap_err().is::<NotBootstrapped>());
        oracle.tick().await.unwrap();
        let asked = requests.lock().unwrap().len();
        let slot = anchor_slot(oracle.store.lock().await.as_ref().unwrap());
        // Verified as long ago as the limit, by the monotonic clock ...
        *oracle.anchor_clock.lock().unwrap() = Some((slot, std::time::Instant::now(), MAX_CHECKPOINT_AGE + Duration::from_secs(1)));
        // ... while the wall clock was set back two days.
        oracle.set_now(recording_time() - Duration::from_secs(2 * 86_400));
        assert_eq!(oracle.slot_age(slot), Duration::ZERO);
        let error = oracle.tick().await.unwrap_err();
        assert!(error.is::<StaleCheckpoint>(), "{error:#}");
        assert!(oracle.store.lock().await.is_none());
        assert_eq!(requests.lock().unwrap().len(), asked);
        let _ = std::fs::remove_file(path);
    }

    /// The same for a store that is still present when a step begins: the
    /// step stops before any request.
    #[tokio::test]
    async fn a_stale_store_stops_the_next_step_before_any_request() {
        let recent = recorded_root(&["checkpoint_recent", "root"]);
        let (url, requests) = recorded_beacon(recovery_routes()).await;
        let (oracle, path) = recovery_oracle(url, recent, recording_time());
        oracle.tick().await.unwrap();
        let asked = requests.lock().unwrap().len();
        let anchor = at_slot(anchor_slot(oracle.store.lock().await.as_ref().unwrap()), 0);
        oracle.set_now(anchor + 2 * MAX_CHECKPOINT_AGE);
        let error = oracle.tick().await.unwrap_err();
        assert!(format!("{error:#}").contains("verified nothing newer"), "{error:#}");
        assert_eq!(requests.lock().unwrap().len(), asked);
        assert!(oracle.store.lock().await.is_none());
        let _ = std::fs::remove_file(path);
    }

    // --- Explicit recovery and background renewal (owner decisions, 4 December) ---

    /// A recovery endpoint answering `root` as its finalized block root, in
    /// the standard form or, with `bare`, as checkpointz does (no 0x prefix).
    async fn recovery_endpoint(root: B256, bare: bool) -> String {
        let text = if bare { hex::encode(root) } else { root.to_string() };
        let (url, _) = recorded_beacon(vec![("/eth/v1/beacon/blocks/finalized/root".into(),
            json!({"data": {"root": text}, "finalized": true}).to_string())]).await;
        url
    }

    fn endpoint(operator: &str, url: String) -> RecoveryEndpoint {
        RecoveryEndpoint { operator: operator.into(), url }
    }

    /// An oracle whose configured anchor (the period-1426 checkpoint) is stale
    /// at the recording time: its first step fails closed, "expired".
    async fn expired_oracle() -> (BeaconOracle, PathBuf, std::sync::Arc<Mutex<Vec<String>>>) {
        let (url, requests) = recorded_beacon(recovery_routes()).await;
        let (oracle, path) = recovery_oracle(url, recorded_root(&["checkpoint_old", "root"]), recording_time());
        assert!(oracle.tick().await.unwrap_err().is::<StaleCheckpoint>());
        (oracle, path, requests)
    }

    /// Three declared endpoints from different operators all name the same
    /// finalized root: a candidate is offered (verified against its bootstrap,
    /// within the age limit), nothing changes until the operator authorizes
    /// it, a wrong token changes nothing, and the authorized root becomes the
    /// anchor with its provenance and is walked forward like any other.
    #[tokio::test]
    async fn explicit_recovery_needs_three_operators_in_agreement_and_an_authorization() {
        let recent = recorded_root(&["checkpoint_recent", "root"]);
        let (oracle, path, requests) = expired_oracle().await;
        oracle.set_recovery_endpoints(vec![
            endpoint("ChainSafe", recovery_endpoint(recent, false).await),
            endpoint("PublicNode", recovery_endpoint(recent, false).await),
            endpoint("ethPandaOps", recovery_endpoint(recent, true).await),
        ]);
        let report = oracle.anchor_report().await;
        assert_eq!(report["state"], "expired", "{report}");
        assert_eq!(report["recovery"]["available"], true);

        let candidate = oracle.candidate_from_endpoints().await.unwrap();
        assert_eq!(candidate["root"], recent.to_string());
        assert_eq!(candidate["slot"], recorded_slot(&["checkpoint_recent", "block_slot"]));
        assert_eq!(candidate["source"], "endpoints");
        assert_eq!(candidate["answers"].as_array().unwrap().len(), 3);
        assert!(candidate["answers"].as_array().unwrap().iter().all(|a| a["root"] == recent.to_string()));
        // Offered, not used.
        assert!(oracle.store.lock().await.is_none());
        assert_eq!(oracle.anchor_report().await["state"], "expired");
        assert_eq!(oracle.anchor_report().await["candidate"]["token"], candidate["token"]);

        assert!(oracle.authorize_candidate("0123").await.is_err());
        assert!(oracle.store.lock().await.is_none());
        let authorized = oracle.authorize_candidate(candidate["token"].as_str().unwrap()).await.unwrap();
        assert!(authorized["lineage"].as_str().unwrap()
            .starts_with("operator-authorized unanimous finalized root from ChainSafe, PublicNode, ethPandaOps (endpoints)"), "{authorized}");
        assert_eq!(oracle.anchor_report().await["state"], "current");
        let (saved, lineage) = oracle.saved_checkpoint().unwrap();
        assert_eq!(saved, recent);
        assert!(lineage.starts_with("operator-authorized"));
        // Used once: the same token again is refused, and so is a new candidate while the anchor is current.
        assert!(oracle.authorize_candidate(candidate["token"].as_str().unwrap()).await.is_err());
        assert!(oracle.candidate_from_endpoints().await.unwrap_err().to_string().contains("has not expired"));
        // It is walked forward under the usual rules, to the canonical finalized block.
        let asked = requests.lock().unwrap().len();
        oracle.tick().await.unwrap();
        assert!(requests.lock().unwrap()[asked..].iter().any(|p| p.contains("/updates?start_period=1429&count=2")));
        assert_eq!(oracle.saved_checkpoint().unwrap().0, recorded_root(&["finality", "canonical_root_at_finalized_slot"]));
        let _ = std::fs::remove_file(path);
    }

    /// No candidate without unanimity of at least three different operators:
    /// one endpoint naming another root, one not answering, or two endpoints
    /// of the same operator all refuse. Nothing is offered in any case.
    #[tokio::test]
    async fn explicit_recovery_refuses_disagreement_silence_and_too_few_operators() {
        let recent = recorded_root(&["checkpoint_recent", "root"]);
        let other = recorded_root(&["checkpoint_old", "root"]);
        let (oracle, path, _) = expired_oracle().await;
        let refused = |endpoints: Vec<RecoveryEndpoint>| {
            let oracle = &oracle;
            async move {
                oracle.set_recovery_endpoints(endpoints);
                let error = format!("{:#}", oracle.candidate_from_endpoints().await.unwrap_err());
                assert!(oracle.anchor_report().await["candidate"].is_null());
                error
            }
        };
        let disagree = refused(vec![
            endpoint("ChainSafe", recovery_endpoint(recent, false).await),
            endpoint("PublicNode", recovery_endpoint(recent, false).await),
            endpoint("ethPandaOps", recovery_endpoint(other, true).await),
        ]).await;
        assert!(disagree.contains("did not all name the same finalized root"), "{disagree}");
        let (silent, _) = recorded_beacon(vec![]).await;
        let silence = refused(vec![
            endpoint("ChainSafe", recovery_endpoint(recent, false).await),
            endpoint("PublicNode", recovery_endpoint(recent, false).await),
            endpoint("ethPandaOps", silent),
        ]).await;
        assert!(silence.contains("did not all name the same finalized root"), "{silence}");
        let few = refused(vec![
            endpoint("ChainSafe", recovery_endpoint(recent, false).await),
            endpoint("chainsafe ", recovery_endpoint(recent, false).await),
            endpoint("PublicNode", recovery_endpoint(recent, false).await),
        ]).await;
        assert!(few.contains("from different operators"), "{few}");
        assert_eq!(oracle.anchor_report().await["recovery"]["available"], false);
        assert!(oracle.store.lock().await.is_none());
        let _ = std::fs::remove_file(path);
    }

    /// A root the operator brings (for example one the paired guardian phone
    /// signed, checked by the app) is verified like any candidate: its
    /// bootstrap must match it and it must be within the age limit; its
    /// provenance is kept. Unknown, stale or unlabelled roots are refused.
    #[tokio::test]
    async fn a_root_the_operator_brings_is_verified_before_it_can_be_authorized() {
        let recent = recorded_root(&["checkpoint_recent", "root"]);
        let (oracle, path, _) = expired_oracle().await;
        assert!(oracle.candidate_from_root(B256::repeat_byte(7), "guardian phone").await.is_err());
        let stale = oracle.candidate_from_root(recorded_root(&["checkpoint_old", "root"]), "guardian phone").await.unwrap_err();
        assert!(stale.is::<StaleCheckpoint>(), "{stale:#}");
        assert!(oracle.candidate_from_root(recent, "  ").await.is_err());
        assert!(oracle.candidate_from_root(recent, "line\nbreak").await.is_err());
        let candidate = oracle.candidate_from_root(recent, "guardian phone 0x1111 of wallet Test").await.unwrap();
        assert_eq!(candidate["source"], "operator");
        // A candidate not authorized in time is gone.
        if let Some(old) = std::time::Instant::now().checked_sub(CANDIDATE_TTL + Duration::from_secs(1)) {
            oracle.candidate.lock().unwrap().as_mut().unwrap().created = old;
            assert!(oracle.authorize_candidate(candidate["token"].as_str().unwrap()).await.is_err());
            assert!(oracle.store.lock().await.is_none());
        }
        let candidate = oracle.candidate_from_root(recent, "guardian phone 0x1111 of wallet Test").await.unwrap();
        oracle.authorize_candidate(candidate["token"].as_str().unwrap()).await.unwrap();
        assert!(oracle.saved_checkpoint().unwrap().1.starts_with("operator-authorized guardian phone 0x1111 of wallet Test (operator)"));
        let _ = std::fs::remove_file(path);
    }

    /// Background renewal: one step from the saved anchor under the light
    /// client's rules, saving the newer finalized checkpoint with its lineage.
    /// A stale saved anchor is refused and left as it is; with none, nothing
    /// is trusted (never first use).
    #[tokio::test]
    async fn background_renewal_walks_a_saved_anchor_forward_and_never_replaces_a_stale_one() {
        let (url, _) = recorded_beacon(recovery_routes()).await;
        let renewer = |saved: Option<(B256, &str)>, first_use: bool| {
            let path = std::env::temp_dir().join(format!("beacon-renewal-{}", rand::random::<u64>()));
            if let Some((root, lineage)) = saved {
                std::fs::write(&path, format!("{root}\n{lineage}\n")).unwrap();
            }
            let oracle = BeaconOracle::new(url.clone(), &[],
                crate::net::Egress::direct().client(crate::net::Purpose::Beacon, Duration::from_secs(5)),
                Network::sepolia(), None, path.clone(), first_use).unwrap();
            oracle.set_now(recording_time());
            (oracle, path)
        };
        let (oracle, path) = renewer(Some((recorded_root(&["checkpoint_recent", "root"]), "first use of example.org")), false);
        let renewed = oracle.renew_once().await.unwrap();
        assert_eq!(renewed["finalized_slot"], recorded_slot(&["finality", "finalized_slot"]));
        assert_eq!(oracle.saved_checkpoint(),
            Some((recorded_root(&["finality", "canonical_root_at_finalized_slot"]), "first use of example.org".to_owned())));
        let _ = std::fs::remove_file(path);

        let old = recorded_root(&["checkpoint_old", "root"]);
        let (oracle, path) = renewer(Some((old, "configured")), false);
        assert!(oracle.renew_once().await.unwrap_err().is::<StaleCheckpoint>());
        assert_eq!(oracle.saved_checkpoint(), Some((old, "configured".to_owned())));
        let _ = std::fs::remove_file(path);

        let (oracle, path) = renewer(None, false);
        assert!(format!("{:#}", oracle.renew_once().await.unwrap_err()).contains("no trust checkpoint"));
        assert!(!path.exists());
        let (oracle, _) = renewer(None, true);
        assert!(oracle.renew_once().await.unwrap_err().to_string().contains("never trusts an endpoint on first use"));
    }

    #[test]
    fn recovery_endpoints_must_be_https_named_and_on_distinct_hosts() {
        let ok = |url: &str| endpoint("Operator", url.into());
        assert!(validate_recovery_endpoints(&[ok("https://a.example"), ok("https://b.example"), ok("http://127.0.0.1:9")]).is_ok());
        assert!(validate_recovery_endpoints(&[ok("http://a.example")]).is_err());
        assert!(validate_recovery_endpoints(&[ok("https://a.example"), ok("https://A.example/path")]).is_err());
        assert!(validate_recovery_endpoints(&[endpoint(" ", "https://a.example".into())]).is_err());
    }
}
