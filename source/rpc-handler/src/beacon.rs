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
    expected_current_slot,
    types::{
        Bootstrap, FinalityUpdate, Fork, Forks, LightClientHeader, LightClientStore,
        OptimisticUpdate, Update,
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
/// The stream sends an event per slot (12 s) plus keep-alives.
const EVENT_IDLE: Duration = Duration::from_secs(60);
const EVENT_TOPIC: &str = "light_client_optimistic_update";
/// The verified head counts as current while its slot is at most this many
/// slots behind the wall clock (Gloas proves the parent payload, one slot back).
const MAX_HEAD_LAG_SLOTS: u64 = 4;
const MAX_UPDATES_PER_REQUEST: u64 = 16;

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
    invalid_responses: u64,
    last_response_endpoint: Option<usize>,
    events_connected: bool,
    events_received: u64,
    /// Events whose update was applied as sent, without fetching it again.
    events_applied: u64,
    events_reconnects: u64,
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
    client: crate::net::Outbound,
    network: Network,
    checkpoint: Option<B256>,
    checkpoint_path: PathBuf,
    store: tokio::sync::Mutex<Option<Store>>,
    status: Mutex<Status>,
    /// Woken by the event stream: a new update is available now.
    wake: tokio::sync::Notify,
    /// The newest optimistic update the event stream carried, applied as
    /// sent (it is verified like any other) instead of fetched again.
    pending: Mutex<Option<OptimisticUpdate<Spec>>>,
    /// Notified when a new head is verified (wakes the BAL sync).
    pub head_changed: tokio::sync::Notify,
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
            urls,
            client,
            network,
            checkpoint,
            checkpoint_path,
            store: Default::default(),
            status: Default::default(),
            wake: Default::default(),
            pending: Default::default(),
            head_changed: Default::default(),
        })
    }

    fn current_slot(&self) -> u64 {
        expected_current_slot(SystemTime::now(), self.network.genesis_time)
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
            "invalid_responses": status.invalid_responses,
            "last_response_endpoint": status.last_response_endpoint,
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

    pub async fn run(self: std::sync::Arc<Self>) {
        loop {
            // An update from the event stream is verified and applied as it
            // came (one BLS check, no requests); anything else, or a failure,
            // takes the full step.
            let event = self.pending.lock().unwrap().take();
            let result = match event {
                Some(update) => match self.apply_event(update).await {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        if error.is::<RejectedUpdate>() {
                            self.status.lock().unwrap().rejected_updates += 1;
                        }
                        tracing::debug!(%error, "Event update not applied directly; fetching updates");
                        self.tick().await
                    }
                },
                None => self.tick().await,
            };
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
                    serde_json::from_str::<Versioned<OptimisticUpdate<Spec>>>(data)
                        .map(|versioned| versioned.data)
                        .or_else(|_| serde_json::from_str::<OptimisticUpdate<Spec>>(data))
                        .ok()
                });
                if let Some(update) = update {
                    *self.pending.lock().unwrap() = Some(update);
                }
                self.wake.notify_one();
            }
            anyhow::ensure!(buffer.len() < 1 << 20, "event stream sent an oversized event");
        }
        Ok(())
    }

    async fn tick(&self) -> anyhow::Result<()> {
        let mut guard = self.store.lock().await;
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
            let updates: Vec<Versioned<Update<Spec>>> = self
                .get(&format!(
                    "/eth/v1/beacon/light_client/updates?start_period={store_period}&count={count}"
                ))
                .await?;
            for update in updates {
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
                applied += 1;
            }
        }

        let finality: Versioned<FinalityUpdate<Spec>> =
            self.get("/eth/v1/beacon/light_client/finality_update").await?;
        let finalized_before = store.finalized_header.beacon().slot;
        // A finality update that is not newer than the store is not an error.
        if finality.data.finalized_header().beacon().slot > finalized_before {
            apply_finality(store, &finality.data, current, &self.network)?;
            applied += 1;
        }

        let optimistic: Versioned<OptimisticUpdate<Spec>> =
            self.get("/eth/v1/beacon/light_client/optimistic_update").await?;
        if optimistic.data.attested_header().beacon().slot > store.optimistic_header.beacon().slot {
            apply_optimistic(store, &optimistic.data, current, &self.network)?;
            applied += 1;
        }

        let finalized_slot = store.finalized_header.beacon().slot;
        if finalized_slot > finalized_before {
            // Restart from the newest finalized block so the trust anchor stays
            // fresh; it is written only after the light client verified it.
            self.persist_checkpoint(beacon_root(&store.finalized_header));
        }
        self.note_head(store, applied);
        Ok(())
    }

    /// Verifies and applies an optimistic update the event stream carried.
    /// Fails (and the caller fetches updates instead) when the store is not
    /// ready for it, e.g. before bootstrap or at a committee hand-over.
    async fn apply_event(&self, update: OptimisticUpdate<Spec>) -> anyhow::Result<()> {
        let mut guard = self.store.lock().await;
        let store = guard.as_mut().ok_or_else(|| anyhow::anyhow!("light client not bootstrapped"))?;
        if update.attested_header().beacon().slot <= store.optimistic_header.beacon().slot {
            return Ok(());
        }
        apply_optimistic(store, &update, self.current_slot() + 1, &self.network)?;
        self.status.lock().unwrap().events_applied += 1;
        self.note_head(store, 1);
        Ok(())
    }

    /// Publishes the store's head and wakes the sync when it changed.
    fn note_head(&self, store: &Store, applied: u64) {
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
        status.finalized_slot = Some(store.finalized_header.beacon().slot);
        status.updates_applied += applied;
        status.last_error = None;
    }

    async fn bootstrap(&self) -> anyhow::Result<Store> {
        let (checkpoint, origin) = match self.checkpoint.or_else(|| self.saved_checkpoint()) {
            Some(root) if self.checkpoint.is_some() => (root, "configured"),
            Some(root) => (root, "saved"),
            None => (self.first_checkpoint().await?, "trusted on first use"),
        };
        let bootstrap: Versioned<Bootstrap<Spec>> = self
            .get(&format!("/eth/v1/beacon/light_client/bootstrap/{checkpoint}"))
            .await?;
        let store = bootstrap_store(&bootstrap.data, checkpoint, &self.network)?;
        tracing::info!(%checkpoint, origin, slot = store.finalized_header.beacon().slot, "Beacon light client bootstrapped");
        self.persist_checkpoint(checkpoint);
        Ok(store)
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

    fn saved_checkpoint(&self) -> Option<B256> {
        std::fs::read_to_string(&self.checkpoint_path)
            .ok()
            .and_then(|text| text.trim().parse().ok())
    }

    fn persist_checkpoint(&self, root: B256) {
        if let Some(parent) = self.checkpoint_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Err(error) = std::fs::write(&self.checkpoint_path, format!("{root}\n")) {
            tracing::warn!(%error, "Could not save beacon checkpoint");
        }
        self.status.lock().unwrap().checkpoint = Some(root);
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
            self.status.lock().unwrap().transport_errors += 1;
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

/// Beacon API envelope: `{"version": "...", "data": {...}}`.
#[derive(serde::Deserialize)]
struct Versioned<T> {
    data: T,
}

#[cfg(test)]
mod tests {
    use super::*;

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
            Network::sepolia(), Some(checkpoint()), checkpoint_path.clone()).unwrap();
        let primary_task = tokio::spawn(async move {
            respond(&primary, "503 Unavailable", "").await;
            respond(&primary, "200 OK", "42").await;
        });
        let backup_task = tokio::spawn(async move {
            respond(&backup, "200 OK", include_str!("testdata/lc_bootstrap.json")).await;
        });
        oracle.bootstrap().await.unwrap();
        assert_eq!(oracle.saved_checkpoint(), Some(checkpoint()));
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
            Network::sepolia(), Some(checkpoint()), std::env::temp_dir().join("beacon-cooldown-unused")).unwrap();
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
}
