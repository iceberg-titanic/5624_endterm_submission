//! Peer scores, and the saved peers that served verified block access lists.
//!
//! Public Sepolia nodes are often full and drop new sessions with
//! `TooManyPeers`, so finding an eth/71 peer that serves block access lists can
//! take minutes. Peers that did serve verified data are saved, added as
//! trusted peers (redialed with a shorter backoff and not limited by our
//! outbound slots), and dialed first at the next start.
//!
//! Every peer we ask is scored (success rate times a latency weight). Requests
//! go to the best peers, with some random choice so new peers keep being
//! tried; a peer that keeps failing is skipped for a growing time (B2), and a
//! saved peer that keeps failing loses its trusted status (A2). Scores only
//! decide whom to ask first: every header and block access list is still
//! hash-checked, so peers can withhold data but never forge it.
use alloy_primitives::B512;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_PEERS: usize = 32;
/// Saved peers per /16 (IPv4) or /32 (IPv6) range: a few colluding hosts
/// cannot fill the whole set (eclipse resistance).
const MAX_PER_RANGE: usize = 4;
/// Repeat records only refresh the file this often.
const SAVE_EVERY: Duration = Duration::from_secs(300);
/// Consecutive failures after which a saved peer is no longer trusted.
pub const REVOKE_AFTER_FAILURES: u32 = 5;
/// A trusted peer with no success for this long is no longer trusted.
pub const REVOKE_AFTER_SILENCE: Duration = Duration::from_secs(24 * 3600);
/// Share of requests sent to a random peer instead of the best one.
const EXPLORE: f64 = 0.2;
/// Latency samples kept per peer (for the hedge delay).
const SAMPLES: usize = 50;
/// The hedge delay is the peer's p95 once it has this many samples.
const MIN_SAMPLES: usize = 20;
const DEFAULT_HEDGE: Duration = Duration::from_millis(500);
const MIN_HEDGE: Duration = Duration::from_millis(250);
const MAX_HEDGE: Duration = Duration::from_secs(2);
const MAX_PENALTY: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub address: SocketAddr,
    /// Unix seconds of the last verified answer.
    pub last_good: u64,
    /// Verified answers served.
    #[serde(alias = "served")]
    pub successes: u64,
    #[serde(default)]
    pub failures: u64,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default)]
    pub ewma_latency_ms: Option<f64>,
    /// Unix seconds of the last failure.
    #[serde(default)]
    pub last_failure: u64,
    /// eth protocol version of the session.
    #[serde(default)]
    pub protocol: u8,
    /// Seconds this peer has been trusted, while we were running, without a
    /// verified answer (kept across restarts for the 24 h rule).
    #[serde(default)]
    pub silent_s: u64,
}

/// In-memory statistics of one peer.
#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub successes: u64,
    pub failures: u64,
    pub consecutive_failures: u32,
    pub ewma_ms: Option<f64>,
    latencies: VecDeque<u32>,
    /// Skipped when choosing whom to ask until then (B2).
    penalty_until: Option<Instant>,
    /// When the peer was made trusted in this run (for the 24 h rule).
    trusted_since: Option<Instant>,
}

impl Stats {
    /// Success rate (Laplace-smoothed, so new peers score 0.5) times a
    /// latency weight that halves at one second.
    pub fn score(&self) -> f64 {
        let rate = (self.successes as f64 + 1.0) / ((self.successes + self.failures) as f64 + 2.0);
        let latency = self.ewma_ms.unwrap_or(500.0);
        rate * 1000.0 / (1000.0 + latency)
    }

    fn penalized(&self, now: Instant) -> bool {
        self.penalty_until.is_some_and(|until| now < until)
    }
}

#[derive(Default, Serialize, Deserialize)]
struct File {
    peers: BTreeMap<B512, Entry>,
}

struct State {
    file: File,
    saved_at: Option<Instant>,
    stats: HashMap<B512, Stats>,
}

pub struct GoodPeers {
    path: PathBuf,
    state: Mutex<State>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// The /16 (IPv4) or /32 (IPv6) range of an address.
fn range(address: &SocketAddr) -> Vec<u8> {
    match address.ip() {
        IpAddr::V4(ip) => ip.octets()[..2].to_vec(),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => v4.octets()[..2].to_vec(),
            None => ip.octets()[..4].to_vec(),
        },
    }
}

impl GoodPeers {
    /// Loads the saved peers; a missing or unreadable file starts empty.
    /// Saved statistics seed the in-memory scores.
    pub fn load(path: &Path) -> Self {
        let file: File = match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_else(|error| {
                tracing::warn!(%error, path = %path.display(), "Ignoring unreadable good peer file");
                File::default()
            }),
            Err(_) => File::default(),
        };
        let stats = file
            .peers
            .iter()
            .map(|(id, entry)| {
                (*id, Stats {
                    successes: entry.successes,
                    failures: entry.failures,
                    consecutive_failures: entry.consecutive_failures,
                    ewma_ms: entry.ewma_latency_ms,
                    ..Default::default()
                })
            })
            .collect();
        Self {
            path: path.to_owned(),
            state: Mutex::new(State { file, saved_at: None, stats }),
        }
    }

    #[cfg(test)]
    pub fn entries(&self) -> Vec<(B512, Entry)> {
        let state = self.state.lock().unwrap();
        state.file.peers.iter().map(|(id, entry)| (*id, entry.clone())).collect()
    }

    /// Saved peers, best score first.
    pub fn best(&self) -> Vec<(B512, Entry)> {
        let state = self.state.lock().unwrap();
        let mut entries: Vec<_> = state.file.peers.iter().map(|(id, entry)| (*id, entry.clone())).collect();
        let score = |id: &B512| state.stats.get(id).map(Stats::score).unwrap_or(0.0);
        entries.sort_by(|a, b| score(&b.0).total_cmp(&score(&a.0)));
        entries
    }

    pub fn len(&self) -> usize {
        self.state.lock().unwrap().file.peers.len()
    }

    pub fn stats(&self, peer: B512) -> Option<Stats> {
        self.state.lock().unwrap().stats.get(&peer).cloned()
    }

    /// Orders `candidates` for a request: best score first, peers in a
    /// penalty last (they are still asked when nobody else is left), and with
    /// probability EXPLORE a random peer first so new peers get tried.
    pub fn order(&self, candidates: Vec<B512>) -> Vec<B512> {
        let state = self.state.lock().unwrap();
        let now = Instant::now();
        let default = Stats::default();
        let key = |peer: &B512| {
            let stats = state.stats.get(peer).unwrap_or(&default);
            (stats.penalized(now), -stats.score())
        };
        let mut ordered = candidates;
        ordered.sort_by(|a, b| {
            let (pa, sa) = key(a);
            let (pb, sb) = key(b);
            pa.cmp(&pb).then(sa.total_cmp(&sb))
        });
        let mut rng = rand::rng();
        let available = ordered.iter().filter(|peer| !key(peer).0).count();
        if available > 1 && rng.random_bool(EXPLORE) {
            let pick = rng.random_range(1..available);
            ordered.swap(0, pick);
        }
        ordered
    }

    /// How long to wait for `peer` before also asking the next peer (B1):
    /// 500 ms until it has 20 samples, then its p95, within 250 ms..2 s.
    pub fn hedge_delay(&self, peer: B512) -> Duration {
        let state = self.state.lock().unwrap();
        let Some(stats) = state.stats.get(&peer).filter(|stats| stats.latencies.len() >= MIN_SAMPLES) else {
            return DEFAULT_HEDGE;
        };
        let mut sorted: Vec<u32> = stats.latencies.iter().copied().collect();
        sorted.sort_unstable();
        let p95 = sorted[((sorted.len() - 1) as f64 * 0.95).round() as usize];
        Duration::from_millis(p95 as u64).clamp(MIN_HEDGE, MAX_HEDGE)
    }

    /// A verified answer from `peer` after `latency`.
    pub fn success(&self, peer: B512, latency: Duration) {
        let mut state = self.state.lock().unwrap();
        let ms = latency.as_secs_f64() * 1000.0;
        let stats = state.stats.entry(peer).or_default();
        stats.successes += 1;
        stats.consecutive_failures = 0;
        stats.penalty_until = None;
        stats.ewma_ms = Some(stats.ewma_ms.map_or(ms, |old| old * 0.8 + ms * 0.2));
        stats.latencies.push_back(ms.min(u32::MAX as f64) as u32);
        if stats.latencies.len() > SAMPLES {
            stats.latencies.pop_front();
        }
        let snapshot = stats.clone();
        if let Some(entry) = state.file.peers.get_mut(&peer) {
            entry.successes = snapshot.successes;
            entry.consecutive_failures = 0;
            entry.ewma_latency_ms = snapshot.ewma_ms;
            entry.silent_s = 0;
        }
    }

    /// No answer, or an answer that failed verification. The peer is
    /// skipped for min(2^n s, 30 s) plus up to 20% jitter (B2). Returns true
    /// when a saved peer just reached REVOKE_AFTER_FAILURES and was dropped
    /// from the saved set (the caller revokes its trusted status).
    pub fn failure(&self, peer: B512) -> bool {
        let mut state = self.state.lock().unwrap();
        let stats = state.stats.entry(peer).or_default();
        stats.failures += 1;
        stats.consecutive_failures += 1;
        let base = Duration::from_secs(1u64 << stats.consecutive_failures.min(5)).min(MAX_PENALTY);
        let jitter = base.mul_f64(rand::rng().random_range(0.0..0.2));
        stats.penalty_until = Some(Instant::now() + base + jitter);
        let (failures, consecutive) = (stats.failures, stats.consecutive_failures);
        let revoke = match state.file.peers.get_mut(&peer) {
            Some(entry) => {
                entry.failures = failures;
                entry.consecutive_failures = consecutive;
                entry.last_failure = now();
                consecutive >= REVOKE_AFTER_FAILURES
            }
            None => false,
        };
        if revoke {
            state.file.peers.remove(&peer);
            self.save(&mut state);
        }
        revoke
    }

    /// Notes that `peer` was made trusted now (for the 24 h rule).
    pub fn trusted(&self, peer: B512) {
        let mut state = self.state.lock().unwrap();
        state.stats.entry(peer).or_default().trusted_since = Some(Instant::now());
    }

    /// Adds `elapsed` running time to every saved peer trusted in this run,
    /// and drops (returns, for the caller to revoke) those that have gone
    /// REVOKE_AFTER_SILENCE of running time without a verified answer. The
    /// count survives restarts; our own downtime does not count.
    pub fn sweep(&self, elapsed: Duration) -> Vec<B512> {
        let mut state = self.state.lock().unwrap();
        let State { file, stats, .. } = &mut *state;
        let mut silent = Vec::new();
        for (id, entry) in file.peers.iter_mut() {
            if stats.get(id).is_some_and(|stats| stats.trusted_since.is_some()) {
                entry.silent_s += elapsed.as_secs();
            }
            if entry.silent_s >= REVOKE_AFTER_SILENCE.as_secs() {
                silent.push(*id);
            }
        }
        for id in &silent {
            file.peers.remove(id);
        }
        if !silent.is_empty() || !elapsed.is_zero() {
            self.save(&mut state);
        }
        silent
    }

    /// Records a verified answer from `peer` reachable at `address` and keeps
    /// it as a saved peer; returns true for a newly saved peer. A full range
    /// or a full set replaces its lowest-scored peer only for a better one.
    pub fn record(&self, peer: B512, address: SocketAddr, protocol: u8) -> bool {
        let mut state = self.state.lock().unwrap();
        let new = !state.file.peers.contains_key(&peer);
        let score = |state: &State, id: &B512| state.stats.get(id).map(Stats::score).unwrap_or(0.0);
        if new {
            let mine = score(&state, &peer);
            // The weakest saved peer in the same range, if the range is full.
            let same_range: Vec<B512> = state
                .file
                .peers
                .iter()
                .filter(|(_, entry)| range(&entry.address) == range(&address))
                .map(|(id, _)| *id)
                .collect();
            let mut evict = None;
            if same_range.len() >= MAX_PER_RANGE {
                let weakest = *same_range.iter().min_by(|a, b| score(&state, a).total_cmp(&score(&state, b))).expect("full range");
                if score(&state, &weakest) >= mine {
                    return false;
                }
                evict = Some(weakest);
            } else if state.file.peers.len() >= MAX_PEERS {
                let weakest = *state
                    .file
                    .peers
                    .keys()
                    .min_by(|a, b| score(&state, a).total_cmp(&score(&state, b)))
                    .expect("full set");
                if score(&state, &weakest) >= mine {
                    return false;
                }
                evict = Some(weakest);
            }
            if let Some(id) = evict {
                state.file.peers.remove(&id);
            }
        }
        let stats = state.stats.get(&peer).cloned().unwrap_or_default();
        let entry = state.file.peers.entry(peer).or_insert(Entry {
            address,
            last_good: 0,
            successes: 0,
            failures: 0,
            consecutive_failures: 0,
            ewma_latency_ms: None,
            last_failure: 0,
            protocol,
            silent_s: 0,
        });
        entry.address = address;
        entry.last_good = now();
        entry.protocol = protocol;
        entry.successes = stats.successes.max(entry.successes);
        entry.failures = stats.failures.max(entry.failures);
        entry.consecutive_failures = stats.consecutive_failures;
        entry.ewma_latency_ms = stats.ewma_ms.or(entry.ewma_latency_ms);
        if new || state.saved_at.is_none_or(|at| at.elapsed() >= SAVE_EVERY) {
            self.save(&mut state);
        }
        new
    }

    fn save(&self, state: &mut State) {
        if let Err(error) = save(&self.path, &state.file) {
            tracing::warn!(%error, "Could not save good peers");
        }
        state.saved_at = Some(Instant::now());
    }
}

fn save(path: &Path, file: &File) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    // Write then rename, so a crash never leaves a truncated file.
    let temporary = path.with_extension("json.tmp");
    std::fs::write(&temporary, serde_json::to_vec_pretty(file)?)?;
    std::fs::rename(&temporary, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> PathBuf {
        std::env::temp_dir().join(format!("good-peers-{}.json", rand::random::<u64>()))
    }

    fn address(a: u8, b: u8) -> SocketAddr {
        SocketAddr::from(([a, b, 0, 7], 30303))
    }

    #[test]
    fn peers_are_saved_reloaded_and_bounded() {
        let path = temp();
        let peers = GoodPeers::load(&path);
        assert!(peers.record(B512::repeat_byte(1), address(203, 0), 71));
        assert!(!peers.record(B512::repeat_byte(1), address(203, 0), 71));
        let reloaded = GoodPeers::load(&path);
        let entries = reloaded.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].1.address, address(203, 0));
        assert_eq!(entries[0].1.protocol, 71);
        // Distinct ranges: the set stops at MAX_PEERS.
        for byte in 2..=(MAX_PEERS as u8 + 5) {
            peers.success(B512::repeat_byte(byte), Duration::from_millis(100));
            peers.record(B512::repeat_byte(byte), address(10, byte), 71);
        }
        assert_eq!(peers.len(), MAX_PEERS);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_previous_file_format_still_loads() {
        let path = temp();
        let id = B512::repeat_byte(1);
        let old = format!(r#"{{"peers":{{"{id}":{{"address":"203.0.113.7:30303","last_good":5,"served":9}}}}}}"#);
        std::fs::write(&path, old).unwrap();
        let peers = GoodPeers::load(&path);
        assert_eq!(peers.entries()[0].1.successes, 9);
        assert_eq!(peers.stats(B512::repeat_byte(1)).unwrap().successes, 9);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_damaged_file_starts_empty() {
        let path = temp();
        std::fs::write(&path, b"{not json").unwrap();
        assert_eq!(GoodPeers::load(&path).len(), 0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn at_most_four_saved_peers_share_a_range_and_better_ones_replace_the_weakest() {
        let path = temp();
        let peers = GoodPeers::load(&path);
        for byte in 1..=4u8 {
            peers.success(B512::repeat_byte(byte), Duration::from_millis(400));
            assert!(peers.record(B512::repeat_byte(byte), address(198, 51), 71));
        }
        // A fifth peer in 198.51/16 that is no better is not saved.
        peers.success(B512::repeat_byte(5), Duration::from_millis(400));
        assert!(!peers.record(B512::repeat_byte(5), address(198, 51), 71));
        assert_eq!(peers.len(), 4);
        // A clearly better one replaces the weakest of the range.
        peers.failure(B512::repeat_byte(1));
        for _ in 0..5 {
            peers.success(B512::repeat_byte(6), Duration::from_millis(50));
        }
        assert!(peers.record(B512::repeat_byte(6), address(198, 51), 71));
        let saved: Vec<B512> = peers.entries().into_iter().map(|(id, _)| id).collect();
        assert!(saved.contains(&B512::repeat_byte(6)) && !saved.contains(&B512::repeat_byte(1)));
        // Other ranges are unaffected.
        assert!(peers.record(B512::repeat_byte(7), address(192, 0), 71));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn failures_penalize_order_and_revoke_saved_peers() {
        let path = temp();
        let peers = GoodPeers::load(&path);
        let (good, bad) = (B512::repeat_byte(1), B512::repeat_byte(2));
        peers.success(good, Duration::from_millis(100));
        assert!(peers.record(bad, address(203, 0), 71));
        // A penalized peer goes last, whatever the random exploration does.
        assert!(!peers.failure(bad));
        for _ in 0..20 {
            assert_eq!(peers.order(vec![bad, good]), vec![good, bad]);
        }
        // Alone, it is still asked.
        assert_eq!(peers.order(vec![bad]), vec![bad]);
        for _ in 1..REVOKE_AFTER_FAILURES - 1 {
            assert!(!peers.failure(bad));
        }
        assert!(peers.failure(bad), "the fifth consecutive failure revokes");
        assert_eq!(peers.len(), 0);
        assert!(GoodPeers::load(&path).entries().is_empty(), "revocation is saved");
        // A success clears the penalty.
        peers.success(bad, Duration::from_millis(100));
        assert!(!peers.stats(bad).unwrap().penalized(Instant::now()));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn silence_counts_running_time_across_restarts_and_revokes_after_24_hours() {
        let path = temp();
        let peers = GoodPeers::load(&path);
        let (quiet, answering, untrusted) = (B512::repeat_byte(1), B512::repeat_byte(2), B512::repeat_byte(3));
        for (peer, range) in [(quiet, 1), (answering, 2), (untrusted, 3)] {
            assert!(peers.record(peer, address(203, range), 71));
        }
        peers.trusted(quiet);
        peers.trusted(answering);
        assert!(peers.sweep(Duration::from_secs(20 * 3600)).is_empty());
        peers.success(answering, Duration::from_millis(100));
        // The next periodic sweep (every 10 minutes) saves the counts.
        assert!(peers.sweep(Duration::from_secs(600)).is_empty());
        // A restart: the count is kept, downtime is not added.
        let restarted = GoodPeers::load(&path);
        restarted.trusted(quiet);
        restarted.trusted(answering);
        assert_eq!(restarted.sweep(Duration::from_secs(5 * 3600)), vec![quiet]);
        // The answering peer was reset by its success; the untrusted one never counts.
        let left: Vec<B512> = restarted.entries().into_iter().map(|(id, _)| id).collect();
        assert!(left.contains(&answering) && left.contains(&untrusted) && !left.contains(&quiet));
        assert!(GoodPeers::load(&path).entries().iter().all(|(id, _)| *id != quiet), "saved");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn penalties_grow_and_are_capped() {
        let peers = GoodPeers::load(&temp());
        let peer = B512::repeat_byte(3);
        for n in 1..=8u32 {
            peers.failure(peer);
            let length = peers.stats(peer).unwrap().penalty_until.unwrap().saturating_duration_since(Instant::now());
            // min(2^n s, 30 s) plus 0-20% jitter.
            let base = Duration::from_secs(1u64 << n.min(5)).min(MAX_PENALTY);
            let slack = Duration::from_millis(50);
            assert!(length + slack >= base && length <= base.mul_f64(1.2) + slack, "n={n}: {length:?} vs {base:?}");
        }
    }

    #[test]
    fn exploration_sometimes_tries_another_available_peer_first() {
        let peers = GoodPeers::load(&temp());
        let (best, other) = (B512::repeat_byte(1), B512::repeat_byte(2));
        for _ in 0..5 {
            peers.success(best, Duration::from_millis(50));
        }
        let firsts: Vec<B512> = (0..400).map(|_| peers.order(vec![other, best])[0]).collect();
        let explored = firsts.iter().filter(|first| **first == other).count();
        // About 20%; bounds wide enough to never flake.
        assert!((30..=140).contains(&explored), "{explored}");
    }

    #[test]
    fn hedge_delay_uses_p95_after_twenty_samples_within_bounds() {
        let peers = GoodPeers::load(&temp());
        let peer = B512::repeat_byte(4);
        assert_eq!(peers.hedge_delay(peer), DEFAULT_HEDGE);
        for ms in 1..=19u64 {
            peers.success(peer, Duration::from_millis(ms * 50));
        }
        assert_eq!(peers.hedge_delay(peer), DEFAULT_HEDGE, "19 samples are not enough");
        peers.success(peer, Duration::from_millis(1000));
        // p95 of 50..=950 and 1000 ms.
        assert_eq!(peers.hedge_delay(peer), Duration::from_millis(950));
        let fast = B512::repeat_byte(5);
        for _ in 0..20 {
            peers.success(fast, Duration::from_millis(10));
        }
        assert_eq!(peers.hedge_delay(fast), MIN_HEDGE);
        let slow = B512::repeat_byte(6);
        for _ in 0..20 {
            peers.success(slow, Duration::from_secs(5));
        }
        assert_eq!(peers.hedge_delay(slow), MAX_HEDGE);
    }
}
