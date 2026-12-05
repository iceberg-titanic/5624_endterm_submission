//! Attributes every second without verified serving to one cause, and measures
//! how often a protocol had no usable supplier and how much the SNAP and
//! header/BAL peer pools overlap.
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::Mutex,
    time::{Duration, Instant},
};

/// Why serving is, or is not, available in one sampled second.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cause {
    Serving,
    /// No peer session at all (discovery and dialing are not yet separated).
    NoPeers,
    /// The consensus-verified head is missing or too old.
    BeaconStale,
    /// Sessions exist and the consensus head is fresh, but the execution head is
    /// not applied: header or access-list retrieval is failing.
    NoHeadOrBal,
    /// Applied state is behind the consensus head by more than the serving bound.
    AppliedLag,
    /// A state integrity check failed and serving is blocked.
    Quarantine,
}

impl Cause {
    pub fn name(self) -> &'static str {
        match self {
            Self::Serving => "serving",
            Self::NoPeers => "no_peers",
            Self::BeaconStale => "beacon_stale",
            Self::NoHeadOrBal => "no_header_or_bal",
            Self::AppliedLag => "applied_lag",
            Self::Quarantine => "integrity_quarantine",
        }
    }
}

/// What one sample observed.
pub struct Inputs {
    pub eth_peers: usize,
    pub snap_peers: usize,
    /// `Ok` when a request at the read lag class would be served.
    pub freshness: Result<(), &'static str>,
    /// `None` when the head is not consensus-verified at all.
    pub consensus_head_fresh: Option<bool>,
    /// Peers present in both pools.
    pub shared_peers: usize,
}

pub fn classify(inputs: &Inputs) -> Cause {
    match inputs.freshness {
        Ok(()) => Cause::Serving,
        Err("integrity_quarantine") => Cause::Quarantine,
        _ if inputs.eth_peers == 0 => Cause::NoPeers,
        _ if inputs.consensus_head_fresh == Some(false) => Cause::BeaconStale,
        Err("lag") => Cause::AppliedLag,
        _ => Cause::NoHeadOrBal,
    }
}

#[derive(Default)]
struct Streak {
    total: Duration,
    current: Duration,
    longest: Duration,
    episodes: u64,
}

impl Streak {
    fn record(&mut self, empty: bool, dt: Duration) {
        if empty {
            if self.current.is_zero() {
                self.episodes += 1;
            }
            self.current += dt;
            self.total += dt;
            self.longest = self.longest.max(self.current);
        } else {
            self.current = Duration::ZERO;
        }
    }

    fn json(&self) -> Value {
        json!({"seconds": self.total.as_secs_f64(), "longest_s": self.longest.as_secs_f64(),
            "episodes": self.episodes, "current_s": self.current.as_secs_f64()})
    }
}

#[derive(Default)]
struct Inner {
    seconds: BTreeMap<Cause, f64>,
    no_header_bal_pool: Streak,
    no_snap_pool: Streak,
    /// Seconds in which serving was up but no SNAP supplier was connected.
    serving_without_snap: f64,
    overlap_sum: f64,
    overlap_samples: u64,
    last: Option<Cause>,
}

pub struct Availability {
    started: Instant,
    inner: Mutex<Inner>,
}

impl Default for Availability {
    fn default() -> Self {
        Self { started: Instant::now(), inner: Default::default() }
    }
}

impl Availability {
    pub fn sample(&self, inputs: &Inputs, dt: Duration) -> Cause {
        let cause = classify(inputs);
        let mut inner = self.inner.lock().unwrap();
        *inner.seconds.entry(cause).or_default() += dt.as_secs_f64();
        inner.no_header_bal_pool.record(inputs.eth_peers == 0, dt);
        inner.no_snap_pool.record(inputs.snap_peers == 0, dt);
        if cause == Cause::Serving && inputs.snap_peers == 0 {
            inner.serving_without_snap += dt.as_secs_f64();
        }
        let shared = inputs.shared_peers.min(inputs.eth_peers).min(inputs.snap_peers);
        let union = inputs.eth_peers + inputs.snap_peers - shared;
        if union > 0 {
            inner.overlap_sum += shared as f64 / union as f64;
            inner.overlap_samples += 1;
        }
        inner.last = Some(cause);
        cause
    }

    pub fn status(&self) -> Value {
        let inner = self.inner.lock().unwrap();
        let observed: f64 = inner.seconds.values().sum();
        let seconds: serde_json::Map<String, Value> =
            inner.seconds.iter().map(|(cause, s)| (cause.name().to_owned(), json!(s))).collect();
        json!({
            "observed_s": observed,
            "uptime_s": self.started.elapsed().as_secs_f64(),
            "serving_fraction": (observed > 0.0)
                .then(|| inner.seconds.get(&Cause::Serving).copied().unwrap_or(0.0) / observed),
            "seconds_by_cause": seconds,
            "current": inner.last.map(Cause::name),
            "zero_suppliers": {"header_bal": inner.no_header_bal_pool.json(), "snap": inner.no_snap_pool.json()},
            "serving_without_snap_s": inner.serving_without_snap,
            "pool_overlap": (inner.overlap_samples > 0).then(|| inner.overlap_sum / inner.overlap_samples as f64),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs(
        eth: usize,
        snap: usize,
        freshness: Result<(), &'static str>,
        consensus: Option<bool>,
        shared: usize,
    ) -> Inputs {
        Inputs { eth_peers: eth, snap_peers: snap, freshness, consensus_head_fresh: consensus, shared_peers: shared }
    }

    #[test]
    fn each_unserved_second_has_exactly_one_cause_in_priority_order() {
        use Cause::*;
        assert_eq!(classify(&inputs(3, 2, Ok(()), Some(true), 2)), Serving);
        assert_eq!(classify(&inputs(3, 2, Err("integrity_quarantine"), Some(true), 2)), Quarantine);
        // No sessions wins over a stale beacon: nothing else can be fixed first.
        assert_eq!(classify(&inputs(0, 0, Err("age"), Some(false), 0)), NoPeers);
        assert_eq!(classify(&inputs(2, 1, Err("beacon_unknown"), Some(false), 1)), BeaconStale);
        assert_eq!(classify(&inputs(2, 1, Err("lag"), Some(true), 1)), AppliedLag);
        assert_eq!(classify(&inputs(2, 1, Err("age"), Some(true), 1)), NoHeadOrBal);
        assert_eq!(classify(&inputs(2, 1, Err("not_ready"), None, 1)), NoHeadOrBal);
    }

    #[test]
    fn downtime_sums_to_observed_time_and_zero_supplier_episodes_are_counted() {
        let availability = Availability::default();
        let second = Duration::from_secs(1);
        let up = inputs(2, 2, Ok(()), Some(true), 2);
        let no_peers = inputs(0, 0, Err("age"), Some(true), 0);
        let no_snap = inputs(2, 0, Ok(()), Some(true), 0);
        for sample in [&up, &no_peers, &no_peers, &up, &no_snap, &no_peers] {
            availability.sample(sample, second);
        }
        let status = availability.status();
        assert_eq!(status["observed_s"], 6.0);
        assert_eq!(status["seconds_by_cause"]["serving"], 3.0);
        assert_eq!(status["seconds_by_cause"]["no_peers"], 3.0);
        assert_eq!(status["serving_without_snap_s"], 1.0);
        let header_bal = &status["zero_suppliers"]["header_bal"];
        assert_eq!(header_bal["seconds"], 3.0);
        assert_eq!(header_bal["longest_s"], 2.0);
        assert_eq!(header_bal["episodes"], 2);
        // SNAP had no supplier in the three zero-peer seconds and the no-snap second.
        assert_eq!(status["zero_suppliers"]["snap"]["seconds"], 4.0);
        let total: f64 = status["seconds_by_cause"].as_object().unwrap().values().map(|v| v.as_f64().unwrap()).sum();
        assert_eq!(total, status["observed_s"].as_f64().unwrap());
        assert!(status["pool_overlap"].as_f64().unwrap() > 0.0);
    }
}
