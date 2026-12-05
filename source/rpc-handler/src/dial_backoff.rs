//! Spaces out redials by what the peer last did, so a peer that refuses us is
//! not dialed every round while others go untried.
//!
//! A dial that never produces a session counts as a timeout. A session that
//! closes with `TooManyPeers` backs off for minutes. A peer that is useless or
//! incompatible is left alone for an hour. A session that lasted long enough
//! resets everything.
use alloy_primitives::B512;
use rand::Rng;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

/// Time allowed for a dial to become a session before it counts as a failure.
const GRACE: Duration = Duration::from_secs(20);
const MEDIUM_CAP: Duration = Duration::from_secs(600);
const LONG_BASE: Duration = Duration::from_secs(300);
const LONG_CAP: Duration = Duration::from_secs(1800);
const EXCLUDED: Duration = Duration::from_secs(3600);
/// A session at least this long is a success whatever its closing reason.
const USEFUL_SESSION: Duration = Duration::from_secs(60);
const MAX_TRACKED: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// No session came of the dial, or it closed for an unremarkable reason.
    Timeout,
    /// The peer is full.
    TooManyPeers,
    /// The peer cannot serve us (wrong network, protocol or behavior).
    Excluded,
}

pub fn classify(reason: &str) -> Class {
    let reason = reason.to_ascii_lowercase();
    if reason.contains("toomanypeers") || reason.contains("too many peers") {
        Class::TooManyPeers
    } else if ["uselesspeer", "useless peer", "incompatible", "protocolbreach", "protocol breach",
        "nullnodeidentity", "unexpectedidentity", "subprotocolspecific", "different network"]
        .iter()
        .any(|bad| reason.contains(bad))
    {
        Class::Excluded
    } else {
        Class::Timeout
    }
}

#[derive(Debug)]
struct State {
    failures: u32,
    next: Instant,
    pending: bool,
    class: Class,
}

#[derive(Default)]
pub struct DialBook {
    peers: Mutex<HashMap<B512, State>>,
}

fn delay(class: Class, failures: u32) -> Duration {
    let doubling = |base: Duration, cap: Duration| base.saturating_mul(1u32 << failures.saturating_sub(1).min(6)).min(cap);
    let base = match class {
        Class::Timeout => doubling(GRACE, MEDIUM_CAP),
        Class::TooManyPeers => doubling(LONG_BASE, LONG_CAP),
        Class::Excluded => EXCLUDED,
    };
    base + base.mul_f64(rand::rng().random_range(0.0..0.2))
}

impl DialBook {
    /// Whether `peer` may be dialed at `now`.
    pub fn due(&self, peer: B512, now: Instant) -> bool {
        self.peers.lock().unwrap().get(&peer).is_none_or(|state| now >= state.next)
    }

    /// A dial was issued. One that was issued earlier and never became a session counts as a failure.
    pub fn dialed(&self, peer: B512, now: Instant) {
        let mut peers = self.peers.lock().unwrap();
        if peers.len() >= MAX_TRACKED && !peers.contains_key(&peer) {
            peers.retain(|_, state| state.next > now);
        }
        let state = peers.entry(peer).or_insert(State { failures: 0, next: now, pending: false, class: Class::Timeout });
        if state.pending {
            state.failures += 1;
            state.class = Class::Timeout;
        }
        state.pending = true;
        state.next = now + if state.failures == 0 { GRACE } else { delay(state.class, state.failures) };
    }

    /// A session began.
    pub fn connected(&self, peer: B512) {
        self.peers.lock().unwrap().remove(&peer);
    }

    /// A session ended after `lasted`, for `reason`.
    pub fn closed(&self, peer: B512, reason: &str, lasted: Duration, now: Instant) {
        let mut peers = self.peers.lock().unwrap();
        let class = classify(reason);
        if lasted >= USEFUL_SESSION && class != Class::Excluded {
            peers.remove(&peer);
            return;
        }
        let state = peers.entry(peer).or_insert(State { failures: 0, next: now, pending: false, class });
        state.failures += 1;
        state.pending = false;
        state.class = class;
        state.next = now + delay(class, state.failures);
    }

    pub fn status(&self, now: Instant) -> Value {
        let peers = self.peers.lock().unwrap();
        let backed_off = |class: Class| peers.values().filter(|s| s.class == class && s.next > now && !s.pending).count();
        json!({"tracked": peers.len(), "backed_off_timeout": backed_off(Class::Timeout),
            "backed_off_too_many_peers": backed_off(Class::TooManyPeers), "excluded": backed_off(Class::Excluded)})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> B512 {
        B512::repeat_byte(byte)
    }

    #[test]
    fn reasons_map_to_classes() {
        assert_eq!(classify("TooManyPeers"), Class::TooManyPeers);
        assert_eq!(classify("disconnect requested: too many peers"), Class::TooManyPeers);
        assert_eq!(classify("UselessPeer"), Class::Excluded);
        assert_eq!(classify("IncompatibleP2PProtocolVersion"), Class::Excluded);
        assert_eq!(classify("PingTimeout"), Class::Timeout);
        assert_eq!(classify("ClientQuitting"), Class::Timeout);
    }

    #[test]
    fn a_peer_that_is_full_is_not_redialed_for_minutes_while_others_stay_due() {
        let book = DialBook::default();
        let now = Instant::now();
        let (full, other) = (id(1), id(2));
        book.dialed(full, now);
        book.closed(full, "TooManyPeers", Duration::from_secs(2), now);
        assert!(!book.due(full, now + Duration::from_secs(60)));
        assert!(book.due(full, now + Duration::from_secs(400)));
        assert!(book.due(other, now));
        assert_eq!(book.status(now)["backed_off_too_many_peers"], 1);
    }

    #[test]
    fn dials_that_never_connect_back_off_exponentially_up_to_a_cap() {
        let book = DialBook::default();
        let start = Instant::now();
        let peer = id(3);
        let mut now = start;
        let mut previous = Duration::ZERO;
        for round in 0..12 {
            assert!(book.due(peer, now), "round {round}");
            book.dialed(peer, now);
            let wait = book.peers.lock().unwrap()[&peer].next - now;
            assert!(wait >= previous.min(MEDIUM_CAP), "round {round}: {wait:?} < {previous:?}");
            assert!(wait <= MEDIUM_CAP.mul_f64(1.2) + Duration::from_millis(1));
            previous = wait;
            now += wait;
        }
        // Many unanswered dials in, the interval has reached the cap rather than staying at 15 s.
        assert!(previous >= MEDIUM_CAP);
    }

    #[test]
    fn a_useful_session_resets_but_an_excluded_peer_is_left_alone() {
        let book = DialBook::default();
        let now = Instant::now();
        let (good, bad) = (id(4), id(5));
        book.dialed(good, now);
        book.closed(good, "PingTimeout", Duration::from_secs(5), now);
        assert!(!book.due(good, now + Duration::from_secs(1)));
        book.connected(good);
        book.closed(good, "ClientQuitting", Duration::from_secs(300), now);
        assert!(book.due(good, now), "a long session leaves no penalty");
        book.dialed(bad, now);
        book.closed(bad, "UselessPeer", Duration::from_secs(3600), now);
        assert!(!book.due(bad, now + Duration::from_secs(3000)));
        assert!(book.due(bad, now + Duration::from_secs(4400)));
    }
}
