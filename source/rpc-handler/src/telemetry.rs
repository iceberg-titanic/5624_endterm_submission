//! Bounded, application-visible ETH activity for the terminal dashboard.
use chrono::Utc;
use reth_network_api::PeerId;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
};

const CAPACITY: usize = 2000;

#[derive(Debug, Default, Clone, serde::Serialize)]
struct Counters {
    received_messages: u64,
    sent_messages: u64,
    received_transactions: u64,
    sent_transactions: u64,
    received_hashes: u64,
    sent_hashes: u64,
    received_body_bytes: u64,
    sent_body_bytes: u64,
    requested_hashes: u64,
    returned_bodies: u64,
    served_bodies: u64,
    empty_responses: u64,
}

#[derive(Debug, Default)]
struct Activity {
    sequence: u64,
    events: VecDeque<Value>,
    counts: HashMap<String, Counters>,
    totals: Counters,
    kinds: HashMap<String, u64>,
}

#[derive(Debug, Default)]
pub struct PeerTelemetry(Mutex<Activity>);

impl PeerTelemetry {
    pub fn record(
        &self,
        peer: PeerId,
        kind: &str,
        summary: String,
        details: Value,
        transactions: usize,
    ) {
        let direction = if matches!(kind, "connected" | "disconnected") {
            "event"
        } else {
            "in"
        };
        self.record_direction(peer, kind, summary, details, transactions, direction);
    }

    pub fn sent(
        &self,
        peer: PeerId,
        kind: &str,
        summary: String,
        details: Value,
        transactions: usize,
    ) {
        self.record_direction(peer, kind, summary, details, transactions, "out");
    }

    pub fn note(&self, peer: PeerId, kind: &str, summary: String, details: Value) {
        self.record_direction(peer, kind, summary, details, 0, "event");
    }

    fn record_direction(
        &self,
        peer: PeerId,
        kind: &str,
        summary: String,
        details: Value,
        transactions: usize,
        direction: &str,
    ) {
        let hashes = if matches!(kind, "hashes" | "gossip_hashes") {
            details["hashes"].as_array().map_or(0, |items| items.len()) as u64
        } else {
            0
        };
        let bytes = details["body_bytes"].as_u64().unwrap_or(0);
        let details = if details.to_string().len() > 65_536 {
            json!({"truncated":true,"note":"Payload exceeds the 64 KiB dashboard detail limit"})
        } else {
            details
        };
        let Ok(mut state) = self.0.lock() else {
            return;
        };
        state.sequence += 1;
        let id = state.sequence;
        let peer = peer.to_string();
        if state.counts.len() >= 4096 && !state.counts.contains_key(&peer) {
            if let Some(key) = state.counts.keys().next().cloned() {
                state.counts.remove(&key);
            }
        }
        let count = state.counts.entry(peer.clone()).or_default();
        let requested = if kind == "pooled_request" {
            details["hashes"].as_array().map_or(0, |v| v.len()) as u64
        } else {
            0
        };
        count.add(
            direction,
            transactions as u64,
            hashes,
            bytes,
            kind,
            requested,
        );
        state.totals.add(
            direction,
            transactions as u64,
            hashes,
            bytes,
            kind,
            requested,
        );
        *state
            .kinds
            .entry(format!("{direction}:{kind}"))
            .or_default() += 1;
        state.events.push_back(
            json!({"id":id,"at":Utc::now().to_rfc3339(),"peer":peer,"direction":direction,
            "kind":kind,"summary":summary,"details":details}),
        );
        if state.events.len() > CAPACITY {
            state.events.pop_front();
        }
    }

    pub fn counts(&self, peer: &str) -> (u64, u64) {
        self.0
            .lock()
            .ok()
            .and_then(|state| {
                state
                    .counts
                    .get(peer)
                    .map(|count| (count.received_messages, count.received_transactions))
            })
            .unwrap_or_default()
    }

    pub fn stats(&self, peer: &str) -> Value {
        let state = self.0.lock().unwrap();
        if peer.is_empty() {
            json!({"totals":state.totals,"by_kind":state.kinds,"events":state.sequence,"retained_events":state.events.len()})
        } else {
            serde_json::to_value(state.counts.get(peer).cloned().unwrap_or_default()).unwrap()
        }
    }

    pub fn snapshot(&self, peer: &str, after: u64, limit: usize) -> Value {
        let Ok(state) = self.0.lock() else {
            return json!({"events":[],"next_cursor":after});
        };
        let limit = limit.clamp(1, 200);
        let matching: Vec<_> = state
            .events
            .iter()
            .filter(|event| {
                (peer.is_empty() || event["peer"] == peer)
                    && event["id"].as_u64().unwrap_or(0) > after
            })
            .collect();
        let events: Vec<_> = if after == 0 {
            matching
                .into_iter()
                .rev()
                .take(limit)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .cloned()
                .collect()
        } else {
            matching.into_iter().take(limit).cloned().collect()
        };
        let cursor = events
            .last()
            .and_then(|event| event["id"].as_u64())
            .unwrap_or(after);
        let oldest = state
            .events
            .front()
            .and_then(|event| event["id"].as_u64())
            .unwrap_or(0);
        json!({"events":events,"next_cursor":cursor,"oldest_cursor":oldest,"retained":state.events.len(),
            "total_events":state.sequence,"history_gap":after > 0 && after + 1 < oldest})
    }
}

impl Counters {
    fn add(
        &mut self,
        direction: &str,
        transactions: u64,
        hashes: u64,
        bytes: u64,
        kind: &str,
        requested: u64,
    ) {
        if kind == "pooled_request" && direction == "out" {
            self.requested_hashes += requested;
        }
        if kind == "pooled_response" {
            if direction == "out" {
                self.served_bodies += transactions;
            } else if direction == "in" {
                self.returned_bodies += transactions;
                if transactions == 0 {
                    self.empty_responses += 1;
                }
            }
        }
        if direction == "out" {
            self.sent_messages += 1;
            self.sent_transactions += transactions;
            self.sent_hashes += hashes;
            self.sent_body_bytes += bytes;
        } else if direction == "in" {
            self.received_messages += 1;
            self.received_transactions += transactions;
            self.received_hashes += hashes;
            self.received_body_bytes += bytes;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn direction_totals_survive_event_expiry() {
        let telemetry = PeerTelemetry::default();
        let peer = PeerId::ZERO;
        telemetry.sent(
            peer,
            "gossip_hashes",
            "announce".into(),
            json!({"hashes":["0x1","0x2"]}),
            0,
        );
        telemetry.sent(
            peer,
            "pooled_response",
            "serve".into(),
            json!({"body_bytes":120}),
            1,
        );
        telemetry.record(
            peer,
            "transactions",
            "receive".into(),
            json!({"body_bytes":60}),
            1,
        );
        telemetry.note(peer, "request_failed", "timeout".into(), json!({}));
        let stats = telemetry.stats("");
        assert_eq!(stats["totals"]["sent_messages"], 2);
        assert_eq!(stats["totals"]["received_messages"], 1);
        assert_eq!(stats["totals"]["sent_hashes"], 2);
        assert_eq!(stats["totals"]["served_bodies"], 1);
        assert_eq!(stats["totals"]["received_body_bytes"], 60);
        assert_eq!(
            telemetry.snapshot("", 0, 10)["events"][0]["direction"],
            "out"
        );
    }
    #[test]
    fn bounded_history_preserves_peer_identity_and_reports_lost_cursor() {
        let telemetry = PeerTelemetry::default();
        let peer = PeerId::default();
        for index in 0..CAPACITY + 10 {
            telemetry.record(
                peer,
                "transactions",
                index.to_string(),
                json!({"hash":"0x123"}),
                2,
            );
        }
        let snapshot = telemetry.snapshot("", 1, 5);
        assert_eq!(snapshot["retained"], CAPACITY);
        assert_eq!(snapshot["history_gap"], true);
        assert_eq!(snapshot["events"].as_array().unwrap().len(), 5);
        assert_eq!(
            telemetry.counts(&peer.to_string()).1,
            (CAPACITY as u64 + 10) * 2
        );
        assert!(
            telemetry.snapshot("unknown", 0, 20)["events"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }
}
