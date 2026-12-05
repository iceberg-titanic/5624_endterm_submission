//! Bounded stateless gossip with a protected local reserve and mixed batches.
use alloy_consensus::{Transaction, Typed2718};
use crate::evm::strict_transfer::PreparedTransfer;
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::B256;
use rand::seq::SliceRandom;
use reth_eth_wire::{
    NewPooledTransactionHashes, NewPooledTransactionHashes66, NewPooledTransactionHashes68,
    NewPooledTransactionHashes72,
};
use reth_network_api::PeerId;
use reth_primitives::{PooledTransactionVariant, TransactionSigned};
use reth_primitives_traits::SignerRecoverable;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const MAX_TRANSACTIONS: usize = 16_384;
const MAX_BYTES: usize = 128 * 1024 * 1024;
const LOCAL_TRANSACTIONS: usize = 1024;
const LOCAL_BYTES: usize = 16 * 1024 * 1024;
const LOCAL_TTL: Duration = Duration::from_secs(86400);
const TTL: Duration = Duration::from_secs(600);
const BATCH_BYTES: usize = 512 * 1024;

#[derive(Debug)]
struct Entry {
    tx: Arc<TransactionSigned>,
    bytes: usize,
    added: Instant,
    local: bool,
    ready: bool,
}
#[derive(Debug)]
struct Pool {
    enabled: bool,
    entries: HashMap<B256, Entry>,
    reviewed: HashMap<B256, Arc<PreparedTransfer>>,
    /// Reviewed hashes given to a peer, until the journal records it.
    handed_off: HashSet<B256>,
    order: VecDeque<B256>,
    known: HashMap<PeerId, HashSet<B256>>,
    requests: HashMap<B256, Instant>,
    bytes: usize,
    local_order: VecDeque<B256>,
    local_bytes: usize,
    watches: HashMap<B256, Watch>,
    demand: HashMap<B256, Instant>,
    retired: HashMap<B256, Instant>,
    quiet: HashMap<B256, Quiet>,
    admitted: u64,
    duplicates: u64,
    evicted: u64,
    received_resolved: u64,
}
/// A transaction broadcast over Tor: the main node must not relay or ask for
/// it, only note when its peers announce it.
#[derive(Debug)]
struct Quiet {
    added: Instant,
    first_seen: Option<std::time::SystemTime>,
    peers: HashSet<PeerId>,
}
#[derive(Debug)]
struct Watch {
    created: Instant,
    peers: HashSet<PeerId>,
    last_probe: Option<Instant>,
    last_seen: Option<Instant>,
}
#[derive(Debug)]
pub struct Relay {
    chain: u64,
    pool: Mutex<Pool>,
    /// Nonces of pending transactions seen per sender (gossip and local),
    /// for raising a `pending` nonce (D2).
    pending_nonces: Mutex<HashMap<alloy_primitives::Address, (std::collections::BTreeSet<u64>, Instant)>>,
    /// Strict mode: local submissions may only enter with a live review.
    review_required: std::sync::atomic::AtomicBool,
}

/// Pending nonces are kept this long after a sender was last seen.
const PENDING_NONCE_TTL: Duration = Duration::from_secs(1800);
const PENDING_NONCE_SENDERS: usize = 20_000;
const PENDING_NONCES_PER_SENDER: usize = 64;

impl Relay {
    pub fn new(chain: u64, enabled: bool) -> Self {
        Self {
            chain,
            pending_nonces: Default::default(),
            review_required: Default::default(),
            pool: Mutex::new(Pool {
                enabled,
                entries: HashMap::new(),
                reviewed: HashMap::new(),
                handed_off: HashSet::new(),
                order: VecDeque::new(),
                known: HashMap::new(),
                requests: HashMap::new(),
                bytes: 0,
                local_order: VecDeque::new(),
                local_bytes: 0,
                watches: HashMap::new(),
                demand: HashMap::new(),
                retired: HashMap::new(),
                quiet: HashMap::new(),
                admitted: 0,
                duplicates: 0,
                evicted: 0,
                received_resolved: 0,
            }),
        }
    }
    fn note_pending(&self, sender: alloy_primitives::Address, nonce: u64) {
        let mut pending = self.pending_nonces.lock().unwrap();
        if pending.len() >= PENDING_NONCE_SENDERS {
            pending.retain(|_, (_, seen)| seen.elapsed() < PENDING_NONCE_TTL);
            if pending.len() >= PENDING_NONCE_SENDERS {
                return;
            }
        }
        let (nonces, seen) = pending.entry(sender).or_insert_with(|| (Default::default(), Instant::now()));
        nonces.insert(nonce);
        while nonces.len() > PENDING_NONCES_PER_SENDER {
            let lowest = *nonces.iter().next().expect("non-empty");
            nonces.remove(&lowest);
        }
        *seen = Instant::now();
    }

    /// The next nonce of `sender` above `from` given pending transactions
    /// seen for it: contiguous nonces only, as a node's pending state counts
    /// only executable transactions.
    pub fn pending_next_nonce(&self, sender: alloy_primitives::Address, from: u64) -> u64 {
        let pending = self.pending_nonces.lock().unwrap();
        let Some((nonces, seen)) = pending.get(&sender) else {
            return from;
        };
        if seen.elapsed() >= PENDING_NONCE_TTL {
            return from;
        }
        let mut next = from;
        while nonces.contains(&next) {
            next += 1;
        }
        next
    }

    pub fn enabled(&self) -> bool {
        self.pool.lock().unwrap().enabled
    }
    pub fn set_enabled(&self, value: bool) {
        self.pool.lock().unwrap().enabled = value;
    }
    pub fn status(&self) -> Value {
        let mut pool = self.pool.lock().unwrap();
        pool.expire();
        json!({"enabled":pool.enabled,"cached":pool.entries.len(),"bytes":pool.bytes + pool.local_bytes,
            "general_cached":pool.order.len(),"general_bytes":pool.bytes,
            "local_cached":pool.local_order.len(),"local_bytes":pool.local_bytes,
            "local_capacity":LOCAL_TRANSACTIONS,"local_max_bytes":LOCAL_BYTES,"local_ttl_seconds":LOCAL_TTL.as_secs(),
            "resolved_transactions":pool.admitted,"duplicate_bodies":pool.duplicates,"evicted_transactions":pool.evicted,
            "received_resolved":pool.received_resolved,
            "pending_fetches":pool.requests.len(),"missing_demand":pool.demand.len(),"watched":pool.watches.len(),
            "observed_watches":pool.watches.values().filter(|watch|!watch.peers.is_empty()).count(),
            "capacity":MAX_TRANSACTIONS + LOCAL_TRANSACTIONS,"max_bytes":MAX_BYTES + LOCAL_BYTES,"ttl_seconds":TTL.as_secs(),
            "general_capacity":MAX_TRANSACTIONS,"general_max_bytes":MAX_BYTES,
            "validation":"stateless only; balances, canonical nonce and inclusion are not checked"})
    }
    /// From now on the main node treats `hash` as someone else's transaction
    /// it must not touch: it is neither stored, gossiped, requested nor served,
    /// and announcements of it only count as sightings.
    pub fn keep_quiet(&self, hash: B256) {
        let mut pool = self.pool.lock().unwrap();
        pool.quiet.entry(hash).or_insert_with(|| Quiet { added: Instant::now(), first_seen: None, peers: HashSet::new() });
    }

    /// Undoes `keep_quiet` (the transaction goes out through the main node).
    pub fn unquiet(&self, hash: B256) {
        self.pool.lock().unwrap().quiet.remove(&hash);
    }

    /// For a quiet transaction: whether and when the main node's peers
    /// announced or sent it.
    pub fn quiet_status(&self, hash: B256) -> Option<Value> {
        let pool = self.pool.lock().unwrap();
        let quiet = pool.quiet.get(&hash)?;
        let unix = |at: std::time::SystemTime| at.duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs());
        Some(json!({"hash": hash.to_string(), "route": "tor", "seen_by_main_node": quiet.first_seen.is_some(),
            "first_seen_unix": quiet.first_seen.map(unix), "main_node_peers": quiet.peers.len(),
            "execution_status": "unknown",
            "note": "Sent through Tor; the main node only listens for it. A receipt is needed for execution status"}))
    }

    pub fn insert(
        &self,
        tx: Arc<TransactionSigned>,
        source: Option<PeerId>,
    ) -> Result<bool, String> {
        self.insert_inner(tx, source, true, None)
    }
    /// After this, `stage` refuses: the only local way in is `stage_reviewed`.
    pub fn require_review(&self) {
        self.review_required.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn stage(&self, tx: Arc<TransactionSigned>) -> Result<bool, String> {
        if self.review_required.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("Strict mode: an unreviewed transaction cannot be staged for relay".into());
        }
        self.insert_inner(tx, None, false, None)
    }
    pub fn stage_reviewed(&self, tx: Arc<TransactionSigned>, review: Arc<PreparedTransfer>) -> Result<(), String> {
        self.insert_inner(tx, None, false, Some(review)).map(|_| ())
    }

    pub fn activate_reviewed(&self, hash: B256) -> bool {
        let mut pool = self.pool.lock().unwrap();
        pool.expire();
        let Some(sender) = pool.reviewed.get(&hash).map(|review| review.key().0) else { return false; };
        let Some(entry) = pool.entries.get_mut(&hash) else { return false; };
        entry.ready = true;
        let nonce = entry.tx.nonce();
        drop(pool);
        self.note_pending(sender, nonce);
        true
    }
    pub fn activate(&self, hash: B256) {
        if let Some(entry) = self.pool.lock().unwrap().entries.get_mut(&hash) {
            entry.ready = true;
        }
    }
    pub fn cancel_staged(&self, hash: B256) {
        let mut pool = self.pool.lock().unwrap();
        if pool.entries.get(&hash).is_some_and(|entry| !entry.ready) {
            pool.reviewed.remove(&hash);
            let entry = pool.entries.remove(&hash).unwrap();
            pool.local_bytes -= entry.bytes;
            pool.local_order.retain(|item| *item != hash);
        }
    }
    fn insert_inner(
        &self,
        tx: Arc<TransactionSigned>,
        source: Option<PeerId>,
        ready: bool,
        review: Option<Arc<PreparedTransfer>>,
    ) -> Result<bool, String> {
        if tx.chain_id() != Some(self.chain) || tx.ty() == 3 {
            return Err(
                "Relay requires replay-protected non-blob transactions on this chain".into(),
            );
        }
        let bytes = tx.encode_2718_len();
        if bytes > 128 * 1024
            // Intrinsic gas is fork/state dependent; do not impose the legacy
            // 21,000 floor on estimates from networks with new gas rules.
            || tx.gas_limit() == 0
            || tx
                .max_priority_fee_per_gas()
                .is_some_and(|tip| tip > tx.max_fee_per_gas())
        {
            return Err("Transaction exceeds relay limits or has invalid gas/fee fields".into());
        }
        let sender = tx
            .recover_signer()
            .map_err(|_| "Invalid transaction signature")?;
        if let Some(review) = &review {
            if !tx.as_eip1559().is_some_and(|signed| review.matches(sender, signed.tx()))
                || review.validate().is_err()
            {
                return Err("Strict transfer review does not authorize this transaction".into());
            }
        }
        if review.is_none() {
            self.note_pending(sender, tx.nonce());
        }
        let hash = *tx.tx_hash();
        let mut pool = self.pool.lock().unwrap();
        pool.expire();
        if pool.quiet.contains_key(&hash) {
            if let Some(peer) = source {
                pool.seen_quiet(hash, peer);
            }
            return Ok(false);
        }
        if let Some(peer) = source {
            pool.mark(peer, hash);
        }
        pool.requests.remove(&hash);
        pool.demand.remove(&hash);
        if let Some(peer) = source {
            if let Some(watch) = pool.watches.get_mut(&hash) {
                watch.last_seen = Some(Instant::now());
                if watch.peers.len() < 16 {
                    watch.peers.insert(peer);
                }
            }
        }
        if pool.retired.contains_key(&hash) {
            if review.is_some() {
                return Err("Transaction is retired from relay".into());
            }
            return Ok(false);
        }
        let local = source.is_none();
        let already_local = pool.entries.get(&hash).is_some_and(|entry| entry.local);
        if local
            && !already_local
            && (pool.local_order.len() >= LOCAL_TRANSACTIONS
                || pool.local_bytes + bytes > LOCAL_BYTES)
        {
            return Err("Local transaction reserve is full; existing submitted transactions were retained. Retry when space is available".into());
        }
        if pool.entries.contains_key(&hash) {
            if local && !already_local {
                pool.order.retain(|item| *item != hash);
                pool.bytes -= bytes;
                pool.local_bytes += bytes;
                pool.local_order.push_back(hash);
                let entry = pool.entries.get_mut(&hash).unwrap();
                entry.local = true;
                entry.added = Instant::now();
            }
            if let Some(review) = review {
                pool.entries.get_mut(&hash).unwrap().ready = false;
                pool.reviewed.insert(hash, review);
            }
            pool.duplicates += 1;
            return Ok(false);
        }
        if local {
            pool.local_bytes += bytes;
            pool.local_order.push_back(hash);
        } else {
            while pool.order.len() >= MAX_TRANSACTIONS || pool.bytes + bytes > MAX_BYTES {
                pool.evict();
            }
            pool.bytes += bytes;
            pool.order.push_back(hash);
        }
        pool.admitted += 1;
        if source.is_some() {
            pool.received_resolved += 1;
        }
        pool.entries.insert(
            hash,
            Entry {
                tx,
                bytes,
                added: Instant::now(),
                local,
                ready,
            },
        );
        if let Some(review) = review {
            pool.reviewed.insert(hash, review);
        }
        Ok(true)
    }
    /// Mark announcements as known and reserve only bounded, non-duplicate fetches.
    pub fn unknown(&self, peer: PeerId, hashes: Vec<B256>) -> Vec<B256> {
        let mut pool = self.pool.lock().unwrap();
        pool.expire();
        pool.requests
            .retain(|_, at| at.elapsed() < Duration::from_secs(15));
        let mut result = Vec::new();
        for hash in hashes.into_iter().take(4096) {
            if pool.quiet.contains_key(&hash) {
                pool.seen_quiet(hash, peer);
                continue;
            }
            pool.mark(peer, hash);
            if !pool.entries.contains_key(&hash)
                && !pool.requests.contains_key(&hash)
                && pool.requests.len() < 512
                && result.len() < 128
            {
                pool.requests.insert(hash, Instant::now());
                result.push(hash);
            }
        }
        result
    }
    pub fn disconnected(&self, peer: PeerId) {
        self.pool.lock().unwrap().known.remove(&peer);
    }
    pub fn serve(&self, peer: PeerId, hashes: &[B256]) -> Vec<PooledTransactionVariant> {
        let mut pool = self.pool.lock().unwrap();
        pool.expire();
        let mut result = Vec::new();
        let mut bytes = 0;
        let mut seen = HashSet::new();
        for hash in hashes.iter().take(256) {
            if !seen.insert(*hash) {
                continue;
            }
            if let Some(entry) = pool.entries.get(hash) {
                if !pool.releasable(hash) {
                    continue;
                }
                if bytes + entry.bytes > BATCH_BYTES {
                    break;
                }
                bytes += entry.bytes;
                if let Ok(tx) = PooledTransactionVariant::try_from((*entry.tx).clone()) {
                    result.push(tx);
                    pool.mark(peer, *hash);
                }
            } else if pool.demand.len() < 512 && !pool.retired.contains_key(hash) && !pool.quiet.contains_key(hash) {
                pool.demand.insert(*hash, Instant::now());
            }
        }
        result
    }

    pub fn watch(&self, hash: B256) -> Value {
        let mut pool = self.pool.lock().unwrap();
        pool.expire();
        if !pool.watches.contains_key(&hash) && pool.watches.len() >= 4096 {
            if let Some(old) = pool
                .watches
                .iter()
                .min_by_key(|(_, w)| w.created)
                .map(|(hash, _)| *hash)
            {
                pool.watches.remove(&old);
            }
        }
        let watch = pool.watches.entry(hash).or_insert_with(|| Watch {
            created: Instant::now(),
            peers: HashSet::new(),
            last_probe: None,
            last_seen: None,
        });
        let seen = watch.peers.len();
        let last_seen = watch.last_seen.map(|at| at.elapsed().as_secs());
        let last_probe = watch.last_probe.map(|at| at.elapsed().as_secs());
        let observing_peers: Vec<_> = watch.peers.iter().map(ToString::to_string).collect();
        json!({"hash":hash.to_string(),"peer_seen":seen > 0,"observing_peers":seen,
            "peers":observing_peers,"last_seen_seconds_ago":last_seen,"last_probe_seconds_ago":last_probe,
            "cached":pool.entries.contains_key(&hash),"execution_status":"unknown",
            "note":"Peer possession is propagation evidence only; a receipt is needed for execution status"})
    }

    pub fn retire(&self, hash: B256) {
        let mut pool = self.pool.lock().unwrap();
        pool.reviewed.remove(&hash);
        if let Some(entry) = pool.entries.remove(&hash) {
            if entry.local {
                pool.local_bytes -= entry.bytes;
            } else {
                pool.bytes -= entry.bytes;
            }
        }
        pool.order.retain(|item| *item != hash);
        pool.local_order.retain(|item| *item != hash);
        pool.watches.remove(&hash);
        pool.demand.remove(&hash);
        pool.requests.remove(&hash);
        if pool.retired.len() >= 4096 {
            if let Some(old) = pool.retired.keys().next().copied() {
                pool.retired.remove(&old);
            }
        }
        pool.retired.insert(hash, Instant::now());
    }

    pub fn probe_batch(&self) -> Vec<B256> {
        let mut pool = self.pool.lock().unwrap();
        pool.expire();
        if !pool.enabled {
            return Vec::new();
        }
        let mut rng = rand::rng();
        let mut watched: Vec<_> = pool
            .watches
            .iter()
            .filter(|(hash, watch)| {
                pool.entries.get(*hash).is_none_or(|entry| entry.ready) && watch.last_probe.is_none_or(|at| {
                    at.elapsed()
                        >= Duration::from_secs(if watch.peers.is_empty() { 15 } else { 120 })
                })
            })
            .map(|(hash, _)| *hash)
            .collect();
        watched.shuffle(&mut rng);
        let mut result: Vec<_> = watched.into_iter().take(4).collect();
        for hash in &result {
            pool.watches.get_mut(hash).unwrap().last_probe = Some(Instant::now());
        }
        let mut missing: Vec<_> = pool.demand.keys().copied().collect();
        missing.shuffle(&mut rng);
        result.extend(missing.into_iter().take(4));
        let mut background: Vec<_> = pool.entries.keys().copied().collect();
        background.retain(|hash| pool.entries[hash].ready);
        background.shuffle(&mut rng);
        result.extend(background.into_iter().take(8));
        let mut unique = HashSet::new();
        result.retain(|hash| unique.insert(*hash));
        result.shuffle(&mut rng);
        result
    }

    pub fn transactions(&self) -> Value {
        let mut pool = self.pool.lock().unwrap();
        pool.expire();
        json!(pool.local_order.iter().rev().chain(pool.order.iter().rev()).take(200).filter_map(|hash|pool.entries.get(hash)).map(|entry| {
            let tx = &entry.tx;
            json!({"hash":tx.tx_hash().to_string(),"sender":tx.recover_signer().ok().map(|v|v.to_string()),
                "to":tx.to().map(|v|v.to_string()),"nonce":tx.nonce(),"body_bytes":entry.bytes,
                "age_seconds":entry.added.elapsed().as_secs(),"value_wei":tx.value().to_string(),"local_reserve":entry.local})
        }).collect::<Vec<_>>())
    }
    /// Reserve up to eight slots/half the byte budget for local transactions,
    /// then mix background traffic. The final wire ordering is shuffled.
    pub fn batch(&self, peer: PeerId) -> Vec<Arc<TransactionSigned>> {
        let mut pool = self.pool.lock().unwrap();
        pool.expire();
        if !pool.enabled {
            return Vec::new();
        }
        let mut hashes: Vec<_> = pool
            .entries
            .keys()
            .filter(|hash| {
                pool.entries[*hash].ready
                    && !pool
                        .known
                        .get(&peer)
                        .is_some_and(|known| known.contains(*hash))
            })
            .copied()
            .collect();
        hashes.shuffle(&mut rand::rng());
        let mut priority: Vec<_> = hashes
            .iter()
            .copied()
            .filter(|hash| pool.entries[hash].local)
            .collect();
        let background: Vec<_> = hashes
            .iter()
            .copied()
            .filter(|hash| !pool.entries[hash].local)
            .collect();
        let mut selected = Vec::new();
        let mut reserved_bytes = 0;
        priority.retain(|hash| {
            let bytes = pool.entries[hash].bytes;
            if selected.len() < 8 && reserved_bytes + bytes <= BATCH_BYTES / 2 {
                selected.push(*hash);
                reserved_bytes += bytes;
                false
            } else {
                true
            }
        });
        selected.extend(background);
        selected.extend(priority);
        let mut result = Vec::new();
        let mut bytes = 0;
        for hash in selected {
            if result.len() >= 64 {
                break;
            }
            let entry = &pool.entries[&hash];
            if !pool.releasable(&hash) || bytes + entry.bytes > BATCH_BYTES {
                continue;
            }
            bytes += entry.bytes;
            result.push(entry.tx.clone());
            pool.mark(peer, hash);
        }
        result.shuffle(&mut rand::rng());
        result
    }

    /// Call after a batch was actually handed to a peer's session.
    pub fn note_sent(&self, batch: &[Arc<TransactionSigned>]) {
        let mut pool = self.pool.lock().unwrap();
        for tx in batch {
            if pool.reviewed.contains_key(tx.tx_hash()) {
                pool.handed_off.insert(*tx.tx_hash());
            }
        }
    }

    pub fn note_handoff_unrecorded(&self, hash: B256) {
        self.pool.lock().unwrap().handed_off.insert(hash);
    }

    /// Reviewed transactions given to a peer since the last call.
    pub fn take_handed_off(&self) -> Vec<B256> {
        std::mem::take(&mut self.pool.lock().unwrap().handed_off).into_iter().collect()
    }

    pub fn retain_releasable(&self, batch: &mut Vec<Arc<TransactionSigned>>) {
        let pool = self.pool.lock().unwrap();
        batch.retain(|tx| pool.releasable(tx.tx_hash()));
    }
}

impl Pool {
    fn seen_quiet(&mut self, hash: B256, peer: PeerId) {
        if let Some(quiet) = self.quiet.get_mut(&hash) {
            quiet.first_seen.get_or_insert_with(std::time::SystemTime::now);
            if quiet.peers.len() < 16 {
                quiet.peers.insert(peer);
            }
        }
    }

    fn releasable(&self, hash: &B256) -> bool {
        self.entries.get(hash).is_some_and(|entry| entry.ready)
            && self.reviewed.get(hash).is_none_or(|review| review.validate().is_ok())
    }

    fn mark(&mut self, peer: PeerId, hash: B256) {
        if self.known.len() >= 128 && !self.known.contains_key(&peer) {
            return;
        }
        let known = self.known.entry(peer).or_default();
        if known.len() >= 32_768 {
            // Preserve knowledge of every body still cached, including the local
            // reserve, rather than creating duplicate gossip after a full reset.
            known.retain(|hash| self.entries.contains_key(hash));
        }
        known.insert(hash);
    }
    fn evict(&mut self) {
        if let Some(hash) = self.order.pop_front() {
            if let Some(entry) = self.entries.remove(&hash) {
                self.bytes -= entry.bytes;
                self.evicted += 1;
            }
        }
    }
    fn expire(&mut self) {
        self.reviewed.retain(|hash, review| {
            let Some(entry) = self.entries.get_mut(hash) else { return false; };
            if review.validate().is_ok() {
                true
            } else {
                entry.ready = false;
                false
            }
        });
        self.watches
            .retain(|_, watch| watch.created.elapsed() < Duration::from_secs(86400));
        self.quiet.retain(|_, quiet| quiet.added.elapsed() < LOCAL_TTL);
        self.demand
            .retain(|_, at| at.elapsed() < Duration::from_secs(300));
        self.requests
            .retain(|_, at| at.elapsed() < Duration::from_secs(15));
        self.retired.retain(|_, at| at.elapsed() < TTL);
        while self
            .local_order
            .front()
            .and_then(|hash| self.entries.get(hash))
            .is_some_and(|entry| entry.added.elapsed() >= LOCAL_TTL)
        {
            let hash = self.local_order.pop_front().unwrap();
            if let Some(entry) = self.entries.remove(&hash) {
                self.local_bytes -= entry.bytes;
                self.evicted += 1;
            }
        }
        while self
            .order
            .front()
            .and_then(|hash| self.entries.get(hash))
            .is_some_and(|entry| entry.added.elapsed() >= TTL)
        {
            self.evict();
        }
    }
}

pub fn announcement(txs: &[Arc<TransactionSigned>], version: u8) -> NewPooledTransactionHashes {
    let hashes = txs.iter().map(|tx| *tx.tx_hash()).collect();
    if version < 68 {
        return NewPooledTransactionHashes66(hashes).into();
    }
    let types = txs.iter().map(|tx| tx.ty()).collect();
    let sizes = txs.iter().map(|tx| tx.encode_2718_len()).collect();
    if version >= 72 {
        NewPooledTransactionHashes72 {
            hashes,
            types,
            sizes,
            ..Default::default()
        }
        .into()
    } else {
        NewPooledTransactionHashes68 {
            hashes,
            types,
            sizes,
        }
        .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_eips::eip2718::Decodable2718;

    #[test]
    fn a_quiet_transaction_is_only_noted_never_stored_requested_or_asked_for() {
        let relay = Relay::new(1, true);
        let hash = B256::repeat_byte(5);
        let peer = PeerId::repeat_byte(1);
        relay.keep_quiet(hash);
        assert_eq!(relay.quiet_status(hash).unwrap()["seen_by_main_node"], false);
        // Announced by a peer: noted, not fetched.
        assert!(relay.unknown(peer, vec![hash, B256::repeat_byte(6)]) == vec![B256::repeat_byte(6)]);
        let status = relay.quiet_status(hash).unwrap();
        assert_eq!((status["seen_by_main_node"].clone(), status["main_node_peers"].clone()), (json!(true), json!(1)));
        // Asked for by a peer: not added to the hashes the node goes looking for.
        assert!(relay.serve(peer, &[hash]).is_empty());
        assert!(!relay.probe_batch().contains(&hash));
        assert_eq!(relay.status()["missing_demand"], 0);
        relay.unquiet(hash);
        assert!(relay.quiet_status(hash).is_none());
    }

    #[test]
    fn a_pending_nonce_is_raised_only_over_contiguous_pending_transactions() {
        let relay = Relay::new(1, true);
        let sender = alloy_primitives::Address::repeat_byte(9);
        assert_eq!(relay.pending_next_nonce(sender, 5), 5, "nothing seen");
        relay.note_pending(sender, 5);
        relay.note_pending(sender, 6);
        relay.note_pending(sender, 9);
        // 5 and 6 are pending, 7 is missing: 9 is not executable yet.
        assert_eq!(relay.pending_next_nonce(sender, 5), 7);
        // Already counted on chain (or in the journal) past them: unchanged.
        assert_eq!(relay.pending_next_nonce(sender, 8), 8);
        assert_eq!(relay.pending_next_nonce(alloy_primitives::Address::ZERO, 3), 3);
    }
    fn tx(nonce: u32) -> Arc<TransactionSigned> {
        let raw = "02f872018307910d808507204d2cb1827d0094388c818ca8b9251b393131c08a736a67ccb19297880320d04823e2701c80c001a0cf024f4815304df2867a1a74e9d2707b6abda0337d2d54a4438d453f4160f190a07ac0e6b3bc9395b5b9c8b9e6d77204a236577a5b18467b9175c01de4faa208d9";
        let raw = raw.replace("8307910d", &format!("83{nonce:06x}"));
        let bytes = hex::decode(raw).unwrap();
        Arc::new(TransactionSigned::decode_2718(&mut bytes.as_slice()).unwrap())
    }
    #[test]
    fn local_and_received_share_gossip_without_echoes_or_duplicates() {
        let relay = Relay::new(1, true);
        let source = PeerId::repeat_byte(1);
        let target = PeerId::repeat_byte(2);
        let local = tx(0x07910d);
        let remote = tx(0x07910e);
        assert!(relay.insert(local.clone(), None).unwrap());
        assert!(relay.insert(remote.clone(), Some(source)).unwrap());
        assert!(!relay.insert(remote.clone(), Some(source)).unwrap());
        let source_batch = relay.batch(source);
        assert_eq!(source_batch.len(), 1);
        assert_eq!(source_batch[0].tx_hash(), local.tx_hash());
        assert_eq!(relay.batch(target).len(), 2);
        assert!(relay.batch(target).is_empty());
        relay.disconnected(target);
        assert_eq!(relay.batch(target).len(), 2);
        let response = relay.serve(target, &[*remote.tx_hash(), B256::ZERO, *local.tx_hash()]);
        assert_eq!(response.len(), 2);
        assert_eq!(response[0].tx_hash(), remote.tx_hash());
        assert_eq!(response[1].tx_hash(), local.tx_hash());
    }
    #[test]
    fn announcements_deduplicate_fetches_and_suppress_echoes() {
        let relay = Relay::new(1, true);
        let peer = PeerId::repeat_byte(1);
        let other = PeerId::repeat_byte(2);
        let tx = tx(0x07910d);
        let hashes = vec![*tx.tx_hash(), *tx.tx_hash()];
        assert_eq!(relay.unknown(peer, hashes.clone()).len(), 1);
        assert!(relay.unknown(other, hashes).is_empty());
        relay.insert(tx, None).unwrap();
        assert!(relay.batch(peer).is_empty());
        assert!(relay.batch(other).is_empty());
    }
    #[test]
    fn chain_isolation_expiry_and_disabled_mode() {
        let tx = tx(0x07910d);
        assert!(Relay::new(11155111, true).insert(tx.clone(), None).is_err());
        let relay = Relay::new(1, false);
        relay.insert(tx.clone(), None).unwrap();
        assert!(relay.batch(PeerId::ZERO).is_empty());
        relay.set_enabled(true);
        assert_eq!(relay.batch(PeerId::ZERO).len(), 1);
        relay
            .pool
            .lock()
            .unwrap()
            .entries
            .get_mut(tx.tx_hash())
            .unwrap()
            .added = Instant::now() - LOCAL_TTL;
        assert_eq!(relay.status()["cached"], 0);
        assert_eq!(relay.status()["bytes"], 0);
    }
    #[test]
    fn versions_have_matching_announcement_metadata() {
        let txs = vec![tx(0x07910d)];
        assert!(matches!(
            announcement(&txs, 66),
            NewPooledTransactionHashes::Eth66(_)
        ));
        match announcement(&txs, 68) {
            NewPooledTransactionHashes::Eth68(msg) => {
                assert_eq!(msg.types, vec![2]);
                assert_eq!(msg.sizes, vec![txs[0].encode_2718_len()]);
            }
            _ => panic!("Wrong version"),
        }
        assert!(matches!(
            announcement(&txs, 72),
            NewPooledTransactionHashes::Eth72(_)
        ));
    }

    #[test]
    fn stateless_relay_does_not_force_legacy_intrinsic_gas_floor() {
        // Synthetic decoding/signature-recovery fixtures, never broadcast.
        let original = hex::encode(tx(0x07910d).encoded_2718());
        let lower = hex::decode(original.replacen("827d00", "823a98", 1)).unwrap();
        let body = TransactionSigned::decode_2718(&mut lower.as_slice()).unwrap();
        assert_eq!(body.gas_limit(), 15_000);
        assert!(Relay::new(1, true).insert(Arc::new(body), None).is_ok());
        let zero = hex::decode(
            original
                .replacen("02f872", "02f870", 1)
                .replacen("827d00", "80", 1),
        )
        .unwrap();
        let body = TransactionSigned::decode_2718(&mut zero.as_slice()).unwrap();
        assert_eq!(body.gas_limit(), 0);
        assert!(Relay::new(1, true).insert(Arc::new(body), None).is_err());
    }

    #[test]
    fn staged_submission_cannot_gossip_until_durable_acceptance() {
        let relay = Relay::new(1, true);
        let body = tx(0x07910d);
        let peer = PeerId::ZERO;
        relay.stage(body.clone()).unwrap();
        assert!(relay.batch(peer).is_empty());
        assert!(relay.serve(peer, &[*body.tx_hash()]).is_empty());
        relay.activate(*body.tx_hash());
        assert_eq!(relay.batch(peer).len(), 1);
        let second = tx(0x07910e);
        relay.stage(second.clone()).unwrap();
        relay.cancel_staged(*second.tx_hash());
        assert_eq!(relay.status()["local_cached"], 1);
    }

    #[test]
    fn cache_and_fetch_reservations_are_bounded() {
        let relay = Relay::new(1, true);
        let local = tx(0x07910d);
        relay.insert(local.clone(), None).unwrap();
        for nonce in 0x10000..0x10000 + MAX_TRANSACTIONS as u32 + 1 {
            relay
                .insert(tx(nonce), Some(PeerId::repeat_byte(1)))
                .unwrap();
        }
        assert_eq!(relay.status()["general_cached"], MAX_TRANSACTIONS);
        assert_eq!(relay.status()["local_cached"], 1);
        assert_eq!(relay.serve(PeerId::ZERO, &[*local.tx_hash()]).len(), 1);
        assert!(relay.status()["general_bytes"].as_u64().unwrap() <= MAX_BYTES as u64);
        assert!(
            relay
                .serve(PeerId::ZERO, &[*tx(0x10000).tx_hash()])
                .is_empty()
        );
        let hashes: Vec<_> = (0..1000u64)
            .map(|index| B256::from(alloy_primitives::U256::from(index)))
            .collect();
        for _ in 0..4 {
            assert_eq!(relay.unknown(PeerId::ZERO, hashes.clone()).len(), 128);
        }
        assert!(relay.unknown(PeerId::ZERO, hashes).is_empty());
    }

    #[test]
    fn local_reserve_promotes_received_bodies_and_mixes_priority_batches() {
        let relay = Relay::new(1, true);
        let remote = PeerId::repeat_byte(1);
        let target = PeerId::repeat_byte(2);
        let promoted = tx(0x07910d);
        relay.insert(promoted.clone(), Some(remote)).unwrap();
        relay.insert(promoted.clone(), None).unwrap();
        assert_eq!(relay.status()["local_cached"], 1);
        assert_eq!(relay.status()["general_cached"], 0);
        assert_eq!(relay.status()["general_bytes"], 0);
        for nonce in 0x10000..0x10080 {
            relay.insert(tx(nonce), Some(remote)).unwrap();
        }
        let batch = relay.batch(target);
        assert_eq!(batch.len(), 64);
        assert!(
            batch
                .iter()
                .any(|body| body.tx_hash() == promoted.tx_hash())
        );
        assert_eq!(
            batch
                .iter()
                .filter(|body| body.tx_hash() != promoted.tx_hash())
                .count(),
            63
        );
        assert!(
            relay
                .batch(target)
                .iter()
                .all(|body| body.tx_hash() != promoted.tx_hash())
        );
        relay.retire(*promoted.tx_hash());
        assert_eq!(relay.status()["local_cached"], 0);
        assert_eq!(relay.status()["local_bytes"], 0);
    }

    #[test]
    fn full_local_reserve_refuses_new_work_without_evicting_existing_entries() {
        let relay = Relay::new(1, true);
        for nonce in 0x10000..0x10000 + LOCAL_TRANSACTIONS as u32 {
            relay.insert(tx(nonce), None).unwrap();
        }
        assert!(
            relay
                .insert(tx(0x20000), None)
                .unwrap_err()
                .contains("reserve is full")
        );
        assert_eq!(
            relay.serve(PeerId::ZERO, &[*tx(0x10000).tx_hash()]).len(),
            1
        );
        assert!(!relay.insert(tx(0x10000), None).unwrap());
        let remote = tx(0x20000);
        relay.insert(remote.clone(), Some(PeerId::ZERO)).unwrap();
        assert!(relay.insert(remote, None).is_err());
        assert_eq!(relay.status()["local_cached"], LOCAL_TRANSACTIONS);
        assert_eq!(relay.status()["general_cached"], 1);
    }

    #[test]
    fn only_returned_bodies_are_observation_evidence_and_retirement_stops_gossip() {
        let relay = Relay::new(1, true);
        let body = tx(0x07910d);
        let hash = *body.tx_hash();
        let peer = PeerId::repeat_byte(7);
        relay.insert(body.clone(), None).unwrap();
        assert_eq!(relay.watch(hash)["peer_seen"], false);
        relay.unknown(peer, vec![hash]);
        relay.serve(peer, &[hash]);
        assert_eq!(relay.watch(hash)["peer_seen"], false);
        let missing = B256::repeat_byte(42);
        relay.serve(peer, &[missing]);
        let probes = relay.probe_batch();
        assert!(probes.contains(&hash));
        assert!(probes.contains(&missing));
        assert!(probes.len() <= 16);
        relay.insert(body.clone(), Some(peer)).unwrap();
        assert_eq!(relay.watch(hash)["peer_seen"], true);
        assert_eq!(relay.watch(hash)["execution_status"], "unknown");
        relay.retire(hash);
        assert_eq!(relay.status()["cached"], 0);
        assert!(!relay.insert(body, Some(peer)).unwrap());
        assert!(relay.batch(PeerId::ZERO).is_empty());
    }
}
