//! EIP-7928 block access list sync into the layered verified state.
//!
//! The head comes from the beacon light client (consensus-verified), or, when
//! none is configured, from the state provider's latest block (unverified).
//! Headers and block access lists come from P2P peers and are checked against
//! that hash. Each block's final values become a diff layer (`layers`); the
//! oldest layers are flattened into the SQLite disk layer (`flat_store`).
//! Wallet reads of watched addresses are answered from that state and never
//! leave this machine.
use crate::{
    flat_store::FlatStore,
    good_peers::GoodPeers,
    heal,
    layers::{Account, AccountFields, LayerTree, LearnOutcome, Snapshot, StateDiff, account_key, slot_key},
    network::PeerSessionInfo,
    proof_rpc::{ProofRpc, StateBlock},
    snap::{self, Failure, TooLarge},
    state_store::{self, Head, StateStore},
};
use alloy_consensus::Header;
use alloy_eip7928::AccountChanges;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_rlp::Decodable;
use alloy_trie::TrieAccount;
use dashmap::DashMap;
use futures_util::stream::{FuturesUnordered, StreamExt};
use reth_eth_wire::{GetBlockAccessLists, GetBlockHeaders};
use reth_network::p2p::headers::client::HeadersDirection;
use reth_network::types::BlockHashOrNumber;
use reth_network::{NetworkHandle, PeerRequest};
use reth_network_api::{PeerId, Peers};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::oneshot;

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

const POLL_INTERVAL: Duration = Duration::from_secs(3);
/// Retry delay after a failed tick while peers are connected.
const RETRY_INTERVAL: Duration = Duration::from_secs(1);
/// Local answers stop when the head has not been confirmed for this long.
pub const MAX_HEAD_AGE: Duration = Duration::from_secs(30);
/// One peer's answer; a hedge to the next peer starts earlier (B1).
const PEER_TIMEOUT: Duration = Duration::from_secs(3);
/// Requests of one fetch in flight at once, and peers asked in total.
const MAX_IN_FLIGHT: usize = 3;
const MAX_PEERS_PER_FETCH: usize = 6;
/// Saved peers dialed at once at startup (A3).
const FIRST_DIALS: usize = 8;
/// eth/71 sessions after which the remaining saved peers are not dialed.
const ENOUGH_BAL_PEERS: usize = 2;
/// Fetches that took at least this long waited as long as one full peer
/// timeout before hedging (the Phase 2 gate).
const SLOW_FETCH: Duration = Duration::from_secs(8);
/// Time per tick for baselines of newly watched addresses; the rest wait for
/// the next tick so the head keeps advancing (well inside MAX_HEAD_AGE).
const BASELINE_BUDGET: Duration = Duration::from_secs(10);
const ETH71: u8 = 71;
/// Verified headers kept: BLOCKHASH reaches 256 blocks back.
const HEADER_ARCHIVE: u64 = 256;
/// Headers per request while walking back over a downtime gap.
const WALK_BACK_CHUNK: u64 = 128;
/// Block access lists fetched at once while catching up.
const CATCH_UP_FETCHES: usize = 4;
/// A catch-up that applies no block for this long restarts the state from
/// the current head instead of waiting for the gap to pass the limit (512
/// blocks is about 1.7 h of provider-only answers).
const CATCH_UP_STALL: Duration = Duration::from_secs(180);
/// Provisional blocks followed above the verified head at most (option B).
const MAX_PROVISIONAL: u64 = 4;
/// The provider is asked for a new tip this long after the next block is due,
/// then once a second until it has one.
const PROVISIONAL_GRACE: Duration = Duration::from_secs(1);
/// Time a state read may wait on proof lookups before it is forwarded.
const READ_LOOKUP_BUDGET: Duration = Duration::from_secs(4);
/// The same while the proof endpoints are reached over Tor, where opening a
/// connection alone takes about 2.5 s.
const TOR_READ_LOOKUP_BUDGET: Duration = Duration::from_secs(7);
/// A "latest" read or call that finds the served block just behind its lag
/// bound waits this long for the next block before it is forwarded. The
/// wait counts against the request's own lookup budget, so the time left for
/// the provider is what it was without the wait.
const LAG_WAIT: Duration = Duration::from_secs(6);
/// ... only when the served block is at most this many blocks past the bound
/// (a deeper lag does not catch up within LAG_WAIT).
const LAG_WAIT_BLOCKS: u64 = 1;
/// How often the waiting request looks for the next block.
const LAG_WAIT_POLL: Duration = Duration::from_millis(250);
/// Watched addresses baselined at once.
const BASELINES_AT_ONCE: usize = 8;
/// Slot length: lag is measured in 12 s slots (an upper bound on blocks).
const SLOT_SECONDS: u64 = 12;
/// Older anchors tried when the pinned block's root cannot be acquired.
// Peers serve about 100 recent roots (live test S7), so 127 is never asked.
const HEAL_DEPTHS: [u64; 8] = [1, 2, 4, 8, 16, 32, 64, 100];
/// Pivot moves allowed while one complete-storage acquisition runs.
const MAX_PIVOT_MOVES: usize = 3;
/// Wall-clock limit of one complete-storage acquisition.
const COMPLETE_STORAGE_DEADLINE: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 90 });
/// Time allowed for one complete-storage acquisition.
const COVERAGE_TIMEOUT: Duration = Duration::from_secs(30);
/// Recent blocks scanned for a transaction without a known sender.
const RECEIPT_SCAN_BLOCKS: usize = 32;
/// Blocks of fee history served (with reward percentiles: fewer, as each
/// block's body and receipts must be fetched and verified).
const FEE_HISTORY_BLOCKS: u64 = 128;
const FEE_REWARD_BLOCKS: u64 = 16;
/// Geth's gas price oracle: blocks sampled, tips taken from each, the
/// percentile of the samples, tips ignored below this, and the cap.
const TIP_BLOCKS: u64 = 20;
const TIP_SAMPLES_PER_BLOCK: usize = 3;
const TIP_PERCENTILE: usize = 60;
const TIP_IGNORED_BELOW: u128 = 2;
const TIP_CAP: u128 = 500_000_000_000;
/// Counted for a block without samples until a suggestion has been made.
const TIP_DEFAULT: u128 = 1_000_000;
/// Time allowed for peers to deliver the newest block, and then for the
/// older sampled blocks that are not in memory yet.
const TIP_NEWEST: Duration = Duration::from_secs(4);
const TIP_OLDER: Duration = Duration::from_millis(1500);
/// Blocks one eth_getLogs may span.
const LOG_RANGE_BLOCKS: u64 = 10_000;
/// Headers asked of a peer at once, and requests in flight, while a log
/// range below the retained history is tied back to the verified chain.
const HEADER_BATCH: u64 = 1024;
const HEADER_BATCHES_AT_ONCE: usize = 4;
/// A peer's time to send one batch of old headers (it reads them from its
/// archive, which is slower than the recent ones the sync asks for).
const HISTORY_TIMEOUT: Duration = Duration::from_secs(6);
/// Further attempts for a batch no peer answered.
const HEADER_RETRIES: usize = 2;
/// Time allowed for one eth_getLogs from peers: shorter when a provider can
/// still be asked afterwards, so the whole answer stays under the 10 s that
/// clients such as Iceberg's history server wait. With a provider, the block
/// downloads a query needs are counted first, and the provider answers at
/// once when they would not fit LOG_BLOCKS_FROM_PEERS.
const LOGS_FROM_PEERS: Duration = Duration::from_secs(25);
const LOGS_FROM_PEERS_THEN_PROVIDER: Duration = Duration::from_secs(8);
const LOG_BLOCKS_FROM_PEERS: Duration = Duration::from_secs(6);
/// The history archive is grown in the background this often, a bounded
/// amount each time, so log queries never wait long behind it.
const HISTORY_INTERVAL: Duration = Duration::from_secs(12);
const HISTORY_ROUND: Duration = Duration::from_secs(30);
/// A header batch is assumed to take this long until some were measured,
/// and again once the measurements are older than HEADER_ESTIMATE_AGE (peers
/// change; a slow spell must not keep them from being tried for good).
const HEADER_BATCH_ESTIMATE_MS: u64 = 500;
const HEADER_ESTIMATE_AGE: Duration = Duration::from_secs(120);

/// A request to acquire a contract's complete storage in the background.
#[derive(Debug, Clone, Copy)]
pub struct CoverageJob {
    pub address: Address,
    /// Slot budget; zero uses the configured automatic budget.
    pub budget: usize,
    pub reason: &'static str,
}

/// A header whose hash was recomputed locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHeader {
    pub head: Head,
    pub bal_hash: Option<B256>,
    pub header: Header,
}

/// Where the chain head to follow comes from.
pub enum HeadSource {
    /// Consensus-verified by the beacon light client.
    Beacon(Arc<crate::beacon::BeaconOracle>),
    /// The state provider's latest block, trusted as reported.
    Provider,
}

/// Checks a raw block access list against the header commitment and decodes it.
pub fn verify_bal(raw: &[u8], expected: B256) -> Result<Vec<AccountChanges>, String> {
    let actual = keccak256(raw);
    if actual != expected {
        return Err(format!(
            "block access list hash {actual} does not match header {expected}"
        ));
    }
    let mut input = raw;
    let bal = Vec::<AccountChanges>::decode(&mut input)
        .map_err(|error| format!("invalid block access list encoding: {error}"))?;
    if !input.is_empty() {
        return Err("trailing bytes after block access list".into());
    }
    Ok(bal)
}

/// Facts from a Merkle-proven account (and its code, when loaded).
pub fn proven_facts(address: Address, account: &TrieAccount, code: Option<&Bytes>, block: &StateBlock) -> StateDiff {
    let mut facts = StateDiff::default();
    facts.anchors.insert(account_key(address), crate::layers::StorageAnchor {
        number: block.number, block_hash: block.hash, state_root: block.state_root,
        storage_root: account.storage_root,
    });
    if account.storage_root == alloy_trie::EMPTY_ROOT_HASH {
        facts.complete.insert(account_key(address));
    }
    facts.accounts.insert(
        account_key(address),
        Account {
            balance: account.balance,
            nonce: account.nonce,
            code_hash: account.code_hash,
        }
        .into(),
    );
    if let Some(code) = code.filter(|code| !code.is_empty()) {
        facts.codes.insert(account.code_hash, code.clone());
    }
    facts
}

/// Keeps the prefix of `headers` (newest first) that forms a hash-linked chain
/// ending at `expected`. Fails when even the first header is not `expected`.
pub fn link_headers(expected: B256, headers: Vec<Header>) -> Result<Vec<VerifiedHeader>, String> {
    let mut chain = Vec::new();
    let mut want = expected;
    for header in headers {
        if header.hash_slow() != want {
            break;
        }
        let parent_hash = header.parent_hash;
        chain.push(VerifiedHeader {
            head: Head {
                number: header.number,
                hash: want,
                parent: header.parent_hash,
            },
            bal_hash: header.block_access_list_hash,
            header,
        });
        want = parent_hash;
    }
    if chain.is_empty() {
        return Err("peer returned a header that does not match the requested hash".into());
    }
    Ok(chain)
}

/// Headers a peer sent for "`limit` blocks down from number `start`": kept
/// while each is the parent of the one before. Whether the first one is on
/// the verified chain is for the caller to check against a known hash.
pub fn link_from_number(start: u64, headers: Vec<Header>) -> Result<Vec<VerifiedHeader>, String> {
    let mut chain: Vec<VerifiedHeader> = Vec::new();
    for header in headers {
        let hash = header.hash_slow();
        match chain.last() {
            None if header.number != start => return Err("peer returned another block than the one requested".into()),
            Some(child) if child.head.parent != hash => break,
            _ => {}
        }
        chain.push(VerifiedHeader {
            head: Head { number: header.number, hash, parent: header.parent_hash },
            bal_hash: header.block_access_list_hash,
            header,
        });
    }
    if chain.is_empty() {
        return Err("peer returned no header".into());
    }
    Ok(chain)
}

/// Authenticated headers `from..=to`, oldest first, for blocks below the
/// retained history. `top` is a block at or above `to` whose hash is already
/// authenticated. Batches are requested by number (several at once) and
/// accepted in order: the first header of each must be the block the previous
/// batch's last header names as its parent, starting from `top`. Every header
/// walked is passed to `walked` (for checkpoints), also above `to`. `at_once`
/// batches are in flight together.
pub async fn walk_back<F, Fut>(from: u64, to: u64, top: Head, at_once: usize, fetch: F, mut walked: impl FnMut(&VerifiedHeader))
    -> anyhow::Result<Vec<VerifiedHeader>>
where
    F: Fn(u64, u64) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<Vec<VerifiedHeader>>>,
{
    anyhow::ensure!(from <= to && to <= top.number, "invalid header range");
    let starts = (from..=top.number).rev().step_by(HEADER_BATCH as usize);
    let fetch = &fetch;
    let batches = futures_util::stream::iter(starts)
        .map(|start| async move {
            let limit = (start - from + 1).min(HEADER_BATCH);
            let mut chain: Vec<VerifiedHeader> = Vec::with_capacity(limit as usize);
            // A peer may send fewer headers than asked: the rest is asked again.
            let mut unanswered = 0;
            while (chain.len() as u64) < limit {
                let more = match fetch(start - chain.len() as u64, limit - chain.len() as u64).await {
                    Ok(more) => more,
                    Err(_) if unanswered < HEADER_RETRIES => {
                        unanswered += 1;
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                let first = more.first().ok_or_else(|| anyhow::anyhow!("peer returned no header"))?;
                if let Some(child) = chain.last() {
                    anyhow::ensure!(first.head.hash == child.head.parent, "peers disagree about the chain");
                }
                chain.extend(more);
            }
            chain.truncate(limit as usize);
            anyhow::Ok(chain)
        })
        .buffered(at_once.max(1));
    let mut batches = std::pin::pin!(batches);
    let mut expected = top.hash;
    let mut found = Vec::with_capacity((to - from + 1) as usize);
    while let Some(batch) = batches.next().await {
        let batch = batch?;
        anyhow::ensure!(
            batch.first().is_some_and(|first| first.head.hash == expected),
            "peers returned headers that do not link to the verified chain"
        );
        expected = batch.last().map_or(expected, |last| last.head.parent);
        for header in batch {
            walked(&header);
            if header.head.number <= to {
                found.push(header);
            }
        }
    }
    found.reverse();
    Ok(found)
}

/// Archive rows `from..=to` (as stored, oldest first) as authenticated
/// headers. Each header's hash is recomputed and every one must be the parent
/// of the next, so the archive is trusted only as one run tied to a final
/// block.
pub fn decode_history(rows: Vec<(u64, Vec<u8>)>) -> anyhow::Result<Vec<VerifiedHeader>> {
    let mut chain: Vec<VerifiedHeader> = Vec::with_capacity(rows.len());
    for (number, raw) in rows {
        let header: Header = alloy_rlp::decode_exact(raw)?;
        anyhow::ensure!(header.number == number, "archive row {number} holds block {}", header.number);
        let hash = header.hash_slow();
        if let Some(previous) = chain.last() {
            anyhow::ensure!(previous.head.number + 1 == number && header.parent_hash == previous.head.hash,
                "archive is not one linked run at block {number}");
        }
        chain.push(VerifiedHeader {
            head: Head { number, hash, parent: header.parent_hash },
            bal_hash: header.block_access_list_hash,
            header,
        });
    }
    Ok(chain)
}

/// What one step of keeping the history archive did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveStep {
    /// Started at the final block.
    Started,
    /// Final blocks above the archive were added.
    Up(u64),
    /// Older blocks below it were added.
    Down(u64),
    /// The archive no longer led to the final block and was cleared.
    Cleared,
    /// It already spans `target..=final`.
    Done,
}

/// One step towards a history archive spanning `target..=last_final`: start
/// it at the final block, follow finality upwards, or extend it down by at
/// most `chunk` blocks. Every header is tied by hash to the one above it,
/// up to `last_final`, whose hash the light client verified.
pub async fn archive_step<F, Fut>(
    store: &StateStore,
    last_final: Head,
    target: u64,
    chunk: u64,
    at_once: usize,
    fetch: F,
) -> anyhow::Result<ArchiveStep>
where
    F: Fn(u64, u64) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<Vec<VerifiedHeader>>>,
{
    let rows = |headers: &[VerifiedHeader]| -> Vec<(u64, Vec<u8>)> {
        headers.iter().map(|header| (header.head.number, alloy_rlp::encode(&header.header))).collect()
    };
    let stored = |number: u64| async move {
        decode_history(store.history(number, number).await?)?.pop()
            .ok_or_else(|| anyhow::anyhow!("archive row {number} is missing"))
    };
    let Some((low, high)) = store.history_bounds().await? else {
        let found = walk_back(last_final.number, last_final.number, last_final, at_once, &fetch, |_| ()).await?;
        store.add_history(&rows(&found)).await?;
        return Ok(ArchiveStep::Started);
    };
    // The final block, when the archive reaches it, must be the stored one.
    if last_final.number <= high && last_final.number >= low && stored(last_final.number).await?.head.hash != last_final.hash {
        store.clear_history().await?;
        return Ok(ArchiveStep::Cleared);
    }
    if last_final.number > high {
        let found = walk_back(high + 1, last_final.number, last_final, at_once, &fetch, |_| ()).await?;
        if found.first().map(|first| first.head.parent) != Some(stored(high).await?.head.hash) {
            store.clear_history().await?;
            return Ok(ArchiveStep::Cleared);
        }
        store.add_history(&rows(&found)).await?;
        return Ok(ArchiveStep::Up(found.len() as u64));
    }
    if low > target {
        let from = low.saturating_sub(chunk.max(1)).max(target);
        let lowest = stored(low).await?;
        let top = Head { number: low - 1, hash: lowest.head.parent, parent: B256::ZERO };
        let found = walk_back(from, low - 1, top, at_once, &fetch, |_| ()).await?;
        store.add_history(&rows(&found)).await?;
        return Ok(ArchiveStep::Down(found.len() as u64));
    }
    Ok(ArchiveStep::Done)
}

/// Finds the lowest block of `chain` (newest first) whose parent is a buffered
/// head. `chain[..=index]` must then be applied on top of that parent.
pub fn connect(stored: &[Head], chain: &[VerifiedHeader]) -> Option<usize> {
    chain.iter().position(|block| {
        stored
            .iter()
            .any(|head| head.hash == block.head.parent && head.number + 1 == block.head.number)
    })
}

/// The verified block local answers are computed at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecHead {
    pub head: Head,
    pub header: Header,
}

impl ExecHead {
    pub fn state_block(&self) -> StateBlock {
        StateBlock {
            number: self.head.number,
            hash: self.head.hash,
            state_root: self.header.state_root,
        }
    }
}

/// Request classes with their own staleness bound (D2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LagClass {
    /// eth_getBalance, eth_getCode, eth_getStorageAt.
    Reads,
    /// eth_getTransactionCount (a pending nonce is raised separately).
    Nonce,
    /// eth_call, eth_createAccessList.
    Call,
    /// eth_estimateGas: a stale estimate can come out too low.
    Estimate,
}

/// Largest lag, in blocks behind the verified chain head, per class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServingLag {
    pub reads: u64,
    pub nonce: u64,
    pub call: u64,
    pub estimate: u64,
}

impl ServingLag {
    /// `max` for every class, but at most 1 for estimates.
    pub fn uniform(max: u64) -> Self {
        Self { reads: max, nonce: max, call: max, estimate: max.min(1) }
    }

    fn max(&self, class: LagClass) -> u64 {
        match class {
            LagClass::Reads => self.reads,
            LagClass::Nonce => self.nonce,
            LagClass::Call => self.call,
            LagClass::Estimate => self.estimate,
        }
    }
}

/// The served head and the snapshot of it, published together in one swap
/// (C3): a request takes both at once and reads every key at that block.
pub struct Published {
    pub exec: ExecHead,
    pub snapshot: Snapshot,
    confirmed: Instant,
    /// False for a provisional block above the verified head (option B):
    /// its header came from a peer and its hash from the state provider.
    /// Such a block is published only with `provisional_tip` enabled, and is
    /// then served like a verified one (state, blocks, logs, receipts).
    pub verified: bool,
}

/// The timestamp (unix seconds) of the newest chain head known, if any.
pub type HeadTime = Box<dyn Fn() -> Option<u64> + Send + Sync>;

/// Verified local state shared by watched reads and local execution: the
/// layered state (diff layers over the SQLite disk layer), the watch list and
/// header archive, the proof pool for misses, and the head they are synced to.
pub struct StateView {
    quarantined: std::sync::atomic::AtomicBool,
    pub store: Arc<StateStore>,
    pub tree: Arc<LayerTree>,
    pub flat: Arc<FlatStore>,
    pub proofs: Arc<ProofRpc>,
    published: Mutex<Option<Arc<Published>>>,
    /// Newest known chain head, for the lag of each request (D1, D2).
    head_time: std::sync::OnceLock<HeadTime>,
    #[cfg(test)]
    lag_override: Mutex<Option<Option<u64>>>,
    /// Largest lag at which the synced head is still served, per class.
    serving: ServingLag,
    /// Local answers by the lag they were served at: 0, 1, 2, 3 or more (D3).
    served_lag: [AtomicU64; 4],
    local_reads: AtomicU64,
    fallback_reads: AtomicU64,
    slot_baselines: AtomicU64,
    /// Reads answered after a proof lookup (the key was not known locally).
    cold_reads: AtomicU64,
    /// Local answers computed at a provisional block.
    served_provisional: AtomicU64,
    learned: AtomicU64,
    discarded: AtomicU64,
    /// Why watched reads were forwarded, by reason.
    forwarded: Mutex<std::collections::BTreeMap<&'static str, u64>>,
    started: Instant,
    /// Time from start to the first locally answered request.
    first_local: std::sync::OnceLock<Duration>,
    /// Rows in the disk layer, refreshed every 10 minutes (counting is slow).
    rows: Mutex<Option<(i64, i64, i64)>>,
    /// What the layers journal did at startup.
    journal: Mutex<Option<String>>,
    /// Storage misses per contract since start; every `auto_after` of them
    /// asks for the contract's complete storage (0: never).
    storage_misses: Mutex<HashMap<Address, u32>>,
    auto_after: std::sync::atomic::AtomicU32,
    coverage_jobs: std::sync::OnceLock<tokio::sync::mpsc::Sender<CoverageJob>>,
    /// Heals by outcome: at a layered anchor, rolled forward, failed, and
    /// answered by the proof endpoints after peers could not.
    heals: [AtomicU64; 4],
    /// The newest block published as verified. A retained ancestor of the
    /// served block at or below it is verified too (Faults.md 3.1).
    last_verified: Mutex<Option<Head>>,
    /// Requests that waited for the served block to catch up (LAG_WAIT),
    /// and how many of them were then answered locally.
    lag_waits: [AtomicU64; 2],
}

impl StateView {
    /// Acquires the value at an older authenticated ancestor of the pinned
    /// block, then replays every intervening verified access list. An anchor
    /// still in the layered state is learned there (the pinned view merges
    /// the layers above it); an older one is rolled forward through the
    /// retained history and learned at the pinned block. No newer root ever
    /// answers an older view, and a lifecycle wipe in between stops healing.
    ///
    /// When peers cannot provide the value that way and proof endpoints are
    /// configured, it is proven there at the pinned block instead. Peers come
    /// first because an endpoint learns which account or slot is wanted.
    pub async fn heal(&self, published: &Published, address: Address, slot: Option<U256>, deadline: Instant) -> anyhow::Result<()> {
        let Some(snap) = self.proofs.snap() else {
            // Without SNAP the failed lookup already went to the endpoints.
            self.heals[2].fetch_add(1, Ordering::Relaxed);
            anyhow::bail!("no other source for this state");
        };
        let endpoints = self.proofs.has_endpoints();
        let peers = if endpoints { snap.responsive() } else { !snap.peers().is_empty() };
        let result = if peers {
            // Older anchors get a short while when endpoints can still be asked.
            let now = Instant::now();
            let until = if endpoints {
                now + (deadline.saturating_duration_since(now) / 2).min(crate::proof_rpc::PEERS_FIRST)
            } else {
                deadline
            };
            self.heal_inner(published, address, slot, until).await
        } else {
            Err(anyhow::anyhow!("no usable SNAP peers"))
        };
        let outcome = match result {
            Ok(true) => Ok(0),
            Ok(false) => Ok(1),
            Err(_) if endpoints => self.prove_at_endpoints(published, address, slot, deadline).await.map(|()| 3),
            Err(error) => Err(error),
        };
        self.heals[*outcome.as_ref().unwrap_or(&2)].fetch_add(1, Ordering::Relaxed);
        outcome.map(|_| ())
    }

    /// Proves the value at the pinned block through the proof endpoints and
    /// records it there.
    async fn prove_at_endpoints(&self, published: &Published, address: Address, slot: Option<U256>, deadline: Instant) -> anyhow::Result<()> {
        let block = published.exec.state_block();
        let session = self.proofs.endpoint_session_until(deadline);
        let facts = match slot {
            Some(slot) => {
                let (account, value) = session.storage(address, slot, &block).await?;
                let mut facts = proven_facts(address, &account, None, &block);
                facts.storage.entry(account_key(address)).or_default().insert(slot_key(slot), value);
                facts
            }
            None => {
                let (account, code) = session.account_with_code(address, &block).await?;
                proven_facts(address, &account, Some(&code), &block)
            }
        };
        if self.tree.learn(block.hash, facts).await? == LearnOutcome::Discarded {
            anyhow::bail!("pinned block left the layered state during a lookup");
        }
        self.learned.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// `Ok(true)`: healed at a layered anchor; `Ok(false)`: rolled forward.
    async fn heal_inner(&self, published: &Published, address: Address, slot: Option<U256>, deadline: Instant) -> anyhow::Result<bool> {
        anyhow::ensure!(self.proofs.snap().is_some(), "healing requires SNAP peers");
        let target = published.exec.head;
        let key = account_key(address);
        for depth in HEAL_DEPTHS {
            if Instant::now() >= deadline { anyhow::bail!("healing deadline exhausted"); }
            let Some(number) = target.number.checked_sub(depth) else { break };
            let Some(hash) = published.snapshot.block_hash(number).or_else(|| self.tree.ancestor(target.hash, number)) else { continue };
            let Some(raw) = self.store.header(hash).await? else { continue };
            let header: Header = alloy_rlp::decode_exact(raw)?;
            anyhow::ensure!(header.hash_slow() == hash && header.number == number, "corrupt healing header");
            let block = StateBlock { number, hash, state_root: header.state_root };
            let session = self.proofs.session_until(deadline.min(Instant::now() + Duration::from_secs(3)));
            let acquired = match slot {
                Some(slot) => session.storage(address, slot, &block).await.map(|(account, value)| (account, Some(value), None)),
                None => session.account_with_code(address, &block).await.map(|(account, code)| (account, None, Some(code))),
            };
            let Ok((account, value, code)) = acquired else { continue };
            let layered = match self.tree.snapshot(hash) {
                Some(anchor_pin) => {
                    anchor_pin.still_valid()?;
                    let mut facts = proven_facts(address, &account, code.as_ref(), &block);
                    if let (Some(slot), Some(value)) = (slot, value) {
                        facts.storage.entry(key).or_default().insert(slot_key(slot), value);
                    }
                    if self.tree.learn(hash, facts).await? == LearnOutcome::Discarded { continue; }
                    true
                }
                None => {
                    // Below the layered state: roll forward through history.
                    let Some(diffs) = self.tree.history_since(number, target.hash) else { continue };
                    let mut facts = StateDiff::default();
                    match (slot, value) {
                        (Some(slot), Some(value)) => {
                            let Some(rolled) = heal::roll_slot(value, key, slot_key(slot), &diffs) else { break };
                            facts.storage.entry(key).or_default().insert(slot_key(slot), rolled);
                        }
                        _ => {
                            let start = Account { balance: account.balance, nonce: account.nonce, code_hash: account.code_hash };
                            let rolled = heal::roll_account(start, key, &diffs);
                            facts.accounts.insert(key, AccountFields::from(rolled));
                            if let Some(code) = code.filter(|code| !code.is_empty() && rolled.code_hash == account.code_hash) {
                                facts.codes.insert(account.code_hash, code);
                            }
                        }
                    }
                    // Derived values carry no anchor: the old storage root is
                    // never presented as a commitment at the pinned block.
                    if self.tree.learn(target.hash, facts).await? == LearnOutcome::Discarded {
                        anyhow::bail!("pinned block left the layered state while healing");
                    }
                    false
                }
            };
            published.snapshot.still_valid()?;
            let known = match slot {
                Some(slot) => published.snapshot.storage(key, slot_key(slot)).await?.is_some(),
                None => published.snapshot.account(key).await?.is_some(),
            };
            if known { return Ok(layered); }
            // A lifecycle wipe prevents reconstruction; another old anchor
            // cannot establish the missing lifecycle facts.
            break;
        }
        anyhow::bail!("no retained authenticated anchor can heal this state")
    }

    /// Heals by outcome (see `heals`).
    #[cfg(test)]
    pub fn heal_counts(&self) -> [u64; 4] {
        std::array::from_fn(|outcome| self.heals[outcome].load(Ordering::Relaxed))
    }

    /// Counts a storage miss of `address`; repeated misses ask the coverage
    /// worker for the contract's complete storage.
    pub fn note_storage_miss(&self, address: Address) {
        let every = self.auto_after.load(Ordering::Relaxed);
        if every == 0 {
            return;
        }
        let mut misses = self.storage_misses.lock().unwrap();
        if misses.len() > 10_000 {
            misses.clear();
        }
        let count = misses.entry(address).or_default();
        *count += 1;
        if *count % every == 0 {
            if let Some(jobs) = self.coverage_jobs.get() {
                let _ = jobs.try_send(CoverageJob { address, budget: 0, reason: "repeated_misses" });
            }
        }
    }

    /// Queues a complete-storage acquisition; false when the queue is full
    /// or coverage is not running.
    pub fn request_coverage(&self, job: CoverageJob) -> bool {
        self.coverage_jobs.get().is_some_and(|jobs| jobs.try_send(job).is_ok())
    }

    pub fn new(
        store: Arc<StateStore>,
        tree: Arc<LayerTree>,
        flat: Arc<FlatStore>,
        proofs: Arc<ProofRpc>,
        serving: ServingLag,
    ) -> Self {
        Self {
            store,
            quarantined: Default::default(),
            tree,
            flat,
            proofs,
            published: Mutex::new(None),
            head_time: Default::default(),
            #[cfg(test)]
            lag_override: Default::default(),
            serving,
            served_lag: Default::default(),
            local_reads: AtomicU64::new(0),
            fallback_reads: AtomicU64::new(0),
            slot_baselines: AtomicU64::new(0),
            cold_reads: AtomicU64::new(0),
            served_provisional: AtomicU64::new(0),
            learned: AtomicU64::new(0),
            discarded: AtomicU64::new(0),
            forwarded: Default::default(),
            started: Instant::now(),
            first_local: Default::default(),
            rows: Default::default(),
            journal: Default::default(),
            storage_misses: Default::default(),
            auto_after: Default::default(),
            coverage_jobs: Default::default(),
            heals: Default::default(),
            last_verified: Default::default(),
            lag_waits: Default::default(),
        }
    }

    pub fn set_journal_outcome(&self, outcome: String) {
        *self.journal.lock().unwrap() = Some(outcome);
    }

    pub async fn refresh_row_counts(&self) {
        if let Ok(rows) = self.flat.row_counts().await {
            *self.rows.lock().unwrap() = Some(rows);
        }
    }

    /// Baselines watched accounts not yet fully known at the served head, a
    /// few at once. One failure does not stop the others; the last one is
    /// returned and that address is retried next block.
    pub(crate) async fn baseline_watched(&self, exec: &ExecHead) -> Option<String> {
        let Some(snapshot) = self.snapshot(exec) else {
            return Some(format!("block {} is not in the verified state", exec.head.number));
        };
        let watched = match self.store.watched_owners().await {
            Ok(watched) => watched,
            Err(error) => return Some(format!("watch list: {error:#}")),
        };
        let snapshot = &snapshot;
        let results: Vec<(Address, anyhow::Result<()>)> = futures_util::stream::iter(watched)
            .map(|(address, wallet)| async move {
                let known = async {
                    anyhow::Ok(match snapshot.account(account_key(address)).await? {
                        Some(account) => snapshot.code(account.code_hash).await?.is_some(),
                        None => false,
                    })
                };
                let result = match known.await {
                    Ok(true) => Ok(()),
                    // Looked up as the wallet's own work, not the node's.
                    Ok(false) => {
                        let key = crate::net::background_key(wallet.as_deref(), address);
                        crate::net::with_wallet(key, self.baseline(address, exec)).await
                    }
                    Err(error) => Err(error),
                };
                (address, result)
            })
            .buffer_unordered(BASELINES_AT_ONCE)
            .collect()
            .await;
        let mut failure = None;
        for (address, result) in results {
            if let Err(error) = result {
                tracing::warn!(%address, %error, "Watched address baseline failed; retrying next block");
                failure = Some(format!("baseline of {address}: {error:#}"));
            }
        }
        failure
    }

    /// One proof-verified read of an account (and its code, requested at the
    /// same time) at the served head. Its later changes arrive through block
    /// access lists.
    async fn baseline(&self, address: Address, exec: &ExecHead) -> anyhow::Result<()> {
        let block = exec.state_block();
        let proofs = &self.proofs;
        let (account, code) = match proofs.session().account_with_code(address, &block).await {
            Ok(found) => found,
            // Peers did not serve it: the proof endpoints, when configured.
            Err(_) if proofs.snap().is_some() && proofs.has_endpoints() => {
                proofs.endpoint_session_until(Instant::now() + Duration::from_secs(15)).account_with_code(address, &block).await?
            }
            Err(error) => return Err(error),
        };
        let facts = proven_facts(address, &account, Some(&code), &block);
        match self.tree.learn(block.hash, facts).await? {
            LearnOutcome::Discarded => anyhow::bail!("block {} left the verified state during a baseline", block.number),
            _ => tracing::info!(%address, block = block.number, "Watched address baselined; further reads are local"),
        }
        Ok(())
    }

    /// Watches an address and pins its state rows. True when newly watched.
    pub async fn watch(&self, address: Address, source: &str) -> anyhow::Result<bool> {
        let added = self.store.watch(address, source).await?;
        self.flat.pin(account_key(address)).await?;
        Ok(added)
    }

    pub async fn unwatch(&self, address: Address) -> anyhow::Result<bool> {
        let removed = self.store.unwatch(address).await?;
        self.flat.unpin(account_key(address)).await?;
        Ok(removed)
    }

    /// Records facts proven at block `at`. They are kept only while that
    /// block is buffered (rule 5); failing to keep them never fails a read.
    pub async fn learn(&self, at: B256, facts: StateDiff) {
        match self.tree.learn(at, facts).await {
            Ok(LearnOutcome::Discarded) => {
                self.discarded.fetch_add(1, Ordering::Relaxed);
            }
            Ok(_) => {
                self.learned.fetch_add(1, Ordering::Relaxed);
            }
            Err(error) => tracing::warn!(%error, "Could not record verified state"),
        }
    }

    /// A consistent view of the state at the served head.
    pub fn snapshot(&self, exec: &ExecHead) -> Option<Snapshot> {
        self.tree.snapshot(exec.head.hash)
    }

    /// Sets the source of the newest known chain head's timestamp.
    pub fn set_head_time(&self, head_time: HeadTime) {
        let _ = self.head_time.set(head_time);
    }

    /// Blocks `published` is behind the newest known chain head, measured
    /// when the request is made, and whether that head is known.
    fn lag_of(&self, published: &Published) -> (Option<u64>, bool) {
        #[cfg(test)]
        if let Some(forced) = *self.lag_override.lock().unwrap() {
            return (forced, forced.is_some());
        }
        let head = self.head_time.get().and_then(|head_time| head_time());
        let since = published.confirmed.elapsed();
        (Some(lag_blocks(published.exec.header.timestamp, head, since)), head.is_some())
    }

    /// The published head and snapshot for a request of `class`: confirmed
    /// within MAX_HEAD_AGE and at most the class's lag behind the newest
    /// known chain head, measured now. Otherwise the reason it is not served (D3).
    pub fn fresh_for(&self, class: LagClass) -> Result<Arc<Published>, &'static str> {
        if self.quarantined.load(Ordering::Acquire) { return Err("integrity_quarantine"); }
        let published = self.published.lock().unwrap().clone().ok_or("not_ready")?;
        if published.confirmed.elapsed() > MAX_HEAD_AGE {
            return Err("age");
        }
        match self.lag_of(&published) {
            (None, _) => Err("beacon_unknown"),
            (Some(lag), known) if lag > self.serving.max(class) => {
                Err(if known { "lag" } else { "beacon_unknown" })
            }
            _ => Ok(published),
        }
    }

    pub fn fresh(&self) -> Option<Arc<Published>> {
        self.fresh_for(LagClass::Reads).ok()
    }

    /// `fresh_for`, but a served block that is only just too far behind is
    /// waited for (up to LAG_WAIT, never past `deadline`) instead of sending
    /// the request, with its wallet address or calldata, to the provider.
    pub async fn fresh_waiting(&self, class: LagClass, deadline: Instant) -> Result<Arc<Published>, &'static str> {
        let first = self.fresh_for(class);
        if !matches!(first, Err("lag")) {
            return first;
        }
        let near = self.published.lock().unwrap().clone()
            .and_then(|published| self.lag_of(&published).0)
            .is_some_and(|lag| lag <= self.serving.max(class) + LAG_WAIT_BLOCKS);
        if !near {
            return first;
        }
        self.lag_waits[0].fetch_add(1, Ordering::Relaxed);
        let until = deadline.min(Instant::now() + LAG_WAIT);
        loop {
            tokio::time::sleep(LAG_WAIT_POLL.min(until.saturating_duration_since(Instant::now()))).await;
            let now = self.fresh_for(class);
            if now.is_ok() {
                self.lag_waits[1].fetch_add(1, Ordering::Relaxed);
                return now;
            }
            if !matches!(now, Err("lag")) || Instant::now() >= until {
                return now;
            }
        }
    }

    /// The published block a request names, with its snapshot: "latest",
    /// "pending" or no tag is the served block (`fresh_waiting`); a number,
    /// hash or EIP-1898 object is resolved once to the retained block on the
    /// served chain, which stays pinned until the answer is complete. A block
    /// above the served one, off its chain, older than the retained layers,
    /// above the newest verified block, or a tag with other semantics
    /// (earliest, safe, finalized) is not answered here (Faults.md 3.1).
    pub async fn resolve(&self, tag: Option<&Value>, class: LagClass, deadline: Instant) -> Result<Arc<Published>, &'static str> {
        let symbolic = match tag {
            None | Some(Value::Null) => true,
            Some(Value::String(tag)) => tag == "latest" || tag == "pending",
            _ => false,
        };
        if symbolic {
            return self.fresh_waiting(class, deadline).await;
        }
        if self.quarantined.load(Ordering::Acquire) { return Err("integrity_quarantine"); }
        let current = self.published.lock().unwrap().clone().ok_or("not_ready")?;
        let (number, hash) = block_selector(tag).ok_or("other_block")?;
        let tip = current.exec.head;
        let number = match (number, hash) {
            (Some(number), _) => number,
            (None, Some(hash)) if hash == tip.hash => tip.number,
            (None, Some(hash)) => self.tree.heads().into_iter().find(|head| head.hash == hash).ok_or("other_block")?.number,
            (None, None) => return Err("other_block"),
        };
        if number > tip.number {
            return Err("other_block");
        }
        let canonical = current.snapshot.block_hash(number).ok_or("other_block")?;
        if hash.is_some_and(|hash| hash != canonical) {
            return Err("other_block");
        }
        if canonical == tip.hash {
            return Ok(current);
        }
        if !self.last_verified.lock().unwrap().is_some_and(|verified| verified.number >= number) {
            return Err("provisional_head");
        }
        let snapshot = self.tree.snapshot(canonical).ok_or("other_block")?;
        let raw = self.store.header(canonical).await.ok().flatten().ok_or("other_block")?;
        let header = Header::decode(&mut raw.as_slice()).map_err(|_| "other_block")?;
        if header.hash_slow() != canonical || header.number != number || snapshot.head.hash != canonical {
            return Err("other_block");
        }
        Ok(Arc::new(Published {
            exec: ExecHead { head: snapshot.head, header },
            snapshot,
            confirmed: current.confirmed,
            verified: true,
        }))
    }

    /// Whether `published` is the block currently served (not an older pin).
    pub fn is_served(&self, published: &Arc<Published>) -> bool {
        self.published.lock().unwrap().as_ref().is_some_and(|current| Arc::ptr_eq(current, published))
    }

    /// Requests that waited for the next block, and those then answered here.
    pub fn lag_wait_status(&self) -> Value {
        json!({"waited": self.lag_waits[0].load(Ordering::Relaxed), "caught_up": self.lag_waits[1].load(Ordering::Relaxed)})
    }

    pub(crate) fn check_verified_transfer_pin(&self, pin: &Published) -> Result<(), &'static str> {
        let latest = self.fresh_for(LagClass::Estimate)?;
        if !latest.verified || !pin.verified {
            return Err("provisional_head");
        }
        let head = pin.exec.head;
        let canonical = self.tree.heads();
        if latest.snapshot.block_hash(head.number) != Some(head.hash)
            || !canonical.contains(&head)
            || !canonical.contains(&latest.exec.head)
        {
            return Err("orphaned_pin");
        }
        pin.snapshot.still_valid().map_err(|_| "expired_pin")?;
        let (lag, known) = self.lag_of(pin);
        if !known || lag.is_none_or(|lag| lag > self.serving.max(LagClass::Estimate))
            || pin.confirmed.elapsed() > MAX_HEAD_AGE
        {
            return Err("stale_pin");
        }
        Ok(())
    }

    /// Counts a local answer under the lag it was served at.
    pub fn served_at_current_lag(&self) {
        let Some(published) = self.published.lock().unwrap().clone() else {
            return;
        };
        let lag = self.lag_of(&published).0.unwrap_or(3).min(3) as usize;
        self.served_lag[lag].fetch_add(1, Ordering::Relaxed);
        if !published.verified {
            self.served_provisional.fetch_add(1, Ordering::Relaxed);
            crate::rpc_metrics::source::mark(crate::rpc_metrics::source::PROVISIONAL);
        }
    }

    pub fn served_by_lag(&self) -> Value {
        let count = |i: usize| self.served_lag[i].load(Ordering::Relaxed);
        json!({"0": count(0), "1": count(1), "2": count(2), "3+": count(3),
            "provisional": self.served_provisional.load(Ordering::Relaxed)})
    }

    pub fn serving(&self) -> ServingLag {
        self.serving
    }

    #[cfg(test)]
    pub fn fresh_head(&self) -> Option<ExecHead> {
        self.fresh().map(|published| published.exec.clone())
    }

    /// Publishes the verified `head` with its snapshot. A head that is not
    /// in the layered state is not published (and the previous one is
    /// withdrawn).
    #[cfg(test)]
    pub fn confirm(&self, head: ExecHead) {
        self.publish(head, Instant::now(), true);
    }

    /// Publishes `head`, verified or provisional.
    pub fn confirm_with(&self, head: ExecHead, verified: bool) {
        self.publish(head, Instant::now(), verified);
    }

    fn publish(&self, head: ExecHead, at: Instant, verified: bool) {
        if verified {
            *self.last_verified.lock().unwrap() = Some(head.head);
        }
        let published = self.tree.snapshot(head.head.hash).map(|snapshot| {
            Arc::new(Published {
                exec: head,
                snapshot,
                confirmed: at,
                verified,
            })
        });
        *self.published.lock().unwrap() = published;
        // A new block is current again (a forced test lag ends with it).
        #[cfg(test)]
        {
            *self.lag_override.lock().unwrap() = None;
        }
    }

    /// Forces the lag (`None`: head unknown) in tests.
    #[cfg(test)]
    pub fn set_lag(&self, lag: Option<u64>) {
        *self.lag_override.lock().unwrap() = Some(lag);
    }

    /// The current lag of the published block; `None` before the first one.
    pub fn lag(&self) -> Option<u64> {
        let published = self.published.lock().unwrap().clone()?;
        self.lag_of(&published).0
    }

    #[cfg(test)]
    pub fn confirm_at(&self, head: ExecHead, at: Instant) {
        self.publish(head, at, true);
    }

    /// Stops local answers until the next confirmation.
    pub fn clear(&self) {
        *self.published.lock().unwrap() = None;
    }

    /// Records a locally answered request (watched read or execution).
    pub fn answered_locally(&self) {
        self.first_local.get_or_init(|| self.started.elapsed());
    }

    /// Seconds from start to the first local answer, once there was one.
    pub fn first_local_answer_s(&self) -> Option<f64> {
        self.first_local.get().map(Duration::as_secs_f64)
    }

    /// Forwarded watched reads by reason.
    pub fn forward_reasons(&self) -> Value {
        json!(*self.forwarded.lock().unwrap())
    }

    pub fn counts(&self) -> (u64, u64, u64) {
        (
            self.local_reads.load(Ordering::Relaxed),
            self.fallback_reads.load(Ordering::Relaxed),
            self.slot_baselines.load(Ordering::Relaxed),
        )
    }

    pub fn cold_reads(&self) -> u64 {
        self.cold_reads.load(Ordering::Relaxed)
    }

    /// Layer depth, disk layer and its counters.
    pub async fn layered_status(&self) -> Value {
        let count = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let stats = &self.flat.stats;
        json!({
            "diff_layers": self.tree.depth(),
            "max_diff_layers": self.tree.max_depth(),
            "tip": self.tree.tip().map(|head| head.number),
            "disk_block": self.tree.disk().block().map(|head| head.number),
            "epoch": self.flat.epoch(),
            "disk_used_bytes": self.flat.used_bytes().await.ok(),
            "disk_budget_bytes": self.flat.budget_bytes(),
            "disk_cache_hits": count(&stats.cache_hits),
            "disk_reads": count(&stats.disk_reads),
            "flattens": count(&stats.flattens),
            "evicted_rows": count(&stats.evicted_rows),
            "stale_rows_deleted": count(&stats.stale_rows_deleted),
            "reads": {"layer_hits": count(&self.tree.stats.layer_hits), "disk_hits": count(&self.tree.stats.disk_hits),
                "misses": count(&self.tree.stats.misses)},
            "flatten_ms_total": count(&self.tree.stats.flatten_ms),
            "rows": self.rows.lock().unwrap().map(|(accounts, slots, codes)| json!({"accounts": accounts, "slots": slots, "codes": codes})),
            "journal_at_start": self.journal.lock().unwrap().clone(),
            "facts_learned": count(&self.learned),
            "facts_discarded": count(&self.discarded),
        })
    }

    /// The account's nonce at the served block when the local state has it,
    /// without a lookup and without counting as a read. `None` when nothing
    /// is served (not synced, too far behind) or the account is not known.
    pub async fn known_nonce(&self, address: Address) -> Option<u64> {
        let published = self.fresh_for(LagClass::Nonce).ok()?;
        let account = published.snapshot.account(account_key(address)).await.ok()??;
        Some(account.nonce)
    }

    /// Answers a state read from the local state, or returns `None` so the
    /// caller forwards it to the provider (state behind the head, historical
    /// block, or a failed lookup). Any address is answered: watched ones are
    /// kept current by the sync, others are proven once at the served block
    /// and then kept current by block access lists like everything else.
    pub async fn read(&self, method: &str, params: &Value) -> Option<Value> {
        let tag_index = match method {
            "eth_getBalance" | "eth_getTransactionCount" | "eth_getCode" => 1,
            "eth_getStorageAt" => 2,
            _ => return None,
        };
        let args = params.as_array()?;
        let address: Address = args.first()?.as_str()?.parse().ok()?;
        match self
            .read_local(method, address, args, args.get(tag_index))
            .await
        {
            Ok(value) => {
                self.local_reads.fetch_add(1, Ordering::Relaxed);
                self.answered_locally();
                self.served_at_current_lag();
                Some(value)
            }
            Err(reason) => {
                self.fallback_reads.fetch_add(1, Ordering::Relaxed);
                *self.forwarded.lock().unwrap().entry(reason).or_default() += 1;
                tracing::debug!(method, reason, "State read forwarded");
                None
            }
        }
    }

    async fn read_local(
        &self,
        method: &str,
        address: Address,
        args: &[Value],
        tag: Option<&Value>,
    ) -> Result<Value, &'static str> {
        let class = if method == "eth_getTransactionCount" { LagClass::Nonce } else { LagClass::Reads };
        let budget = if self.proofs.over_tor() { TOR_READ_LOOKUP_BUDGET } else { READ_LOOKUP_BUDGET };
        // One deadline from the start: a wait for the next block uses it up.
        let deadline = Instant::now() + budget;
        let published = self.resolve(tag, class, deadline).await?;
        // Healing replays access lists up to the served block only.
        let served = self.is_served(&published);
        let (exec, snapshot) = (&published.exec, &published.snapshot);
        let key = account_key(address);
        let local = |_| "local_state_error";
        let block = exec.state_block();
        let session = self.proofs.session_until(deadline);
        let lookup = |_| "proof_failed";
        if method == "eth_getStorageAt" {
            let slot: U256 = args
                .get(1)
                .and_then(Value::as_str)
                .and_then(|raw| raw.parse().ok())
                .ok_or("invalid_slot")?;
            let value = match snapshot.storage(key, slot_key(slot)).await.map_err(local)? {
                Some(value) => value,
                None => {
                    // First read of this slot: one proof-verified lookup at
                    // the served block. Later changes arrive through block
                    // access lists.
                    self.note_storage_miss(address);
                    let (proven, value) = match session.storage(address, slot, &block).await {
                        Ok(value) => value,
                        Err(_) => {
                            if !served { return Err("proof_failed"); }
                            self.heal(&published, address, Some(slot), deadline).await.map_err(lookup)?;
                            let value = snapshot.storage(key, slot_key(slot)).await.map_err(local)?.ok_or("healing_unknown")?;
                            return Ok(json!(state_store::word(value)));
                        }
                    };
                    self.slot_baselines.fetch_add(1, Ordering::Relaxed);
                    self.cold_reads.fetch_add(1, Ordering::Relaxed);
                    let mut facts = proven_facts(address, &proven, None, &block);
                    facts.storage.entry(key).or_default().insert(slot_key(slot), value);
                    self.learn(exec.head.hash, facts).await;
                    value
                }
            };
            return Ok(json!(state_store::word(value)));
        }
        let (account, code) = match snapshot.account(key).await.map_err(local)? {
            Some(account) => (account, None),
            None => {
                // Not known here: proven once, with the code when it is asked for.
                let acquired = if method == "eth_getCode" {
                    session.account_with_code(address, &block).await.map(|(proven, code)| (proven, Some(code)))
                } else {
                    session.account(address, &block).await.map(|proven| (proven, None))
                };
                let (proven, code) = match acquired {
                    Ok(found) => found,
                    Err(_) => {
                        // The pinned root was not served: an older anchor
                        // plus the verified access lists since then.
                        if !served { return Err("proof_failed"); }
                        self.heal(&published, address, None, deadline).await.map_err(lookup)?;
                        let account = snapshot.account(key).await.map_err(local)?.ok_or("healing_unknown")?;
                        return Ok(match method {
                            "eth_getBalance" => json!(state_store::quantity(account.balance)),
                            "eth_getTransactionCount" => json!(format!("{:#x}", account.nonce)),
                            _ => {
                                let code = match snapshot.code(account.code_hash).await.map_err(local)? {
                                    Some(code) => code,
                                    None => session.code(address, account.code_hash, &block).await.map_err(lookup)?,
                                };
                                json!(code.to_string())
                            }
                        });
                    }
                };
                self.cold_reads.fetch_add(1, Ordering::Relaxed);
                self.learn(exec.head.hash, proven_facts(address, &proven, code.as_ref(), &block)).await;
                let account = Account {
                    balance: proven.balance,
                    nonce: proven.nonce,
                    code_hash: proven.code_hash,
                };
                (account, code)
            }
        };
        Ok(match method {
            "eth_getBalance" => json!(state_store::quantity(account.balance)),
            "eth_getTransactionCount" => json!(format!("{:#x}", account.nonce)),
            _ => {
                let code = match code {
                    Some(code) => code,
                    None => match snapshot.code(account.code_hash).await.map_err(local)? {
                        Some(code) => code,
                        None => {
                            let code = session.code(address, account.code_hash, &block).await.map_err(lookup)?;
                            self.cold_reads.fetch_add(1, Ordering::Relaxed);
                            let mut facts = StateDiff::default();
                            facts.codes.insert(account.code_hash, code.clone());
                            self.learn(exec.head.hash, facts).await;
                            code
                        }
                    },
                };
                json!(code.to_string())
            }
        })
    }
}

/// An eth_getLogs range the served block `served` can answer completely. A
/// range past it is refused, not cut short or answered empty: that would
/// claim blocks were searched that were not (Faults.md 4.3). Go-ethereum
/// refuses it with the same message; with a provider configured the whole
/// original range goes there instead.
fn check_log_range(from: u64, to: u64, served: u64) -> anyhow::Result<()> {
    anyhow::ensure!(from <= to, "invalid block range params");
    anyhow::ensure!(to <= served, "block range extends beyond current head block");
    anyhow::ensure!(to - from < LOG_RANGE_BLOCKS, "log range must be at most {LOG_RANGE_BLOCKS} blocks");
    Ok(())
}

/// The block a tag names by number and/or hash: a quantity, or an EIP-1898
/// object. `None` for symbolic tags and malformed selectors.
pub fn block_selector(tag: Option<&Value>) -> Option<(Option<u64>, Option<B256>)> {
    match tag? {
        Value::String(tag) => Some((Some(quantity_u64(tag)?), None)),
        Value::Object(object) => {
            let hash = match object.get("blockHash") {
                None => None,
                Some(raw) => Some(raw.as_str()?.parse::<B256>().ok()?),
            };
            let number = match object.get("blockNumber") {
                None => None,
                Some(raw) => Some(quantity_u64(raw.as_str()?)?),
            };
            // EIP-1898: one or the other.
            (hash.is_some() != number.is_some()).then_some((number, hash))
        }
        _ => None,
    }
}

/// Whether a block tag names the synced head: latest, pending, its number or
/// its hash (EIP-1898).
pub fn is_current_tag(tag: Option<&Value>, tip: &Head) -> bool {
    match tag {
        None | Some(Value::Null) => true,
        Some(Value::String(tag)) => {
            tag == "latest" || tag == "pending" || quantity_u64(tag) == Some(tip.number)
        }
        Some(Value::Object(object)) => {
            let hash = object
                .get("blockHash")
                .and_then(Value::as_str)
                .and_then(|raw| raw.parse::<B256>().ok());
            let number = object
                .get("blockNumber")
                .and_then(Value::as_str)
                .and_then(quantity_u64);
            hash == Some(tip.hash) || (hash.is_none() && number == Some(tip.number))
        }
        _ => false,
    }
}

/// Hedged request (B1): ask the best-scored peer; if it has not answered
/// within its hedge delay, ask the next one too, up to MAX_IN_FLIGHT at
/// once. The first answer that verifies wins and later ones are dropped.
/// An empty, failed or missing answer moves on to the next peer at once.
async fn hedged<R, E, T>(
    good_peers: &GoodPeers,
    counters: &FetchCounters,
    candidates: Vec<PeerId>,
    send: impl Fn(PeerId) -> oneshot::Receiver<Result<R, E>>,
    check: impl Fn(R) -> Checked<T>,
    failed: impl Fn(PeerId),
) -> Result<(T, PeerId), String> {
    hedged_within(PEER_TIMEOUT, good_peers, counters, candidates, send, check, failed).await
}

/// [`hedged`] with each peer given `timeout` to answer.
async fn hedged_within<R, E, T>(
    timeout: Duration,
    good_peers: &GoodPeers,
    counters: &FetchCounters,
    candidates: Vec<PeerId>,
    send: impl Fn(PeerId) -> oneshot::Receiver<Result<R, E>>,
    check: impl Fn(R) -> Checked<T>,
    failed: impl Fn(PeerId),
) -> Result<(T, PeerId), String> {
    let order = good_peers.order(candidates);
    let limit = order.len().min(MAX_PEERS_PER_FETCH);
    let started = Instant::now();
    let mut pending = FuturesUnordered::new();
    let mut next = 0;
    let mut hedge_at = tokio::time::Instant::now();
    let mut failure = String::from("no peer answered");
    // Each pass follows an event that calls for the next peer: the start,
    // a failed or empty answer, or the hedge delay running out.
    loop {
        if next < limit && pending.len() < MAX_IN_FLIGHT {
            let peer = order[next];
            next += 1;
            let receive = send(peer);
            let sent = Instant::now();
            pending.push(async move { (peer, sent, tokio::time::timeout(timeout, receive).await) });
            hedge_at = tokio::time::Instant::now() + good_peers.hedge_delay(peer);
        }
        if pending.is_empty() {
            counters.fetched(started.elapsed());
            return Err(failure);
        }
        let can_hedge = next < limit && pending.len() < MAX_IN_FLIGHT;
        tokio::select! {
            Some((peer, sent, answer)) = pending.next() => match answer {
                Ok(Ok(Ok(response))) => match check(response) {
                    Checked::Valid(value) => {
                        counters.ok.fetch_add(1, Ordering::Relaxed);
                        counters.fetched(started.elapsed());
                        good_peers.success(peer, sent.elapsed());
                        return Ok((value, peer));
                    }
                    Checked::Lacked(reason) => {
                        counters.lacked.fetch_add(1, Ordering::Relaxed);
                        failure = reason.into();
                    }
                    Checked::Invalid(error) => {
                        counters.invalid.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(%peer, %error, "Peer answer failed verification");
                        failed(peer);
                        failure = error;
                    }
                },
                _ => {
                    counters.no_answer.fetch_add(1, Ordering::Relaxed);
                    failed(peer);
                }
            },
            _ = tokio::time::sleep_until(hedge_at), if can_hedge => {
                counters.hedges.fetch_add(1, Ordering::Relaxed);
                // Re-armed by the next launch; never fires twice.
                hedge_at = tokio::time::Instant::now() + Duration::from_secs(3600);
            }
        }
    }
}


/// Supplies verified block hashes older than the head buffer (BLOCKHASH).
pub trait Ancestors: Send + Sync {
    fn block_hash(&self, number: u64) -> futures_util::future::BoxFuture<'_, anyhow::Result<B256>>;
}

#[derive(Default)]
struct Status {
    synced: bool,
    provider_head: Option<(u64, B256)>,
    target: Option<B256>,
    /// The newest verified block in the layered state (in provider mode,
    /// the provider's head, trusted as reported).
    verified: Option<Head>,
    /// Timestamp of the newest published block; the next is due 12 s later.
    tip_time: Option<u64>,
    /// The current verified head, when the sync first saw it, and whether
    /// its time to being served was already recorded (once per head).
    target_seen: Option<(B256, Instant, bool)>,
    last_error: Option<String>,
    /// Why the last provisional step did not advance, if it failed.
    provisional_error: Option<String>,
    chain_checked: bool,
}

/// Recent samples of the time from a new verified head being seen to it
/// being served, in milliseconds.
const LATENCY_SAMPLES: usize = 500;

fn latency_summary(samples: &VecDeque<u64>) -> Value {
    let mut sorted: Vec<u64> = samples.iter().copied().collect();
    sorted.sort_unstable();
    let at = |q: f64| sorted.get(((sorted.len() as f64 - 1.0) * q).round() as usize).copied();
    json!({"samples": sorted.len(), "median_ms": at(0.5), "p95_ms": at(0.95), "max_ms": sorted.last()})
}

#[derive(Default)]
struct Counters {
    blocks_applied: AtomicU64,
    reorgs: AtomicU64,
    resets: AtomicU64,
    headers: FetchCounters,
    bals: FetchCounters,
    revoked_peers: AtomicU64,
    /// Provisional blocks applied, later verified, and replaced (option B).
    provisional_applied: AtomicU64,
    provisional_confirmed: AtomicU64,
    provisional_dropped: AtomicU64,
}

/// Outcomes of the requests of one kind (headers or block access lists).
#[derive(Default)]
struct FetchCounters {
    ok: AtomicU64,
    /// Empty answer: the peer does not have the block (yet).
    lacked: AtomicU64,
    /// Answer failed verification.
    invalid: AtomicU64,
    no_answer: AtomicU64,
    /// Requests sent to a further peer because the first was slow.
    hedges: AtomicU64,
    /// Fetches that took SLOW_FETCH or longer, and fetch times.
    slow: AtomicU64,
    times: Mutex<VecDeque<u64>>,
}

impl FetchCounters {
    fn status(&self) -> Value {
        let count = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        json!({"ok": count(&self.ok), "peer_lacked_block": count(&self.lacked),
            "failed_verification": count(&self.invalid), "no_answer": count(&self.no_answer),
            "hedges": count(&self.hedges), "fetches_over_8s": count(&self.slow),
            "fetch_ms": latency_summary(&self.times.lock().unwrap())})
    }

    /// The median time of recent fetches, once there are some.
    fn median_ms(&self) -> Option<u64> {
        let mut times: Vec<u64> = self.times.lock().unwrap().iter().copied().collect();
        times.sort_unstable();
        times.get(times.len() / 2).copied()
    }

    fn fetched(&self, took: Duration) {
        if took >= SLOW_FETCH {
            self.slow.fetch_add(1, Ordering::Relaxed);
        }
        let mut times = self.times.lock().unwrap();
        times.push_back(took.as_millis() as u64);
        if times.len() > LATENCY_SAMPLES {
            times.pop_front();
        }
    }
}

/// How one peer's answer checked out.
enum Checked<T> {
    Valid(T),
    /// The peer does not have the data (yet): not counted against it.
    Lacked(&'static str),
    Invalid(String),
}

/// Connected-peer samples, one per sync tick.
#[derive(Default)]
struct PeerHealth {
    started: Option<Instant>,
    first_peer_after: Option<Duration>,
    zero_peer: Duration,
    last_sample: Option<Instant>,
    history: VecDeque<(u64, usize, usize)>,
}

const PEER_HISTORY: usize = 120;

pub struct BalSync {
    data: crate::eth_data::EthData,
    /// The last priority fee suggestion and the head it was made at.
    tip: Mutex<Option<(B256, u128)>>,
    /// The fork schedule, for blob fees in eth_feeHistory.
    chain_spec: Option<Arc<reth_chainspec::ChainSpec>>,
    history: HistoryArchive,
    /// Header requests made for those walks, and how peers answered them
    /// (kept in memory only).
    history_headers: FetchCounters,
    history_scores: GoodPeers,
    history_measured: Mutex<Option<Instant>>,
    /// One walk at a time: the next one starts from what it remembered.
    walking: tokio::sync::Mutex<()>,
    /// The light client's final block and its number.
    /// The light client's final block hash and its header's head.
    finalized: Mutex<Option<(B256, Head)>>,
    head_source: HeadSource,
    view: Arc<StateView>,
    network: NetworkHandle,
    peers: Arc<DashMap<PeerId, PeerSessionInfo>>,
    client: crate::net::Outbound,
    state_url: Option<String>,
    chain_id: u64,
    buffer: u64,
    wake: tokio::sync::Notify,
    status: Mutex<Status>,
    counters: Counters,
    good_peers: Arc<GoodPeers>,
    health: Mutex<PeerHealth>,
    head_latency: Mutex<VecDeque<u64>>,
    /// Largest gap bridged by fetching every missed block (else: reset).
    catch_up_limit: u64,
    /// Time between audits; zero disables them.
    audit_interval: Duration,
    /// Accounts (and slots) of the newest applied block, audit candidates.
    audit_pool: Mutex<Vec<(Address, Vec<U256>)>>,
    audits: AuditCounters,
    catch_ups: CatchUpCounters,
    /// When the current run of catch-up attempts started without a block
    /// being applied since; cleared by every applied block.
    stalled_since: Mutex<Option<Instant>>,
    /// Set by a failed audit: the next step starts the state over.
    reset_requested: std::sync::atomic::AtomicBool,
    /// Follow the provider's newest block above the verified head (option B).
    provisional: bool,
    /// The provider's newest block timestamp and when it was read.
    provider_tip: Arc<Mutex<Option<(u64, Instant)>>>,
    coverage: Coverage,
}

/// Background complete-storage acquisition (small or frequently used
/// contracts, and configured popular ones).
#[derive(Default)]
struct Coverage {
    /// Slot budget for automatic acquisitions (0 disables them).
    auto_budget: usize,
    /// Contracts kept completely covered when their storage fits MAX_STORAGE.
    preload: Vec<Address>,
    acquired: AtomicU64,
    too_large: AtomicU64,
    failed: AtomicU64,
    skipped: AtomicU64,
    pivot_moves: AtomicU64,
    recent: Mutex<VecDeque<Value>>,
}

#[derive(Default)]
struct AuditCounters {
    checked: AtomicU64,
    mismatches: AtomicU64,
    unknown: AtomicU64,
    failed: AtomicU64,
    /// Audits by kind: latest-BAL candidates, random held accounts and
    /// slots, and complete regions.
    by_kind: Mutex<std::collections::BTreeMap<&'static str, u64>>,
    rounds: AtomicU64,
    /// The flat-state epoch when the last mismatch quarantined the state.
    quarantine_epoch: std::sync::atomic::AtomicI64,
    last_mismatch: Mutex<Option<Value>>,
}

/// Settings and counters of the history archive (see `archive_step`).
struct HistoryArchive {
    /// Blocks below the final block kept in the background (0: none).
    blocks: u64,
    /// Furthest a log query may extend it below the final block.
    max_blocks: u64,
    /// Lowest block a log query asked for; the background extends to it.
    requested: AtomicU64,
    added: AtomicU64,
    cleared: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl Default for HistoryArchive {
    fn default() -> Self {
        Self { blocks: 0, max_blocks: 0, requested: AtomicU64::new(u64::MAX), added: Default::default(),
            cleared: Default::default(), last_error: Default::default() }
    }
}

#[derive(Default)]
struct CatchUpCounters {
    runs: AtomicU64,
    /// Restarts because a catch-up made no progress for CATCH_UP_STALL.
    stall_resets: AtomicU64,
    blocks: AtomicU64,
    last_ms: AtomicU64,
    last_blocks: AtomicU64,
}

/// The block a block method names: a hash for eth_getBlockByHash; for
/// eth_getBlockReceipts a number, a tag, a bare block hash (Geth accepts one)
/// or an EIP-1898 object; for eth_getBlockByNumber a number or a tag.
fn block_method_tag(method: &str, param: &Value) -> Value {
    let hash = param.as_str().filter(|s| s.len() == 66 && s.parse::<B256>().is_ok());
    match (method, hash) {
        ("eth_getBlockByHash", _) | ("eth_getBlockReceipts", Some(_)) => json!({"blockHash": param}),
        _ => param.clone(),
    }
}

const STALL_REASON: &str = "catch-up made no progress";

/// What `advance` does with a new head `gap` blocks above the stored tip.
#[derive(Debug, PartialEq)]
enum GapPlan {
    /// Within the head buffer: apply the missed blocks one at a time.
    Follow,
    /// Fetch every missed block, a few at once.
    CatchUp,
    /// Start the state over at the new head.
    Reset(&'static str),
}

/// `stalled_for`: time since catch-up attempts began with no block applied.
fn plan_gap(gap: u64, buffer: u64, limit: u64, stalled_for: Option<Duration>) -> GapPlan {
    if gap > buffer.max(limit) {
        return GapPlan::Reset("gap exceeds the catch-up limit");
    }
    if gap <= buffer {
        return GapPlan::Follow;
    }
    if stalled_for.is_some_and(|stalled| stalled >= CATCH_UP_STALL) {
        return GapPlan::Reset(STALL_REASON);
    }
    GapPlan::CatchUp
}

impl BalSync {
    /// `hint`: the sender and nonce of a transaction this crawler submitted.
    /// A log query for peers alone, once the provider could not answer it
    /// (providers prune old logs): no estimate decides against peers, and
    /// `within` bounds it.
    pub async fn logs_from_peers(&self, params: &Value, within: Duration) -> anyhow::Result<Value> {
        tokio::time::timeout(within, self.eth_data_rpc_inner("eth_getLogs", params, None, true)).await?
    }

    pub async fn eth_data_rpc(&self, method: &str, params: &Value, hint: Option<(Address, u64)>) -> anyhow::Result<Value> {
        let budget = match (method, self.state_url.is_some()) {
            ("eth_getLogs", true) => LOGS_FROM_PEERS_THEN_PROVIDER,
            ("eth_getLogs", false) => LOGS_FROM_PEERS,
            _ => Duration::from_secs(12),
        };
        tokio::time::timeout(budget, self.eth_data_rpc_inner(method, params, hint, false)).await?
    }

    /// The block the light client reports final, when known.
    async fn final_head(&self) -> Option<Head> {
        let HeadSource::Beacon(oracle) = &self.head_source else { return None };
        let hash = oracle.finalized_head()?.block_hash;
        if let Some((_, head)) = *self.finalized.lock().unwrap() {
            if head.hash == hash {
                return Some(head);
            }
        }
        let head = self.headers(hash, 1).await.ok()?.first()?.head;
        *self.finalized.lock().unwrap() = Some((hash, head));
        Some(head)
    }

    /// Keeps a contiguous archive of final headers: `history_header_blocks`
    /// below the final block, and further down where log queries asked.
    pub fn with_history(mut self, blocks: u64, max_blocks: u64) -> Self {
        self.history.blocks = blocks;
        self.history.max_blocks = max_blocks.max(blocks);
        self
    }

    /// Grows the archive towards `target`, one step at a time (each under the
    /// walk lock, so log queries wait behind at most one), until it is
    /// reached or `deadline` passes. Every step is stored as it completes.
    async fn grow_history(&self, target: u64, deadline: Instant) -> anyhow::Result<()> {
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            anyhow::ensure!(!left.is_zero(), "the history archive did not reach block {target} in time");
            let last_final = self.final_head().await.ok_or_else(|| anyhow::anyhow!("no final block known yet"))?;
            let at_once = self.peers.len().clamp(1, HEADER_BATCHES_AT_ONCE);
            let step = {
                let _one_at_a_time = self.walking.lock().await;
                let step = archive_step(self.store(), last_final, target, HEADER_BATCH * at_once as u64, at_once,
                    |start, limit| self.headers_from(start, limit));
                tokio::time::timeout(left, step).await
                    .map_err(|_| anyhow::anyhow!("the history archive did not reach block {target} in time"))??
            };
            match step {
                ArchiveStep::Done => return Ok(()),
                ArchiveStep::Started => { self.history.added.fetch_add(1, Ordering::Relaxed); }
                ArchiveStep::Up(added) | ArchiveStep::Down(added) => { self.history.added.fetch_add(added, Ordering::Relaxed); }
                ArchiveStep::Cleared => {
                    self.history.cleared.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!("History archive did not lead to the final block; started over");
                }
            }
        }
    }

    /// Keeps the archive up with finality and extends it in the background.
    async fn history_loop(self: Arc<Self>) {
        let mut every = tokio::time::interval(HISTORY_INTERVAL);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            every.tick().await;
            let requested = self.history.requested.load(Ordering::Relaxed);
            if self.history.blocks == 0 && requested == u64::MAX {
                continue;
            }
            let Some(last_final) = self.final_head().await else { continue };
            let lowest = last_final.number.saturating_sub(self.history.max_blocks);
            let target = last_final.number.saturating_sub(self.history.blocks).min(requested).max(lowest);
            let result = self.grow_history(target, Instant::now() + HISTORY_ROUND).await;
            *self.history.last_error.lock().unwrap() = result.err().map(|error| format!("{error:#}"))
                .filter(|error| !error.contains("in time"));
        }
    }

    /// Authenticated headers `from..=to` (at or below the served block) for a
    /// range that starts below the retained heads: from the history archive,
    /// extended down to `from` first when needed, and the retained heads
    /// above it.
    async fn history_headers(&self, from: u64, to: u64, patient: bool) -> anyhow::Result<Vec<VerifiedHeader>> {
        let last_final = self.final_head().await.ok_or_else(|| anyhow::anyhow!("no final block known yet"))?;
        anyhow::ensure!(last_final.number.saturating_sub(from) <= self.history.max_blocks,
            "block {from} is more than {} blocks below the final block (history_max_blocks)", self.history.max_blocks);
        // The background extends the archive this far even if this query
        // cannot wait for it.
        self.history.requested.fetch_min(from, Ordering::Relaxed);
        let bounds = self.store().history_bounds().await?;
        // Blocks above the final one come from the retained heads, not the archive.
        let missing = match bounds {
            None => last_final.number.saturating_sub(from) + 1,
            Some((low, high)) => low.saturating_sub(from) + last_final.number.saturating_sub(high),
        };
        if missing > 0 {
            if self.state_url.is_some() && !patient {
                // A provider can answer instead: peers are asked only when
                // the walk is expected to fit the time they are given.
                let at_once = self.peers.len().clamp(1, HEADER_BATCHES_AT_ONCE) as u64;
                let batches = (missing / HEADER_BATCH + 1).div_ceil(at_once);
                let measured = self.history_measured.lock().unwrap().is_some_and(|at| at.elapsed() < HEADER_ESTIMATE_AGE);
                let per_batch = self.history_headers.median_ms().filter(|_| measured).unwrap_or(HEADER_BATCH_ESTIMATE_MS);
                let expected = Duration::from_millis(batches * per_batch);
                anyhow::ensure!(expected <= LOGS_FROM_PEERS_THEN_PROVIDER / 2,
                    "{missing} headers are not in the history archive yet (about {} s from peers); it is being extended in the background",
                    expected.as_secs());
            }
            self.grow_history(from, Instant::now() + LOGS_FROM_PEERS).await?;
        }
        let (low, high) = self.store().history_bounds().await?.ok_or_else(|| anyhow::anyhow!("the history archive is empty"))?;
        anyhow::ensure!(low <= from, "the history archive does not reach block {from} yet");
        let mut headers = if from <= high { decode_history(self.store().history(from, to.min(high)).await?)? } else { Vec::new() };
        if to > high {
            let above = self.headers_above(high, (high + 1).max(from), to).await?;
            if let (Some(top), Some(first)) = (headers.last(), above.first()) {
                anyhow::ensure!(first.head.parent == top.head.hash, "the retained heads do not follow the history archive");
            }
            headers.extend(above);
        }
        Ok(headers)
    }

    /// Authenticated headers `from..=to` above the archive's top `high`, by
    /// descending from the served block: the retained heads where they
    /// reach, below them the stored header named as parent by the block
    /// above (the sync records the last HEADER_ARCHIVE). The run must end on
    /// the archive's top block, so it cannot leave the verified chain.
    async fn headers_above(&self, high: u64, from: u64, to: u64) -> anyhow::Result<Vec<VerifiedHeader>> {
        let served = self.authenticated_header(&json!("latest")).await?;
        anyhow::ensure!(to <= served.head.number, "block {to} is above the served block");
        let mut child = served.clone();
        let mut found = Vec::new();
        if child.head.number <= to {
            found.push(child.clone());
        }
        while child.head.number > from {
            let number = child.head.number - 1;
            let header = match self.authenticated_header(&json!(format!("{number:#x}"))).await {
                Ok(header) => header,
                Err(_) => {
                    let raw = self.store().header(child.head.parent).await?
                        .ok_or_else(|| anyhow::anyhow!("block {number} is outside retained authenticated history"))?;
                    let header: Header = alloy_rlp::decode_exact(raw)?;
                    VerifiedHeader { head: Head { number: header.number, hash: header.hash_slow(), parent: header.parent_hash },
                        bal_hash: header.block_access_list_hash, header }
                }
            };
            anyhow::ensure!(header.head.hash == child.head.parent && header.head.number == number,
                "stored headers do not lead from the served block to block {number}");
            if number <= to {
                found.push(header.clone());
            }
            child = header;
        }
        // The lowest block found is either the archive's next one or, for a
        // range that starts higher, needs no link to it.
        anyhow::ensure!(from > high + 1 || found.last().is_some_and(|lowest| lowest.head.number == high + 1),
            "the retained heads do not reach the history archive");
        found.reverse();
        Ok(found)
    }

    /// Measures what peers send for one request of `limit` headers down
    /// from `blocks_back` blocks below the served block (not authenticated:
    /// only linked to each other).
    pub async fn history_probe(&self, blocks_back: u64, limit: u64) -> anyhow::Result<Value> {
        let served = self.authenticated_header(&json!("latest")).await?;
        let start = served.head.number.saturating_sub(blocks_back);
        let started = Instant::now();
        let result = self.headers_from(start, limit.clamp(1, 4096)).await;
        Ok(json!({"start": start, "asked": limit, "elapsed_ms": started.elapsed().as_millis() as u64,
            "headers": result.as_ref().map(|chain| chain.len()).ok(),
            "error": result.err().map(|error| error.to_string())}))
    }

    /// The authenticated header of block `number`: retained, or from the
    /// history archive (extended down to it first when needed).
    async fn header_by_number(&self, number: u64) -> anyhow::Result<VerifiedHeader> {
        if let Ok(header) = self.authenticated_header(&json!(format!("{number:#x}"))).await {
            return Ok(header);
        }
        let served = self.authenticated_header(&json!("latest")).await?.head;
        anyhow::ensure!(number <= served.number, "block {number} is above the served block");
        self.history_headers(number, number, false).await?.pop()
            .ok_or_else(|| anyhow::anyhow!("block is outside retained authenticated history"))
    }

    /// `eth_feeHistory` from authenticated headers (and, for reward
    /// percentiles, verified bodies and receipts), as Geth computes it.
    async fn fee_history(&self, args: &[Value]) -> anyhow::Result<Value> {
        use alloy_consensus::Transaction;
        let count = match args.first() {
            Some(Value::String(raw)) => quantity_u64(raw).or_else(|| raw.parse().ok()),
            Some(Value::Number(n)) => n.as_u64(),
            _ => None,
        }.ok_or_else(|| anyhow::anyhow!("invalid block count"))?;
        let newest = self.authenticated_header(args.get(1).unwrap_or(&json!("latest"))).await?;
        let percentiles: Vec<f64> = match args.get(2) {
            None | Some(Value::Null) => vec![],
            Some(Value::Array(list)) => list.iter().map(|p| p.as_f64().ok_or_else(|| anyhow::anyhow!("invalid percentile"))).collect::<anyhow::Result<_>>()?,
            _ => anyhow::bail!("invalid reward percentiles"),
        };
        anyhow::ensure!(percentiles.len() <= 100 && percentiles.windows(2).all(|w| w[0] <= w[1])
            && percentiles.iter().all(|p| (0.0..=100.0).contains(p)), "invalid reward percentiles");
        let limit = if percentiles.is_empty() { FEE_HISTORY_BLOCKS } else { FEE_REWARD_BLOCKS };
        let count = count.min(limit).min(newest.head.number + 1);
        anyhow::ensure!(count > 0, "block count must be positive");
        let oldest = newest.head.number + 1 - count;
        let mut headers = Vec::with_capacity(count as usize);
        for number in oldest..=newest.head.number {
            let header = self.authenticated_header(&json!(format!("{number:#x}"))).await?;
            if let Some(previous) = headers.last() {
                let previous: &VerifiedHeader = previous;
                anyhow::ensure!(header.head.parent == previous.head.hash, "reorg during fee history");
            }
            headers.push(header);
        }
        let mut base_fees: Vec<String> = headers.iter().map(|h| format!("{:#x}", h.header.base_fee_per_gas.unwrap_or(0))).collect();
        let next = newest.header.next_block_base_fee(alloy_eips::eip1559::BaseFeeParams::ethereum()).unwrap_or(0);
        base_fees.push(format!("{next:#x}"));
        let ratios: Vec<f64> = headers.iter().map(|h| if h.header.gas_limit == 0 { 0.0 } else { h.header.gas_used as f64 / h.header.gas_limit as f64 }).collect();
        let mut result = json!({"oldestBlock": format!("{oldest:#x}"), "baseFeePerGas": base_fees, "gasUsedRatio": ratios});
        if let Some(spec) = &self.chain_spec {
            use reth_chainspec::EthChainSpec;
            // Blob fees: each block's, then the next block's.
            let blob = |header: &Header| spec.blob_params_at_timestamp(header.timestamp);
            let mut blob_fees: Vec<String> = headers.iter()
                .map(|h| format!("{:#x}", blob(&h.header).and_then(|params| h.header.blob_fee(params)).unwrap_or(0)))
                .collect();
            let next = blob(&newest.header).and_then(|params| newest.header.next_block_blob_fee(params)).unwrap_or(0);
            blob_fees.push(format!("{next:#x}"));
            let blob_ratios: Vec<f64> = headers.iter().map(|h| match (blob(&h.header), h.header.blob_gas_used) {
                (Some(params), Some(used)) if params.max_blob_gas_per_block() > 0 => used as f64 / params.max_blob_gas_per_block() as f64,
                _ => 0.0,
            }).collect();
            result["baseFeePerBlobGas"] = json!(blob_fees);
            result["blobGasUsedRatio"] = json!(blob_ratios);
        }
        if !percentiles.is_empty() {
            let blocks: Vec<_> = futures_util::stream::iter(headers.clone()).map(|h| self.data.block(h)).buffered(4)
                .collect::<Vec<_>>().await.into_iter().collect::<anyhow::Result<_>>()?;
            let rewards: Vec<Vec<String>> = blocks.iter().map(|block| {
                let base = block.header.header.base_fee_per_gas;
                let mut previous = 0;
                let mut tips: Vec<(u128, u64)> = block.body.transactions.iter().zip(&block.receipts).map(|(tx, receipt)| {
                    let used = receipt.cumulative_gas_used - previous;
                    previous = receipt.cumulative_gas_used;
                    (tx.effective_tip_per_gas(base.unwrap_or(0)).unwrap_or(0), used)
                }).collect();
                tips.sort_unstable();
                // The header's gas used, as Geth takes it: from Amsterdam it is
                // not the sum of the receipts' gas.
                let total = block.header.header.gas_used;
                percentiles.iter().map(|p| {
                    if tips.is_empty() { return "0x0".to_owned(); }
                    let threshold = (total as f64 * p / 100.0) as u64;
                    let mut sum = 0;
                    let tip = tips.iter().find(|(_, used)| { sum += used; sum >= threshold }).unwrap_or(tips.last().unwrap()).0;
                    format!("{tip:#x}")
                }).collect()
            }).collect();
            result["reward"] = json!(rewards);
        }
        Ok(result)
    }

    /// A priority fee sampled as Geth's oracle does it: the lowest tips of
    /// each recent block (not the block producer's own, none under 2 wei),
    /// then a percentile of all samples, capped. A block without samples
    /// counts as the previous suggestion. The newest block is required;
    /// older ones that are neither in memory nor delivered soon are left out.
    async fn suggested_tip(&self, newest: &VerifiedHeader) -> anyhow::Result<u128> {
        use alloy_consensus::Transaction;
        use reth_primitives_traits::SignerRecoverable;
        let previous = *self.tip.lock().unwrap();
        if let Some((_, tip)) = previous.filter(|(hash, _)| *hash == newest.head.hash) {
            return Ok(tip);
        }
        let previous = previous.map_or(TIP_DEFAULT, |(_, tip)| tip);
        let mut headers = vec![newest.clone()];
        for back in 1..TIP_BLOCKS {
            let Some(number) = newest.head.number.checked_sub(back) else { break };
            // Blocks below the retained history are left out.
            match self.authenticated_header(&json!(format!("{number:#x}"))).await {
                Ok(header) => headers.push(header),
                Err(_) => break,
            }
        }
        let first = tokio::time::timeout(TIP_NEWEST, self.data.block(headers.remove(0))).await
            .map_err(|_| anyhow::anyhow!("peers did not deliver the newest block in time"))??;
        let (mut sampled, missing): (Vec<_>, Vec<_>) = headers.into_iter()
            .map(|header| self.data.cached(header.head.hash).ok_or(header))
            .partition(Result::is_ok);
        let mut sampled: Vec<_> = std::iter::once(first).chain(sampled.drain(..).flatten()).collect();
        let deadline = tokio::time::Instant::now() + TIP_OLDER;
        let mut blocks = futures_util::stream::iter(missing.into_iter().filter_map(Result::err))
            .map(|header| self.data.block(header)).buffer_unordered(4).boxed();
        while let Ok(Some(fetched)) = tokio::time::timeout_at(deadline, blocks.next()).await {
            sampled.extend(fetched.ok());
        }
        let mut samples = Vec::new();
        for block in sampled {
            let base = block.header.header.base_fee_per_gas.unwrap_or(0);
            let producer = block.header.header.beneficiary;
            let mut tips: Vec<(u128, usize)> = block.body.transactions.iter().enumerate()
                .filter_map(|(index, tx)| Some((tx.effective_tip_per_gas(base)?, index)))
                .filter(|(tip, _)| *tip >= TIP_IGNORED_BELOW)
                .collect();
            tips.sort_unstable();
            let lowest: Vec<u128> = tips.into_iter()
                .filter(|(_, index)| block.body.transactions[*index].recover_signer().map_or(true, |sender| sender != producer))
                .map(|(tip, _)| tip)
                .take(TIP_SAMPLES_PER_BLOCK)
                .collect();
            if lowest.is_empty() { samples.push(previous); } else { samples.extend(lowest); }
        }
        samples.sort_unstable();
        let tip = samples[(samples.len() - 1) * TIP_PERCENTILE / 100].min(TIP_CAP);
        *self.tip.lock().unwrap() = Some((newest.head.hash, tip));
        Ok(tip)
    }

    /// `patient`: peers are asked whatever the estimates say (no provider
    /// can answer instead).
    async fn eth_data_rpc_inner(&self, method: &str, params: &Value, hint: Option<(Address, u64)>, patient: bool) -> anyhow::Result<Value> {
        let args = params.as_array().ok_or_else(|| anyhow::anyhow!("expected parameter array"))?;
        match method {
            "eth_feeHistory" => self.fee_history(args).await,
            "eth_syncing" => Ok(match self.view.fresh() {
                Some(_) => json!(false),
                None => json!({"startingBlock": "0x0",
                    "currentBlock": format!("{:#x}", self.view.tree.tip().map_or(0, |tip| tip.number)),
                    "highestBlock": format!("{:#x}", self.status.lock().unwrap().verified.map_or(0, |head| head.number))}),
            }),
            "eth_getBlockByNumber" | "eth_getBlockByHash" | "eth_getBlockReceipts" => {
                let tag = args.first().ok_or_else(|| anyhow::anyhow!("missing block"))?;
                let tag = block_method_tag(method, tag);
                let header = match tag.as_str().and_then(quantity_u64) {
                    Some(number) => self.header_by_number(number).await?,
                    None => self.authenticated_header(&tag).await?,
                };
                let block = self.data.block(header).await?;
                if method == "eth_getBlockReceipts" {
                    return Ok(json!((0..block.receipts.len()).map(|i|block.receipt_json(i)).collect::<anyhow::Result<Vec<_>>>()?));
                }
                let full = args.get(1).and_then(Value::as_bool).ok_or_else(|| anyhow::anyhow!("missing full-transactions boolean"))?;
                block.block_json(full)
            }
            "eth_gasPrice" | "eth_maxPriorityFeePerGas" => {
                let header = self.authenticated_header(&json!("latest")).await?;
                let base = header.header.base_fee_per_gas.unwrap_or(0) as u128;
                // A recommendation from observed tips, never a state claim.
                let tip = self.suggested_tip(&header).await?;
                Ok(json!(format!("{:#x}",tip + if method == "eth_gasPrice" {base} else {0})))
            }
            "eth_getTransactionReceipt" | "eth_getTransactionByHash" => {
                let hash: B256 = args.first().and_then(Value::as_str).ok_or_else(|| anyhow::anyhow!("missing transaction hash"))?.parse()?;
                self.transaction_lookup(hash, hint, method == "eth_getTransactionReceipt").await
            }
            "eth_getLogs" => {
                let filter = args.first().and_then(Value::as_object).ok_or_else(|| anyhow::anyhow!("missing log filter"))?;
                let addresses: Option<Vec<Address>> = match filter.get("address") {
                    None => None,
                    Some(Value::String(s)) => Some(vec![s.parse()?]),
                    // An empty list is no filter (as in Geth).
                    Some(Value::Array(a)) if a.is_empty() => None,
                    Some(Value::Array(a)) => Some(a.iter().map(|v| v.as_str().ok_or_else(|| anyhow::anyhow!("invalid log address"))?.parse().map_err(anyhow::Error::from)).collect::<anyhow::Result<_>>()?),
                    Some(Value::Null) => None,
                    _ => anyhow::bail!("invalid log address"),
                };
                let topics: Vec<Option<Vec<B256>>> = match filter.get("topics") {
                    None => vec![],
                    Some(Value::Array(topics)) if topics.len() <= 4 => topics.iter().map(|v| match v {
                        Value::Null => Ok(None),
                        Value::String(s) => Ok(Some(vec![s.parse()?])),
                        Value::Array(values) if values.is_empty() || values.iter().any(Value::is_null) => Ok(None),
                        Value::Array(values) => Ok(Some(values.iter().map(|v|v.as_str().ok_or_else(||anyhow::anyhow!("invalid topic"))?.parse().map_err(anyhow::Error::from)).collect::<anyhow::Result<_>>()?)),
                        _ => anyhow::bail!("invalid topic"),
                    }).collect::<anyhow::Result<_>>()?,
                    _ => anyhow::bail!("invalid topics"),
                };
                let headers = if let Some(hash) = filter.get("blockHash") {
                    anyhow::ensure!(!filter.contains_key("fromBlock") && !filter.contains_key("toBlock"), "blockHash excludes block range");
                    vec![self.authenticated_header(&json!({"blockHash":hash})).await?]
                } else {
                    let served = self.authenticated_header(&json!("latest")).await?;
                    let mut range = [0u64; 2];
                    for (bound, key) in range.iter_mut().zip(["fromBlock", "toBlock"]) {
                        *bound = match filter.get(key) {
                            None | Some(Value::Null) => served.head.number,
                            Some(Value::String(tag)) if tag == "earliest" => 0,
                            Some(tag) => match tag.as_str().and_then(quantity_u64) {
                                Some(number) => number,
                                // latest, pending, safe, finalized.
                                None => self.authenticated_header(tag).await?.head.number,
                            },
                        };
                    }
                    let [from, to] = range;
                    check_log_range(from, to, served.head.number)?;
                    if self.authenticated_header(&json!(format!("{from:#x}"))).await.is_ok() {
                        // The whole range is in the retained history.
                        let mut headers = Vec::new();
                        for n in from..=to {
                            let header = self.authenticated_header(&json!(format!("{n:#x}"))).await?;
                            if let Some(previous) = headers.last() {
                                let previous: &VerifiedHeader = previous;
                                anyhow::ensure!(header.head.parent == previous.head.hash, "reorg during log range pinning");
                            }
                            headers.push(header);
                        }
                        headers
                    } else {
                        self.history_headers(from, to, patient).await?
                    }
                };
                // The header's bloom rules out most blocks without fetching
                // them (it may report false positives only).
                let matching: Vec<VerifiedHeader> = headers.into_iter()
                    .filter(|header| bloom_may_match(&header.header.logs_bloom, addresses.as_deref(), &topics))
                    .collect();
                if self.state_url.is_some() && !patient {
                    // With the headers local, the downloads are known exactly.
                    let downloads = matching.iter().filter(|header| !self.data.has_receipts(header.head.hash)).count();
                    let expected = self.data.estimate(downloads);
                    anyhow::ensure!(expected <= LOG_BLOCKS_FROM_PEERS,
                        "{downloads} blocks would have to come from peers (about {} s)", expected.as_secs());
                }
                // Receipts first: a block's body is fetched only when one of
                // its logs really matches (it gives the transaction hashes).
                let wanted = |address: &Address, actual: &[B256]| {
                    addresses.as_ref().is_none_or(|a| a.contains(address))
                        && !topics.iter().enumerate().any(|(i, allowed)| {
                            actual.get(i).is_none() || allowed.as_ref().is_some_and(|a| !a.contains(&actual[i]))
                        })
                };
                let hits: Vec<_> = self.data.receipts_many(matching).await?.into_iter()
                    .filter(|found| found.receipts.iter().flat_map(|receipt| &receipt.logs)
                        .any(|log| wanted(&log.address, log.data.topics())))
                    .collect();
                let mut logs = Vec::new();
                for block in self.data.blocks_with_receipts(hits).await? {
                    for log in block.logs() {
                        let address: Address = serde_json::from_value(log["address"].clone())?;
                        let actual: Vec<B256> = serde_json::from_value(log["topics"].clone())?;
                        if !wanted(&address, &actual) { continue; }
                        logs.push(log);
                        anyhow::ensure!(logs.len() <= 10000, "log result budget exceeded");
                    }
                }
                Ok(json!(logs))
            }
            _ => anyhow::bail!("unsupported local ETH data method"),
        }
    }

    /// Tests only: serve `header`'s block as an empty, verified block (its roots must commit to that).
    #[cfg(test)]
    pub fn seed_empty_block(&self, header: &ExecHead) {
        let block = crate::eth_data::verify(
            VerifiedHeader { head: header.head, bal_hash: header.header.block_access_list_hash, header: header.header.clone() },
            alloy_consensus::BlockBody { transactions: vec![], ommers: vec![], withdrawals: Some(Default::default()) },
            vec![],
        )
        .expect("the header commits to an empty block");
        self.data.seed(block);
    }

    pub fn snap_status(&self) -> Value {
        self.view.proofs.snap().map(|snap| snap.status()).unwrap_or_else(|| json!({"enabled":false}))
    }

    /// Probe only roots whose headers connect to the authenticated beacon head.
    /// Caller-supplied roots are never promoted to trusted commitments.
    pub async fn snap_probe(&self, address: Address, slot: U256, depth: u64) -> anyhow::Result<Value> {
        anyhow::ensure!(matches!(self.head_source, HeadSource::Beacon(_)), "SNAP probe needs a beacon-authenticated head");
        anyhow::ensure!(depth <= 127, "probe depth exceeds 127");
        let target = self.head_target().await?;
        let chain = self.headers(target, depth + 1).await?;
        let header = chain.get(depth as usize).ok_or_else(|| anyhow::anyhow!("peer returned too few headers"))?;
        let block = StateBlock { hash:header.head.hash, number:header.head.number, state_root:header.header.state_root };
        let snap = self.view.proofs.snap().ok_or_else(|| anyhow::anyhow!("SNAP disabled"))?;
        let started = Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(12), async {
            let (account, storage) = snap.storage(address, slot, block).await?;
            let code = snap.code(account.code_hash).await?;
            anyhow::Ok(json!({"block_hash":block.hash,"number":block.number,"state_root":block.state_root,
                "balance":state_store::quantity(account.balance),"nonce":account.nonce,
                "storage_root":account.storage_root,"storage":state_store::word(storage),
                "code_hash":account.code_hash,"code_bytes":code.len(),"authenticated":true}))
        }).await??;
        Ok(json!({"depth":depth,"elapsed_ms":started.elapsed().as_millis(),"result":result}))
    }

    pub async fn authenticated_header(&self, tag: &Value) -> anyhow::Result<VerifiedHeader> {
        let published = self.view.fresh_for(LagClass::Reads).map_err(|why| anyhow::anyhow!(why))?;
        if is_current_tag(Some(tag), &published.exec.head) {
            if !published.verified {
                crate::rpc_metrics::source::mark(crate::rpc_metrics::source::PROVISIONAL);
            }
            return Ok(VerifiedHeader { head:published.exec.head, bal_hash:published.exec.header.block_access_list_hash,
                header:published.exec.header.clone() });
        }
        if matches!(tag.as_str(), Some("safe" | "finalized")) {
            if let HeadSource::Beacon(oracle) = &self.head_source {
                let finalized = oracle.finalized_head().ok_or_else(|| anyhow::anyhow!("no authenticated finalized head"))?;
                return self.headers(finalized.block_hash, 1).await?.into_iter().next()
                    .ok_or_else(|| anyhow::anyhow!("finalized header unavailable"));
            }
        }
        // Only retained ancestors of this exact chain may be queried locally:
        // the buffered heads, then the hash-linked access-list history.
        let number = tag.as_str().and_then(quantity_u64)
            .or_else(|| tag.get("blockNumber").and_then(Value::as_str).and_then(quantity_u64));
        let hash = tag.get("blockHash").and_then(Value::as_str).and_then(|h| h.parse::<B256>().ok());
        let tip = published.exec.head;
        let found = self.view.tree.heads().into_iter().find(|h| Some(h.number) == number || Some(h.hash) == hash)
            .map(|head| (head.number, head.hash))
            .or_else(|| {
                let number = number.filter(|n| *n <= tip.number)?;
                Some((number, self.view.tree.ancestor(tip.hash, number)?))
            });
        let (number, hash) = match (found, hash) {
            (Some(found), _) => found,
            // A hash older than the buffer: accepted if it is on our chain.
            (None, Some(hash)) => {
                let raw = self.store().header(hash).await?.ok_or_else(|| anyhow::anyhow!("block is outside retained authenticated history"))?;
                let header = Header::decode(&mut raw.as_slice())?;
                anyhow::ensure!(self.view.tree.ancestor(tip.hash, header.number) == Some(hash), "block is not on the verified chain");
                (header.number, hash)
            }
            (None, None) => anyhow::bail!("block is outside retained authenticated history"),
        };
        let raw = self.store().header(hash).await?.ok_or_else(|| anyhow::anyhow!("block is outside retained authenticated history"))?;
        let header = Header::decode(&mut raw.as_slice())?;
        anyhow::ensure!(header.hash_slow() == hash && header.number == number, "stored header does not match its hash");
        Ok(VerifiedHeader { head: Head { number, hash, parent: header.parent_hash }, bal_hash: header.block_access_list_hash, header })
    }

    /// The block that included `sender`'s transaction with `nonce`, from the
    /// verified access lists: the first retained block whose sender nonce
    /// moved past it (EIP-7928 records every nonce change).
    fn inclusion_candidate(&self, sender: Address, nonce: u64, tip: B256) -> Option<u64> {
        let key = account_key(sender);
        let tip_number = self.view.tree.heads().iter().find(|h| h.hash == tip).map(|h| h.number)?;
        let oldest = tip_number.saturating_sub(self.view.tree.history_len() as u64);
        let diffs = self.view.tree.history_since(oldest, tip)?;
        diffs.iter().enumerate().find_map(|(index, diff)| {
            let changed = diff.accounts.get(&key)?.nonce?;
            (changed > nonce).then_some(oldest + 1 + index as u64)
        })
    }

    /// A receipt (or the transaction) by hash. With the sender and nonce
    /// known (this crawler's submissions), the inclusion block comes from the
    /// access lists; otherwise recent blocks are searched.
    pub async fn transaction_lookup(&self, hash: B256, hint: Option<(Address, u64)>, receipt: bool) -> anyhow::Result<Value> {
        let published = self.view.fresh().ok_or_else(|| anyhow::anyhow!("no verified head"))?;
        let tip = published.exec.head;
        let numbers: Vec<u64> = match hint {
            Some((sender, nonce)) => match self.inclusion_candidate(sender, nonce, tip.hash) {
                Some(number) => vec![number],
                // Not included within the retained history (yet).
                None => return Ok(Value::Null),
            },
            None => (0..RECEIPT_SCAN_BLOCKS as u64).filter_map(|back| tip.number.checked_sub(back)).collect(),
        };
        let found = futures_util::stream::iter(numbers)
            .map(|number| async move {
                let header = self.authenticated_header(&json!(format!("{number:#x}"))).await?;
                let block = self.data.block(header).await?;
                anyhow::Ok(block.body.transactions.iter().position(|tx| *tx.hash() == hash).map(|index| (block.clone(), index)))
            })
            .buffered(4)
            .filter_map(|result| async move { result.ok().flatten() })
            .boxed()
            .next()
            .await;
        match found {
            Some((block, index)) if receipt => block.receipt_json(index),
            Some((block, index)) => Ok(block.block_json(true)?["transactions"][index].clone()),
            // Absence from retained blocks is not evidence of anything (the
            // transaction may be pending, replaced, or older than the window).
            None => Ok(Value::Null),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        view: Arc<StateView>,
        network: NetworkHandle,
        peers: Arc<DashMap<PeerId, PeerSessionInfo>>,
        client: crate::net::Outbound,
        state_url: Option<String>,
        chain_id: u64,
        buffer: u64,
        watched: &[Address],
        head_source: HeadSource,
        good_peers: Arc<GoodPeers>,
    ) -> anyhow::Result<Self> {
        for address in watched {
            view.store.watch(*address, "config").await?;
        }
        // Rows of every watched account are pinned (never evicted).
        for address in view.store.watched().await? {
            view.flat.pin(account_key(address)).await?;
        }
        // The newest chain head known: the light client's verified head, or
        // the provider's newest block when it was read in the last minute.
        // Requests measure their lag against it (D1, D2).
        let provider_tip: Arc<Mutex<Option<(u64, Instant)>>> = Default::default();
        let oracle = match &head_source {
            HeadSource::Beacon(oracle) => Some(oracle.clone()),
            HeadSource::Provider => None,
        };
        let tip = provider_tip.clone();
        view.set_head_time(Box::new(move || {
            let verified = oracle.as_ref().and_then(|oracle| oracle.verified_head_time());
            let provider = tip
                .lock()
                .unwrap()
                .filter(|(_, read)| read.elapsed() < Duration::from_secs(60))
                .map(|(time, _)| time);
            // A head claimed to be in the future is ignored.
            let limit = unix_now() + SLOT_SECONDS;
            verified.into_iter().chain(provider).filter(|time| *time <= limit).max()
        }));
        Ok(Self {
            data: crate::eth_data::EthData::new(network.clone(), peers.clone()),
            tip: Default::default(),
            chain_spec: None,
            history: Default::default(),
            history_headers: Default::default(),
            history_scores: GoodPeers::load(std::path::Path::new("")),
            history_measured: Default::default(),
            walking: Default::default(),
            finalized: Default::default(),
            head_source,
            view,
            network,
            peers,
            client,
            state_url,
            chain_id,
            buffer: buffer.clamp(2, 256),
            wake: Default::default(),
            status: Default::default(),
            counters: Default::default(),
            good_peers,
            health: Default::default(),
            head_latency: Default::default(),
            catch_up_limit: 0,
            audit_interval: Duration::ZERO,
            audit_pool: Default::default(),
            audits: Default::default(),
            catch_ups: Default::default(),
            stalled_since: Default::default(),
            reset_requested: Default::default(),
            provisional: false,
            provider_tip,
            coverage: Default::default(),
        })
    }

    /// Automatic complete-storage acquisition: contracts missed `after` times
    /// are acquired whole when they fit `budget` slots, and `preload`
    /// contracts are kept covered. Zero disables the automatic part.
    pub fn with_coverage(mut self, budget: usize, after: u32, preload: Vec<Address>) -> Self {
        self.coverage.auto_budget = budget.min(snap::MAX_STORAGE);
        self.coverage.preload = preload;
        self.view.auto_after.store(if budget == 0 { 0 } else { after }, Ordering::Relaxed);
        self
    }

    pub fn with_chain_spec(mut self, chain_spec: Arc<reth_chainspec::ChainSpec>) -> Self {
        self.chain_spec = Some(chain_spec);
        self
    }

    /// Follows the provider's newest block above the verified head (option
    /// B); needs a light client and a state provider.
    pub fn with_provisional(mut self, enabled: bool) -> Self {
        self.provisional =
            enabled && self.state_url.is_some() && matches!(self.head_source, HeadSource::Beacon(_));
        self
    }

    /// Bridges gaps up to `catch_up` blocks by fetching every missed block,
    /// and audits one random value every `audit` (zero: never).
    pub fn with_limits(mut self, catch_up: u64, audit: Duration) -> Self {
        self.catch_up_limit = catch_up;
        self.audit_interval = audit;
        self
    }

    fn store(&self) -> &StateStore {
        &self.view.store
    }

    pub async fn watch(&self, address: Address, source: &str) -> anyhow::Result<bool> {
        let added = self.view.watch(address, source).await?;
        if added {
            self.wake.notify_one();
        }
        Ok(added)
    }

    pub async fn unwatch(&self, address: Address) -> anyhow::Result<bool> {
        self.view.unwatch(address).await
    }

    /// Explicit bounded acquisition of a contract's complete storage.
    pub async fn preload_storage(&self, address: Address) -> anyhow::Result<Value> {
        tokio::time::timeout(COVERAGE_TIMEOUT, self.acquire_complete_storage(address, snap::MAX_STORAGE)).await?
    }

    /// Complete storage of `address` (see `StateView::acquire_complete_storage`).
    pub async fn acquire_complete_storage(&self, address: Address, budget: usize) -> anyhow::Result<Value> {
        let result = self.view.acquire_complete_storage(address, budget, None).await?;
        self.coverage.pivot_moves.fetch_add(result["pivot_moves"].as_u64().unwrap_or(0), Ordering::Relaxed);
        Ok(result)
    }
}

impl StateView {
    /// Acquires `address`'s complete storage, page by page. Pages are proven
    /// at the pivot they were fetched at; when a pivot's root stops being
    /// served, the pivot advances to the newest verified head and the pages
    /// fetched earlier are healed with the access lists in between (EIP-8189).
    /// The healed set must match the final pivot's proven storage root before
    /// it is recorded there as complete; newer blocks then follow by BAL.
    /// `start` overrides the first pivot (the served head).
    pub async fn acquire_complete_storage(&self, address: Address, budget: usize, start: Option<Arc<Published>>)
        -> anyhow::Result<Value> {
        // Bounded in time as well as in pages, slots and pivot moves. Nothing is published
        // from a cancelled acquisition: completeness is recorded only by its last step.
        tokio::time::timeout(COMPLETE_STORAGE_DEADLINE, self.acquire_complete_storage_unbounded(address, budget, start))
            .await
            .map_err(|_| anyhow::anyhow!("complete-storage acquisition exceeded its {}s deadline", COMPLETE_STORAGE_DEADLINE.as_secs()))?
    }

    async fn acquire_complete_storage_unbounded(&self, address: Address, budget: usize, start: Option<Arc<Published>>)
        -> anyhow::Result<Value> {
        let snap = self.proofs.snap().ok_or_else(|| anyhow::anyhow!("SNAP disabled"))?.clone();
        let fresh = || -> anyhow::Result<Arc<Published>> {
            let published = self.fresh().ok_or_else(|| anyhow::anyhow!("no fresh verified state"))?;
            Ok(published)
        };
        // Held for the whole acquisition: it pins the pivot's layers.
        let mut pinned = match start {
            Some(start) => start,
            None => fresh()?,
        };
        let mut pivot = pinned.exec.state_block();
        let key = account_key(address);
        let budget = budget.min(snap::MAX_STORAGE);
        let mut account = match snap.account_by_key(key, pivot).await {
            Ok(account) => account.unwrap_or_default(),
            Err(failure @ (Failure::Unavailable(_) | Failure::Timeout)) => {
                return self.scan_ancestor_storage(address, &pinned, budget, failure, 0).await;
            }
            Err(failure) => return Err(failure.into()),
        };
        let mut ranges: Vec<heal::PivotRange> = Vec::new();
        let mut held = 0usize;
        let mut origin = B256::ZERO;
        let mut moves = 0usize;
        let mut pages = 0usize;
        // Bytes received across every page and pivot move, including pages later healed or dropped.
        let mut received = 0usize;
        if account.storage_root != alloy_trie::EMPTY_ROOT_HASH {
            loop {
                pages += 1;
                anyhow::ensure!(pages <= budget + MAX_PIVOT_MOVES + 1, "storage page budget exhausted");
                match snap.storage_page(key, account.storage_root, origin, pivot).await {
                    Ok(page) => {
                        received += page.bytes;
                        if received > snap::MAX_STAGED_BYTES {
                            return Err(snap::StagedBytesExceeded(snap::MAX_STAGED_BYTES).into());
                        }
                        let mut slots = std::collections::BTreeMap::new();
                        snap::merge_page(&mut slots, origin, page.slots)?;
                        held += slots.len();
                        if held > budget {
                            return Err(TooLarge(budget).into());
                        }
                        if let Some(next) = page.next {
                            anyhow::ensure!(next > origin, "nonadvancing storage cursor");
                        }
                        ranges.push(heal::PivotRange { start: origin, end: page.next, pivot: pivot.number, slots });
                        match page.next {
                            Some(next) => origin = next,
                            None => break,
                        }
                    }
                    Err(failure @ (Failure::Unavailable(_) | Failure::Timeout)) if moves < MAX_PIVOT_MOVES => {
                        // The pivot root may have expired: move to the newest head.
                        let newer = fresh()?;
                        if newer.exec.head.number <= pivot.number {
                            drop(ranges);
                            return self.scan_ancestor_storage(address, &pinned, budget, failure, moves).await;
                        }
                        pinned = newer;
                        pivot = pinned.exec.state_block();
                        account = snap.account_by_key(key, pivot).await?.unwrap_or_default();
                        moves += 1;
                        if account.storage_root == alloy_trie::EMPTY_ROOT_HASH {
                            // Emptied meanwhile: nothing earlier can be kept.
                            ranges.clear();
                            break;
                        }
                    }
                    Err(failure) => return Err(failure.into()),
                }
            }
        }
        let tree = &self.tree;
        let slots = heal::heal_ranges(key, ranges, pivot.number, |from| tree.history_since(from, pivot.hash))
            .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(slots.len() <= budget, TooLarge(budget));
        // The healed set must reproduce the final pivot's proven storage root.
        snap::verify_complete(account.storage_root, &slots).map_err(anyhow::Error::msg)?;
        pinned.snapshot.still_valid()?;
        let count = slots.len();
        let mut facts = proven_facts(address, &account, None, &pivot);
        facts.storage.insert(key, slots.into_iter().collect());
        facts.complete.insert(key);
        let outcome = tree.learn(pivot.hash, facts).await?;
        anyhow::ensure!(outcome != LearnOutcome::Discarded, "complete-storage pivot left the canonical chain");
        Ok(json!({"address": address.to_string(), "block_hash": pivot.hash, "number": pivot.number,
            "slots": count, "complete": true, "pivot_moves": moves}))
    }

    /// Complete storage at the newest recent ancestor root a peer serves, published at that
    /// block. Completeness then reaches `target` through the verified access-list layers in
    /// between, so no proof at the target's own root is needed (peers often do not serve it
    /// yet). A lifecycle wipe in between ends the coverage, which is checked before success.
    async fn scan_ancestor_storage(&self, address: Address, target: &Published, budget: usize,
        mut last_failure: Failure, prior_moves: usize) -> anyhow::Result<Value> {
        let snap = self.proofs.snap().ok_or_else(|| anyhow::anyhow!("SNAP disabled"))?;
        let key = account_key(address);
        let tip = target.exec.state_block();
        anyhow::ensure!(target.verified, "complete-storage target is provisional");
        for (index, depth) in HEAL_DEPTHS.into_iter().take(MAX_PIVOT_MOVES - prior_moves).enumerate() {
            target.snapshot.still_valid()?;
            let Some(number) = tip.number.checked_sub(depth) else { break };
            let Some(hash) = self.tree.ancestor(tip.hash, number) else { continue };
            let Some(raw) = self.store.header(hash).await? else { continue };
            let header: Header = alloy_rlp::decode_exact(raw)?;
            anyhow::ensure!(header.hash_slow() == hash && header.number == number, "corrupt storage pivot header");
            let block = StateBlock { number, hash, state_root: header.state_root };
            let account = match snap.account_by_key(key, block).await {
                Ok(account) => account.unwrap_or_default(),
                Err(failure @ (Failure::Unavailable(_) | Failure::Timeout)) => { last_failure = failure; continue; }
                Err(failure) => return Err(failure.into()),
            };
            let slots = match snap.complete_storage_at(key, account.storage_root, block, budget).await {
                Ok(slots) => slots,
                Err(error) => match error.downcast::<Failure>() {
                    Ok(failure @ (Failure::Unavailable(_) | Failure::Timeout)) => { last_failure = failure; continue; }
                    Ok(failure) => return Err(failure.into()),
                    Err(error) => return Err(error),
                },
            };
            anyhow::ensure!(slots.len() <= budget, TooLarge(budget));
            snap::verify_complete(account.storage_root, &slots).map_err(anyhow::Error::msg)?;
            target.snapshot.still_valid()?;
            let count = slots.len();
            let mut facts = proven_facts(address, &account, None, &block);
            facts.storage.insert(key, slots.into_iter().collect());
            facts.complete.insert(key);
            anyhow::ensure!(self.tree.learn(hash, facts).await? != LearnOutcome::Discarded, "storage pivot left the canonical chain");
            anyhow::ensure!(target.snapshot.is_complete(key).await?, "coverage from the storage pivot does not reach the target (account wiped in between)");
            return Ok(json!({"address":address.to_string(), "block_hash":tip.hash, "number":tip.number,
                "slots":count, "complete":true, "pivot_moves":prior_moves + index + 1,
                "published_at":{"number":number, "block_hash":hash}}));
        }
        Err(last_failure.into())
    }
}

impl BalSync {
    /// Warms accounts and code at the served head (wallet registration, dApp
    /// connection, transaction preparation); with `storage`, also queues
    /// each contract's complete storage within the automatic budget.
    pub async fn prefetch(&self, addresses: Vec<Address>, storage: bool) -> anyhow::Result<Value> {
        anyhow::ensure!(addresses.len() <= 64, "at most 64 addresses per prefetch");
        let published = self.view.fresh().ok_or_else(|| anyhow::anyhow!("no fresh verified state"))?;
        let block = published.exec.state_block();
        let session = self.view.proofs.session_until(Instant::now() + Duration::from_secs(10));
        let (session, published) = (&session, &published);
        let results: Vec<Value> = futures_util::stream::iter(addresses)
            .map(|address| async move {
                let key = account_key(address);
                let known = matches!(published.snapshot.account(key).await, Ok(Some(_)));
                let outcome = if known {
                    Ok("known")
                } else {
                    match session.account_with_code(address, &block).await {
                        Ok((account, code)) => {
                            self.view.learn(block.hash, proven_facts(address, &account, Some(&code), &block)).await;
                            Ok("acquired")
                        }
                        Err(error) => Err(format!("{error:#}")),
                    }
                };
                let queued = storage && outcome.is_ok()
                    && self.view.request_coverage(CoverageJob { address, budget: 0, reason: "prefetch" });
                json!({"address": address.to_string(), "account": outcome.as_ref().ok(),
                    "error": outcome.err(), "storage_queued": queued})
            })
            .buffer_unordered(8)
            .collect()
            .await;
        Ok(json!({"block": block.number, "results": results}))
    }

    /// Runs queued complete-storage acquisitions one at a time, and keeps the
    /// configured contracts covered.
    async fn coverage_worker(self: Arc<Self>, mut jobs: tokio::sync::mpsc::Receiver<CoverageJob>) {
        let mut attempted: HashMap<Address, (Instant, Duration)> = HashMap::new();
        let mut preload = tokio::time::interval(Duration::from_secs(600));
        loop {
            let job = tokio::select! {
                job = jobs.recv() => match job { Some(job) => job, None => return },
                _ = preload.tick() => {
                    for address in &self.coverage.preload {
                        self.view.request_coverage(CoverageJob { address: *address, budget: snap::MAX_STORAGE, reason: "configured" });
                    }
                    continue;
                }
            };
            if attempted.get(&job.address).is_some_and(|(at, wait)| at.elapsed() < *wait) {
                self.coverage.skipped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let Some(published) = self.view.fresh() else { continue };
            if published.snapshot.is_complete(account_key(job.address)).await.unwrap_or(false) {
                continue;
            }
            drop(published);
            let budget = if job.budget == 0 { self.coverage.auto_budget } else { job.budget };
            if budget == 0 { continue; }
            let started = Instant::now();
            let result = tokio::time::timeout(COVERAGE_TIMEOUT, self.acquire_complete_storage(job.address, budget)).await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("complete storage acquisition timed out")));
            let (wait, outcome) = match &result {
                Ok(_) => {
                    self.coverage.acquired.fetch_add(1, Ordering::Relaxed);
                    (Duration::from_secs(600), "complete")
                }
                Err(error) if error.downcast_ref::<TooLarge>().is_some() => {
                    self.coverage.too_large.fetch_add(1, Ordering::Relaxed);
                    (Duration::from_secs(6 * 3600), "too_large")
                }
                Err(_) => {
                    self.coverage.failed.fetch_add(1, Ordering::Relaxed);
                    (Duration::from_secs(120), "failed")
                }
            };
            if attempted.len() > 10_000 { attempted.clear(); }
            attempted.insert(job.address, (Instant::now(), wait));
            let mut recent = self.coverage.recent.lock().unwrap();
            recent.push_back(json!({"address": job.address.to_string(), "reason": job.reason, "outcome": outcome,
                "ms": started.elapsed().as_millis() as u64, "result": result.as_ref().ok(),
                "error": result.as_ref().err().map(|e| format!("{e:#}"))}));
            if recent.len() > 20 { recent.pop_front(); }
        }
    }

    /// `eth_getProof` at the served head, from SNAP range proofs: each path is
    /// extracted from an exact-key answer and verified before it is returned.
    pub async fn get_proof(&self, params: &Value) -> anyhow::Result<Value> {
        let args = params.as_array().ok_or_else(|| anyhow::anyhow!("expected parameter array"))?;
        let address: Address = args.first().and_then(Value::as_str).ok_or_else(|| anyhow::anyhow!("missing address"))?.parse()?;
        let keys: Vec<(String, U256)> = match args.get(1) {
            None | Some(Value::Null) => vec![],
            Some(Value::Array(list)) => list.iter().map(|raw| {
                let text = raw.as_str().ok_or_else(|| anyhow::anyhow!("invalid storage key"))?;
                anyhow::Ok((text.to_owned(), text.parse::<U256>()?))
            }).collect::<anyhow::Result<_>>()?,
            _ => anyhow::bail!("invalid storage keys"),
        };
        anyhow::ensure!(keys.len() <= 64, "at most 64 storage keys per proof");
        let published = self.view.fresh().ok_or_else(|| anyhow::anyhow!("no fresh verified state"))?;
        anyhow::ensure!(is_current_tag(args.get(2), &published.exec.head), "proofs are served for the current head only");
        let snap = self.view.proofs.snap().ok_or_else(|| anyhow::anyhow!("eth_getProof needs SNAP"))?.clone();
        let block = published.exec.state_block();
        let (account, account_proof) = tokio::time::timeout(Duration::from_secs(8), snap.account_proof(address, block)).await??;
        let account = account.unwrap_or_default();
        let key = keccak256(address);
        let snap = &snap;
        let storage: Vec<Value> = futures_util::stream::iter(keys)
            .map(|(raw, slot)| async move {
                let (value, proof) = snap.storage_proof(key, account.storage_root, keccak256(B256::from(slot)), block).await?;
                anyhow::Ok(json!({"key": raw, "value": state_store::quantity(value), "proof": proof}))
            })
            .buffered(8)
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .collect::<anyhow::Result<_>>()?;
        Ok(json!({"address": address.to_string(), "accountProof": account_proof,
            "balance": state_store::quantity(account.balance), "nonce": format!("{:#x}", account.nonce),
            "codeHash": account.code_hash, "storageHash": account.storage_root, "storageProof": storage}))
    }

    /// Per-peer SNAP availability: every connected SNAP peer is asked, without
    /// hedging, for each target at HEAD and HEAD-1 ... HEAD-127. Probes only
    /// roots of headers that hash-link to the beacon-authenticated head.
    pub async fn snap_peer_probe(&self, targets: Vec<(Address, U256)>) -> anyhow::Result<Value> {
        anyhow::ensure!(matches!(self.head_source, HeadSource::Beacon(_)), "SNAP probe needs a beacon-authenticated head");
        anyhow::ensure!(!targets.is_empty() && targets.len() <= 4, "between 1 and 4 probe targets");
        let snap = self.view.proofs.snap().ok_or_else(|| anyhow::anyhow!("SNAP disabled"))?.clone();
        let target = self.head_target().await?;
        let deepest = *snap::PROBE_DEPTHS.last().unwrap();
        let chain = self.walk_back(target, deepest + 1).await?;
        let blocks: Vec<(u64, StateBlock)> = snap::PROBE_DEPTHS.iter().filter_map(|depth| {
            chain.get(*depth as usize).map(|header| (*depth, StateBlock {
                number: header.head.number, hash: header.head.hash, state_root: header.header.state_root }))
        }).collect();
        let started = Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(90), snap.probe_peers(targets, blocks)).await?;
        Ok(json!({"head": chain.first().map(|h| h.head.number), "elapsed_ms": started.elapsed().as_millis() as u64,
            "result": result}))
    }

    /// Hosts of the proof endpoints (see `ProofRpc::hosts`).
    pub fn proof_endpoint_hosts(&self) -> Vec<String> {
        self.view.proofs.hosts()
    }

    pub async fn status(&self) -> anyhow::Result<Value> {
        let watched = self.store().summary().await?;
        let history = self.store().history_bounds().await?;
        let tip = self.view.tree.tip();
        let layered = self.view.layered_status().await;
        let exec = self.view.fresh();
        let (local_reads, fallback_reads, slot_baselines) = self.view.counts();
        let peer_health = self.peer_health();
        let status = self.status.lock().unwrap();
        let count = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        Ok(json!({
            "enabled": self.state_url.is_some() || matches!(self.head_source, HeadSource::Beacon(_)),
            "head_source": match &self.head_source {
                HeadSource::Beacon(_) => "beacon light client (verified)",
                HeadSource::Provider => "state provider (unverified)",
            },
            "verified_head": match &self.head_source {
                HeadSource::Beacon(oracle) => oracle.status(),
                HeadSource::Provider => Value::Null,
            },
            "target_head": status.target.map(|hash| hash.to_string()),
            "proof_rpc": self.view.proofs.status(),
            "layered_state": layered,
            "synced": status.synced,
            "serving_local": exec.is_some(),
            "integrity_quarantined": self.view.quarantined.load(Ordering::Acquire),
            "serving_lag_blocks": self.view.lag(),
            "max_serving_lag_blocks": {"reads": self.view.serving().reads, "nonce": self.view.serving().nonce,
                "call": self.view.serving().call, "estimate": self.view.serving().estimate},
            "served_by_lag": self.view.served_by_lag(),
            "lag_waits": self.view.lag_wait_status(),
            "peer_health": peer_health,
            "head_to_served": latency_summary(&self.head_latency.lock().unwrap()),
            "first_local_answer_s": self.view.first_local_answer_s(),
            "peer_requests": {
                "headers": self.counters.headers.status(),
                "block_access_lists": self.counters.bals.status(),
                "revoked_trusted_peers": count(&self.counters.revoked_peers),
                "history_headers": self.history_headers.status(),
                "blocks_and_receipts": self.data.status(),
            },
            // Newest applied block; answers come from served_head, which is
            // confirmed after each sync step and can trail it briefly.
            "tip": tip.map(|tip| json!({"number":tip.number,"hash":tip.hash.to_string()})),
            "served_head": exec.as_ref().map(|published| json!({"number":published.exec.head.number,
                "hash":published.exec.head.hash.to_string(),"verified":published.verified,
                "timestamp":published.exec.header.timestamp})),
            "verified_block": status.verified.map(|head| head.number),
            "provisional": {"enabled": self.provisional, "applied": count(&self.counters.provisional_applied),
                "confirmed": count(&self.counters.provisional_confirmed),
                "dropped": count(&self.counters.provisional_dropped),
                "last_error": status.provisional_error},
            "provider_head": status.provider_head.map(|(number, hash)| json!({"number":number,"hash":hash.to_string()})),
            "history_archive": {
                "blocks": history.map(|(low, high)| high - low + 1), "lowest": history.map(|(low, _)| low),
                "highest": history.map(|(_, high)| high), "background_blocks": self.history.blocks,
                "max_blocks": self.history.max_blocks,
                "requested_lowest": Some(self.history.requested.load(Ordering::Relaxed)).filter(|n| *n != u64::MAX),
                "headers_added": count(&self.history.added), "restarts": count(&self.history.cleared),
                "last_error": *self.history.last_error.lock().unwrap(),
            },
            "head_buffer": self.buffer,
            "catch_up": {"limit_blocks": self.catch_up_limit, "runs": count(&self.catch_ups.runs),
                "blocks": count(&self.catch_ups.blocks), "last_blocks": count(&self.catch_ups.last_blocks),
                "last_ms": count(&self.catch_ups.last_ms), "stall_resets": count(&self.catch_ups.stall_resets),
                "stall_limit_s": CATCH_UP_STALL.as_secs()},
            "audits": {"interval_s": self.audit_interval.as_secs(), "checked": count(&self.audits.checked),
                "mismatches": count(&self.audits.mismatches), "unknown_locally": count(&self.audits.unknown),
                "lookup_failed": count(&self.audits.failed), "by_kind": *self.audits.by_kind.lock().unwrap(),
                "last_mismatch": *self.audits.last_mismatch.lock().unwrap()},
            "healing": {"layered_anchor": count(&self.view.heals[0]), "rolled_forward": count(&self.view.heals[1]),
                "failed": count(&self.view.heals[2]), "proof_endpoints": count(&self.view.heals[3]),
                "history_blocks": self.view.tree.history_len()},
            "coverage": {"auto_budget_slots": self.coverage.auto_budget,
                "auto_after_misses": self.view.auto_after.load(Ordering::Relaxed),
                "configured": self.coverage.preload.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                "acquired": count(&self.coverage.acquired), "too_large": count(&self.coverage.too_large),
                "failed": count(&self.coverage.failed), "skipped_recent": count(&self.coverage.skipped),
                "pivot_moves": count(&self.coverage.pivot_moves),
                "recent": self.coverage.recent.lock().unwrap().iter().cloned().collect::<Vec<_>>()},
            "eth71_peers": self.bal_peers().len(),
            "connected_peers": self.peers.len(),
            "last_error": status.last_error,
            "watched": watched,
            "local_reads": local_reads,
            "fallback_reads": fallback_reads,
            "fallback_reasons": self.view.forward_reasons(),
            "slot_baselines": slot_baselines,
            "cold_reads": self.view.cold_reads(),
            "blocks_applied": count(&self.counters.blocks_applied),
            "rejected_block_access_lists": count(&self.counters.bals.invalid),
            "reorgs": count(&self.counters.reorgs),
            "resets": count(&self.counters.resets),
        }))
    }

    pub async fn read(&self, method: &str, params: &Value) -> Option<Value> {
        self.view.read(method, params).await
    }

    /// The served block's number while it is fresh enough for reads: what
    /// "latest" means here (eth_blockNumber, receipts, logs, local state).
    /// `None` while the served block lags, so a forwarded request then gets
    /// the provider's newer "latest" instead.
    pub fn served_number(&self) -> Option<u64> {
        self.view.fresh_for(LagClass::Reads).ok().map(|published| published.exec.head.number)
    }

    pub async fn known_nonce(&self, address: Address) -> Option<u64> {
        self.view.known_nonce(address).await
    }

    pub async fn run(self: Arc<Self>) {
        if self.state_url.is_none() && matches!(self.head_source, HeadSource::Provider) {
            tracing::info!("Block access list sync disabled: configure beacon_api_url or state_rpc_url");
            return;
        }
        self.dial_saved_peers();
        if matches!(self.head_source, HeadSource::Beacon(_)) {
            crate::net::spawn(self.clone().history_loop());
        }
        if !self.audit_interval.is_zero() {
            crate::net::spawn(self.clone().audit_loop());
        }
        if self.view.proofs.snap().is_some() {
            let (jobs, queue) = tokio::sync::mpsc::channel(64);
            if self.view.coverage_jobs.set(jobs).is_ok() {
                crate::net::spawn(self.clone().coverage_worker(queue));
            }
        }
        let mut last_sweep: Option<Instant> = None;
        loop {
            if last_sweep.is_none_or(|at| at.elapsed() >= Duration::from_secs(600)) {
                let elapsed = last_sweep.map(|at| at.elapsed()).unwrap_or_default();
                last_sweep = Some(Instant::now());
                for peer in self.good_peers.sweep(elapsed) {
                    self.revoke(peer, "no verified answer for 24 h of running time");
                }
                self.view.refresh_row_counts().await;
            }
            self.sample_peers();
            let mut delay = POLL_INTERVAL;
            if let Err(error) = self.tick().await {
                // The published block keeps being served while each request
                // finds it within its lag bound (and MAX_HEAD_AGE); past
                // that, requests are forwarded.
                let lag = self.view.lag();
                let mut status = self.status.lock().unwrap();
                status.synced = false;
                let message = error.to_string();
                if status.last_error.as_deref() != Some(&message) {
                    tracing::warn!(error = %message, lag = ?lag, "Block access list sync is behind the head; local answers continue while the lag is within the bound, then requests are forwarded");
                }
                status.last_error = Some(message);
                // A peer that lacked the block may have it a moment later.
                if !self.peers.is_empty() {
                    delay = RETRY_INTERVAL;
                }
            }
            if let Some(due) = self.provisional_due() {
                delay = delay.min(due);
            }
            // A newly verified head starts the next step at once; the
            // poll is the fallback.
            let head_changed = async {
                match &self.head_source {
                    HeadSource::Beacon(oracle) => oracle.head_changed.notified().await,
                    HeadSource::Provider => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                _ = self.wake.notified() => {}
                _ = head_changed => {}
            }
        }
    }

    /// Time until the next provisional block is due (a little after the
    /// slot after the published block), then once a second until it comes.
    fn provisional_due(&self) -> Option<Duration> {
        if !self.provisional {
            return None;
        }
        let tip_time = self.status.lock().unwrap().tip_time?;
        let due = UNIX_EPOCH + Duration::from_secs(tip_time + SLOT_SECONDS) + PROVISIONAL_GRACE;
        Some(
            due.duration_since(SystemTime::now())
                .unwrap_or(Duration::from_secs(1))
                .max(Duration::from_millis(200)),
        )
    }

    async fn tick(&self) -> anyhow::Result<()> {
        // The provider's chain matters only when it supplies the head.
        if matches!(self.head_source, HeadSource::Provider) && !self.status.lock().unwrap().chain_checked {
            let chain = self.provider("eth_chainId", json!([])).await?;
            anyhow::ensure!(
                chain.as_str().and_then(quantity_u64) == Some(self.chain_id),
                "state_rpc_url is not on chain ID {}",
                self.chain_id
            );
            self.status.lock().unwrap().chain_checked = true;
        }
        let target = self.head_target().await?;
        {
            let mut status = self.status.lock().unwrap();
            if status.target_seen.map(|(hash, ..)| hash) != Some(target) {
                // From the light client's verification, so time spent before
                // the sync noticed the head counts too.
                let seen = match &self.head_source {
                    HeadSource::Beacon(oracle) => oracle.verified_at(target),
                    HeadSource::Provider => None,
                };
                status.target_seen = Some((target, seen.unwrap_or_else(Instant::now), false));
            }
            status.target = Some(target);
        }
        // A failed audit starts the state over from the current head.
        let stored = if self.reset_requested.swap(false, Ordering::SeqCst) {
            Vec::new()
        } else {
            self.view.tree.heads()
        };
        let verified_before = self.status.lock().unwrap().verified;
        match stored.iter().find(|known| known.hash == target).copied() {
            None => self.advance(&stored, target, None).await?,
            // The verified head moved back below the previous verified head.
            Some(known)
                if matches!(self.head_source, HeadSource::Beacon(_))
                    && verified_before.is_some_and(|before| known.number < before.number) =>
            {
                tracing::warn!(to = known.number, "Reorg: verified head moved back to a buffered block");
                anyhow::ensure!(self.view.tree.reorg_to(known.hash).await, "buffered block {} vanished", known.number);
                self.store().truncate_heads(known.number).await?;
                self.counters.reorgs.fetch_add(1, Ordering::Relaxed);
            }
            // A provisional block was verified (or a load-balanced provider
            // briefly reported a head we already passed).
            Some(known) => {
                if let Some(before) = verified_before.filter(|before| known.number > before.number) {
                    self.counters
                        .provisional_confirmed
                        .fetch_add(known.number - before.number, Ordering::Relaxed);
                }
            }
        }
        let verified = self.view.tree.heads().into_iter().find(|head| head.hash == target);
        self.status.lock().unwrap().verified = verified;
        if self.provisional {
            let result = self.follow_provisional(verified).await;
            if let Err(error) = &result {
                tracing::debug!(%error, "Provisional head not followed");
            }
            self.status.lock().unwrap().provisional_error = result.err().map(|error| format!("{error:#}"));
        }
        let tip = self
            .view
            .tree
            .tip()
            .ok_or_else(|| anyhow::anyhow!("verified state has no head"))?;
        let exec = self.exec_head(tip).await?;
        // Serve the newest block now. A watched address whose baseline is
        // still missing is looked up on its own when read; it does not stop
        // local answers for every request.
        self.view
            .confirm_with(exec.clone(), verified.is_some_and(|verified| verified.hash == tip.hash));
        let seen = {
            let mut status = self.status.lock().unwrap();
            status.tip_time = Some(exec.header.timestamp);
            match status.target_seen.as_mut() {
                // The verified head is in the served chain now (or already
                // was, as a provisional block).
                Some((hash, at, measured)) if *hash == target && !*measured && verified.is_some() => {
                    *measured = true;
                    Some(*at)
                }
                _ => None,
            }
        };
        if let Some(at) = seen {
            let mut samples = self.head_latency.lock().unwrap();
            samples.push_back(at.elapsed().as_millis() as u64);
            if samples.len() > LATENCY_SAMPLES {
                samples.pop_front();
            }
        }
        // Flattened after publishing, so it never delays a new block.
        self.view.tree.cap().await?;
        // Bounded so a slow proof pool cannot hold up the next block.
        let baseline_error = tokio::time::timeout(BASELINE_BUDGET, self.view.baseline_watched(&exec))
            .await
            .unwrap_or_else(|_| Some("baselines did not finish in time; retrying next block".into()));
        let mut status = self.status.lock().unwrap();
        status.synced = true;
        status.last_error = baseline_error;
        Ok(())
    }

    /// Option B: applies the provider's newest block above the verified
    /// head. Its hash comes from the state provider, its header and block
    /// access list from peers, each checked against the other, so a forged
    /// block needs both to collude. The light client confirms or replaces it
    /// about two slots later.
    async fn follow_provisional(&self, verified: Option<Head>) -> anyhow::Result<()> {
        let Some(verified) = verified else {
            return Ok(());
        };
        let due = self
            .status
            .lock()
            .unwrap()
            .tip_time
            .is_none_or(|time| unix_now() >= time + SLOT_SECONDS);
        if !due {
            return Ok(());
        }
        let block = self.provider("eth_getBlockByNumber", json!(["latest", false])).await?;
        let number = block["number"].as_str().and_then(quantity_u64);
        let hash = block["hash"].as_str().and_then(|raw| raw.parse::<B256>().ok());
        let (Some(number), Some(hash)) = (number, hash) else {
            anyhow::bail!("provider returned an invalid latest block");
        };
        if let Some(time) = block["timestamp"].as_str().and_then(quantity_u64) {
            *self.provider_tip.lock().unwrap() = Some((time, Instant::now()));
        }
        self.status.lock().unwrap().provider_head = Some((number, hash));
        let heads = self.view.tree.heads();
        let tip = heads.first().copied().ok_or_else(|| anyhow::anyhow!("verified state has no head"))?;
        if number <= tip.number || heads.iter().any(|head| head.hash == hash) {
            return Ok(());
        }
        anyhow::ensure!(
            number <= verified.number + MAX_PROVISIONAL,
            "provider head {number} is more than {MAX_PROVISIONAL} blocks above the verified head {}",
            verified.number
        );
        self.advance(&heads, hash, Some(verified)).await?;
        self.counters.provisional_applied.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn sample_peers(&self) {
        let mut health = self.health.lock().unwrap();
        let now = Instant::now();
        let started = *health.started.get_or_insert(now);
        let connected = self.peers.len();
        if let Some(last) = health.last_sample {
            let previous_empty = health.history.back().is_some_and(|(_, peers, _)| *peers == 0);
            if previous_empty {
                health.zero_peer += now - last;
            }
        }
        if connected > 0 && health.first_peer_after.is_none() {
            health.first_peer_after = Some(now - started);
        }
        health.last_sample = Some(now);
        let eth71 = self.bal_peers().len();
        health.history.push_back(((now - started).as_secs(), connected, eth71));
        if health.history.len() > PEER_HISTORY {
            health.history.pop_front();
        }
    }

    fn peer_health(&self) -> Value {
        let health = self.health.lock().unwrap();
        json!({
            "connected": self.peers.len(),
            "eth71": self.bal_peers().len(),
            "saved_good_peers": self.good_peers.len(),
            "first_peer_after_s": health.first_peer_after.map(|d| d.as_secs()),
            "zero_peer_s": health.zero_peer.as_secs(),
            // [seconds since start, connected, eth/71], one sample per tick.
            "recent": health.history.iter().rev().take(20).rev().collect::<Vec<_>>(),
        })
    }

    /// The block hash to follow: consensus-verified when a beacon light client
    /// is configured, otherwise the provider's latest block.
    async fn head_target(&self) -> anyhow::Result<B256> {
        match &self.head_source {
            HeadSource::Beacon(oracle) => oracle
                .verified_head()
                .map(|head| head.block_hash)
                .ok_or_else(|| anyhow::anyhow!("no fresh consensus-verified head from the beacon light client")),
            HeadSource::Provider => {
                let block = self
                    .provider("eth_getBlockByNumber", json!(["latest", false]))
                    .await?;
                let number = block["number"].as_str().and_then(quantity_u64);
                let hash = block["hash"].as_str().and_then(|raw| raw.parse::<B256>().ok());
                let (Some(number), Some(hash)) = (number, hash) else {
                    anyhow::bail!("provider returned an invalid latest block");
                };
                self.status.lock().unwrap().provider_head = Some((number, hash));
                if let Some(time) = block["timestamp"].as_str().and_then(quantity_u64) {
                    *self.provider_tip.lock().unwrap() = Some((time, Instant::now()));
                }
                Ok(hash)
            }
        }
    }

    /// Moves the layered state from its buffered heads to the block `target`.
    /// With `floor` (a provisional head), it never resets nor reorgs below
    /// that verified block: such a head is refused instead.
    async fn advance(&self, stored: &[Head], target: B256, floor: Option<Head>) -> anyhow::Result<()> {
        let first = self
            .headers(target, 1)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("no header for {target}"))?;
        let head = first.head;
        let Some(tip) = stored.first().copied() else {
            anyhow::ensure!(floor.is_none(), "no verified state below the provisional head");
            return self.reset(&first, "first head (or a failed audit)").await;
        };
        let gap = head.number.saturating_sub(tip.number);
        let stalled_for = self.stalled_since.lock().unwrap().map(|since| since.elapsed());
        let catching_up = match plan_gap(gap, self.buffer, self.catch_up_limit, stalled_for) {
            GapPlan::Reset(reason) => {
                anyhow::ensure!(floor.is_none(), "provisional head {} is too far ahead ({reason})", head.number);
                if reason == STALL_REASON {
                    self.catch_ups.stall_resets.fetch_add(1, Ordering::Relaxed);
                }
                return self.reset(&first, reason).await;
            }
            GapPlan::CatchUp => {
                self.stalled_since.lock().unwrap().get_or_insert_with(Instant::now);
                true
            }
            GapPlan::Follow => false,
        };
        let started = Instant::now();
        let mut chain = if gap <= 1 {
            vec![first.clone()]
        } else {
            self.walk_back(target, gap).await?
        };
        let mut index = connect(stored, &chain);
        if index.is_none() {
            // Not a simple extension: look for a common ancestor in the buffer.
            chain = self.walk_back(target, gap + stored.len() as u64).await?;
            index = connect(stored, &chain);
        }
        let Some(index) = index else {
            anyhow::ensure!(floor.is_none(), "provisional head {} does not connect to the layered state", head.number);
            return self.reset(&first, "no common ancestor in the head buffer").await;
        };
        let ancestor = chain[index].head.number - 1;
        if let Some(floor) = floor {
            anyhow::ensure!(
                ancestor >= floor.number,
                "provisional head {} does not extend the verified head {}",
                head.number,
                floor.number
            );
        }
        if tip.number > ancestor {
            // Provisional blocks above the verified head are replaced
            // quietly; a reorg below it is a real one.
            let verified = self.status.lock().unwrap().verified;
            let provisional = verified.map_or(0, |verified| tip.number.saturating_sub(ancestor.max(verified.number)));
            self.counters.provisional_dropped.fetch_add(provisional, Ordering::Relaxed);
            if verified.is_none_or(|verified| ancestor < verified.number) {
                tracing::warn!(from = tip.number, to = ancestor, new_head = head.number, "Reorg: dropping buffered layers");
                self.counters.reorgs.fetch_add(1, Ordering::Relaxed);
            } else {
                tracing::debug!(from = tip.number, to = ancestor, new_head = head.number, "Provisional blocks replaced");
            }
            if !self.view.tree.reorg_to(chain[index].head.parent).await {
                anyhow::ensure!(floor.is_none(), "provisional head {} forks below the layered state", head.number);
                return self.reset(&first, "reorg below the buffered layers").await;
            }
            self.store().truncate_heads(ancestor).await?;
        }
        // Oldest first; block access lists are fetched a few at a time ahead
        // of the block being applied (it matters when catching up).
        let blocks: Vec<&VerifiedHeader> = chain[..=index].iter().rev().collect();
        let wanted = blocks
            .iter()
            .map(|block| {
                let expected = block.bal_hash.ok_or_else(|| {
                    anyhow::anyhow!(
                        "block {} has no block access list hash (EIP-7928 is not active on this chain)",
                        block.head.number
                    )
                })?;
                anyhow::Ok((block.head, expected))
            })
            .collect::<anyhow::Result<Vec<(Head, B256)>>>()?;
        let mut fetches = futures_util::stream::iter(wanted)
            .map(|(head, expected)| self.block_access_list(head, expected))
            .buffered(if catching_up { CATCH_UP_FETCHES } else { 1 });
        let mut applied = 0u64;
        for block in &blocks {
            let bal = fetches.next().await.expect("one fetch per block")?;
            self.set_audit_pool(&bal);
            let changes = StateDiff::from_bal(&bal);
            let size = changes.len();
            // The header first: a block in the tree always has its header.
            self.store()
                .record_head(block.head, &alloy_rlp::encode(&block.header))
                .await?;
            self.view.tree.apply(block.head, changes).await?;
            // Normally flattened after publishing (tick); a long catch-up
            // keeps memory bounded as it goes.
            if catching_up {
                self.view.tree.cap().await?;
            }
            self.counters.blocks_applied.fetch_add(1, Ordering::Relaxed);
            *self.stalled_since.lock().unwrap() = None;
            applied += 1;
            tracing::debug!(number = block.head.number, accounts = bal.len(), values = size, "Applied block access list");
        }
        if catching_up {
            let took = started.elapsed();
            self.catch_ups.runs.fetch_add(1, Ordering::Relaxed);
            self.catch_ups.blocks.fetch_add(applied, Ordering::Relaxed);
            self.catch_ups.last_blocks.store(applied, Ordering::Relaxed);
            self.catch_ups.last_ms.store(took.as_millis() as u64, Ordering::Relaxed);
            tracing::info!(blocks = applied, ms = took.as_millis() as u64, "Caught up on missed blocks");
        }
        self.store()
            .prune_heads(HEADER_ARCHIVE.max(self.buffer + 1))
            .await?;
        Ok(())
    }

    async fn reset(&self, anchor: &VerifiedHeader, reason: &str) -> anyhow::Result<()> {
        tracing::info!(number = anchor.head.number, reason, "Restarting verified state from the current head");
        // The state being discarded is no longer served.
        self.view.clear();
        // The anchor block's verified list gives exact values at the anchor.
        let mut anchor_changes = None;
        if let Some(expected) = anchor.bal_hash {
            match self.block_access_list(anchor.head, expected).await {
                Ok(bal) => anchor_changes = Some(StateDiff::from_bal(&bal)),
                Err(error) => tracing::debug!(%error, "Anchor block access list unavailable"),
            }
        }
        self.store()
            .reset_heads(anchor.head, &alloy_rlp::encode(&anchor.header))
            .await?;
        self.view.tree.reset(anchor.head, anchor_changes).await?;
        *self.stalled_since.lock().unwrap() = None;
        self.counters.resets.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// The stored, hash-checked header of a buffered head.
    async fn exec_head(&self, head: Head) -> anyhow::Result<ExecHead> {
        let raw = self
            .store()
            .header(head.hash)
            .await?
            .ok_or_else(|| anyhow::anyhow!("no stored header for block {}", head.number))?;
        let header = Header::decode(&mut raw.as_slice())?;
        anyhow::ensure!(header.hash_slow() == head.hash, "stored header does not match its hash");
        Ok(ExecHead { head, header })
    }

    /// `count` verified headers walking back from `target`, newest first,
    /// fetched in chunks (one request cannot cover a long downtime).
    async fn walk_back(&self, target: B256, count: u64) -> anyhow::Result<Vec<VerifiedHeader>> {
        let mut chain: Vec<VerifiedHeader> = Vec::new();
        let mut next = target;
        while (chain.len() as u64) < count {
            let want = (count - chain.len() as u64).min(WALK_BACK_CHUNK);
            let part = self.headers(next, want).await?;
            next = part.last().expect("headers() returns at least one").head.parent;
            let reached_genesis = part.last().is_some_and(|block| block.head.number == 0);
            chain.extend(part);
            if reached_genesis {
                break;
            }
        }
        Ok(chain)
    }

    /// Keeps a few accounts and slots of a newly applied block as audit
    /// candidates: public on-chain activity, never watched addresses.
    fn set_audit_pool(&self, bal: &[AccountChanges]) {
        if self.audit_interval.is_zero() {
            return;
        }
        let pool = bal
            .iter()
            .take(64)
            .map(|change| (change.address, change.storage_changes.iter().take(4).map(|slot| slot.slot).collect()))
            .collect();
        *self.audit_pool.lock().unwrap() = pool;
    }

    /// Re-verifies one random account (and one of its slots) of the newest
    /// block at the served head against a Merkle proof. A mismatch means the
    /// local state is wrong: it is logged and the state starts over.
    async fn audit_loop(self: Arc<Self>) {
        loop {
            tokio::time::sleep(self.audit_interval).await;
            if let Err(error) = self.audit_once().await {
                self.audits.failed.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(%error, "Audit lookup failed");
            }
        }
    }

    /// One audit; the kinds rotate. Random held rows and complete regions
    /// need hashed-key SNAP lookups, so without SNAP only BAL candidates are
    /// audited.
    async fn audit_once(&self) -> anyhow::Result<()> {
        if self.view.fresh().is_none() {
            return Ok(());
        }
        let round = self.audits.rounds.fetch_add(1, Ordering::Relaxed);
        let kind = if self.view.proofs.snap().is_none() { 0 } else { round % 4 };
        let audited = match kind {
            1 => self.audit_held_account().await?,
            2 => self.audit_held_slot().await?,
            3 => self.audit_region().await?,
            _ => false,
        };
        if !audited {
            self.audit_bal_candidates().await?;
        }
        Ok(())
    }

    fn audit_kind(&self, kind: &'static str) {
        *self.audits.by_kind.lock().unwrap().entry(kind).or_default() += 1;
    }

    /// The newest verified block, its snapshot and the SNAP client.
    async fn audit_target(&self) -> anyhow::Result<Option<(Snapshot, StateBlock, Arc<snap::Snap>)>> {
        let Some(snap) = self.view.proofs.snap().cloned() else { return Ok(None) };
        let Some(verified) = self.status.lock().unwrap().verified else { return Ok(None) };
        let Some(snapshot) = self.view.tree.snapshot(verified.hash) else { return Ok(None) };
        let exec = self.exec_head(verified).await?;
        Ok(Some((snapshot, exec.state_block(), snap)))
    }

    /// A random held account (by hashed key) against a fresh SNAP proof.
    async fn audit_held_account(&self) -> anyhow::Result<bool> {
        let Some(key) = self.view.flat.random_account().await? else { return Ok(false) };
        let Some((snapshot, block, snap)) = self.audit_target().await? else { return Ok(false) };
        let Some(local) = snapshot.account(key).await? else {
            self.audits.unknown.fetch_add(1, Ordering::Relaxed);
            return Ok(true);
        };
        self.audit_kind("held_account");
        let proven = snap.fresh_account_by_key(key, block).await?;
        let truth = proven.map_or(Account::ABSENT, |a| Account { balance: a.balance, nonce: a.nonce, code_hash: a.code_hash });
        self.audit_result(&format!("account {key}"), "account", local == truth, format!("{local:?} vs proven {truth:?}"), &block);
        Ok(true)
    }

    /// A random held slot (hashed keys) against fresh SNAP proofs.
    async fn audit_held_slot(&self) -> anyhow::Result<bool> {
        let Some((account, slot)) = self.view.flat.random_slot().await? else { return Ok(false) };
        let Some((snapshot, block, snap)) = self.audit_target().await? else { return Ok(false) };
        let Some(local) = snapshot.storage(account, slot).await? else {
            self.audits.unknown.fetch_add(1, Ordering::Relaxed);
            return Ok(true);
        };
        self.audit_kind("held_slot");
        let root = snap.fresh_account_by_key(account, block).await?.map_or(alloy_trie::EMPTY_ROOT_HASH, |a| a.storage_root);
        let proven = snap.storage_by_key(account, root, slot, block).await?;
        self.audit_result(&format!("account {account} slot {slot}"), "slot", local == proven, format!("{local} vs proven {proven}"), &block);
        Ok(true)
    }

    /// A random completely covered contract: its whole storage at the disk
    /// block is fetched and compared both ways (every proven slot is held,
    /// and every held nonzero slot is proven), so a wrong coverage claim is
    /// found too.
    async fn audit_region(&self) -> anyhow::Result<bool> {
        let Some(account) = self.view.flat.random_complete_account().await? else { return Ok(false) };
        let Some(snap) = self.view.proofs.snap().cloned() else { return Ok(false) };
        let Some(disk) = self.view.tree.disk().block() else { return Ok(false) };
        // Pins the disk block while its region is compared.
        let Some(snapshot) = self.view.tree.snapshot(disk.hash) else { return Ok(false) };
        if !snapshot.is_complete(account).await? {
            return Ok(false);
        }
        let exec = self.exec_head(disk).await?;
        let block = exec.state_block();
        self.audit_kind("region");
        let root = snap.fresh_account_by_key(account, block).await?.map_or(alloy_trie::EMPTY_ROOT_HASH, |a| a.storage_root);
        let proven = match snap.complete_storage_at(account, root, block, snap::MAX_STORAGE).await {
            Ok(proven) => proven,
            Err(error) if error.downcast_ref::<TooLarge>().is_some() => {
                self.audits.unknown.fetch_add(1, Ordering::Relaxed);
                return Ok(true);
            }
            Err(error) => return Err(error),
        };
        let mut wrong = None;
        for (slot, value) in &proven {
            let local = snapshot.storage(account, *slot).await?;
            if local != Some(*value) {
                wrong = Some(format!("slot {slot}: local {local:?} vs proven {value}"));
                break;
            }
        }
        if wrong.is_none() {
            for (slot, value) in self.view.flat.slots_of(account, snap::MAX_STORAGE + 1).await? {
                if !value.is_zero() && proven.get(&slot) != Some(&value) {
                    wrong = Some(format!("slot {slot}: local {value} vs proven {:?}", proven.get(&slot)));
                    break;
                }
            }
        }
        snapshot.still_valid()?;
        self.audit_result(&format!("account {account}"), "region", wrong.is_none(),
            wrong.unwrap_or_else(|| format!("{} slots match", proven.len())), &block);
        Ok(true)
    }

    /// Ends an integrity quarantine, only after the state was rebuilt from a
    /// new verified anchor since the mismatch (the operator's decision after
    /// investigating it).
    pub fn clear_quarantine(&self) -> anyhow::Result<Value> {
        anyhow::ensure!(self.view.quarantined.load(Ordering::Acquire), "the state is not quarantined");
        anyhow::ensure!(!self.reset_requested.load(Ordering::SeqCst), "the verified state has not been rebuilt yet");
        let epoch = self.audits.quarantine_epoch.load(Ordering::SeqCst);
        anyhow::ensure!(self.view.flat.epoch() > epoch, "the verified state has not been rebuilt since the mismatch");
        self.view.quarantined.store(false, Ordering::Release);
        tracing::warn!("Integrity quarantine cleared by the operator");
        Ok(json!({"quarantined": false, "last_mismatch": *self.audits.last_mismatch.lock().unwrap()}))
    }

    /// Audits at the newest verified block (never a provisional one), so a
    /// mismatch always means the local state is wrong.
    async fn audit_bal_candidates(&self) -> anyhow::Result<()> {
        use rand::seq::SliceRandom;
        if self.view.fresh().is_none() {
            return Ok(());
        }
        let Some(verified) = self.status.lock().unwrap().verified else {
            return Ok(());
        };
        let Some(snapshot) = self.view.tree.snapshot(verified.hash) else {
            return Ok(());
        };
        let exec = self.exec_head(verified).await?;
        let watched = self.store().watched().await?;
        let mut candidates: Vec<(Address, Vec<U256>)> = {
            let pool = self.audit_pool.lock().unwrap();
            pool.iter().filter(|(address, _)| !watched.contains(address)).cloned().collect()
        };
        candidates.shuffle(&mut rand::rng());
        let block = exec.state_block();
        let snapshot = &snapshot;
        // The first candidate with something known locally is audited: a slot
        // the block wrote (always known unless the account was wiped), and
        // the account when all its fields are known. Looking costs no request.
        for (address, slots) in candidates {
            let key = account_key(address);
            let account = snapshot.account(key).await?;
            let mut slot = None;
            for candidate in slots {
                if let Some(local) = snapshot.storage(key, slot_key(candidate)).await? {
                    slot = Some((candidate, local));
                    break;
                }
            }
            if account.is_none() && slot.is_none() {
                continue;
            }
            self.audit_kind("bal_candidate");
            // One proof request: a storage proof carries the account too.
            let session = self.view.proofs.audit_session();
            let subject = format!("address {address}");
            let proven = match slot {
                Some((slot, local)) => {
                    let (proven_account, proven) = session.storage(address, slot, &block).await?;
                    self.audit_result(&subject, "slot", local == proven, format!("slot {slot}: {local} vs proven {proven}"), &block);
                    proven_account
                }
                None => session.account(address, &block).await?,
            };
            if let Some(local) = account {
                let truth = Account {
                    balance: proven.balance,
                    nonce: proven.nonce,
                    code_hash: proven.code_hash,
                };
                self.audit_result(&subject, "account", local == truth, format!("{local:?} vs proven {truth:?}"), &block);
            }
            return Ok(());
        }
        self.audits.unknown.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn audit_result(&self, subject: &str, what: &str, matches: bool, detail: String, block: &StateBlock) {
        self.audits.checked.fetch_add(1, Ordering::Relaxed);
        if !matches {
            self.view.quarantined.store(true, Ordering::Release);
            // Quarantine immediately. A later head must not silently resume
            // serving values after a detected integrity failure; only the
            // operator clears it, after the state was rebuilt.
            self.view.clear();
            self.audits.mismatches.fetch_add(1, Ordering::Relaxed);
            self.audits.quarantine_epoch.store(self.view.flat.epoch(), Ordering::SeqCst);
            *self.audits.last_mismatch.lock().unwrap() = Some(json!({"subject": subject, "what": what,
                "block": block.number, "block_hash": block.hash, "detail": detail, "at": unix_now()}));
            self.reset_requested.store(true, Ordering::SeqCst);
            self.wake.notify_one();
            tracing::error!(subject, what, block = block.number, detail, "Audit mismatch: local verified state differs from a proof; quarantined and starting the state over");
        }
    }

    /// Hash of an ancestor of the buffered heads, walked back over P2P from
    /// the oldest buffered head so every link is hash-checked.
    async fn ancestor_hash(&self, number: u64) -> anyhow::Result<B256> {
        let heads = self.store().heads().await?;
        if let Some(head) = heads.iter().find(|head| head.number == number) {
            return Ok(head.hash);
        }
        let oldest = heads
            .last()
            .copied()
            .ok_or_else(|| anyhow::anyhow!("no buffered heads"))?;
        let tip = heads.first().map(|head| head.number).unwrap_or_default();
        anyhow::ensure!(
            number < oldest.number && tip.saturating_sub(number) <= 256,
            "block {number} is outside the BLOCKHASH window"
        );
        let chain = self.headers(oldest.parent, oldest.number - number).await?;
        chain
            .iter()
            .find(|block| block.head.number == number)
            .map(|block| block.head.hash)
            .ok_or_else(|| anyhow::anyhow!("peers did not return block {number}"))
    }

    fn bal_peers(&self) -> Vec<PeerId> {
        self.peers
            .iter()
            .filter(|peer| peer.session_info.version as u8 >= ETH71)
            .map(|peer| *peer.key())
            .collect()
    }

    /// Requests `limit` headers down from block number `start`. They are
    /// linked to each other; the caller ties the first one to a known hash.
    async fn headers_from(&self, start: u64, limit: u64) -> anyhow::Result<Vec<VerifiedHeader>> {
        let peers: Vec<PeerId> = self.peers.iter().map(|peer| *peer.key()).collect();
        anyhow::ensure!(!peers.is_empty(), "no connected peers to fetch headers from");
        let send = |peer| {
            let (response, receive) = oneshot::channel();
            self.network.send_request(
                peer,
                PeerRequest::GetBlockHeaders {
                    request: GetBlockHeaders {
                        start_block: BlockHashOrNumber::Number(start),
                        limit,
                        skip: 0,
                        direction: HeadersDirection::Falling,
                    },
                    response,
                },
            );
            receive
        };
        let check = |headers: reth_eth_wire::BlockHeaders| {
            if headers.0.is_empty() {
                return Checked::Lacked("peers do not have the block");
            }
            match link_from_number(start, headers.0) {
                Ok(chain) => Checked::Valid(chain),
                Err(error) => Checked::Invalid(error),
            }
        };
        // Old headers are a favour, not something the sync depends on: a
        // peer that does not send them keeps its standing there. These
        // requests have their own scores, so peers that do answer them are
        // asked first.
        let fetched = hedged_within(HISTORY_TIMEOUT, &self.history_scores, &self.history_headers, peers, send, check, |peer| { self.history_scores.failure(peer); })
            .await;
        *self.history_measured.lock().unwrap() = Some(Instant::now());
        fetched
            .map(|(chain, _)| chain)
            .map_err(|failure| anyhow::anyhow!("headers from {start}: {failure}"))
    }

    /// Requests `limit` headers walking back from `hash` and verifies their hashes.
    async fn headers(&self, hash: B256, limit: u64) -> anyhow::Result<Vec<VerifiedHeader>> {
        let peers: Vec<PeerId> = self.peers.iter().map(|peer| *peer.key()).collect();
        anyhow::ensure!(!peers.is_empty(), "no connected peers to fetch headers from");
        let send = |peer| {
            let (response, receive) = oneshot::channel();
            self.network.send_request(
                peer,
                PeerRequest::GetBlockHeaders {
                    request: GetBlockHeaders {
                        start_block: BlockHashOrNumber::Hash(hash),
                        limit,
                        skip: 0,
                        direction: HeadersDirection::Falling,
                    },
                    response,
                },
            );
            receive
        };
        let check = |headers: reth_eth_wire::BlockHeaders| {
            if headers.0.is_empty() {
                return Checked::Lacked("peers do not have the block yet");
            }
            match link_headers(hash, headers.0) {
                Ok(chain) => Checked::Valid(chain),
                Err(error) => Checked::Invalid(error),
            }
        };
        hedged(&self.good_peers, &self.counters.headers, peers, send, check, |peer| self.peer_failed(peer))
            .await
            .map(|(chain, _)| chain)
            .map_err(|failure| anyhow::anyhow!("header {hash}: {failure}"))
    }

    /// Fetches the block access list of `head` from eth/71 peers until one
    /// matches the header commitment.
    async fn block_access_list(
        &self,
        head: Head,
        expected: B256,
    ) -> anyhow::Result<Vec<AccountChanges>> {
        let peers = self.bal_peers();
        anyhow::ensure!(
            !peers.is_empty(),
            "no connected eth/71 peers to fetch block access lists from"
        );
        let send = |peer| {
            let (response, receive) = oneshot::channel();
            self.network.send_request(
                peer,
                PeerRequest::GetBlockAccessLists {
                    request: GetBlockAccessLists(vec![head.hash]),
                    response,
                },
            );
            receive
        };
        let check = |lists: reth_eth_wire::BlockAccessLists| match lists.0.into_iter().next() {
            Some(Some(raw)) => match verify_bal(&raw, expected) {
                Ok(bal) => Checked::Valid(bal),
                // Integrity failure: never applied, another peer is asked.
                Err(error) => Checked::Invalid(error),
            },
            _ => Checked::Lacked("peers do not have the block access list yet"),
        };
        let (bal, peer) = hedged(&self.good_peers, &self.counters.bals, peers, send, check, |peer| self.peer_failed(peer))
            .await
            .map_err(|failure| anyhow::anyhow!("block {}: {failure}", head.number))?;
        self.remember_good_peer(peer).await;
        Ok(bal)
    }

    /// A failed request: penalized in peer order (B2); a saved peer that
    /// keeps failing loses its trusted status (A2).
    fn peer_failed(&self, peer: PeerId) {
        if self.good_peers.failure(peer) {
            self.revoke(peer, "consecutive failed requests");
        }
    }

    fn revoke(&self, peer: PeerId, reason: &str) {
        self.network.remove_peer(peer, reth_network_api::PeerKind::Trusted);
        self.counters.revoked_peers.fetch_add(1, Ordering::Relaxed);
        tracing::info!(%peer, reason, "Saved peer is no longer trusted");
    }

    /// Dials the best saved peers at once (A3); the rest only if fewer than
    /// ENOUGH_BAL_PEERS eth/71 sessions are up after 30 s.
    fn dial_saved_peers(self: &Arc<Self>) {
        let saved = self.good_peers.best();
        if saved.is_empty() {
            return;
        }
        let (first, rest) = saved.split_at(saved.len().min(FIRST_DIALS));
        for (peer, entry) in first {
            self.network.add_trusted_peer(*peer, entry.address);
            self.network.connect_peer(*peer, entry.address);
            self.good_peers.trusted(*peer);
        }
        tracing::info!(dialed = first.len(), saved = saved.len(), "Dialing the best saved peers");
        if rest.is_empty() {
            return;
        }
        let this = self.clone();
        let rest = rest.to_vec();
        crate::net::spawn(async move {
            let deadline = Instant::now() + Duration::from_secs(30);
            while Instant::now() < deadline {
                if this.bal_peers().len() >= ENOUGH_BAL_PEERS {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            for (peer, entry) in &rest {
                this.network.add_trusted_peer(*peer, entry.address);
                this.good_peers.trusted(*peer);
            }
            tracing::info!(count = rest.len(), "Few eth/71 sessions after 30 s: dialing the remaining saved peers");
        });
    }

    /// Saves a peer that served a verified block access list and keeps it as
    /// a trusted peer. Only outgoing sessions are saved: their remote address
    /// is the peer's listening address, which can be dialed again.
    async fn remember_good_peer(&self, peer: PeerId) {
        let Ok(Some(info)) = self.network.get_peer_by_id(peer).await else {
            return;
        };
        if !matches!(info.direction, reth_network_api::Direction::Outgoing(_)) {
            return;
        }
        let protocol = self.peers.get(&peer).map(|session| session.session_info.version as u8).unwrap_or(0);
        if self.good_peers.record(peer, info.remote_addr, protocol) {
            tracing::info!(%peer, address = %info.remote_addr, "Saved good peer; it is now trusted");
            self.network.add_trusted_peer(peer, info.remote_addr);
            self.good_peers.trusted(peer);
        }
    }

    async fn provider(&self, method: &str, params: Value) -> anyhow::Result<Value> {
        let url = self
            .state_url
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("state_rpc_url is not configured"))?;
        crate::rpc::provider_call(&self.client, url, method, &params)
            .await
            .map_err(|(_, message)| anyhow::anyhow!("{method}: {message}"))
    }
}

impl Ancestors for BalSync {
    fn block_hash(&self, number: u64) -> futures_util::future::BoxFuture<'_, anyhow::Result<B256>> {
        Box::pin(self.ancestor_hash(number))
    }
}

/// Blocks a served block (timestamp `served_time`) is behind the newest
/// known chain head, from their timestamps in 12 s slots (empty slots make
/// it an upper bound). With no known head (D1, e.g. the light client is
/// briefly stale) it is estimated from the time since the block was published.
fn lag_blocks(served_time: u64, head_time: Option<u64>, since_published: Duration) -> u64 {
    match head_time {
        Some(head) => head.saturating_sub(served_time) / SLOT_SECONDS,
        None => since_published.as_secs() / SLOT_SECONDS,
    }
}

fn quantity_u64(text: &str) -> Option<u64> {
    u64::from_str_radix(text.strip_prefix("0x")?, 16).ok()
}

/// Whether a block whose header has `bloom` may contain a log matching the
/// filter. Blooms have false positives, never false negatives.
pub fn bloom_may_match(bloom: &alloy_primitives::Bloom, addresses: Option<&[Address]>, topics: &[Option<Vec<B256>>]) -> bool {
    use alloy_primitives::BloomInput;
    let contains = |bytes: &[u8]| bloom.contains_input(BloomInput::Raw(bytes));
    if let Some(addresses) = addresses {
        if !addresses.iter().any(|address| contains(address.as_slice())) {
            return false;
        }
    }
    topics.iter().all(|allowed| allowed.as_ref().is_none_or(|list| list.iter().any(|topic| contains(topic.as_slice()))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_range_past_the_served_block_is_refused_not_cut_short() {
        // Faults.md 4.3, at served block 100.
        assert!(check_log_range(99, 100, 100).is_ok());
        for (from, to) in [(99, 102), (101, 102)] {
            let error = check_log_range(from, to, 100).unwrap_err().to_string();
            assert_eq!(error, "block range extends beyond current head block", "{from}..{to}");
        }
        assert_eq!(check_log_range(5, 4, 100).unwrap_err().to_string(), "invalid block range params");
        assert!(check_log_range(0, LOG_RANGE_BLOCKS, 20_000).is_err(), "one block too many");
        assert!(check_log_range(1, LOG_RANGE_BLOCKS, 20_000).is_ok());
    }

    #[test]
    fn a_catch_up_that_applies_nothing_for_the_stall_limit_restarts_the_state() {
        let stall = CATCH_UP_STALL;
        assert_eq!(plan_gap(1, 32, 512, None), GapPlan::Follow);
        // A head after a quiet light client (no attempt yet): catch up first.
        assert_eq!(plan_gap(50, 32, 512, None), GapPlan::CatchUp);
        assert_eq!(plan_gap(50, 32, 512, Some(stall - Duration::from_secs(1))), GapPlan::CatchUp);
        assert_eq!(plan_gap(50, 32, 512, Some(stall)), GapPlan::Reset(STALL_REASON));
        // Within the buffer a stall never resets; past the limit it always does.
        assert_eq!(plan_gap(32, 32, 512, Some(stall * 10)), GapPlan::Follow);
        assert_eq!(plan_gap(513, 32, 512, None), GapPlan::Reset("gap exceeds the catch-up limit"));
        assert!(stall < Duration::from_secs(12 * (512 - 32)), "sooner than the gap limit would");
    }

    #[test]
    fn block_selectors_name_one_block_or_none() {
        let hash = B256::repeat_byte(7);
        assert_eq!(block_selector(Some(&json!("0x10"))), Some((Some(16), None)));
        assert_eq!(block_selector(Some(&json!({"blockHash": hash.to_string()}))), Some((None, Some(hash))));
        assert_eq!(block_selector(Some(&json!({"blockNumber": "0x10", "requireCanonical": true}))), Some((Some(16), None)));
        for tag in [json!("latest"), json!("earliest"), json!("safe"), json!("0xzz"), json!(5),
                    json!({"blockHash": hash.to_string(), "blockNumber": "0x10"}), json!({"blockHash": "0x12"}), json!({})] {
            assert_eq!(block_selector(Some(&tag)), None, "{tag}");
        }
    }
    #[test]
    fn block_receipts_accept_a_bare_block_hash_like_geth() {
        let hash = format!("{}", B256::repeat_byte(7));
        let by_hash = json!({"blockHash": hash});
        assert_eq!(block_method_tag("eth_getBlockReceipts", &json!(hash)), by_hash);
        assert_eq!(block_method_tag("eth_getBlockByHash", &json!(hash)), by_hash);
        for kept in [json!("latest"), json!("0x10"), by_hash.clone(), json!({"blockNumber": "0x10"})] {
            assert_eq!(block_method_tag("eth_getBlockReceipts", &kept), kept);
        }
        // A number is never a hash, even a 32-byte one, for the by-number method.
        assert_eq!(block_method_tag("eth_getBlockByNumber", &json!(hash)), json!(hash));
        assert_eq!(block_method_tag("eth_getBlockReceipts", &json!("0x1234")), json!("0x1234"));
    }
    use alloy_eip7928::{
        BalanceChange, BlockAccessIndex, CodeChange, NonceChange, SlotChanges, StorageChange,
    };
    use alloy_primitives::Bytes;

    fn index(value: u64) -> BlockAccessIndex {
        BlockAccessIndex::new(value)
    }

    fn sample(address: Address) -> AccountChanges {
        AccountChanges {
            address,
            storage_changes: vec![SlotChanges::new(
                U256::from(1),
                vec![
                    StorageChange::new(index(3), U256::from(30)),
                    StorageChange::new(index(1), U256::from(10)),
                ],
            )],
            storage_reads: vec![U256::from(9)],
            balance_changes: vec![
                BalanceChange::new(index(1), U256::from(100)),
                BalanceChange::new(index(4), U256::from(400)),
            ],
            nonce_changes: vec![NonceChange::new(index(1), 6), NonceChange::new(index(4), 7)],
            code_changes: vec![CodeChange::new(index(2), Bytes::from_static(&[0x60, 0x00]))],
        }
    }

    fn encode(bal: &[AccountChanges]) -> Vec<u8> {
        let mut raw = Vec::new();
        alloy_rlp::encode_list(bal, &mut raw);
        raw
    }

    #[test]
    fn block_access_list_must_match_the_header_commitment() {
        let bal = vec![sample(Address::repeat_byte(1)), sample(Address::repeat_byte(2))];
        let raw = encode(&bal);
        let hash = keccak256(&raw);
        assert_eq!(hash, alloy_eip7928::compute_block_access_list_hash(&bal));
        assert_eq!(verify_bal(&raw, hash).unwrap(), bal);

        // One flipped byte, a different commitment, or appended data are all refused.
        let mut tampered = raw.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(verify_bal(&tampered, hash).unwrap_err().contains("does not match"));
        assert!(verify_bal(&raw, B256::repeat_byte(7)).is_err());
        let mut extended = raw.clone();
        extended.push(0x80);
        assert!(verify_bal(&extended, keccak256(&extended)).is_err());
        // An empty block access list is valid.
        assert!(verify_bal(&[0xc0], keccak256([0xc0])).unwrap().is_empty());
    }

    fn header(number: u64, parent: B256, salt: u8) -> Header {
        Header {
            number,
            parent_hash: parent,
            block_access_list_hash: Some(B256::repeat_byte(salt)),
            ..Default::default()
        }
    }

    mod hedging {
        use super::super::*;
        use std::sync::Mutex as StdMutex;

        type Reply = Result<u32, ()>;

        /// A fake network: each request's sender is kept so the test decides
        /// when (and whether) the peer answers.
        struct Net {
            senders: StdMutex<Vec<(PeerId, oneshot::Sender<Reply>)>>,
        }

        impl Net {
            fn new() -> Self {
                Self { senders: StdMutex::new(Vec::new()) }
            }
            fn send(&self, peer: PeerId) -> oneshot::Receiver<Reply> {
                let (sender, receiver) = oneshot::channel();
                self.senders.lock().unwrap().push((peer, sender));
                receiver
            }
            fn asked(&self) -> Vec<PeerId> {
                self.senders.lock().unwrap().iter().map(|(peer, _)| *peer).collect()
            }
            fn answer(&self, peer: PeerId, value: u32) {
                let mut senders = self.senders.lock().unwrap();
                let index = senders.iter().position(|(p, _)| *p == peer).unwrap();
                let (_, sender) = senders.remove(index);
                let _ = sender.send(Ok(value));
            }
        }

        fn check(value: u32) -> Checked<u32> {
            match value {
                0 => Checked::Lacked("lacked"),
                1 => Checked::Invalid("bad".into()),
                value => Checked::Valid(value),
            }
        }

        fn peer(byte: u8) -> PeerId {
            PeerId::repeat_byte(byte)
        }

        /// Peers 1..=n, each with 20+ samples of 100 ms answers.
        fn ranked(n: u8) -> GoodPeers {
            let path = std::env::temp_dir().join(format!("hedge-{}.json", rand::random::<u64>()));
            let peers = GoodPeers::load(&path);
            for byte in 1..=n {
                for _ in 0..(20 * (n - byte + 1) as usize) {
                    peers.success(peer(byte), Duration::from_millis(100));
                }
            }
            peers
        }

        #[tokio::test(start_paused = true)]
        async fn a_slow_peer_is_hedged_after_its_delay_and_the_first_valid_answer_wins() {
            let (peers, counters, net) = (ranked(3), FetchCounters::default(), Net::new());
            let candidates = vec![peer(1), peer(2), peer(3)];
            let fetch = hedged(&peers, &counters, candidates, |p| net.send(p), check, |_| panic!("no failure expected"));
            let driver = async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                assert_eq!(net.asked().len(), 1, "only the first peer before the hedge delay");
                let first = net.asked()[0];
                // Its hedge delay is its p95 (100 ms), raised to the 250 ms floor.
                tokio::time::sleep(Duration::from_millis(200)).await;
                assert_eq!(net.asked().len(), 1, "not hedged before the delay");
                tokio::time::sleep(Duration::from_millis(60)).await;
                let asked = net.asked();
                assert_eq!(asked.len(), 2, "hedged to a second peer");
                net.answer(asked[1], 42);
                first
            };
            let (result, first) = tokio::join!(fetch, driver);
            let (value, winner) = result.unwrap();
            assert_eq!(value, 42);
            assert_ne!(winner, first);
            assert_eq!(counters.hedges.load(Ordering::Relaxed), 1);
            assert_eq!(counters.ok.load(Ordering::Relaxed), 1);
        }

        #[tokio::test(start_paused = true)]
        async fn an_invalid_answer_moves_on_at_once_and_penalizes_the_peer() {
            let (peers, counters, net) = (ranked(2), FetchCounters::default(), Net::new());
            let failed = StdMutex::new(Vec::new());
            let fetch = hedged(&peers, &counters, vec![peer(1), peer(2)], |p| net.send(p), check, |p| failed.lock().unwrap().push(p));
            let driver = async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                let first = net.asked()[0];
                net.answer(first, 1);
                // No hedge delay: the next peer is asked right away.
                tokio::time::sleep(Duration::from_millis(10)).await;
                let second = *net.asked().iter().find(|p| **p != first).unwrap();
                net.answer(second, 7);
                first
            };
            let (result, first) = tokio::join!(fetch, driver);
            assert_eq!(result.unwrap().0, 7);
            assert_eq!(*failed.lock().unwrap(), vec![first]);
            assert_eq!(counters.invalid.load(Ordering::Relaxed), 1);
            assert_eq!(counters.hedges.load(Ordering::Relaxed), 0);
        }

        #[tokio::test(start_paused = true)]
        async fn peers_that_lack_the_block_are_not_penalized_and_the_reason_is_kept() {
            let (peers, counters, net) = (ranked(2), FetchCounters::default(), Net::new());
            let fetch = hedged(&peers, &counters, vec![peer(1), peer(2)], |p| net.send(p), check, |_| panic!("lacking is not a failure"));
            let driver = async {
                for _ in 0..2 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    let next = net.asked().into_iter().next().unwrap();
                    net.answer(next, 0);
                }
            };
            let (result, ()) = tokio::join!(fetch, driver);
            assert_eq!(result.unwrap_err(), "lacked");
            assert_eq!(counters.lacked.load(Ordering::Relaxed), 2);
        }

        #[tokio::test(start_paused = true)]
        async fn silent_peers_are_bounded_in_flight_and_in_total() {
            let (peers, counters, net) = (ranked(8), FetchCounters::default(), Net::new());
            let failed = StdMutex::new(0usize);
            let candidates: Vec<PeerId> = (1..=8).map(peer).collect();
            let fetch = hedged(&peers, &counters, candidates, |p| net.send(p), check, |_| *failed.lock().unwrap() += 1);
            let watcher = async {
                let mut most = 0;
                for _ in 0..200 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let open = net.senders.lock().unwrap().iter().filter(|(_, s)| !s.is_closed()).count();
                    most = most.max(open);
                }
                most
            };
            let (result, most) = tokio::join!(fetch, watcher);
            assert!(result.is_err());
            assert!(most <= MAX_IN_FLIGHT, "{most} requests in flight");
            assert_eq!(net.asked().len(), MAX_PEERS_PER_FETCH);
            assert_eq!(*failed.lock().unwrap(), MAX_PEERS_PER_FETCH, "every silent peer timed out");
            assert_eq!(counters.no_answer.load(Ordering::Relaxed), MAX_PEERS_PER_FETCH as u64);
        }
    }

    mod watched {
        use super::super::*;
        use crate::net::tests::{Behaviour, tor};
        use crate::proof_rpc::{EndpointConfig, ProofRpc, tests as proofs};

        #[tokio::test]
        async fn a_baseline_uses_the_watching_wallets_circuit_or_one_of_the_addresss_own() {
            let world = proofs::world();
            let mock = proofs::mock(&world, proofs::Lie::None);
            let port = proofs::serve(mock).await.rsplit(':').next().unwrap().parse().unwrap();
            let (proxy, _control, egress) = tor(port, Behaviour::Forward).await;
            let client = egress.client(crate::net::Purpose::Provider, Duration::from_secs(10));
            let endpoints = vec![EndpointConfig { url: "http://proofs.onion/".into() }];
            let pool = Arc::new(ProofRpc::new(endpoints, client, 11155111, (0, 0)).unwrap());
            let path = std::env::temp_dir().join(format!("watched-{}.sqlite3", rand::random::<u64>()));
            let store = Arc::new(StateStore::open(&path, 11155111).await.unwrap());
            let flat = Arc::new(FlatStore::open(store.pool(), store.writer(), 11155111, u64::MAX, Default::default()).await.unwrap());
            let tree = Arc::new(LayerTree::new(flat.clone(), 4));
            let header = Header { number: 10, state_root: world.state_root, ..Default::default() };
            let head = Head { number: 10, hash: header.hash_slow(), parent: header.parent_hash };
            store.reset_heads(head, &alloy_rlp::encode(&header)).await.unwrap();
            tree.reset(head, None).await.unwrap();
            let view = StateView::new(store.clone(), tree, flat, pool, ServingLag::uniform(2));
            let exec = ExecHead { head, header };
            view.confirm(exec.clone());
            // One watched by a wallet's request, one by nobody in particular.
            let wallet = crate::net::wallet_key(Some("w1"));
            crate::net::with_wallet(wallet, view.watch(proofs::WALLET, "rpc")).await.unwrap();
            view.watch(proofs::TOKEN, "config").await.unwrap();

            assert_eq!(view.baseline_watched(&exec).await, None);
            let mut users: Vec<String> = proxy.seen().into_iter().map(|connect| connect.user).collect();
            users.sort();
            users.dedup();
            assert_eq!(users, [
                format!("wallet:address-{:x}/proofs.onion", proofs::TOKEN),
                "wallet:w1/proofs.onion".to_owned(),
            ]);
            store.close().await;
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
            }
        }
    }

    mod healing {
        use super::super::*;
        use crate::{
            flat_store::FlatStore,
            snap::tests::{Server, TOKEN, peer, snap_with},
        };
        use reth_eth_wire::snap::{SnapProtocolMessage, StorageRangesMessage};
        use std::sync::atomic::AtomicUsize;

        async fn view_with(snap: Arc<snap::Snap>, depth: usize) -> Arc<StateView> {
            let path = std::env::temp_dir().join(format!("heal-{}.sqlite3", rand::random::<u64>()));
            let store = Arc::new(StateStore::open(&path, 11155111).await.unwrap());
            let flat = Arc::new(FlatStore::open(store.pool(), store.writer(), 11155111, u64::MAX, Default::default()).await.unwrap());
            let tree = Arc::new(LayerTree::new(flat.clone(), depth));
            let proofs = Arc::new(ProofRpc::new(vec![], crate::net::Egress::direct().client(crate::net::Purpose::Provider, Duration::from_secs(30)), 11155111, (0, 0)).unwrap().with_snap(snap));
            Arc::new(StateView::new(store, tree, flat, proofs, ServingLag::uniform(2)))
        }

        /// Verified headers 9..=last; `roots` sets state roots by number.
        fn headers(last: u64, roots: &HashMap<u64, B256>) -> Vec<Header> {
            let mut chain: Vec<Header> = Vec::new();
            for number in 9..=last {
                let header = Header {
                    number,
                    parent_hash: chain.last().map_or(B256::repeat_byte(8), Header::hash_slow),
                    state_root: roots.get(&number).copied().unwrap_or(B256::with_last_byte(100 + number as u8)),
                    ..Default::default()
                };
                chain.push(header);
            }
            chain
        }

        fn head(header: &Header) -> Head {
            Head { number: header.number, hash: header.hash_slow(), parent: header.parent_hash }
        }

        /// Applies blocks 10.. with `diffs` (by number) on top of block 9.
        async fn build(view: &StateView, chain: &[Header], mut diffs: HashMap<u64, StateDiff>) {
            view.tree.reset(head(&chain[0]), None).await.unwrap();
            view.store.reset_heads(head(&chain[0]), &alloy_rlp::encode(&chain[0])).await.unwrap();
            for header in &chain[1..] {
                view.store.record_head(head(header), &alloy_rlp::encode(header)).await.unwrap();
                view.tree.apply(head(header), diffs.remove(&header.number).unwrap_or_default()).await.unwrap();
                view.tree.cap().await.unwrap();
            }
            let tip = chain.last().unwrap();
            view.confirm(ExecHead { head: head(tip), header: tip.clone() });
        }

        fn slot_values(values: &[(u64, u64)]) -> Vec<(B256, U256)> {
            values.iter().map(|(slot, value)| (slot_key(U256::from(*slot)), U256::from(*value))).collect()
        }

        #[tokio::test]
        async fn values_proven_below_the_layered_state_are_rolled_forward_through_retained_bals() {
            // Only block 10's root is served; blocks 13 and 12 (the disk) are not.
            let server = Arc::new(Server::new(TOKEN, slot_values(&[(1, 10), (2, 20)]), 10));
            let honest = server.clone();
            let (snap, _) = snap_with(vec![(peer(1), 2)], Arc::new(move |_, request| (Duration::ZERO, honest.answer(request, 64))));
            let view = view_with(snap, 2).await;
            let chain = headers(14, &[(10, server.block.state_root)].into_iter().collect());
            let key = account_key(TOKEN);
            let mut diffs = HashMap::new();
            let mut balance = StateDiff::default();
            balance.accounts.insert(key, AccountFields { balance: Some(U256::from(777)), ..Default::default() });
            diffs.insert(12, balance);
            let mut write = StateDiff::default();
            write.storage.entry(key).or_default().insert(slot_key(U256::from(1)), U256::from(55));
            diffs.insert(13, write);
            build(&view, &chain, diffs).await;
            assert_eq!(view.tree.disk().block().unwrap().number, 12, "block 10 is below the layered state");
            let published = view.fresh().unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            assert!(published.snapshot.account(key).await.unwrap().is_none());

            view.heal(&published, TOKEN, None, deadline).await.unwrap();
            let account = published.snapshot.account(key).await.unwrap().unwrap();
            assert_eq!((account.balance, account.nonce), (U256::from(777), 1), "block 12's balance change was replayed");
            view.heal(&published, TOKEN, Some(U256::from(2)), deadline).await.unwrap();
            assert_eq!(published.snapshot.storage(key, slot_key(U256::from(2))).await.unwrap(), Some(U256::from(20)));
            assert_eq!(view.heals[1].load(Ordering::Relaxed), 2, "both rolled forward");
            // The written slot is known from block 13 without any lookup.
            assert_eq!(published.snapshot.storage(key, slot_key(U256::from(1))).await.unwrap(), Some(U256::from(55)));
        }

        #[tokio::test]
        async fn a_lifecycle_wipe_between_anchor_and_pinned_block_stops_healing() {
            let server = Arc::new(Server::new(TOKEN, slot_values(&[(2, 20)]), 10));
            let honest = server.clone();
            let (snap, _) = snap_with(vec![(peer(1), 2)], Arc::new(move |_, request| (Duration::ZERO, honest.answer(request, 64))));
            let view = view_with(snap, 2).await;
            let chain = headers(14, &[(10, server.block.state_root)].into_iter().collect());
            let mut wipe = StateDiff::default();
            wipe.wiped.insert(account_key(TOKEN));
            build(&view, &chain, [(11, wipe)].into_iter().collect()).await;
            let published = view.fresh().unwrap();
            let result = view.heal(&published, TOKEN, Some(U256::from(2)), Instant::now() + Duration::from_secs(10)).await;
            assert!(result.is_err(), "storage before a possible destruction cannot be replayed");
            assert_eq!(published.snapshot.storage(account_key(TOKEN), slot_key(U256::from(2))).await.unwrap(), None);
        }

        #[tokio::test]
        async fn completeness_is_published_at_the_served_root_when_the_target_root_is_never_served() {
            let old = Server::new(TOKEN, slot_values(&[(1, 10), (2, 20)]), 10);
            let roots = [(10, old.block.state_root)].into_iter().collect();
            let (snap, _) = snap_with(vec![(peer(1), 2)], Arc::new(move |_, request| (Duration::ZERO, old.answer(request, 64))));
            let view = view_with(snap, 8).await;
            let key = account_key(TOKEN);
            let mut diff = StateDiff::default();
            diff.storage.entry(key).or_default().insert(slot_key(U256::from(2)), U256::from(25));
            build(&view, &headers(11, &roots), [(11, diff)].into_iter().collect()).await;
            let result = view.acquire_complete_storage(TOKEN, 32, None).await.unwrap();
            assert_eq!(result["number"], 11);
            assert_eq!(result["published_at"]["number"], 10);
            let tip = view.fresh().unwrap();
            // Reached through the verified block-11 diff: the stored value is the healed one.
            assert!(tip.snapshot.is_complete(key).await.unwrap());
            assert_eq!(tip.snapshot.storage(key, slot_key(U256::from(1))).await.unwrap(), Some(U256::from(10)));
            assert_eq!(tip.snapshot.storage(key, slot_key(U256::from(2))).await.unwrap(), Some(U256::from(25)));
        }

        #[tokio::test]
        async fn a_stalled_acquisition_hits_its_deadline_and_publishes_nothing() {
            let old = Server::new(TOKEN, slot_values(&[(1, 10), (2, 20)]), 10);
            let roots = [(10, old.block.state_root)].into_iter().collect();
            let (snap, _) = snap_with(vec![(peer(1), 2)],
                Arc::new(move |_, request| (Duration::from_secs(10_000), old.answer(request, 64))));
            let view = view_with(snap, 8).await;
            build(&view, &headers(11, &roots), HashMap::new()).await;
            let error = view.acquire_complete_storage(TOKEN, 32, None).await.unwrap_err();
            assert!(error.to_string().contains("deadline") || error.to_string().to_lowercase().contains("timeout"), "{error}");
            assert!(!view.fresh().unwrap().snapshot.is_complete(account_key(TOKEN)).await.unwrap());
        }

        #[tokio::test]
        async fn a_wipe_between_the_served_root_and_the_target_never_publishes_completeness() {
            let old = Server::new(TOKEN, slot_values(&[(1, 10), (2, 20)]), 10);
            let roots = [(10, old.block.state_root)].into_iter().collect();
            let (snap, _) = snap_with(vec![(peer(1), 2)], Arc::new(move |_, request| (Duration::ZERO, old.answer(request, 64))));
            let view = view_with(snap, 8).await;
            let key = account_key(TOKEN);
            let mut diff = StateDiff::default();
            diff.wiped.insert(key);
            build(&view, &headers(11, &roots), [(11, diff)].into_iter().collect()).await;
            assert!(view.acquire_complete_storage(TOKEN, 32, None).await.is_err());
            assert!(!view.fresh().unwrap().snapshot.is_complete(key).await.unwrap());
        }

        #[tokio::test]
        async fn unavailable_tip_storage_restarts_at_ancestor_and_checks_target_root() {
            let old = Server::new(TOKEN, slot_values(&[(1, 10), (2, 20)]), 10);
            let tip = Server::new(TOKEN, slot_values(&[(1, 30), (2, 20)]), 11);
            let roots = [(10, old.block.state_root), (11, tip.block.state_root)].into_iter().collect();
            let (snap, _) = snap_with(vec![(peer(1), 2)], Arc::new(move |_, request| {
                let answer = match request {
                    SnapProtocolMessage::GetStorageRanges(r) if r.root_hash == tip.block.state_root =>
                        Ok(SnapProtocolMessage::StorageRanges(StorageRangesMessage { request_id: 0, slots: vec![], proof: vec![] })),
                    SnapProtocolMessage::GetAccountRange(r) if r.root_hash == tip.block.state_root => tip.answer(request, 64),
                    _ => old.answer(request, 64),
                };
                (Duration::ZERO, answer)
            }));
            let view = view_with(snap, 8).await;
            let key = account_key(TOKEN);
            let mut diff = StateDiff::default();
            diff.storage.entry(key).or_default().insert(slot_key(U256::from(1)), U256::from(30));
            build(&view, &headers(11, &roots), [(11, diff)].into_iter().collect()).await;
            let result = view.acquire_complete_storage(TOKEN, 32, None).await.unwrap();
            assert_eq!(result["pivot_moves"], 1);
            assert_eq!(result["number"], 11);
            let tip = view.fresh().unwrap();
            assert!(tip.snapshot.is_complete(key).await.unwrap());
            assert_eq!(tip.snapshot.storage(key, slot_key(U256::from(1))).await.unwrap(), Some(U256::from(30)));
        }

        #[tokio::test]
        async fn an_expired_pivot_advances_and_earlier_pages_are_healed_with_bals() {
            let before = slot_values(&(1..=20).map(|i| (i, i * 10)).collect::<Vec<_>>());
            // Block 11 deletes slot 3, changes slot 5 and adds slot 50.
            let mut after: Vec<(B256, U256)> = before.iter().copied().filter(|(k, _)| *k != slot_key(U256::from(3))).collect();
            for (k, v) in after.iter_mut() { if *k == slot_key(U256::from(5)) { *v = U256::from(999); } }
            after.push((slot_key(U256::from(50)), U256::from(5000)));
            let old = Arc::new(Server::new(TOKEN, before, 10));
            let new = Arc::new(Server::new(TOKEN, after.clone(), 11));
            let (old_root, new_root) = (old.block.state_root, new.block.state_root);
            let storage_requests = Arc::new(AtomicUsize::new(0));
            let (old2, new2, counter) = (old.clone(), new.clone(), storage_requests.clone());
            let (snap, _) = snap_with(vec![(peer(1), 2)], Arc::new(move |_, request| {
                let root = match request {
                    SnapProtocolMessage::GetAccountRange(r) => r.root_hash,
                    SnapProtocolMessage::GetStorageRanges(r) => r.root_hash,
                    _ => B256::ZERO,
                };
                let answer = if root == old_root {
                    // Block 10's root expires after the first storage page.
                    if matches!(request, SnapProtocolMessage::GetStorageRanges(_)) && counter.fetch_add(1, Ordering::SeqCst) > 0 {
                        Ok(SnapProtocolMessage::StorageRanges(StorageRangesMessage { request_id: 0, slots: vec![], proof: vec![] }))
                    } else {
                        old2.answer(request, 7)
                    }
                } else {
                    new2.answer(request, 7)
                };
                (Duration::ZERO, answer)
            }));
            let view = view_with(snap, 8).await;
            let chain = headers(11, &[(10, old_root), (11, new_root)].into_iter().collect());
            let key = account_key(TOKEN);
            let mut block11 = StateDiff::default();
            let writes = block11.storage.entry(key).or_default();
            writes.insert(slot_key(U256::from(3)), U256::ZERO);
            writes.insert(slot_key(U256::from(5)), U256::from(999));
            writes.insert(slot_key(U256::from(50)), U256::from(5000));
            build(&view, &chain, [(11, block11)].into_iter().collect()).await;
            // Start at block 10 while block 11 is the served head.
            let start = Arc::new(Published {
                exec: ExecHead { head: head(&chain[1]), header: chain[1].clone() },
                snapshot: view.tree.snapshot(chain[1].hash_slow()).unwrap(),
                confirmed: Instant::now(),
                verified: true,
            });
            let result = view.acquire_complete_storage(TOKEN, 1000, Some(start)).await.unwrap();
            assert_eq!(result["pivot_moves"], 1);
            assert_eq!(result["number"], 11);
            assert_eq!(result["slots"], after.len());
            let snapshot = view.fresh().unwrap();
            let snapshot = &snapshot.snapshot;
            assert!(snapshot.is_complete(key).await.unwrap());
            for (slot, value) in &after {
                assert_eq!(snapshot.storage(key, *slot).await.unwrap(), Some(*value));
            }
            assert_eq!(snapshot.storage(key, slot_key(U256::from(3))).await.unwrap(), Some(U256::ZERO));
            assert_eq!(snapshot.storage(key, slot_key(U256::from(77))).await.unwrap(), Some(U256::ZERO), "covered: absent is zero");
        }

        #[tokio::test]
        async fn a_storage_scan_over_the_staged_byte_cap_stops_at_the_target_and_at_an_ancestor() {
            // Far below the slot budget, but well over the (test) byte cap once proofs are counted.
            let slots = slot_values(&(1..=2_000).map(|i| (i, i * 10 + 1)).collect::<Vec<_>>());
            for served_at_tip in [true, false] {
                let server = Server::new(TOKEN, slots.clone(), if served_at_tip { 11 } else { 10 });
                let number = if served_at_tip { 11 } else { 10 };
                let roots = [(number, server.block.state_root)].into_iter().collect();
                let (snap, _) = snap_with(vec![(peer(1), 2)], Arc::new(move |_, request| (Duration::ZERO, server.answer(request, 64))));
                let view = view_with(snap, 8).await;
                build(&view, &headers(11, &roots), HashMap::new()).await;
                let error = view.acquire_complete_storage(TOKEN, 4_000, None).await.unwrap_err();
                assert!(error.downcast_ref::<snap::StagedBytesExceeded>().is_some(), "tip={served_at_tip}: {error}");
                assert!(!view.fresh().unwrap().snapshot.is_complete(account_key(TOKEN)).await.unwrap());
            }
        }

        #[tokio::test]
        async fn a_false_empty_storage_reply_never_yields_completeness() {
            let old = Server::new(TOKEN, slot_values(&[(1, 10), (2, 20)]), 10);
            let roots = [(10, old.block.state_root)].into_iter().collect();
            let (snap, _) = snap_with(vec![(peer(1), 2)], Arc::new(move |_, request| {
                let answer = match request {
                    // The account is real and has storage, but the peer claims there is none.
                    SnapProtocolMessage::GetStorageRanges(_) =>
                        Ok(SnapProtocolMessage::StorageRanges(StorageRangesMessage { request_id: 0, slots: vec![vec![]], proof: vec![] })),
                    _ => old.answer(request, 64),
                };
                (Duration::ZERO, answer)
            }));
            let view = view_with(snap, 8).await;
            build(&view, &headers(11, &roots), HashMap::new()).await;
            assert!(view.acquire_complete_storage(TOKEN, 32, None).await.is_err());
            assert!(!view.fresh().unwrap().snapshot.is_complete(account_key(TOKEN)).await.unwrap());
            assert_eq!(view.fresh().unwrap().snapshot.storage(account_key(TOKEN), slot_key(U256::from(1))).await.unwrap(), None);
        }

        #[tokio::test]
        async fn a_reply_proven_against_another_root_is_rejected() {
            let old = Server::new(TOKEN, slot_values(&[(1, 10), (2, 20)]), 10);
            let other = Server::new(TOKEN, slot_values(&[(1, 99), (2, 98)]), 10);
            let roots = [(10, old.block.state_root)].into_iter().collect();
            let (snap, _) = snap_with(vec![(peer(1), 2)], Arc::new(move |_, request| {
                let answer = match request {
                    // Slots and a proof that are valid, but for a different storage root.
                    SnapProtocolMessage::GetStorageRanges(_) => other.answer(request, 64),
                    _ => old.answer(request, 64),
                };
                (Duration::ZERO, answer)
            }));
            let view = view_with(snap, 8).await;
            build(&view, &headers(11, &roots), HashMap::new()).await;
            assert!(view.acquire_complete_storage(TOKEN, 32, None).await.is_err());
            let tip = view.fresh().unwrap();
            assert!(!tip.snapshot.is_complete(account_key(TOKEN)).await.unwrap());
            // Nothing from the wrong reply was learned as a value.
            assert_ne!(tip.snapshot.storage(account_key(TOKEN), slot_key(U256::from(1))).await.unwrap(), Some(U256::from(99)));
        }

        #[tokio::test]
        async fn healed_pages_that_do_not_match_the_final_root_are_never_marked_complete() {
            let before = slot_values(&(1..=20).map(|i| (i, i * 10)).collect::<Vec<_>>());
            let mut after = before.clone();
            after.push((slot_key(U256::from(50)), U256::from(5000)));
            let old = Arc::new(Server::new(TOKEN, before, 10));
            let new = Arc::new(Server::new(TOKEN, after, 11));
            let (old_root, new_root) = (old.block.state_root, new.block.state_root);
            let counter = Arc::new(AtomicUsize::new(0));
            let (old2, new2, count) = (old.clone(), new.clone(), counter.clone());
            let (snap, _) = snap_with(vec![(peer(1), 2)], Arc::new(move |_, request| {
                let root = match request {
                    SnapProtocolMessage::GetAccountRange(r) => r.root_hash,
                    SnapProtocolMessage::GetStorageRanges(r) => r.root_hash,
                    _ => B256::ZERO,
                };
                let answer = if root == old_root {
                    if matches!(request, SnapProtocolMessage::GetStorageRanges(_)) && count.fetch_add(1, Ordering::SeqCst) > 0 {
                        Ok(SnapProtocolMessage::StorageRanges(StorageRangesMessage { request_id: 0, slots: vec![], proof: vec![] }))
                    } else { old2.answer(request, 7) }
                } else { new2.answer(request, 7) };
                (Duration::ZERO, answer)
            }));
            let view = view_with(snap, 8).await;
            let chain = headers(11, &[(10, old_root), (11, new_root)].into_iter().collect());
            // Block 11's access list lacks the write of slot 50 (a wrong BAL
            // would be rejected by its hash; this models a healing bug).
            build(&view, &chain, HashMap::new()).await;
            let start = Arc::new(Published {
                exec: ExecHead { head: head(&chain[1]), header: chain[1].clone() },
                snapshot: view.tree.snapshot(chain[1].hash_slow()).unwrap(),
                confirmed: Instant::now(),
                verified: true,
            });
            let result = view.acquire_complete_storage(TOKEN, 1000, Some(start)).await;
            // Slot 50's key may fall in a page fetched at block 11, in which
            // case nothing needed healing and the set is right; otherwise the
            // final root check refuses it.
            match result {
                Ok(value) => assert_eq!(value["slots"], 21),
                Err(error) => {
                    assert!(format!("{error:#}").contains("commitment mismatch"), "{error:#}");
                    assert!(!view.fresh().unwrap().snapshot.is_complete(account_key(TOKEN)).await.unwrap());
                }
            }
        }
    }

    #[test]
    fn bloom_prefilter_never_skips_a_matching_block() {
        use alloy_primitives::{Bloom, BloomInput};
        let address = Address::repeat_byte(0xaa);
        let topic = B256::repeat_byte(0xbb);
        let mut bloom = Bloom::ZERO;
        bloom.accrue(BloomInput::Raw(address.as_slice()));
        bloom.accrue(BloomInput::Raw(topic.as_slice()));
        assert!(bloom_may_match(&bloom, Some(&[address]), &[Some(vec![topic])]));
        assert!(bloom_may_match(&bloom, None, &[None, None]));
        assert!(!bloom_may_match(&bloom, Some(&[Address::repeat_byte(1)]), &[]));
        assert!(!bloom_may_match(&bloom, None, &[Some(vec![B256::repeat_byte(2)])]));
        assert!(bloom_may_match(&bloom, Some(&[Address::repeat_byte(1), address]), &[Some(vec![B256::repeat_byte(2), topic])]));
    }

    #[test]
    fn lag_is_measured_when_the_head_is_known_and_estimated_from_time_otherwise() {
        // The newest head is three slots after the served block.
        assert_eq!(lag_blocks(1_000, Some(1_036), Duration::from_secs(1)), 3);
        // Within its own slot: no lag.
        assert_eq!(lag_blocks(1_000, Some(1_011), Duration::from_secs(30)), 0);
        // A head older than the served block (provisional tip ahead): no lag.
        assert_eq!(lag_blocks(1_000, Some(988), Duration::ZERO), 0);
        // Head unknown: 25 s since publishing is about 2 blocks.
        assert_eq!(lag_blocks(1_000, None, Duration::from_secs(25)), 2);
    }

    #[test]
    fn latency_summary_reports_median_and_p95() {
        let samples: VecDeque<u64> = (1..=100).rev().collect();
        let summary = latency_summary(&samples);
        assert_eq!(summary["samples"], 100);
        assert_eq!(summary["median_ms"], 51);
        assert_eq!(summary["p95_ms"], 95);
        assert_eq!(summary["max_ms"], 100);
        assert_eq!(latency_summary(&VecDeque::new())["median_ms"], Value::Null);
    }

    #[test]
    fn headers_are_accepted_only_as_a_hash_linked_chain() {
        let first = header(10, B256::repeat_byte(9), 1);
        let second = header(11, first.hash_slow(), 2);
        let third = header(12, second.hash_slow(), 3);
        let chain = link_headers(
            third.hash_slow(),
            vec![third.clone(), second.clone(), first.clone()],
        )
        .unwrap();
        assert_eq!(chain.len(), 3);
        assert_eq!(chain[0].head.number, 12);
        assert_eq!(chain[0].bal_hash, Some(B256::repeat_byte(3)));
        assert_eq!(chain[2].head.hash, first.hash_slow());

        // An unrelated header ends the accepted chain.
        let stranger = header(11, B256::repeat_byte(8), 2);
        let chain = link_headers(third.hash_slow(), vec![third.clone(), stranger]).unwrap();
        assert_eq!(chain.len(), 1);
        // The requested hash itself must be present.
        assert!(link_headers(third.hash_slow(), vec![second]).is_err());
        assert!(link_headers(third.hash_slow(), vec![]).is_err());
    }

    /// Headers 0..=last of one chain; `salt` makes another chain.
    fn chain_to(last: u64, salt: u8) -> Vec<Header> {
        let mut chain: Vec<Header> = Vec::new();
        for number in 0..=last {
            // Every optional field set, as on Sepolia, so the header survives RLP.
            chain.push(Header {
                base_fee_per_gas: Some(7),
                withdrawals_root: Some(B256::repeat_byte(salt)),
                blob_gas_used: Some(0),
                excess_blob_gas: Some(0),
                parent_beacon_block_root: Some(B256::repeat_byte(salt)),
                requests_hash: Some(B256::repeat_byte(salt)),
                slot_number: Some(number),
                ..header(number, chain.last().map_or(B256::repeat_byte(salt), Header::hash_slow), salt)
            });
        }
        chain
    }

    /// A peer that serves `chain` by number, at most `cap` headers at a time.
    fn serve_by_number<'a>(chain: &'a [Header], cap: u64, requests: &'a std::cell::Cell<u64>)
        -> impl Fn(u64, u64) -> std::future::Ready<anyhow::Result<Vec<VerifiedHeader>>> + 'a {
        move |start, limit| {
            requests.set(requests.get() + 1);
            let headers = (0..limit.min(cap)).filter_map(|back| chain.get(start.checked_sub(back)? as usize).cloned()).collect();
            std::future::ready(link_from_number(start, headers).map_err(anyhow::Error::msg))
        }
    }

    fn head_of(header: &Header) -> Head {
        Head { number: header.number, hash: header.hash_slow(), parent: header.parent_hash }
    }

    #[test]
    fn headers_requested_by_number_must_start_there_and_link_downwards() {
        let chain = chain_to(12, 1);
        let linked = link_from_number(12, vec![chain[12].clone(), chain[11].clone(), chain[10].clone()]).unwrap();
        assert_eq!(linked.iter().map(|h| h.head.number).collect::<Vec<_>>(), vec![12, 11, 10]);
        assert_eq!(linked[2].head.hash, chain[10].hash_slow());
        // Another block than the one asked for is refused.
        assert!(link_from_number(12, vec![chain[11].clone()]).is_err());
        assert!(link_from_number(12, vec![]).is_err());
        // A header that is not the parent ends what is accepted.
        let other = chain_to(12, 2);
        assert_eq!(link_from_number(12, vec![chain[12].clone(), other[11].clone()]).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_log_range_below_the_history_is_tied_to_the_verified_chain() {
        let chain = chain_to(5_000, 1);
        let requests = std::cell::Cell::new(0);
        let mut walked = Vec::new();
        // The range 100..=1200, reached from block 4000 whose hash is known.
        let found = walk_back(100, 1_200, head_of(&chain[4_000]), 4, serve_by_number(&chain, u64::MAX, &requests), |h| walked.push(h.head.number))
            .await
            .unwrap();
        assert_eq!(found.len(), 1_101);
        assert!(found.iter().zip(100u64..).all(|(header, number)| header.head.number == number && header.head.hash == chain[number as usize].hash_slow()));
        // Everything from the known block down was checked on the way.
        assert_eq!((walked.first(), walked.last(), walked.len()), (Some(&4_000), Some(&100), 3_901));
        assert_eq!(requests.get(), 4, "3901 headers in batches of 1024");

        // A peer that sends fewer headers than asked is asked for the rest.
        let requests = std::cell::Cell::new(0);
        let found = walk_back(100, 1_200, head_of(&chain[1_200]), 4, serve_by_number(&chain, 300, &requests), |_| ()).await.unwrap();
        assert_eq!((found.len(), found[0].head.number, found[1_100].head.number), (1_101, 100, 1_200));
        assert!(requests.get() > 2);

        // A single block that is itself the known one.
        let found = walk_back(7, 7, head_of(&chain[7]), 4, serve_by_number(&chain, u64::MAX, &requests), |_| ()).await.unwrap();
        assert_eq!(found.len(), 1);
    }

    #[tokio::test]
    async fn a_header_batch_no_peer_answered_is_asked_again() {
        let chain = chain_to(3_000, 1);
        let calls = std::cell::Cell::new(0u64);
        // Every other request goes unanswered.
        let flaky = |start: u64, limit: u64| {
            calls.set(calls.get() + 1);
            let headers = (0..limit).filter_map(|back| chain.get(start.checked_sub(back)? as usize).cloned()).collect();
            std::future::ready(if calls.get() % 2 == 1 {
                Err(anyhow::anyhow!("no peer answered"))
            } else {
                link_from_number(start, headers).map_err(anyhow::Error::msg)
            })
        };
        let found = walk_back(500, 2_900, head_of(&chain[2_900]), 4, flaky, |_| ()).await.unwrap();
        assert_eq!(found.len(), 2_401);
        // A batch that is never answered ends the walk with that error.
        let silent = |_: u64, _: u64| std::future::ready(Err::<Vec<VerifiedHeader>, _>(anyhow::anyhow!("no peer answered")));
        assert!(walk_back(500, 2_900, head_of(&chain[2_900]), 4, silent, |_| ()).await.is_err());
    }

    async fn archive_store() -> (StateStore, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("archive-{}.sqlite3", rand::random::<u64>()));
        (StateStore::open(&path, 11155111).await.unwrap(), path)
    }

    async fn drop_store(store: StateStore, path: std::path::PathBuf) {
        store.close().await;
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    #[tokio::test]
    async fn the_history_archive_follows_finality_and_grows_down_as_one_linked_run() {
        let chain = chain_to(6_000, 1);
        let (store, path) = archive_store().await;
        let requests = std::cell::Cell::new(0);
        let fetch = serve_by_number(&chain, u64::MAX, &requests);
        let last_final = head_of(&chain[5_000]);
        assert_eq!(archive_step(&store, last_final, 3_000, 1_024, 2, &fetch).await.unwrap(), ArchiveStep::Started);
        assert_eq!(store.history_bounds().await.unwrap(), Some((5_000, 5_000)));
        let mut steps = Vec::new();
        loop {
            match archive_step(&store, last_final, 3_000, 1_024, 2, &fetch).await.unwrap() {
                ArchiveStep::Done => break,
                step => steps.push(step),
            }
        }
        assert_eq!(steps, [ArchiveStep::Down(1_024), ArchiveStep::Down(976)]);
        assert_eq!(store.history_bounds().await.unwrap(), Some((3_000, 5_000)));
        // Finality moves on: the new final blocks are added on top.
        let later = head_of(&chain[5_100]);
        assert_eq!(archive_step(&store, later, 3_000, 1_024, 2, &fetch).await.unwrap(), ArchiveStep::Up(100));
        // What is stored reads back as one run, block for block the chain's.
        let headers = decode_history(store.history(3_000, 5_100).await.unwrap()).unwrap();
        assert_eq!(headers.len(), 2_101);
        assert!(headers.iter().zip(3_000usize..).all(|(header, n)| header.head.hash == chain[n].hash_slow()));
        // A final block that is not the stored one: the archive starts over.
        let other = chain_to(6_000, 2);
        assert_eq!(archive_step(&store, head_of(&other[4_000]), 3_000, 1_024, 2, &fetch).await.unwrap(), ArchiveStep::Cleared);
        assert_eq!(store.history_bounds().await.unwrap(), None);
        drop_store(store, path).await;
    }

    /// Copies the database as a killed process leaves it: the main file and its write-ahead log,
    /// taken while a transaction is still open.
    fn crash_copy(path: &std::path::Path) -> std::path::PathBuf {
        let copy = std::env::temp_dir().join(format!("archive-crash-{}.sqlite3", rand::random::<u64>()));
        for suffix in ["", "-wal"] {
            let _ = std::fs::copy(format!("{}{suffix}", path.display()), format!("{}{suffix}", copy.display()));
        }
        copy
    }

    #[tokio::test]
    async fn a_crash_inside_an_archive_batch_leaves_the_run_unchanged_and_resumable() {
        let chain = chain_to(6_000, 1);
        let (store, path) = archive_store().await;
        let requests = std::cell::Cell::new(0);
        let fetch = serve_by_number(&chain, u64::MAX, &requests);
        let last_final = head_of(&chain[5_000]);
        assert_eq!(archive_step(&store, last_final, 3_000, 1_024, 2, &fetch).await.unwrap(), ArchiveStep::Started);
        // The write fails halfway through the next batch (rows 3_976..=4_999, newest first by block).
        sqlx::query("CREATE TRIGGER fail_archive BEFORE INSERT ON history_headers WHEN NEW.number = 4500             BEGIN SELECT RAISE(ABORT, 'injected archive failure'); END").execute(&store.pool()).await.unwrap();
        assert!(archive_step(&store, last_final, 3_000, 1_024, 2, &fetch).await.is_err());
        // The whole batch is gone: no partial run, no gap.
        assert_eq!(store.history_bounds().await.unwrap(), Some((5_000, 5_000)));
        // Restart after the cause is fixed: the archive resumes and ends as one linked run.
        sqlx::query("DROP TRIGGER fail_archive").execute(&store.pool()).await.unwrap();
        store.close().await;
        let reopened = StateStore::open(&path, 11155111).await.unwrap();
        assert_eq!(reopened.history_bounds().await.unwrap(), Some((5_000, 5_000)));
        while archive_step(&reopened, last_final, 3_000, 1_024, 2, &fetch).await.unwrap() != ArchiveStep::Done {}
        let headers = decode_history(reopened.history(3_000, 5_000).await.unwrap()).unwrap();
        assert_eq!(headers.len(), 2_001);
        assert!(headers.iter().zip(3_000usize..).all(|(header, n)| header.head.hash == chain[n].hash_slow()));
        drop_store(reopened, path).await;
    }

    #[tokio::test]
    async fn an_archive_batch_that_never_committed_is_absent_after_a_kill() {
        let chain = chain_to(6_000, 1);
        let (store, path) = archive_store().await;
        let requests = std::cell::Cell::new(0);
        let fetch = serve_by_number(&chain, u64::MAX, &requests);
        archive_step(&store, head_of(&chain[5_000]), 3_000, 1_024, 2, &fetch).await.unwrap();
        // A batch is written inside a transaction; the process dies before it commits.
        let mut open = store.pool().begin().await.unwrap();
        for number in 4_900..5_000u64 {
            sqlx::query("INSERT OR REPLACE INTO history_headers(chain,number,header) VALUES(?,?,?)")
                .bind("11155111").bind(number as i64).bind(alloy_rlp::encode(&chain[number as usize]))
                .execute(&mut *open).await.unwrap();
        }
        let killed = crash_copy(&path);
        drop(open);
        let recovered = StateStore::open(&killed, 11155111).await.unwrap();
        assert_eq!(recovered.history_bounds().await.unwrap(), Some((5_000, 5_000)), "uncommitted rows must not survive");
        // What was committed before the kill still reads back as a verified run.
        assert_eq!(decode_history(recovered.history(5_000, 5_000).await.unwrap()).unwrap().len(), 1);
        drop_store(recovered, killed).await;
        // Control: the same copy, taken after a commit, does hold the rows, so the check above is not vacuous.
        let mut committed = store.pool().begin().await.unwrap();
        for number in 4_990..5_000u64 {
            sqlx::query("INSERT OR REPLACE INTO history_headers(chain,number,header) VALUES(?,?,?)")
                .bind("11155111").bind(number as i64).bind(alloy_rlp::encode(&chain[number as usize]))
                .execute(&mut *committed).await.unwrap();
        }
        committed.commit().await.unwrap();
        let after_commit = crash_copy(&path);
        let control = StateStore::open(&after_commit, 11155111).await.unwrap();
        assert_eq!(control.history_bounds().await.unwrap(), Some((4_990, 5_000)));
        assert_eq!(decode_history(control.history(4_990, 5_000).await.unwrap()).unwrap().len(), 11);
        drop_store(control, after_commit).await;
        drop_store(store, path).await;
    }

    #[tokio::test]
    async fn headers_of_another_chain_never_enter_the_history_archive() {
        let (chain, other) = (chain_to(3_000, 1), chain_to(3_000, 2));
        let (store, path) = archive_store().await;
        let requests = std::cell::Cell::new(0);
        let honest = serve_by_number(&chain, u64::MAX, &requests);
        let liar = serve_by_number(&other, u64::MAX, &requests);
        let last_final = head_of(&chain[2_500]);
        // Not even the first block: its hash is not the final one.
        assert!(archive_step(&store, last_final, 1_000, 1_024, 2, &liar).await.is_err());
        assert_eq!(store.history_bounds().await.unwrap(), None);
        archive_step(&store, last_final, 1_000, 1_024, 2, &honest).await.unwrap();
        // Below the archive, another chain does not link to its lowest block.
        assert!(archive_step(&store, last_final, 1_000, 1_024, 2, &liar).await.is_err());
        assert_eq!(store.history_bounds().await.unwrap(), Some((2_500, 2_500)));
        // Above it, another chain's final block cannot be followed either.
        assert!(archive_step(&store, head_of(&other[2_600]), 1_000, 1_024, 2, &liar).await.is_err()
            || store.history_bounds().await.unwrap().is_none());
        drop_store(store, path).await;
    }

    #[test]
    fn archive_rows_that_do_not_link_are_refused() {
        let chain = chain_to(10, 1);
        let rows = |numbers: &[usize]| numbers.iter().map(|n| (*n as u64, alloy_rlp::encode(&chain[*n]))).collect::<Vec<_>>();
        assert_eq!(decode_history(rows(&[4, 5, 6])).unwrap().len(), 3);
        // A gap, a row filed under another number, or a block of another chain.
        assert!(decode_history(rows(&[4, 6])).is_err());
        assert!(decode_history(vec![(5, alloy_rlp::encode(&chain[4]))]).is_err());
        let other = chain_to(10, 2);
        assert!(decode_history(vec![(4, alloy_rlp::encode(&chain[4])), (5, alloy_rlp::encode(&other[5]))]).is_err());
    }

    #[tokio::test]
    async fn headers_of_another_chain_are_never_accepted_for_a_log_range() {
        let (chain, other) = (chain_to(3_000, 1), chain_to(3_000, 2));
        let requests = std::cell::Cell::new(0);
        // The peer serves another chain: its headers do not reach the known hash.
        let refused = walk_back(100, 200, head_of(&chain[2_500]), 4, serve_by_number(&other, u64::MAX, &requests), |_| ()).await;
        assert!(refused.unwrap_err().to_string().contains("do not link to the verified chain"));
        // The right chain near the top and another one below: caught where they meet.
        let mixed = |start: u64, limit: u64| {
            let source = if start > 1_500 { &chain } else { &other };
            let headers = (0..limit).filter_map(|back| source.get(start.checked_sub(back)? as usize).cloned()).collect();
            std::future::ready(link_from_number(start, headers).map_err(anyhow::Error::msg))
        };
        assert!(walk_back(100, 200, head_of(&chain[2_500]), 4, mixed, |_| ()).await.is_err());
        // A range above the known block cannot be tied to it.
        assert!(walk_back(100, 2_600, head_of(&chain[2_500]), 4, serve_by_number(&chain, u64::MAX, &requests), |_| ()).await.is_err());
    }

    fn block(number: u64, fork: u8, parent_fork: u8) -> VerifiedHeader {
        let hash = |n: u64, fork: u8| {
            let mut bytes = [fork; 32];
            bytes[24..].copy_from_slice(&n.to_be_bytes());
            B256::from(bytes)
        };
        VerifiedHeader {
            head: Head {
                number,
                hash: hash(number, fork),
                parent: hash(number - 1, parent_fork),
            },
            bal_hash: None,
            header: Header::default(),
        }
    }

    #[test]
    fn new_heads_connect_by_extension_or_common_ancestor() {
        // Buffered heads 98..=100 on fork 1, newest first.
        let stored: Vec<Head> = (98..=100).rev().map(|n| block(n, 1, 1).head).collect();
        // Plain extension by two blocks.
        let extension = [block(102, 1, 1), block(101, 1, 1)];
        assert_eq!(connect(&stored, &extension), Some(1));
        // Reorg: 100' and 101' replace 100, branching from 99.
        let reorg = [block(101, 2, 2), block(100, 2, 1), block(99, 1, 1)];
        let index = connect(&stored, &reorg).unwrap();
        assert_eq!(index, 1);
        assert_eq!(reorg[index].head.number - 1, 99);
        // A chain that never touches the buffer cannot be connected.
        assert_eq!(connect(&stored, &[block(101, 3, 3), block(100, 3, 3)]), None);
    }
}
