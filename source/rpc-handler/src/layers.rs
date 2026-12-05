//! Layered verified state, modelled on Geth's snapshot tree (core/state/snapshot,
//! triedb/pathdb): a disk layer holding flat state at block D, and one
//! in-memory diff layer per newer verified block.
//!
//! Every value is verified: diff layers come from block access lists checked
//! against verified headers, and learned facts come from Merkle proofs checked
//! against the state root of the block they are recorded at.
//!
//! Rules (see the design):
//! 1. The entry with the highest block-access index is a block's final value.
//! 2. Empty code is the empty code hash; an empty account is the same as an
//!    absent one (EIP-161).
//! 3. Storage changes only slot by slot (EIP-6780). An account that the block
//!    leaves possibly destroyed (final code empty, or final balance and nonce
//!    both zero) gets a wipe marker: its storage below this layer, and this
//!    block's own writes to it, are treated as unknown.
//! 4. Reads merge account fields top-down; a slot comes from the first layer
//!    that knows it, and a wipe marker ends the search.
//! 5. A fact learned at block H is stored in layer H (or in the disk layer if
//!    that is exactly H); otherwise it is discarded.
use crate::state_store::Head;
use alloy_eip7928::AccountChanges;
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, keccak256};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::Path,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

pub fn account_key(address: Address) -> B256 {
    keccak256(address)
}

pub fn slot_key(slot: U256) -> B256 {
    keccak256(B256::from(slot))
}

/// A complete account. An absent account is `{0, 0, empty code}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Account {
    pub balance: U256,
    pub nonce: u64,
    pub code_hash: B256,
}

impl Account {
    pub const ABSENT: Self = Self {
        balance: U256::ZERO,
        nonce: 0,
        code_hash: KECCAK256_EMPTY,
    };

    pub fn exists(&self) -> bool {
        *self != Self::ABSENT
    }
}

/// Account fields as known at one layer; block access lists carry only the
/// fields a block changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountFields {
    pub balance: Option<U256>,
    pub nonce: Option<u64>,
    pub code_hash: Option<B256>,
}

impl AccountFields {
    pub fn complete(&self) -> Option<Account> {
        Some(Account {
            balance: self.balance?,
            nonce: self.nonce?,
            code_hash: self.code_hash?,
        })
    }

    /// Fills fields still unknown from an older layer's fields.
    pub fn fill_from(&mut self, older: &AccountFields) {
        self.balance = self.balance.or(older.balance);
        self.nonce = self.nonce.or(older.nonce);
        self.code_hash = self.code_hash.or(older.code_hash);
    }

    pub fn is_empty(&self) -> bool {
        self.balance.is_none() && self.nonce.is_none() && self.code_hash.is_none()
    }
}

impl From<Account> for AccountFields {
    fn from(account: Account) -> Self {
        Self {
            balance: Some(account.balance),
            nonce: Some(account.nonce),
            code_hash: Some(account.code_hash),
        }
    }
}

/// The verified changes of one block, and facts learned at it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StorageAnchor {
    pub number: u64,
    pub block_hash: B256,
    pub state_root: B256,
    pub storage_root: B256,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateDiff {
    pub accounts: HashMap<B256, AccountFields>,
    pub storage: HashMap<B256, HashMap<B256, U256>>,
    /// Accounts whose storage below this layer is unknown (rule 3).
    pub wiped: HashSet<B256>,
    /// New bytecode by hash (immutable, valid at any block).
    pub codes: HashMap<B256, Bytes>,
    /// Commitments stay at their acquisition block; BAL fields never update them.
    #[serde(default)]
    pub anchors: HashMap<B256, StorageAnchor>,
    /// All hashed slots have been acquired and root-checked at this layer.
    #[serde(default)]
    pub complete: HashSet<B256>,
}

impl StateDiff {
    /// The final values of a verified block access list (rules 1-3).
    pub fn from_bal(bal: &[AccountChanges]) -> Self {
        let mut diff = Self::default();
        for change in bal {
            let key = account_key(change.address);
            let mut fields = AccountFields::default();
            if let Some(last) = change.balance_changes.iter().max_by_key(|c| c.block_access_index.get()) {
                fields.balance = Some(last.post_balance);
            }
            if let Some(last) = change.nonce_changes.iter().max_by_key(|c| c.block_access_index.get()) {
                fields.nonce = Some(last.new_nonce);
            }
            if let Some(last) = change.code_changes.iter().max_by_key(|c| c.block_access_index.get()) {
                if last.new_code.is_empty() {
                    fields.code_hash = Some(KECCAK256_EMPTY);
                } else {
                    let hash = keccak256(&last.new_code);
                    diff.codes.insert(hash, last.new_code.clone());
                    fields.code_hash = Some(hash);
                }
            }
            let possibly_destroyed = fields.code_hash == Some(KECCAK256_EMPTY)
                || (fields.balance == Some(U256::ZERO) && fields.nonce == Some(0));
            if possibly_destroyed {
                diff.wiped.insert(key);
            } else {
                for slot in &change.storage_changes {
                    if let Some(last) = slot.changes.iter().max_by_key(|c| c.block_access_index.get()) {
                        diff.storage
                            .entry(key)
                            .or_default()
                            .insert(slot_key(slot.slot), last.new_value);
                    }
                }
            }
            if !fields.is_empty() {
                diff.accounts.insert(key, fields);
            }
        }
        diff
    }

    pub fn len(&self) -> usize {
        self.accounts.len() + self.storage.values().map(HashMap::len).sum::<usize>()
    }
}

/// One verified block above the disk layer. Block access list values are
/// fixed; facts learned at this block are added later.
#[derive(Debug)]
pub struct DiffLayer {
    pub head: Head,
    /// Shared with the BAL history, which outlives the layer.
    pub changes: Arc<StateDiff>,
    pub learned: Mutex<StateDiff>,
}

impl DiffLayer {
    fn account(&self, key: B256) -> Option<AccountFields> {
        let mut fields = self.changes.accounts.get(&key).copied().unwrap_or_default();
        if let Some(learned) = self.learned.lock().unwrap().accounts.get(&key) {
            fields.fill_from(learned);
        }
        (!fields.is_empty()).then_some(fields)
    }

    /// `Ok(Some)` known here, `Ok(None)` not here, `Err(())` wiped here.
    fn storage(&self, account: B256, slot: B256) -> Result<Option<U256>, ()> {
        if let Some(value) = self.changes.storage.get(&account).and_then(|s| s.get(&slot)) {
            return Ok(Some(*value));
        }
        let learned = self.learned.lock().unwrap();
        if let Some(value) = learned.storage.get(&account).and_then(|s| s.get(&slot)) {
            return Ok(Some(*value));
        }
        if learned.complete.contains(&account) || self.changes.complete.contains(&account) {
            return Ok(Some(U256::ZERO));
        }
        if self.changes.wiped.contains(&account) {
            return Err(());
        }
        Ok(None)
    }

    /// Everything known at this block, for flattening.
    pub fn merged(&self) -> StateDiff {
        let mut merged = (*self.changes).clone();
        let learned = self.learned.lock().unwrap();
        for (key, fields) in &learned.accounts {
            merged.accounts.entry(*key).or_default().fill_from(fields);
        }
        for (key, slots) in &learned.storage {
            let entry = merged.storage.entry(*key).or_default();
            for (slot, value) in slots {
                entry.entry(*slot).or_insert(*value);
            }
        }
        merged.anchors.extend(learned.anchors.clone());
        merged.complete.extend(&learned.complete);
        merged
    }
}

/// The disk layer: flat state at one block (`flat_store::FlatStore`).
#[async_trait::async_trait]
pub trait DiskState: Send + Sync {
    /// The block the disk state is exact at.
    fn block(&self) -> Option<Head>;
    /// Bumped by every reset; values from an earlier epoch are not trusted.
    fn epoch(&self) -> i64;
    async fn account(&self, key: B256) -> anyhow::Result<Option<AccountFields>>;
    async fn storage(&self, account: B256, slot: B256) -> anyhow::Result<Option<U256>>;
    async fn code(&self, hash: B256) -> anyhow::Result<Option<Bytes>>;
    /// Merges the layer for block `head` (a child of `block()`) and moves to it.
    async fn flatten(&self, head: Head, diff: &StateDiff) -> anyhow::Result<()>;
    /// Starts over at `anchor`: everything known before is no longer trusted.
    async fn reset(&self, anchor: Head) -> anyhow::Result<()>;
    /// Records facts proven at `at`; ignored unless the disk is exactly at it.
    async fn learn(&self, at: B256, facts: &StateDiff) -> anyhow::Result<bool>;
    async fn store_code(&self, code: Bytes) -> anyhow::Result<()>;
    /// Whether the account's complete storage is known at the disk block.
    async fn complete(&self, account: B256) -> anyhow::Result<bool>;
}

/// Verified blocks whose access lists are kept beyond the diff layers, so a
/// value proven at an older block can be rolled forward (EIP-8189 healing).
/// SNAP peers serve about 128 recent roots; older anchors cannot be acquired.
pub const HISTORY_BLOCKS: usize = 128;

#[derive(Debug, PartialEq, Eq)]
pub enum LearnOutcome {
    Layer,
    Disk,
    /// The block is no longer the disk block nor a buffered layer.
    Discarded,
}

pub struct LayerTree {
    /// One logical publisher for BAL changes, acquired facts and disk updates.
    writer: tokio::sync::Mutex<()>,
    retention: Arc<Mutex<Retention>>,
    disk: Arc<dyn DiskState>,
    /// Oldest first.
    layers: RwLock<Vec<Arc<DiffLayer>>>,
    /// Applied access lists of the current chain, oldest first: a linear
    /// chain ending at the tip (truncated by reorgs, cleared by resets).
    history: RwLock<VecDeque<(Head, Arc<StateDiff>)>>,
    max_depth: usize,
    pub stats: Arc<TreeStats>,
}

#[derive(Default)]
struct Retention {
    pins: HashMap<B256, (usize, HashSet<B256>)>,
    flattening_to: Option<u64>,
}
struct PinLease { hash: B256, retention: Arc<Mutex<Retention>> }
impl Drop for PinLease {
    fn drop(&mut self) {
        let mut retention = self.retention.lock().unwrap();
        if let Some((count, _)) = retention.pins.get_mut(&self.hash) {
            *count -= 1;
            if *count == 0 { retention.pins.remove(&self.hash); }
        }
    }
}
struct FlattenLease(Arc<Mutex<Retention>>);
impl Drop for FlattenLease {
    fn drop(&mut self) { self.0.lock().unwrap().flattening_to = None; }
}

/// Where snapshot reads were answered.
#[derive(Debug, Default)]
pub struct TreeStats {
    pub layer_hits: AtomicU64,
    pub disk_hits: AtomicU64,
    /// Not known locally (the caller does a proof lookup or forwards).
    pub misses: AtomicU64,
    pub flatten_ms: AtomicU64,
}

impl TreeStats {
    fn count(&self, counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// Diff layers saved at shutdown, valid only on the same disk block and epoch.
#[derive(Serialize, Deserialize)]
struct Journal {
    version: u32,
    disk: Head,
    epoch: i64,
    /// Oldest first.
    layers: Vec<JournalLayer>,
}

#[derive(Serialize, Deserialize)]
struct JournalLayer {
    head: Head,
    changes: StateDiff,
    learned: StateDiff,
}

const JOURNAL_VERSION: u32 = 1;

/// What happened to a journal at startup.
#[derive(Debug, PartialEq, Eq)]
pub enum JournalOutcome {
    Missing,
    /// Restored this many layers.
    Restored(usize),
    /// Written for another disk block or epoch (e.g. a crash after it was
    /// written, or a reset since); ignored.
    Stale,
    Unreadable(String),
}

impl LayerTree {
    pub fn new(disk: Arc<dyn DiskState>, max_depth: usize) -> Self {
        Self {
            writer: Default::default(),
            retention: Default::default(),
            disk,
            layers: RwLock::new(Vec::new()),
            history: Default::default(),
            max_depth: max_depth.max(1),
            stats: Default::default(),
        }
    }

    pub fn disk(&self) -> &Arc<dyn DiskState> {
        &self.disk
    }

    /// The newest block, or the disk block when no layers exist.
    pub fn tip(&self) -> Option<Head> {
        self.layers.read().unwrap().last().map(|layer| layer.head).or_else(|| self.disk.block())
    }

    pub fn depth(&self) -> usize {
        self.layers.read().unwrap().len()
    }

    pub fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// Buffered heads, newest first, ending with the disk block.
    pub fn heads(&self) -> Vec<Head> {
        let layers = self.layers.read().unwrap();
        layers
            .iter()
            .rev()
            .map(|layer| layer.head)
            .chain(self.disk.block())
            .collect()
    }

    /// Adds the verified block `head`, which must be a child of the tip.
    pub async fn apply(&self, head: Head, changes: StateDiff) -> anyhow::Result<()> {
        let _writer = self.writer.lock().await;
        let tip = self.tip().ok_or_else(|| anyhow::anyhow!("layer tree has no base block"))?;
        anyhow::ensure!(
            head.parent == tip.hash && head.number == tip.number + 1,
            "block {} does not extend the tip {}",
            head.number,
            tip.number
        );
        // Code is immutable by hash: store it at once.
        for code in changes.codes.values() {
            self.disk.store_code(code.clone()).await?;
        }
        let mut layers = self.layers.write().unwrap();
        // Re-checked under the lock, so the parent check and push are atomic.
        let tip = layers.last().map(|layer| layer.head).or_else(|| self.disk.block());
        anyhow::ensure!(
            tip.is_some_and(|tip| tip.hash == head.parent),
            "the tip changed while block {} was applied",
            head.number
        );
        let changes = Arc::new(changes);
        layers.push(Arc::new(DiffLayer {
            head,
            changes: changes.clone(),
            learned: Mutex::new(StateDiff::default()),
        }));
        let mut history = self.history.write().unwrap();
        // The history stays one linear chain ending at the tip.
        if history.back().is_some_and(|(last, _)| last.hash != head.parent) {
            history.clear();
        }
        history.push_back((head, changes));
        while history.len() > HISTORY_BLOCKS {
            history.pop_front();
        }
        Ok(())
    }

    /// Drops layers above `ancestor`. False when `ancestor` is neither a
    /// layer nor the disk block (the caller must reset).
    pub async fn reorg_to(&self, ancestor: B256) -> bool {
        let _writer = self.writer.lock().await;
        let mut layers = self.layers.write().unwrap();
        let number = if let Some(position) = layers.iter().position(|layer| layer.head.hash == ancestor) {
            let number = layers[position].head.number;
            layers.truncate(position + 1);
            number
        } else if let Some(disk) = self.disk.block().filter(|disk| disk.hash == ancestor) {
            layers.clear();
            disk.number
        } else {
            return false;
        };
        // Access lists of the abandoned branch must never heal anything.
        self.history.write().unwrap().retain(|(head, _)| head.number <= number);
        true
    }

    /// Hash of block `number` on the chain ending at `tip`, from the retained
    /// history (hash-linked, so it is the tip's own ancestor).
    pub fn ancestor(&self, tip: B256, number: u64) -> Option<B256> {
        let history = self.history.read().unwrap();
        let end = history.iter().rposition(|(head, _)| head.hash == tip)?;
        let mut want = tip;
        for (head, _) in history.range(..=end).rev() {
            if head.hash != want {
                return None;
            }
            if head.number == number {
                return Some(head.hash);
            }
            if head.number == number + 1 {
                return Some(head.parent);
            }
            want = head.parent;
        }
        None
    }

    /// The access lists of blocks `anchor + 1 ..= tip`, oldest first, when
    /// the retained history covers all of them on the tip's own chain.
    pub fn history_since(&self, anchor: u64, tip: B256) -> Option<Vec<Arc<StateDiff>>> {
        let history = self.history.read().unwrap();
        let end = history.iter().rposition(|(head, _)| head.hash == tip)?;
        let mut want = tip;
        let mut diffs = Vec::new();
        let mut expected_number = history[end].0.number;
        for (head, diff) in history.range(..=end).rev() {
            if head.number <= anchor {
                break;
            }
            if head.hash != want || head.number != expected_number {
                return None;
            }
            diffs.push(diff.clone());
            want = head.parent;
            expected_number = head.number - 1;
            if head.number == anchor + 1 {
                diffs.reverse();
                return Some(diffs);
            }
        }
        // The tip itself is the anchor: nothing to replay.
        (history[end].0.number == anchor).then(Vec::new)
    }

    /// Blocks of access-list history retained.
    pub fn history_len(&self) -> usize {
        self.history.read().unwrap().len()
    }

    /// Flattens the oldest layers into the disk while the depth exceeds the
    /// maximum. Returns how many were flattened.
    pub async fn cap(&self) -> anyhow::Result<usize> {
        let _writer = self.writer.lock().await;
        let mut flattened = 0;
        loop {
            let bottom = {
                let layers = self.layers.read().unwrap();
                if layers.len() <= self.max_depth {
                    break;
                }
                layers[0].clone()
            };
            {
                let mut retention = self.retention.lock().unwrap();
                if retention.pins.values().any(|(_, chain)| !chain.contains(&bottom.head.hash)) {
                    break; // keep BAL history and the disk version for active executions
                }
                retention.flattening_to = Some(bottom.head.number);
            }
            let _flatten = FlattenLease(self.retention.clone());
            // Disk first, then drop the layer: readers in between see the
            // same values in both places.
            let started = std::time::Instant::now();
            self.disk.flatten(bottom.head, &bottom.merged()).await?;
            self.stats
                .flatten_ms
                .fetch_add(started.elapsed().as_millis() as u64, Ordering::Relaxed);
            let mut layers = self.layers.write().unwrap();
            if layers.first().is_some_and(|layer| layer.head.hash == bottom.head.hash) {
                layers.remove(0);
            }
            flattened += 1;
        }
        Ok(flattened)
    }

    /// Starts over at `anchor` (first head, too-deep reorg, broken continuity).
    /// `anchor_changes` are the anchor block's own verified final values.
    pub async fn reset(&self, anchor: Head, anchor_changes: Option<StateDiff>) -> anyhow::Result<()> {
        let _writer = self.writer.lock().await;
        self.layers.write().unwrap().clear();
        self.history.write().unwrap().clear();
        self.disk.reset(anchor).await?;
        if let Some(changes) = anchor_changes {
            for code in changes.codes.values() {
                self.disk.store_code(code.clone()).await?;
            }
            // Exact at the anchor, which is now the disk block.
            self.disk.learn(anchor.hash, &changes).await?;
        }
        Ok(())
    }

    /// Records facts proven at block `at` (rule 5).
    pub async fn learn(&self, at: B256, facts: StateDiff) -> anyhow::Result<LearnOutcome> {
        let _writer = self.writer.lock().await;
        anyhow::ensure!(facts.anchors.values().all(|anchor| anchor.block_hash == at), "acquisition anchor mismatch");
        anyhow::ensure!(facts.complete.iter().all(|key| facts.anchors.contains_key(key)), "coverage without authenticated anchor");
        for code in facts.codes.values() {
            self.disk.store_code(code.clone()).await?;
        }
        let layer = {
            let layers = self.layers.read().unwrap();
            layers.iter().find(|layer| layer.head.hash == at).cloned()
        };
        if let Some(layer) = layer {
            let mut learned = layer.learned.lock().unwrap();
            for (key, fields) in facts.accounts {
                learned.accounts.entry(key).or_default().fill_from(&fields);
            }
            for (key, slots) in facts.storage {
                let existing = learned.storage.entry(key).or_default();
                for (slot, value) in slots { existing.entry(slot).or_insert(value); }
            }
            learned.anchors.extend(facts.anchors);
            learned.complete.extend(facts.complete);
            return Ok(LearnOutcome::Layer);
        }
        if self.disk.learn(at, &facts).await? {
            return Ok(LearnOutcome::Disk);
        }
        Ok(LearnOutcome::Discarded)
    }

    /// Saves the diff layers (with the facts learned at each) to `path`,
    /// written to a temporary file and renamed. Returns the layer count.
    pub fn journal(&self, path: &Path) -> anyhow::Result<usize> {
        let Some(disk) = self.disk.block() else {
            return Ok(0);
        };
        let layers = self.layers.read().unwrap().clone();
        let journal = Journal {
            version: JOURNAL_VERSION,
            disk,
            epoch: self.disk.epoch(),
            layers: layers
                .iter()
                .map(|layer| JournalLayer {
                    head: layer.head,
                    changes: (*layer.changes).clone(),
                    learned: layer.learned.lock().unwrap().clone(),
                })
                .collect(),
        };
        if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let temporary = path.with_extension("journal.tmp");
        std::fs::write(&temporary, serde_json::to_vec(&journal)?)?;
        std::fs::rename(&temporary, path)?;
        Ok(layers.len())
    }

    /// Restores journaled layers when they sit on the current disk block and
    /// epoch (the disk is authoritative; anything else is ignored). The file
    /// is consumed either way.
    pub async fn load_journal(&self, path: &Path) -> JournalOutcome {
        let raw = match std::fs::read(path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return JournalOutcome::Missing,
            Err(error) => return JournalOutcome::Unreadable(error.to_string()),
        };
        let _ = std::fs::remove_file(path);
        let journal: Journal = match serde_json::from_slice(&raw) {
            Ok(journal) => journal,
            Err(error) => return JournalOutcome::Unreadable(error.to_string()),
        };
        if journal.version != JOURNAL_VERSION
            || self.disk.block() != Some(journal.disk)
            || self.disk.epoch() != journal.epoch
            || self.depth() > 0
        {
            return JournalOutcome::Stale;
        }
        let mut restored = 0;
        for layer in journal.layers {
            // Each layer must extend the previous one, as when first applied.
            if self.apply(layer.head, layer.changes).await.is_err() {
                break;
            }
            if let Err(error) = self.learn(layer.head.hash, layer.learned).await {
                return JournalOutcome::Unreadable(error.to_string());
            }
            restored += 1;
        }
        JournalOutcome::Restored(restored)
    }

    /// An immutable view at buffered block `head`.
    pub fn snapshot(&self, head: B256) -> Option<Snapshot> {
        let layers = self.layers.read().unwrap();
        let (block, view) = if let Some(position) = layers.iter().position(|layer| layer.head.hash == head) {
            (layers[position].head, layers[..=position].iter().rev().cloned().collect())
        } else {
            let disk = self.disk.block().filter(|disk| disk.hash == head)?;
            (disk, Vec::new())
        };
        let mut retention = self.retention.lock().unwrap();
        if retention.flattening_to.is_some_and(|number| number > block.number) { return None; }
        let chain = layers.iter().filter(|layer| layer.head.number <= block.number)
            .map(|layer| layer.head.hash).chain(self.disk.block().map(|head| head.hash)).collect();
        retention.pins.entry(block.hash).or_insert((0, chain)).0 += 1;
        Some(Snapshot {
            _lease: PinLease { hash: block.hash, retention: self.retention.clone() },
            head: block,
            layers: view,
            epoch: self.disk.epoch(),
            disk: self.disk.clone(),
            stats: self.stats.clone(),
        })
    }
}

/// A consistent view of the state at one block.
pub struct Snapshot {
    _lease: PinLease,
    pub head: Head,
    /// Newest first.
    layers: Vec<Arc<DiffLayer>>,
    /// Disk epoch when the snapshot was taken.
    epoch: i64,
    disk: Arc<dyn DiskState>,
    stats: Arc<TreeStats>,
}

/// The disk layer moved past a snapshot's block (flattened beyond it, or
/// reset to another anchor).
#[derive(Debug)]
pub struct SnapshotExpired;

impl std::fmt::Display for SnapshotExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the disk layer moved past this snapshot")
    }
}

impl std::error::Error for SnapshotExpired {}

impl Snapshot {
    /// The disk layer must not be newer than this snapshot's head, nor
    /// restarted since the snapshot was taken.
    fn check_disk(&self) -> anyhow::Result<()> {
        if self.disk.epoch() != self.epoch {
            return Err(SnapshotExpired.into());
        }
        match self.disk.block() {
            Some(disk) if disk.number > self.head.number => Err(SnapshotExpired.into()),
            None => Err(anyhow::anyhow!("no disk layer")),
            _ => Ok(()),
        }
    }

    /// The complete account, or `None` when not fully known (a miss).
    pub async fn account(&self, key: B256) -> anyhow::Result<Option<Account>> {
        let mut fields = AccountFields::default();
        for layer in &self.layers {
            if let Some(known) = layer.account(key) {
                fields.fill_from(&known);
                if let Some(account) = fields.complete() {
                    self.stats.count(&self.stats.layer_hits);
                    return Ok(Some(account));
                }
            }
        }
        self.check_disk()?;
        let disk = self.disk.account(key).await?;
        // Checked again: a flatten past this block during the read would
        // have returned newer values.
        self.check_disk()?;
        if let Some(known) = disk {
            fields.fill_from(&known);
        }
        let account = fields.complete();
        self.stats.count(if account.is_some() { &self.stats.disk_hits } else { &self.stats.misses });
        Ok(account)
    }

    /// The slot value, or `None` when unknown (a miss).
    pub async fn storage(&self, account: B256, slot: B256) -> anyhow::Result<Option<U256>> {
        for layer in &self.layers {
            match layer.storage(account, slot) {
                Ok(Some(value)) => {
                    self.stats.count(&self.stats.layer_hits);
                    return Ok(Some(value));
                }
                Ok(None) => {}
                Err(()) => {
                    self.stats.count(&self.stats.misses);
                    return Ok(None);
                }
            }
        }
        self.check_disk()?;
        let value = self.disk.storage(account, slot).await?;
        self.check_disk()?;
        self.stats.count(if value.is_some() { &self.stats.disk_hits } else { &self.stats.misses });
        Ok(value)
    }

    /// Hash of block `number` on this snapshot's own chain: its head, its
    /// layers, and the parent of the oldest one. `None` below that.
    pub fn block_hash(&self, number: u64) -> Option<B256> {
        if number == self.head.number {
            return Some(self.head.hash);
        }
        if let Some(layer) = self.layers.iter().find(|layer| layer.head.number == number) {
            return Some(layer.head.hash);
        }
        let oldest = self.layers.last().map(|layer| layer.head).unwrap_or(self.head);
        (oldest.number == number + 1).then_some(oldest.parent)
    }

    /// Fails when the disk layer moved past this snapshot or was reset.
    pub fn still_valid(&self) -> anyhow::Result<()> {
        self.check_disk()
    }

    /// Whether the account's complete storage is known at this block (so an
    /// unknown slot is a proven zero). A wipe ends the coverage below it.
    pub async fn is_complete(&self, account: B256) -> anyhow::Result<bool> {
        for layer in &self.layers {
            if layer.changes.complete.contains(&account) || layer.learned.lock().unwrap().complete.contains(&account) {
                return Ok(true);
            }
            if layer.changes.wiped.contains(&account) {
                return Ok(false);
            }
        }
        self.check_disk()?;
        let complete = self.disk.complete(account).await?;
        self.check_disk()?;
        Ok(complete)
    }

    pub async fn code(&self, hash: B256) -> anyhow::Result<Option<Bytes>> {
        if hash == KECCAK256_EMPTY {
            return Ok(Some(Bytes::new()));
        }
        for layer in &self.layers {
            if let Some(code) = layer.changes.codes.get(&hash) {
                return Ok(Some(code.clone()));
            }
        }
        self.disk.code(hash).await
    }
}

/// In-memory disk layer: the model the SQLite one is tested against.
#[cfg(test)]
#[derive(Default)]
pub struct MemoryDisk {
    inner: Mutex<MemoryDiskInner>,
}

#[cfg(test)]
#[derive(Default)]
struct MemoryDiskInner {
    block: Option<Head>,
    epoch: i64,
    accounts: HashMap<B256, AccountFields>,
    storage: HashMap<B256, HashMap<B256, U256>>,
    codes: HashMap<B256, Bytes>,
    complete: HashSet<B256>,
}

#[cfg(test)]
impl MemoryDiskInner {
    fn merge(&mut self, diff: &StateDiff) {
        for key in &diff.wiped {
            self.storage.remove(key);
            self.complete.remove(key);
        }
        self.complete.extend(&diff.complete);
        for (key, fields) in &diff.accounts {
            let mut merged = *fields;
            if let Some(older) = self.accounts.get(key) {
                merged.fill_from(older);
            }
            self.accounts.insert(*key, merged);
        }
        for (key, slots) in &diff.storage {
            self.storage.entry(*key).or_default().extend(slots.iter().map(|(k, v)| (*k, *v)));
        }
        for (hash, code) in &diff.codes {
            self.codes.insert(*hash, code.clone());
        }
    }
}

#[cfg(test)]
#[async_trait::async_trait]
impl DiskState for MemoryDisk {
    fn block(&self) -> Option<Head> {
        self.inner.lock().unwrap().block
    }

    fn epoch(&self) -> i64 {
        self.inner.lock().unwrap().epoch
    }

    async fn account(&self, key: B256) -> anyhow::Result<Option<AccountFields>> {
        Ok(self.inner.lock().unwrap().accounts.get(&key).copied())
    }

    async fn storage(&self, account: B256, slot: B256) -> anyhow::Result<Option<U256>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.storage.get(&account).and_then(|s| s.get(&slot)).copied()
            .or_else(|| inner.complete.contains(&account).then_some(U256::ZERO)))
    }

    async fn code(&self, hash: B256) -> anyhow::Result<Option<Bytes>> {
        Ok(self.inner.lock().unwrap().codes.get(&hash).cloned())
    }

    async fn flatten(&self, head: Head, diff: &StateDiff) -> anyhow::Result<()> {
        let mut inner = self.inner.lock().unwrap();
        anyhow::ensure!(
            inner.block.is_some_and(|block| block.hash == head.parent),
            "flatten of block {} does not extend the disk block",
            head.number
        );
        inner.merge(diff);
        inner.block = Some(head);
        Ok(())
    }

    async fn reset(&self, anchor: Head) -> anyhow::Result<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.accounts.clear();
        inner.storage.clear();
        inner.complete.clear();
        inner.block = Some(anchor);
        inner.epoch += 1;
        Ok(())
    }

    async fn learn(&self, at: B256, facts: &StateDiff) -> anyhow::Result<bool> {
        let mut inner = self.inner.lock().unwrap();
        if !inner.block.is_some_and(|block| block.hash == at) {
            return Ok(false);
        }
        inner.merge(facts);
        Ok(true)
    }

    async fn store_code(&self, code: Bytes) -> anyhow::Result<()> {
        self.inner.lock().unwrap().codes.insert(keccak256(&code), code);
        Ok(())
    }

    async fn complete(&self, account: B256) -> anyhow::Result<bool> {
        Ok(self.inner.lock().unwrap().complete.contains(&account))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloy_eip7928::{
        BalanceChange, BlockAccessIndex, CodeChange, NonceChange, SlotChanges, StorageChange,
    };
    use rand::{Rng, SeedableRng, rngs::StdRng};

    fn head(number: u64, hash: u8, parent: u8) -> Head {
        Head {
            number,
            hash: B256::repeat_byte(hash),
            parent: B256::repeat_byte(parent),
        }
    }

    fn index(i: u64) -> BlockAccessIndex {
        BlockAccessIndex::new(i)
    }

    async fn tree(depth: usize) -> LayerTree {
        let disk = Arc::new(MemoryDisk::default());
        disk.reset(head(10, 10, 9)).await.unwrap();
        LayerTree::new(disk, depth)
    }

    fn slot_change(address: Address, slot: u64, writes: &[(u64, u64)]) -> AccountChanges {
        let mut change = AccountChanges::new(address);
        change.storage_changes.push(SlotChanges::new(
            U256::from(slot),
            writes.iter().map(|(i, v)| StorageChange::new(index(*i), U256::from(*v))).collect(),
        ));
        change
    }

    #[test]
    fn rule_1_and_2_last_entry_wins_and_empty_code_is_the_empty_hash() {
        let address = Address::repeat_byte(1);
        let mut change = slot_change(address, 1, &[(3, 30), (1, 10), (2, 20)]);
        change.balance_changes = vec![BalanceChange::new(index(5), U256::from(5)), BalanceChange::new(index(9), U256::from(9))];
        change.nonce_changes = vec![NonceChange::new(index(4), 4)];
        change.code_changes = vec![CodeChange::new(index(1), Bytes::from_static(&[0x60, 0x00]))];
        let diff = StateDiff::from_bal(&[change]);
        let key = account_key(address);
        assert_eq!(diff.accounts[&key].balance, Some(U256::from(9)));
        assert_eq!(diff.accounts[&key].nonce, Some(4));
        assert_eq!(diff.accounts[&key].code_hash, Some(keccak256([0x60, 0x00])));
        assert_eq!(diff.storage[&key][&slot_key(U256::from(1))], U256::from(30));
        assert!(diff.codes.contains_key(&keccak256([0x60, 0x00])));
        assert!(Account::ABSENT == Account { balance: U256::ZERO, nonce: 0, code_hash: KECCAK256_EMPTY });
    }

    #[test]
    fn rule_3_possibly_destroyed_accounts_are_wiped_and_their_writes_not_trusted() {
        let (destroyed, emptied, delegated) = (Address::repeat_byte(1), Address::repeat_byte(2), Address::repeat_byte(3));
        let mut a = slot_change(destroyed, 1, &[(1, 7)]);
        a.code_changes = vec![CodeChange::new(index(1), Bytes::new())];
        let mut b = slot_change(emptied, 1, &[(1, 7)]);
        b.balance_changes = vec![BalanceChange::new(index(1), U256::ZERO)];
        b.nonce_changes = vec![NonceChange::new(index(1), 0)];
        // An EIP-7702 delegation changes code but keeps storage.
        let mut c = slot_change(delegated, 1, &[(1, 7)]);
        c.code_changes = vec![CodeChange::new(index(1), Bytes::from(vec![0xef, 0x01, 0x00, 0xaa]))];
        let diff = StateDiff::from_bal(&[a, b, c]);
        for address in [destroyed, emptied] {
            assert!(diff.wiped.contains(&account_key(address)));
            assert!(!diff.storage.contains_key(&account_key(address)));
        }
        assert!(!diff.wiped.contains(&account_key(delegated)));
        assert_eq!(diff.storage[&account_key(delegated)].len(), 1);
    }

    #[tokio::test]
    async fn pinned_old_branch_never_reads_new_branch_disk_values() {
        let tree = tree(1).await;
        let key = account_key(Address::repeat_byte(3));
        let mut base = StateDiff::default();
        base.storage.entry(key).or_default().insert(B256::ZERO, U256::from(7));
        tree.learn(B256::repeat_byte(10), base).await.unwrap();
        tree.apply(head(11, 11, 10), StateDiff::default()).await.unwrap();
        let old = tree.snapshot(B256::repeat_byte(11)).unwrap();
        assert!(tree.reorg_to(B256::repeat_byte(10)).await);
        let mut different = StateDiff::default();
        different.storage.entry(key).or_default().insert(B256::ZERO, U256::from(99));
        tree.apply(head(11, 21, 10), different).await.unwrap();
        tree.apply(head(12, 22, 21), StateDiff::default()).await.unwrap();
        assert_eq!(tree.cap().await.unwrap(), 0);
        assert_eq!(old.storage(key, B256::ZERO).await.unwrap(), Some(U256::from(7)));
        drop(old);
        assert_eq!(tree.cap().await.unwrap(), 1);
        assert_eq!(tree.snapshot(B256::repeat_byte(22)).unwrap().storage(key, B256::ZERO).await.unwrap(), Some(U256::from(99)));
    }

    #[tokio::test]
    async fn complete_range_heals_through_bal_and_stops_at_lifecycle_wipe() {
        let tree = tree(8).await;
        let key = account_key(Address::repeat_byte(3));
        let mut facts = StateDiff::default();
        facts.anchors.insert(key, StorageAnchor { number:10, block_hash:B256::repeat_byte(10),
            state_root:B256::repeat_byte(42), storage_root:B256::repeat_byte(43) });
        facts.complete.insert(key);
        facts.storage.entry(key).or_default().insert(B256::ZERO, U256::from(7));
        tree.learn(B256::repeat_byte(10), facts).await.unwrap();
        let old = tree.snapshot(B256::repeat_byte(10)).unwrap();
        let mut writes = StateDiff::default();
        writes.storage.entry(key).or_default().insert(B256::ZERO, U256::ZERO);
        writes.storage.entry(key).or_default().insert(B256::repeat_byte(1), U256::from(9));
        tree.apply(head(11,11,10), writes).await.unwrap();
        let current = tree.snapshot(B256::repeat_byte(11)).unwrap();
        assert_eq!(old.storage(key,B256::ZERO).await.unwrap(),Some(U256::from(7)));
        assert_eq!(current.storage(key,B256::ZERO).await.unwrap(),Some(U256::ZERO));
        assert_eq!(current.storage(key,B256::repeat_byte(1)).await.unwrap(),Some(U256::from(9)));
        assert_eq!(current.storage(key,B256::repeat_byte(2)).await.unwrap(),Some(U256::ZERO));
        let mut wipe = StateDiff::default(); wipe.wiped.insert(key);
        tree.apply(head(12,12,11),wipe).await.unwrap();
        assert_eq!(tree.snapshot(B256::repeat_byte(12)).unwrap().storage(key,B256::ZERO).await.unwrap(),None);
        assert!(tree.apply(head(14,14,12),StateDiff::default()).await.is_err(), "missing BAL cannot be skipped");
    }

    #[tokio::test]
    async fn rule_4_fields_merge_top_down_and_a_wipe_ends_the_storage_search() {
        let tree = tree(8).await;
        let address = Address::repeat_byte(7);
        let key = account_key(address);
        let slot = slot_key(U256::from(1));
        // Disk knows the full account and one slot.
        let mut base = StateDiff::default();
        base.accounts.insert(key, Account { balance: U256::from(1), nonce: 1, code_hash: B256::repeat_byte(0xcc) }.into());
        base.storage.entry(key).or_default().insert(slot, U256::from(100));
        assert!(tree.disk().learn(B256::repeat_byte(10), &base).await.unwrap());
        // Block 11 changes only the balance.
        let mut changes = StateDiff::default();
        changes.accounts.insert(key, AccountFields { balance: Some(U256::from(2)), ..Default::default() });
        tree.apply(head(11, 11, 10), changes).await.unwrap();
        let snapshot = tree.snapshot(B256::repeat_byte(11)).unwrap();
        let account = snapshot.account(key).await.unwrap().unwrap();
        assert_eq!((account.balance, account.nonce), (U256::from(2), 1));
        assert_eq!(snapshot.storage(key, slot).await.unwrap(), Some(U256::from(100)));
        // Block 12 wipes it: the disk slot is no longer trusted.
        let mut wipe = StateDiff::default();
        wipe.wiped.insert(key);
        tree.apply(head(12, 12, 11), wipe).await.unwrap();
        let snapshot = tree.snapshot(B256::repeat_byte(12)).unwrap();
        assert_eq!(snapshot.storage(key, slot).await.unwrap(), None);
        // The older snapshot is unaffected.
        assert_eq!(tree.snapshot(B256::repeat_byte(11)).unwrap().storage(key, slot).await.unwrap(), Some(U256::from(100)));
    }

    #[tokio::test]
    async fn rule_5_learned_facts_go_to_their_block_or_are_discarded() {
        let tree = tree(8).await;
        let key = account_key(Address::repeat_byte(5));
        let slot = slot_key(U256::from(3));
        tree.apply(head(11, 11, 10), StateDiff::default()).await.unwrap();
        let mut changes = StateDiff::default();
        changes.storage.entry(key).or_default().insert(slot, U256::from(2));
        tree.apply(head(12, 12, 11), changes).await.unwrap();
        // Learned at 11, while 12 (which changed the slot) is above it.
        let mut fact = StateDiff::default();
        fact.storage.entry(key).or_default().insert(slot, U256::from(1));
        assert_eq!(tree.learn(B256::repeat_byte(11), fact.clone()).await.unwrap(), LearnOutcome::Layer);
        assert_eq!(tree.snapshot(B256::repeat_byte(12)).unwrap().storage(key, slot).await.unwrap(), Some(U256::from(2)));
        assert_eq!(tree.snapshot(B256::repeat_byte(11)).unwrap().storage(key, slot).await.unwrap(), Some(U256::from(1)));
        // At the disk block it goes to disk; anywhere else it is discarded.
        assert_eq!(tree.learn(B256::repeat_byte(10), fact.clone()).await.unwrap(), LearnOutcome::Disk);
        assert_eq!(tree.learn(B256::repeat_byte(99), fact.clone()).await.unwrap(), LearnOutcome::Discarded);
        // After a reorg drops block 12, a fact learned there is discarded.
        assert!(tree.reorg_to(B256::repeat_byte(11)).await);
        assert_eq!(tree.learn(B256::repeat_byte(12), fact).await.unwrap(), LearnOutcome::Discarded);
    }

    #[tokio::test]
    async fn apply_reorg_cap_and_snapshot_guard() {
        let tree = tree(2).await;
        assert!(tree.apply(head(12, 12, 11), StateDiff::default()).await.is_err(), "must extend the tip");
        for n in 11..=13u8 {
            tree.apply(head(n as u64, n, n - 1), StateDiff::default()).await.unwrap();
        }
        let old = tree.snapshot(B256::repeat_byte(11)).unwrap();
        assert_eq!(tree.cap().await.unwrap(), 1);
        assert_eq!(tree.disk().block().unwrap().number, 11);
        // The snapshot at 11 is still valid (disk is exactly 11).
        assert!(old.storage(B256::ZERO, B256::ZERO).await.is_ok());
        tree.apply(head(14, 14, 13), StateDiff::default()).await.unwrap();
        tree.cap().await.unwrap();
        // The active request pins the disk and keeps extra BAL history alive.
        assert_eq!(tree.disk().block().unwrap().number, 11);
        assert!(old.storage(B256::ZERO, B256::ZERO).await.is_ok());
        drop(old);
        assert_eq!(tree.cap().await.unwrap(), 1);
        assert!(!tree.reorg_to(B256::repeat_byte(11)).await, "below the disk layer");
        assert!(tree.reorg_to(B256::repeat_byte(13)).await);
        assert_eq!(tree.tip().unwrap().number, 13);
        assert_eq!(tree.heads().iter().map(|h| h.number).collect::<Vec<_>>(), vec![13, 12]);
    }

    #[tokio::test]
    async fn block_hashes_come_from_the_snapshot_own_chain() {
        let tree = tree(4).await;
        tree.apply(head(11, 11, 10), StateDiff::default()).await.unwrap();
        tree.apply(head(12, 12, 11), StateDiff::default()).await.unwrap();
        let pinned = tree.snapshot(B256::repeat_byte(12)).unwrap();
        // A reorg replaces 12 with 12' after the snapshot was taken.
        assert!(tree.reorg_to(B256::repeat_byte(11)).await);
        tree.apply(head(12, 0x2c, 11), StateDiff::default()).await.unwrap();
        assert_eq!(pinned.block_hash(12), Some(B256::repeat_byte(12)), "its own block, not 12'");
        assert_eq!(pinned.block_hash(11), Some(B256::repeat_byte(11)));
        // The parent of its oldest layer is the disk block.
        assert_eq!(pinned.block_hash(10), Some(B256::repeat_byte(10)));
        assert_eq!(pinned.block_hash(9), None);
        assert!(pinned.still_valid().is_ok());
    }

    #[tokio::test]
    async fn history_outlives_layers_follows_reorgs_and_never_mixes_branches() {
        let tree = tree(2).await;
        for n in 11..=15u8 {
            let mut diff = StateDiff::default();
            diff.storage.entry(B256::ZERO).or_default().insert(B256::with_last_byte(n), U256::from(n));
            tree.apply(head(n as u64, n, n - 1), diff).await.unwrap();
            tree.cap().await.unwrap();
        }
        assert_eq!(tree.disk().block().unwrap().number, 13, "blocks 11-13 were flattened");
        assert_eq!(tree.history_len(), 5);
        let tip = B256::repeat_byte(15);
        assert_eq!(tree.ancestor(tip, 11), Some(B256::repeat_byte(11)));
        assert_eq!(tree.ancestor(tip, 10), Some(B256::repeat_byte(10)), "the parent of the oldest entry");
        assert_eq!(tree.ancestor(tip, 9), None);
        let diffs = tree.history_since(11, tip).unwrap();
        assert_eq!(diffs.len(), 4);
        assert!(diffs[0].storage[&B256::ZERO].contains_key(&B256::with_last_byte(12)), "oldest first");
        assert_eq!(tree.history_since(15, tip).unwrap().len(), 0);
        assert!(tree.history_since(9, tip).is_none(), "not covered");
        assert!(tree.history_since(11, B256::repeat_byte(0x99)).is_none(), "unknown tip");
        // A reorg drops the abandoned branch from the history.
        assert!(tree.reorg_to(B256::repeat_byte(14)).await);
        tree.apply(head(15, 0x25, 14), StateDiff::default()).await.unwrap();
        assert!(tree.history_since(11, tip).is_none(), "the old tip is gone");
        assert_eq!(tree.history_since(11, B256::repeat_byte(0x25)).unwrap().len(), 4);
        // A reset starts the history over.
        tree.reset(head(50, 50, 49), None).await.unwrap();
        assert_eq!(tree.history_len(), 0);
        assert_eq!(tree.ancestor(B256::repeat_byte(0x25), 12), None);
    }

    #[tokio::test]
    async fn complete_coverage_is_known_until_a_wipe() {
        let tree = tree(8).await;
        let key = account_key(Address::repeat_byte(4));
        let mut facts = StateDiff::default();
        facts.anchors.insert(key, StorageAnchor { number: 10, block_hash: B256::repeat_byte(10),
            state_root: B256::ZERO, storage_root: B256::ZERO });
        facts.complete.insert(key);
        tree.learn(B256::repeat_byte(10), facts).await.unwrap();
        tree.apply(head(11, 11, 10), StateDiff::default()).await.unwrap();
        assert!(tree.snapshot(B256::repeat_byte(11)).unwrap().is_complete(key).await.unwrap());
        let mut wipe = StateDiff::default();
        wipe.wiped.insert(key);
        tree.apply(head(12, 12, 11), wipe).await.unwrap();
        assert!(!tree.snapshot(B256::repeat_byte(12)).unwrap().is_complete(key).await.unwrap());
        assert!(tree.snapshot(B256::repeat_byte(11)).unwrap().is_complete(key).await.unwrap());
    }

    fn complete_at(key: B256, number: u8) -> StateDiff {
        let mut facts = StateDiff::default();
        facts.anchors.insert(key, StorageAnchor { number: number as u64, block_hash: B256::repeat_byte(number),
            state_root: B256::ZERO, storage_root: B256::ZERO });
        facts.complete.insert(key);
        facts
    }

    #[tokio::test]
    async fn coverage_learned_on_an_abandoned_branch_never_reaches_the_new_branch() {
        let tree = tree(8).await;
        let key = account_key(Address::repeat_byte(5));
        tree.apply(head(11, 11, 10), StateDiff::default()).await.unwrap();
        tree.apply(head(12, 12, 11), StateDiff::default()).await.unwrap();
        assert_eq!(tree.learn(B256::repeat_byte(12), complete_at(key, 12)).await.unwrap(), LearnOutcome::Layer);
        assert!(tree.snapshot(B256::repeat_byte(12)).unwrap().is_complete(key).await.unwrap());
        // A reorg replaces block 12; a late proof for the old block 12 is discarded.
        assert!(tree.reorg_to(B256::repeat_byte(11)).await);
        tree.apply(head(12, 112, 11), StateDiff::default()).await.unwrap();
        assert_eq!(tree.learn(B256::repeat_byte(12), complete_at(key, 12)).await.unwrap(), LearnOutcome::Discarded);
        assert!(!tree.snapshot(B256::repeat_byte(112)).unwrap().is_complete(key).await.unwrap());
        assert!(!tree.snapshot(B256::repeat_byte(11)).unwrap().is_complete(key).await.unwrap());
    }

    #[tokio::test]
    async fn a_reorg_deeper_than_the_retained_layers_is_refused_not_served() {
        // A long finality stall cannot grow the layers without bound: they are capped,
        // so only forks within the retained layers can be followed.
        let tree = tree(3).await;
        let key = account_key(Address::repeat_byte(6));
        for n in 11..=20u8 {
            tree.apply(head(n as u64, n, n - 1), StateDiff::default()).await.unwrap();
            tree.cap().await.unwrap();
        }
        assert!(tree.depth() <= 3, "layers stay bounded without finality: {}", tree.depth());
        let disk = tree.disk().block().unwrap().number;
        assert!(disk >= 17);
        // Inside the retained layers a reorg works; below the disk layer the caller must resync.
        assert!(tree.reorg_to(B256::repeat_byte(19)).await);
        assert!(!tree.reorg_to(B256::repeat_byte((disk - 3) as u8)).await);
        // After the refused reorg nothing was dropped.
        assert_eq!(tree.tip().unwrap().number, 19);
        // Coverage learned on the tip stays attached to it only.
        tree.learn(B256::repeat_byte(19), complete_at(key, 19)).await.unwrap();
        assert!(tree.snapshot(B256::repeat_byte(19)).unwrap().is_complete(key).await.unwrap());
    }

    #[tokio::test]
    async fn pinned_readers_keep_their_values_while_the_tree_reorgs_and_flattens() {
        let tree = tree(2).await;
        let key = account_key(Address::repeat_byte(7));
        let mut diff = StateDiff::default();
        diff.storage.entry(key).or_default().insert(B256::ZERO, U256::from(1));
        tree.apply(head(11, 11, 10), diff).await.unwrap();
        let pinned = tree.snapshot(B256::repeat_byte(11)).unwrap();
        assert_eq!(pinned.storage(key, B256::ZERO).await.unwrap(), Some(U256::from(1)));
        // A competing block 11 with another value replaces it, and the tree moves on.
        assert!(tree.reorg_to(B256::repeat_byte(10)).await);
        let mut other = StateDiff::default();
        other.storage.entry(key).or_default().insert(B256::ZERO, U256::from(2));
        tree.apply(head(11, 111, 10), other).await.unwrap();
        tree.apply(head(12, 112, 111), StateDiff::default()).await.unwrap();
        tree.apply(head(13, 113, 112), StateDiff::default()).await.unwrap();
        tree.cap().await.unwrap();
        // The pinned reader sees its own branch or an explicit expiry, never the other branch's value.
        match pinned.storage(key, B256::ZERO).await {
            Ok(value) => assert_eq!(value, Some(U256::from(1))),
            Err(error) => assert!(error.downcast_ref::<SnapshotExpired>().is_some(), "{error}"),
        }
        let fresh = tree.snapshot(B256::repeat_byte(113)).unwrap();
        assert_eq!(fresh.storage(key, B256::ZERO).await.unwrap(), Some(U256::from(2)));
    }

    #[tokio::test]
    async fn reset_starts_over_from_the_anchor_block() {
        let tree = tree(4).await;
        let key = account_key(Address::repeat_byte(1));
        let mut known = StateDiff::default();
        known.accounts.insert(key, Account::ABSENT.into());
        tree.disk().learn(B256::repeat_byte(10), &known).await.unwrap();
        tree.apply(head(11, 11, 10), StateDiff::default()).await.unwrap();
        let mut anchor = StateDiff::default();
        anchor.storage.entry(key).or_default().insert(B256::ZERO, U256::from(4));
        tree.reset(head(50, 50, 49), Some(anchor)).await.unwrap();
        assert_eq!(tree.depth(), 0);
        let snapshot = tree.snapshot(B256::repeat_byte(50)).unwrap();
        assert_eq!(snapshot.account(key).await.unwrap(), None, "pre-reset knowledge is gone");
        assert_eq!(snapshot.storage(key, B256::ZERO).await.unwrap(), Some(U256::from(4)));
    }

    #[tokio::test]
    async fn a_journal_restores_layers_and_learned_facts_only_on_the_same_disk() {
        let path = std::env::temp_dir().join(format!("layers-{}.journal", rand::random::<u64>()));
        let disk = Arc::new(MemoryDisk::default());
        disk.reset(head(10, 10, 9)).await.unwrap();
        let tree = LayerTree::new(disk.clone(), 8);
        let key = account_key(Address::repeat_byte(1));
        let mut changes = StateDiff::default();
        changes.storage.entry(key).or_default().insert(B256::ZERO, U256::from(5));
        tree.apply(head(11, 11, 10), changes).await.unwrap();
        tree.apply(head(12, 12, 11), StateDiff::default()).await.unwrap();
        let mut fact = StateDiff::default();
        fact.accounts.insert(key, Account::ABSENT.into());
        assert_eq!(tree.learn(B256::repeat_byte(12), fact).await.unwrap(), LearnOutcome::Layer);
        assert_eq!(tree.journal(&path).unwrap(), 2);

        // A restart on the same disk: layers and the learned fact are back.
        let restarted = LayerTree::new(disk.clone(), 8);
        assert_eq!(restarted.load_journal(&path).await, JournalOutcome::Restored(2));
        assert!(!path.exists(), "the journal is consumed");
        let snapshot = restarted.snapshot(B256::repeat_byte(12)).unwrap();
        assert_eq!(snapshot.storage(key, B256::ZERO).await.unwrap(), Some(U256::from(5)));
        assert_eq!(snapshot.account(key).await.unwrap(), Some(Account::ABSENT));

        // The disk moved on in the same epoch (flattened since): ignored.
        tree.journal(&path).unwrap();
        disk.flatten(head(11, 11, 10), &StateDiff::default()).await.unwrap();
        let moved = LayerTree::new(disk.clone(), 8);
        assert_eq!(moved.load_journal(&path).await, JournalOutcome::Stale);
        // A reset since (new epoch): ignored.
        tree.journal(&path).unwrap();
        disk.reset(head(50, 50, 49)).await.unwrap();
        let other = LayerTree::new(disk.clone(), 8);
        assert_eq!(other.load_journal(&path).await, JournalOutcome::Stale);
        assert_eq!(other.depth(), 0);
        assert_eq!(other.load_journal(&path).await, JournalOutcome::Missing);
        std::fs::write(&path, b"{broken").unwrap();
        assert!(matches!(other.load_journal(&path).await, JournalOutcome::Unreadable(_)));
    }

    #[tokio::test]
    async fn reads_are_counted_by_where_they_were_answered() {
        let tree = tree(4).await;
        let key = account_key(Address::repeat_byte(2));
        let mut base = StateDiff::default();
        base.storage.entry(key).or_default().insert(B256::ZERO, U256::from(1));
        tree.disk().learn(B256::repeat_byte(10), &base).await.unwrap();
        let mut changes = StateDiff::default();
        changes.storage.entry(key).or_default().insert(B256::with_last_byte(1), U256::from(2));
        tree.apply(head(11, 11, 10), changes).await.unwrap();
        let snapshot = tree.snapshot(B256::repeat_byte(11)).unwrap();
        snapshot.storage(key, B256::with_last_byte(1)).await.unwrap();
        snapshot.storage(key, B256::ZERO).await.unwrap();
        snapshot.storage(key, B256::with_last_byte(9)).await.unwrap();
        let count = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        assert_eq!((count(&tree.stats.layer_hits), count(&tree.stats.disk_hits), count(&tree.stats.misses)), (1, 1, 1));
    }

    #[tokio::test]
    async fn a_reset_expires_snapshots_even_to_a_lower_anchor() {
        let tree = tree(4).await;
        tree.apply(head(11, 11, 10), StateDiff::default()).await.unwrap();
        tree.apply(head(12, 12, 11), StateDiff::default()).await.unwrap();
        let old = tree.snapshot(B256::repeat_byte(12)).unwrap();
        // Another chain whose anchor is below the old snapshot's block.
        tree.reset(head(11, 0x21, 0x20), None).await.unwrap();
        let error = old.storage(B256::ZERO, B256::ZERO).await.unwrap_err();
        assert!(error.downcast_ref::<SnapshotExpired>().is_some());
        assert!(old.account(B256::ZERO).await.unwrap_err().downcast_ref::<SnapshotExpired>().is_some());
    }

    /// The true state of a small world, per block.
    #[derive(Clone, Default)]
    struct World {
        accounts: HashMap<Address, Account>,
        storage: HashMap<Address, HashMap<U256, U256>>,
    }

    impl World {
        fn account(&self, address: Address) -> Account {
            self.accounts.get(&address).copied().unwrap_or(Account::ABSENT)
        }

        fn slot(&self, address: Address, slot: U256) -> U256 {
            self.storage.get(&address).and_then(|s| s.get(&slot)).copied().unwrap_or_default()
        }
    }

    /// Random block: per touched account, several entries per field in random
    /// index order, sometimes destroying or emptying the account.
    fn random_block(rng: &mut StdRng, world: &World, pool: &[Address]) -> (Vec<AccountChanges>, World) {
        let mut next = world.clone();
        let mut bal = Vec::new();
        for address in pool {
            if !rng.random_bool(0.4) {
                continue;
            }
            let mut change = AccountChanges::new(*address);
            let mut account = world.account(*address);
            let entries = |rng: &mut StdRng| -> Vec<u64> {
                let mut indexes: Vec<u64> = (0..rng.random_range(1..=3)).map(|_| rng.random_range(0..20)).collect();
                indexes.sort_unstable();
                indexes.dedup();
                indexes
            };
            let event = rng.random_range(0..10);
            if event == 0 {
                // Destroyed: code set to empty, storage cleared.
                change.code_changes.push(CodeChange::new(index(rng.random_range(0..20)), Bytes::new()));
                account.code_hash = KECCAK256_EMPTY;
                next.storage.remove(address);
            } else if event == 1 {
                // Emptied: balance and nonce to zero (account deleted).
                change.balance_changes.push(BalanceChange::new(index(rng.random_range(0..20)), U256::ZERO));
                change.nonce_changes.push(NonceChange::new(index(rng.random_range(0..20)), 0));
                account.balance = U256::ZERO;
                account.nonce = 0;
                next.storage.remove(address);
            } else {
                if rng.random_bool(0.5) {
                    for i in entries(rng) {
                        let value = U256::from(rng.random_range(1..1000u64));
                        change.balance_changes.push(BalanceChange::new(index(i), value));
                        account.balance = value;
                    }
                }
                if rng.random_bool(0.3) {
                    for i in entries(rng) {
                        let value = rng.random_range(1..50u64);
                        change.nonce_changes.push(NonceChange::new(index(i), value));
                        account.nonce = value;
                    }
                }
                if rng.random_bool(0.1) {
                    let code = Bytes::from(vec![0x60, rng.random::<u8>()]);
                    change.code_changes.push(CodeChange::new(index(rng.random_range(0..20)), code.clone()));
                    account.code_hash = keccak256(&code);
                }
                for slot in 0..4u64 {
                    if rng.random_bool(0.4) {
                        let mut writes = Vec::new();
                        let mut last = U256::ZERO;
                        for i in entries(rng) {
                            let value = U256::from(rng.random_range(0..5u64));
                            writes.push(StorageChange::new(index(i), value));
                            last = value;
                        }
                        // Entries in random order: the highest index must win.
                        writes.reverse();
                        change.storage_changes.push(SlotChanges::new(U256::from(slot), writes));
                        next.storage.entry(*address).or_default().insert(U256::from(slot), last);
                    }
                }
            }
            next.accounts.insert(*address, account);
            bal.push(change);
        }
        (bal, next)
    }

    fn block_hash(number: u64, branch: u64) -> B256 {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&number.to_be_bytes());
        bytes[8..16].copy_from_slice(&branch.to_be_bytes());
        B256::from(bytes)
    }

    #[tokio::test]
    async fn property_known_values_always_match_the_true_state() {
        property_check(40, |_| async { Arc::new(MemoryDisk::default()) as Arc<dyn DiskState> }).await;
    }

    /// Random blocks, reorgs, learned facts and flattening (depth 3) against a
    /// model of the true state: every value the tree knows must be true.
    pub(crate) async fn property_check<F, Fut>(seeds: u64, make_disk: F)
    where
        F: Fn(u64) -> Fut,
        Fut: std::future::Future<Output = Arc<dyn DiskState>>,
    {
        let pool: Vec<Address> = (1..=8u8).map(Address::repeat_byte).collect();
        let mut total_known = 0u64;
        let mut total_checked = 0u64;
        for seed in 0..seeds {
            let mut rng = StdRng::seed_from_u64(seed);
            let disk = make_disk(seed).await;
            let genesis = Head { number: 0, hash: block_hash(0, 0), parent: B256::ZERO };
            disk.reset(genesis).await.unwrap();
            let tree = LayerTree::new(disk, 3);
            // history[i] = (head, true state after block i)
            let mut history: Vec<(Head, World)> = vec![(genesis, World::default())];
            // The disk starts empty but the true genesis state is also empty:
            // teach the tree that every pool account is absent at genesis.
            let mut facts = StateDiff::default();
            for address in &pool {
                facts.accounts.insert(account_key(*address), Account::ABSENT.into());
            }
            tree.learn(genesis.hash, facts).await.unwrap();
            let mut branch = 0u64;
            for _ in 0..120 {
                let roll = rng.random_range(0..100);
                if roll < 70 {
                    let (parent, world) = history.last().unwrap().clone();
                    let (bal, next) = random_block(&mut rng, &world, &pool);
                    let block = Head { number: parent.number + 1, hash: block_hash(parent.number + 1, branch), parent: parent.hash };
                    tree.apply(block, StateDiff::from_bal(&bal)).await.unwrap();
                    tree.cap().await.unwrap();
                    history.push((block, next));
                } else if roll < 80 {
                    // Reorg to a buffered ancestor, then continue on a new branch.
                    let heads = tree.heads();
                    let back = rng.random_range(1..heads.len().max(2));
                    let Some(ancestor) = heads.get(back).copied() else { continue };
                    assert!(tree.reorg_to(ancestor.hash).await);
                    history.truncate(history.iter().position(|(h, _)| h.hash == ancestor.hash).unwrap() + 1);
                    branch += 1;
                } else {
                    // Learn a true fact at a random buffered block.
                    let heads = tree.heads();
                    let at = heads[rng.random_range(0..heads.len())];
                    let world = &history.iter().find(|(h, _)| h.hash == at.hash).unwrap().1;
                    let address = pool[rng.random_range(0..pool.len())];
                    let mut fact = StateDiff::default();
                    if rng.random_bool(0.5) {
                        fact.accounts.insert(account_key(address), world.account(address).into());
                    } else {
                        let slot = U256::from(rng.random_range(0..4u64));
                        fact.storage.entry(account_key(address)).or_default().insert(slot_key(slot), world.slot(address, slot));
                    }
                    tree.learn(at.hash, fact).await.unwrap();
                }
                // Every known value at the tip must be the true value.
                let (tip, world) = history.last().unwrap();
                assert_eq!(tree.tip().unwrap(), *tip, "seed {seed}");
                let snapshot = tree.snapshot(tip.hash).unwrap();
                for address in &pool {
                    total_checked += 1;
                    if let Some(account) = snapshot.account(account_key(*address)).await.unwrap() {
                        total_known += 1;
                        assert_eq!(account, world.account(*address), "seed {seed}, account {address}");
                    }
                    for slot in 0..4u64 {
                        let slot = U256::from(slot);
                        if let Some(value) = snapshot.storage(account_key(*address), slot_key(slot)).await.unwrap() {
                            assert_eq!(value, world.slot(*address, slot), "seed {seed}, {address} slot {slot}");
                        }
                    }
                }
            }
        }
        // Not trivially passing by knowing nothing.
        assert!(total_known * 4 > total_checked, "only {total_known}/{total_checked} accounts known");
    }
}
