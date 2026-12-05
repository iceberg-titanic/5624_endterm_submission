//! SQLite disk layer for the layered verified state: flat state at block D.
//!
//! - Every row carries the epoch it was verified in; a reset bumps the epoch,
//!   so earlier rows stop counting at once and are deleted in batches later.
//! - Rows of watched accounts are pinned and never evicted; other rows are
//!   evicted oldest-used first when the database exceeds its byte budget.
//! - Reads never write: last-use times are collected in memory and written
//!   in the next flatten transaction.
//! - A flatten (values, block marker, last-use times) is one transaction,
//!   written with multi-row statements.
//! - Indexes on epoch and on (pinned, last_used) keep stale-row cleanup and
//!   eviction from scanning whole tables.
use crate::{
    layers::{AccountFields, DiskState, StateDiff},
    lifecycle::Presence,
    state_store::Head,
};
use alloy_primitives::{B256, Bytes, U256, keccak256};
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool, Transaction};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

const CACHE_ENTRIES: usize = 200_000;
const TOUCHED_LIMIT: usize = 50_000;
const STALE_BATCH: i64 = 2_000;
const EVICT_BATCH: i64 = 5_000;
/// Rows per multi-row statement (well under SQLite's 32766 variables).
const ROWS_PER_STATEMENT: usize = 500;
/// Bytecode kept in memory (it never changes, so it is never stale).
const CODE_CACHE_BYTES: usize = 64 << 20;

pub const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS flat_regions (account BLOB PRIMARY KEY, anchor BLOB NOT NULL, complete INTEGER NOT NULL, epoch INTEGER NOT NULL) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS flat_meta (id INTEGER PRIMARY KEY CHECK (id = 1), chain INTEGER NOT NULL, epoch INTEGER NOT NULL, number INTEGER, hash BLOB, parent BLOB)",
    "CREATE TABLE IF NOT EXISTS flat_accounts (account BLOB PRIMARY KEY, balance BLOB, nonce INTEGER, code_hash BLOB, epoch INTEGER NOT NULL, pinned INTEGER NOT NULL, last_used INTEGER NOT NULL, presence INTEGER) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS flat_storage (account BLOB NOT NULL, slot BLOB NOT NULL, value BLOB NOT NULL, epoch INTEGER NOT NULL, pinned INTEGER NOT NULL, last_used INTEGER NOT NULL, PRIMARY KEY (account, slot)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS flat_code (hash BLOB PRIMARY KEY, code BLOB NOT NULL, last_used INTEGER NOT NULL) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS flat_accounts_epoch ON flat_accounts(epoch)",
    "CREATE INDEX IF NOT EXISTS flat_storage_epoch ON flat_storage(epoch)",
    "CREATE INDEX IF NOT EXISTS flat_accounts_lru ON flat_accounts(pinned, last_used)",
    "CREATE INDEX IF NOT EXISTS flat_storage_lru ON flat_storage(pinned, last_used)",
    "CREATE INDEX IF NOT EXISTS flat_code_lru ON flat_code(last_used)",
];

/// The stored form of a presence marker (plan 5.2, layers rule 7). NULL: not recorded.
fn presence_code(presence: Presence) -> i64 {
    match presence {
        Presence::Absent => 0,
        Presence::Present => 1,
        Presence::Indeterminate => 2,
    }
}

fn read_presence(code: Option<i64>) -> Option<Presence> {
    match code {
        Some(0) => Some(Presence::Absent),
        Some(1) => Some(Presence::Present),
        Some(2) => Some(Presence::Indeterminate),
        _ => None,
    }
}

/// How many held accounts are in each lifecycle state (plan I-4).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct LifecycleStates {
    pub absent: i64,
    pub present_empty: i64,
    pub present_nonempty: i64,
    pub indeterminate: i64,
    /// Empty values with no record of presence: treated as indeterminate when a block lists them.
    pub empty_unrecorded: i64,
    /// Some field is not held.
    pub partial: i64,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn word(value: U256) -> Vec<u8> {
    value.to_be_bytes::<32>().to_vec()
}

fn read_word(bytes: &[u8]) -> anyhow::Result<U256> {
    anyhow::ensure!(bytes.len() == 32, "stored word has {} bytes", bytes.len());
    Ok(U256::from_be_slice(bytes))
}

fn read_hash(bytes: &[u8]) -> anyhow::Result<B256> {
    anyhow::ensure!(bytes.len() == 32, "stored hash has {} bytes", bytes.len());
    Ok(B256::from_slice(bytes))
}

#[derive(Default)]
struct Meta {
    block: Option<Head>,
    epoch: i64,
}

/// Read cache: `None` records that the disk does not know the key.
#[derive(Default)]
struct Cache {
    accounts: HashMap<B256, Option<AccountFields>>,
    storage: HashMap<B256, HashMap<B256, Option<U256>>>,
    entries: usize,
}

impl Cache {
    fn make_room(&mut self) {
        if self.entries >= CACHE_ENTRIES {
            *self = Self::default();
        }
    }

    fn forget(&mut self, diff: &StateDiff) {
        for key in &diff.complete {
            self.storage.remove(key);
        }
        for key in &diff.wiped {
            self.storage.remove(key);
        }
        for key in diff.accounts.keys().chain(&diff.unknown_accounts) {
            self.accounts.remove(key);
        }
        for (key, slots) in &diff.storage {
            if let Some(cached) = self.storage.get_mut(key) {
                for slot in slots.keys() {
                    cached.remove(slot);
                }
            }
        }
    }
}

/// Bytecode by hash, bounded by total size (cleared when full).
#[derive(Default)]
struct CodeCache {
    codes: HashMap<B256, Bytes>,
    bytes: usize,
}

#[derive(Default)]
struct Touched {
    accounts: HashSet<B256>,
    slots: HashSet<(B256, B256)>,
    codes: HashSet<B256>,
}

#[derive(Default)]
pub struct FlatStats {
    pub cache_hits: AtomicU64,
    pub disk_reads: AtomicU64,
    pub flattens: AtomicU64,
    pub evicted_rows: AtomicU64,
    pub stale_rows_deleted: AtomicU64,
}

pub struct FlatStore {
    pool: SqlitePool,
    writer: Arc<tokio::sync::Mutex<()>>,
    meta: Mutex<Meta>,
    budget_bytes: u64,
    pinned: Mutex<HashSet<B256>>,
    touched: Mutex<Touched>,
    cache: Mutex<Cache>,
    codes: Mutex<CodeCache>,
    /// Rows of an earlier epoch may remain (after a reset, or at start).
    stale: AtomicBool,
    /// Bumped (under the cache lock) by every write, so a read that raced a
    /// write never caches the value it saw before the write.
    generation: AtomicU64,
    pub stats: FlatStats,
    #[cfg(test)]
    fail_before_commit: std::sync::atomic::AtomicBool,
}

impl FlatStore {
    /// Opens the flat state in an existing database. `writer` is the lock
    /// shared by everything writing to that database.
    pub async fn open(
        pool: SqlitePool,
        writer: Arc<tokio::sync::Mutex<()>>,
        chain_id: u64,
        budget_bytes: u64,
        pinned: HashSet<B256>,
    ) -> anyhow::Result<Self> {
        for statement in SCHEMA {
            sqlx::query(statement).execute(&pool).await?;
        }
        // Databases written before the presence marker existed: every older row reads as "not recorded".
        let has_presence: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pragma_table_info('flat_accounts') WHERE name = 'presence'")
            .fetch_one(&pool)
            .await?;
        if has_presence == 0 {
            sqlx::query("ALTER TABLE flat_accounts ADD COLUMN presence INTEGER").execute(&pool).await?;
        }
        let row = sqlx::query("SELECT chain, epoch, number, hash, parent FROM flat_meta WHERE id = 1")
            .fetch_optional(&pool)
            .await?;
        let meta = match row {
            None => {
                sqlx::query("INSERT INTO flat_meta(id, chain, epoch) VALUES (1, ?, 0)")
                    .bind(chain_id as i64)
                    .execute(&pool)
                    .await?;
                Meta::default()
            }
            Some(row) => {
                anyhow::ensure!(
                    row.get::<i64, _>("chain") == chain_id as i64,
                    "flat state belongs to chain {}, not {chain_id}",
                    row.get::<i64, _>("chain")
                );
                let block = match (
                    row.get::<Option<i64>, _>("number"),
                    row.get::<Option<Vec<u8>>, _>("hash"),
                    row.get::<Option<Vec<u8>>, _>("parent"),
                ) {
                    (Some(number), Some(hash), Some(parent)) => Some(Head {
                        number: u64::try_from(number)?,
                        hash: read_hash(&hash)?,
                        parent: read_hash(&parent)?,
                    }),
                    _ => None,
                };
                Meta {
                    block,
                    epoch: row.get("epoch"),
                }
            }
        };
        Ok(Self {
            pool,
            writer,
            meta: Mutex::new(meta),
            budget_bytes,
            pinned: Mutex::new(pinned),
            touched: Default::default(),
            cache: Default::default(),
            codes: Default::default(),
            stale: AtomicBool::new(true),
            generation: AtomicU64::new(0),
            stats: Default::default(),
            #[cfg(test)]
            fail_before_commit: Default::default(),
        })
    }

    pub fn epoch(&self) -> i64 {
        self.meta.lock().unwrap().epoch
    }

    pub fn budget_bytes(&self) -> u64 {
        self.budget_bytes
    }

    /// Whether a stored slot row is pinned (`None`: no row).
    #[cfg(test)]
    pub async fn slot_pinned(&self, account: B256, slot: B256) -> anyhow::Result<Option<bool>> {
        let pinned: Option<i64> = sqlx::query_scalar("SELECT pinned FROM flat_storage WHERE account = ? AND slot = ? AND epoch = ?")
            .bind(account.as_slice())
            .bind(slot.as_slice())
            .bind(self.epoch())
            .fetch_optional(&self.pool)
            .await?;
        Ok(pinned.map(|pinned| pinned != 0))
    }

    /// Pins an account (watched): its rows are never evicted.
    pub async fn pin(&self, account: B256) -> anyhow::Result<()> {
        self.set_pinned(account, true).await
    }

    pub async fn unpin(&self, account: B256) -> anyhow::Result<()> {
        self.set_pinned(account, false).await
    }

    async fn set_pinned(&self, account: B256, pinned: bool) -> anyhow::Result<()> {
        let _guard = self.writer.lock().await;
        {
            let mut set = self.pinned.lock().unwrap();
            if pinned {
                set.insert(account);
            } else {
                set.remove(&account);
            }
        }
        let mut tx = self.pool.begin().await?;
        for table in ["flat_accounts", "flat_storage"] {
            sqlx::query(&format!("UPDATE {table} SET pinned = ? WHERE account = ?"))
                .bind(pinned as i64)
                .bind(account.as_slice())
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Used bytes of the database (excluding free pages).
    pub async fn used_bytes(&self) -> anyhow::Result<u64> {
        let pages: i64 = sqlx::query_scalar("PRAGMA page_count").fetch_one(&self.pool).await?;
        let free: i64 = sqlx::query_scalar("PRAGMA freelist_count").fetch_one(&self.pool).await?;
        let size: i64 = sqlx::query_scalar("PRAGMA page_size").fetch_one(&self.pool).await?;
        Ok(((pages - free).max(0) * size) as u64)
    }

    /// Startup integrity of stored bytecode (plan C-6): every row hashes to
    /// its key. Returns the keys that do not, and how many rows were checked.
    pub async fn check_codes(&self) -> anyhow::Result<(Vec<B256>, usize)> {
        let rows: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as("SELECT hash, code FROM flat_code").fetch_all(&self.pool).await?;
        let bad = rows.iter()
            .filter(|(hash, code)| alloy_primitives::keccak256(code).as_slice() != hash.as_slice())
            .map(|(hash, _)| B256::from_slice(hash))
            .collect();
        Ok((bad, rows.len()))
    }

    /// Held accounts of the current epoch by lifecycle state.
    pub async fn lifecycle_states(&self) -> anyhow::Result<LifecycleStates> {
        let rows: Vec<(i64, Option<i64>, i64)> = sqlx::query_as(
            "SELECT CASE WHEN balance IS NULL OR nonce IS NULL OR code_hash IS NULL THEN 2
                         WHEN balance = ?1 AND nonce = 0 AND code_hash = ?2 THEN 0 ELSE 1 END AS kind,
                    presence, COUNT(*)
             FROM flat_accounts WHERE epoch = ?3 GROUP BY kind, presence")
            .bind(word(U256::ZERO))
            .bind(alloy_primitives::KECCAK256_EMPTY.as_slice())
            .bind(self.epoch())
            .fetch_all(&self.pool)
            .await?;
        let mut states = LifecycleStates::default();
        for (kind, presence, count) in rows {
            match (kind, read_presence(presence)) {
                (_, Some(Presence::Indeterminate)) => states.indeterminate += count,
                (1, _) => states.present_nonempty += count,
                (0, Some(Presence::Absent)) => states.absent += count,
                (0, Some(Presence::Present)) => states.present_empty += count,
                (0, None) => states.empty_unrecorded += count,
                _ => states.partial += count,
            }
        }
        Ok(states)
    }

    /// Rows of the current epoch: accounts, slots, and codes.
    pub async fn row_counts(&self) -> anyhow::Result<(i64, i64, i64)> {
        let epoch = self.epoch();
        let accounts = sqlx::query_scalar("SELECT count(*) FROM flat_accounts WHERE epoch = ?")
            .bind(epoch)
            .fetch_one(&self.pool)
            .await?;
        let slots = sqlx::query_scalar("SELECT count(*) FROM flat_storage WHERE epoch = ?")
            .bind(epoch)
            .fetch_one(&self.pool)
            .await?;
        let codes = sqlx::query_scalar("SELECT count(*) FROM flat_code").fetch_one(&self.pool).await?;
        Ok((accounts, slots, codes))
    }

    /// Applies a cache change for a committed write and bumps the generation.
    fn after_write(&self, change: impl FnOnce(&mut Cache)) {
        let mut cache = self.cache.lock().unwrap();
        change(&mut cache);
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    fn touch(&self, apply: impl FnOnce(&mut Touched)) {
        let mut touched = self.touched.lock().unwrap();
        if touched.accounts.len() + touched.slots.len() + touched.codes.len() < TOUCHED_LIMIT {
            apply(&mut touched);
        }
    }

    /// Writes `diff` at the current epoch (rules as in the memory model),
    /// with multi-row statements.
    async fn merge(&self, tx: &mut Transaction<'_, Sqlite>, diff: &StateDiff, epoch: i64) -> anyhow::Result<()> {
        for key in &diff.complete {
            anyhow::ensure!(diff.anchors.contains_key(key), "coverage without authenticated anchor");
            sqlx::query("DELETE FROM flat_storage WHERE account = ?")
                .bind(key.as_slice()).execute(&mut **tx).await?;
        }
        for key in &diff.wiped {
            sqlx::query("DELETE FROM flat_regions WHERE account = ?")
                .bind(key.as_slice()).execute(&mut **tx).await?;
        }
        for (key, anchor) in &diff.anchors {
            sqlx::query("INSERT INTO flat_regions(account, anchor, complete, epoch) VALUES (?, ?, ?, ?)
                ON CONFLICT(account) DO UPDATE SET anchor = excluded.anchor,
                complete = MAX(excluded.complete, CASE WHEN flat_regions.epoch = excluded.epoch THEN flat_regions.complete ELSE 0 END),
                epoch = excluded.epoch")
                .bind(key.as_slice()).bind(serde_json::to_vec(anchor)?)
                .bind(diff.complete.contains(key) as i64).bind(epoch).execute(&mut **tx).await?;
        }
        // Rule 6: a hidden account's row is dropped unless a fact
        // established it at this block (then it is in `accounts` below).
        let pinned = self.pinned.lock().unwrap().clone();
        let stamp = now();
        // Its values are forgotten; the row stays as the record that its presence is indeterminate (rule 7).
        for key in diff.unknown_accounts.iter().filter(|key| !diff.accounts.contains_key(*key)) {
            sqlx::query("DELETE FROM flat_accounts WHERE account = ?")
                .bind(key.as_slice()).execute(&mut **tx).await?;
            sqlx::query("INSERT INTO flat_accounts(account, epoch, pinned, last_used, presence) VALUES (?, ?, ?, ?, ?)")
                .bind(key.as_slice()).bind(epoch).bind(pinned.contains(key) as i64).bind(stamp)
                .bind(presence_code(Presence::Indeterminate)).execute(&mut **tx).await?;
        }
        let wiped: Vec<&B256> = diff.wiped.iter().collect();
        for chunk in wiped.chunks(ROWS_PER_STATEMENT) {
            let mut query = QueryBuilder::<Sqlite>::new("DELETE FROM flat_storage WHERE account IN (");
            let mut list = query.separated(", ");
            for key in chunk {
                list.push_bind(key.as_slice());
            }
            list.push_unseparated(")");
            query.build().execute(&mut **tx).await?;
        }
        type AccountRow<'a> = (&'a B256, Option<Vec<u8>>, Option<i64>, Option<Vec<u8>>, i64, Option<i64>);
        let accounts = diff
            .accounts
            .iter()
            .map(|(key, fields)| {
                anyhow::Ok((
                    key,
                    fields.balance.map(word),
                    fields.nonce.map(i64::try_from).transpose()?,
                    fields.code_hash.map(|hash| hash.to_vec()),
                    pinned.contains(key) as i64,
                    diff.presence.get(key).map(|presence| presence_code(*presence)),
                ))
            })
            .collect::<anyhow::Result<Vec<AccountRow>>>()?;
        for chunk in accounts.chunks(ROWS_PER_STATEMENT) {
            let mut query = QueryBuilder::<Sqlite>::new(
                "INSERT INTO flat_accounts(account, balance, nonce, code_hash, epoch, pinned, last_used, presence) ",
            );
            query.push_values(chunk, |mut row, (key, balance, nonce, code_hash, pinned, presence)| {
                row.push_bind(key.as_slice())
                    .push_bind(balance.clone())
                    .push_bind(*nonce)
                    .push_bind(code_hash.clone())
                    .push_bind(epoch)
                    .push_bind(*pinned)
                    .push_bind(stamp)
                    .push_bind(*presence);
            });
            // Fields the diff does not set keep the stored value, but only if
            // that value is from the current epoch.
            query.push(
                " ON CONFLICT(account) DO UPDATE SET
                   balance = COALESCE(excluded.balance, CASE WHEN flat_accounts.epoch = excluded.epoch THEN flat_accounts.balance END),
                   nonce = COALESCE(excluded.nonce, CASE WHEN flat_accounts.epoch = excluded.epoch THEN flat_accounts.nonce END),
                   code_hash = COALESCE(excluded.code_hash, CASE WHEN flat_accounts.epoch = excluded.epoch THEN flat_accounts.code_hash END),
                   presence = COALESCE(excluded.presence, CASE WHEN flat_accounts.epoch = excluded.epoch AND flat_accounts.presence <> 2 THEN flat_accounts.presence END),
                   epoch = excluded.epoch, pinned = excluded.pinned, last_used = excluded.last_used",
            );
            query.build().execute(&mut **tx).await?;
        }
        // An account evidence established where the block had hidden it, with no marker of its own: the
        // stored marker no longer describes it.
        let cleared: Vec<&B256> = diff.unknown_accounts.iter()
            .filter(|key| diff.accounts.contains_key(*key) && !diff.presence.contains_key(*key))
            .collect();
        // Markers of accounts the diff decides without changing a field (a verified-absent account that a
        // block lists and leaves alone, for one). Only held rows take one.
        let mut marked: HashMap<i64, Vec<&B256>> = HashMap::new();
        for (key, presence) in diff.presence.iter().filter(|(key, _)| !diff.accounts.contains_key(*key) && !diff.unknown_accounts.contains(*key)) {
            marked.entry(presence_code(*presence)).or_default().push(key);
        }
        for (code, keys) in std::iter::once((None, cleared)).chain(marked.into_iter().map(|(code, keys)| (Some(code), keys))) {
            for chunk in keys.chunks(ROWS_PER_STATEMENT) {
                let mut query = QueryBuilder::<Sqlite>::new("UPDATE flat_accounts SET presence = ");
                query.push_bind(code).push(" WHERE epoch = ").push_bind(epoch).push(" AND account IN (");
                let mut list = query.separated(", ");
                for key in chunk {
                    list.push_bind(key.as_slice());
                }
                list.push_unseparated(")");
                query.build().execute(&mut **tx).await?;
            }
        }
        let slots: Vec<(&B256, &B256, &U256)> = diff
            .storage
            .iter()
            .flat_map(|(key, slots)| slots.iter().map(move |(slot, value)| (key, slot, value)))
            .collect();
        for chunk in slots.chunks(ROWS_PER_STATEMENT) {
            let mut query = QueryBuilder::<Sqlite>::new(
                "INSERT INTO flat_storage(account, slot, value, epoch, pinned, last_used) ",
            );
            query.push_values(chunk, |mut row, (key, slot, value)| {
                row.push_bind(key.as_slice())
                    .push_bind(slot.as_slice())
                    .push_bind(word(**value))
                    .push_bind(epoch)
                    .push_bind(pinned.contains(*key) as i64)
                    .push_bind(stamp);
            });
            query.push(
                " ON CONFLICT(account, slot) DO UPDATE SET value = excluded.value, epoch = excluded.epoch,
                   pinned = excluded.pinned, last_used = excluded.last_used",
            );
            query.build().execute(&mut **tx).await?;
        }
        let codes: Vec<(&B256, &Bytes)> = diff.codes.iter().collect();
        for chunk in codes.chunks(ROWS_PER_STATEMENT) {
            let mut query = QueryBuilder::<Sqlite>::new("INSERT OR IGNORE INTO flat_code(hash, code, last_used) ");
            query.push_values(chunk, |mut row, (hash, code)| {
                row.push_bind(hash.as_slice()).push_bind(code.as_ref()).push_bind(stamp);
            });
            query.build().execute(&mut **tx).await?;
        }
        Ok(())
    }

    /// Last-use times collected since the previous flatten, a few hundred
    /// rows per statement.
    async fn flush_touched(&self, tx: &mut Transaction<'_, Sqlite>) -> anyhow::Result<()> {
        let touched = std::mem::take(&mut *self.touched.lock().unwrap());
        let stamp = now();
        for (table, column, keys) in [
            ("flat_accounts", "account", touched.accounts.into_iter().collect::<Vec<_>>()),
            ("flat_code", "hash", touched.codes.into_iter().collect::<Vec<_>>()),
        ] {
            for chunk in keys.chunks(ROWS_PER_STATEMENT) {
                let mut query = QueryBuilder::<Sqlite>::new(format!("UPDATE {table} SET last_used = "));
                query.push_bind(stamp);
                query.push(format!(" WHERE {column} IN ("));
                let mut list = query.separated(", ");
                for key in chunk {
                    list.push_bind(key.as_slice());
                }
                list.push_unseparated(")");
                query.build().execute(&mut **tx).await?;
            }
        }
        let slots: Vec<(B256, B256)> = touched.slots.into_iter().collect();
        for chunk in slots.chunks(ROWS_PER_STATEMENT) {
            let mut query = QueryBuilder::<Sqlite>::new("UPDATE flat_storage SET last_used = ");
            query.push_bind(stamp);
            query.push(" WHERE (account, slot) IN (");
            query.push_values(chunk, |mut row, (key, slot)| {
                row.push_bind(key.as_slice()).push_bind(slot.as_slice());
            });
            query.push(")");
            query.build().execute(&mut **tx).await?;
        }
        Ok(())
    }

    /// Deletes a batch of rows left from earlier epochs, while any remain.
    async fn delete_stale(&self, tx: &mut Transaction<'_, Sqlite>, epoch: i64) -> anyhow::Result<()> {
        if !self.stale.load(Ordering::Relaxed) {
            return Ok(());
        }
        sqlx::query("DELETE FROM flat_regions WHERE epoch < ?").bind(epoch).execute(&mut **tx).await?;
        let slots = sqlx::query(
            "DELETE FROM flat_storage WHERE (account, slot) IN
             (SELECT account, slot FROM flat_storage WHERE epoch < ? LIMIT ?)",
        )
        .bind(epoch)
        .bind(STALE_BATCH)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        let accounts = sqlx::query(
            "DELETE FROM flat_accounts WHERE account IN
             (SELECT account FROM flat_accounts WHERE epoch < ? LIMIT ?)",
        )
        .bind(epoch)
        .bind(STALE_BATCH)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        if slots == 0 && accounts == 0 {
            self.stale.store(false, Ordering::Relaxed);
        }
        self.stats
            .stale_rows_deleted
            .fetch_add(slots + accounts, Ordering::Relaxed);
        Ok(())
    }

    /// Evicts unpinned rows, least recently used first, until within budget.
    pub async fn evict(&self) -> anyhow::Result<u64> {
        let mut evicted = 0;
        for _ in 0..64 {
            if self.used_bytes().await? <= self.budget_bytes {
                break;
            }
            let _guard = self.writer.lock().await;
            let mut tx = self.pool.begin().await?;
            let mut removed = 0;
            // Coverage is all-or-nothing: evicting a single leaf must never
            // turn an unknown slot into a claimed zero.
            sqlx::query("DELETE FROM flat_regions").execute(&mut *tx).await?;
            // (key to match, columns to select): a row value needs both columns.
            for (table, key, columns) in [
                ("flat_storage", "(account, slot)", "account, slot"),
                ("flat_accounts", "account", "account"),
            ] {
                removed += sqlx::query(&format!(
                    "DELETE FROM {table} WHERE {key} IN (SELECT {columns} FROM {table} WHERE pinned = 0 ORDER BY last_used LIMIT ?)"
                ))
                .bind(EVICT_BATCH)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            }
            // Code of pinned (watched) accounts stays with their rows.
            removed += sqlx::query(
                "DELETE FROM flat_code WHERE hash IN (SELECT hash FROM flat_code WHERE hash NOT IN
                 (SELECT code_hash FROM flat_accounts WHERE pinned = 1 AND code_hash IS NOT NULL)
                 ORDER BY last_used LIMIT ?)",
            )
            .bind(EVICT_BATCH / 10)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            tx.commit().await?;
            // The read cache stays: an evicted key's cached value is still the
            // disk block's value (flattens forget changed keys), and a key
            // read again from disk is simply unknown.
            evicted += removed;
            if removed == 0 {
                break; // only pinned rows left
            }
        }
        self.stats.evicted_rows.fetch_add(evicted, Ordering::Relaxed);
        Ok(evicted)
    }

    #[cfg(test)]
    pub fn fail_next_commit(&self) {
        self.fail_before_commit.store(true, Ordering::SeqCst);
    }

    #[cfg(test)]
    fn should_fail(&self) -> bool {
        self.fail_before_commit.swap(false, Ordering::SeqCst)
    }

    #[cfg(not(test))]
    fn should_fail(&self) -> bool {
        false
    }
}

#[async_trait::async_trait]
impl DiskState for FlatStore {
    fn block(&self) -> Option<Head> {
        self.meta.lock().unwrap().block
    }

    fn epoch(&self) -> i64 {
        FlatStore::epoch(self)
    }

    async fn account(&self, key: B256) -> anyhow::Result<Option<AccountFields>> {
        if let Some(cached) = self.cache.lock().unwrap().accounts.get(&key) {
            self.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(*cached);
        }
        let generation = self.generation.load(Ordering::SeqCst);
        let epoch = self.epoch();
        let row = sqlx::query("SELECT balance, nonce, code_hash FROM flat_accounts WHERE account = ? AND epoch = ?")
            .bind(key.as_slice())
            .bind(epoch)
            .fetch_optional(&self.pool)
            .await?;
        self.stats.disk_reads.fetch_add(1, Ordering::Relaxed);
        let fields = match row {
            None => None,
            Some(row) => Some(AccountFields {
                balance: row.get::<Option<Vec<u8>>, _>("balance").map(|b| read_word(&b)).transpose()?,
                nonce: row.get::<Option<i64>, _>("nonce").map(u64::try_from).transpose()?,
                code_hash: row.get::<Option<Vec<u8>>, _>("code_hash").map(|h| read_hash(&h)).transpose()?,
            })
            // A row holding only a presence marker holds no value.
            .filter(|fields| !fields.is_empty()),
        };
        if fields.is_some() {
            self.touch(|t| {
                t.accounts.insert(key);
            });
        }
        let mut cache = self.cache.lock().unwrap();
        if self.generation.load(Ordering::SeqCst) == generation {
            cache.make_room();
            cache.accounts.insert(key, fields);
            cache.entries += 1;
        }
        Ok(fields)
    }

    async fn presence(&self, key: B256) -> anyhow::Result<Option<Presence>> {
        let code: Option<Option<i64>> = sqlx::query_scalar("SELECT presence FROM flat_accounts WHERE account = ? AND epoch = ?")
            .bind(key.as_slice())
            .bind(self.epoch())
            .fetch_optional(&self.pool)
            .await?;
        self.stats.disk_reads.fetch_add(1, Ordering::Relaxed);
        Ok(read_presence(code.flatten()))
    }

    async fn storage(&self, account: B256, slot: B256) -> anyhow::Result<Option<U256>> {
        if let Some(cached) = self.cache.lock().unwrap().storage.get(&account).and_then(|s| s.get(&slot)) {
            self.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(*cached);
        }
        let generation = self.generation.load(Ordering::SeqCst);
        let epoch = self.epoch();
        // One SQL snapshot for leaf + coverage, including during eviction.
        let value: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT COALESCE(
                (SELECT value FROM flat_storage WHERE account = ?1 AND slot = ?2 AND epoch = ?3),
                (SELECT zeroblob(32) FROM flat_regions WHERE account = ?1 AND epoch = ?3 AND complete = 1))")
                .bind(account.as_slice())
                .bind(slot.as_slice())
                .bind(epoch)
                .fetch_one(&self.pool)
                .await?;
        self.stats.disk_reads.fetch_add(1, Ordering::Relaxed);
        let value = value.map(|v| read_word(&v)).transpose()?;
        if value.is_some() {
            self.touch(|t| {
                t.slots.insert((account, slot));
            });
        }
        let mut cache = self.cache.lock().unwrap();
        if self.generation.load(Ordering::SeqCst) == generation {
            cache.make_room();
            cache.storage.entry(account).or_default().insert(slot, value);
            cache.entries += 1;
        }
        Ok(value)
    }

    async fn code(&self, hash: B256) -> anyhow::Result<Option<Bytes>> {
        if let Some(code) = self.codes.lock().unwrap().codes.get(&hash).cloned() {
            self.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
            self.touch(|t| {
                t.codes.insert(hash);
            });
            return Ok(Some(code));
        }
        let code: Option<Vec<u8>> = sqlx::query_scalar("SELECT code FROM flat_code WHERE hash = ?")
            .bind(hash.as_slice())
            .fetch_optional(&self.pool)
            .await?;
        self.stats.disk_reads.fetch_add(1, Ordering::Relaxed);
        let code = code.map(Bytes::from);
        if let Some(code) = &code {
            self.touch(|t| {
                t.codes.insert(hash);
            });
            let mut codes = self.codes.lock().unwrap();
            if codes.bytes + code.len() > CODE_CACHE_BYTES {
                *codes = CodeCache::default();
            }
            codes.bytes += code.len();
            codes.codes.insert(hash, code.clone());
        }
        Ok(code)
    }

    async fn flatten(&self, head: Head, diff: &StateDiff) -> anyhow::Result<()> {
        {
            let _guard = self.writer.lock().await;
            let epoch = self.epoch();
            anyhow::ensure!(
                self.block().is_some_and(|block| block.hash == head.parent),
                "flatten of block {} does not extend the disk block",
                head.number
            );
            let mut tx = self.pool.begin().await?;
            self.merge(&mut tx, diff, epoch).await?;
            sqlx::query("UPDATE flat_meta SET number = ?, hash = ?, parent = ? WHERE id = 1")
                .bind(i64::try_from(head.number)?)
                .bind(head.hash.as_slice())
                .bind(head.parent.as_slice())
                .execute(&mut *tx)
                .await?;
            self.flush_touched(&mut tx).await?;
            self.delete_stale(&mut tx, epoch).await?;
            if self.should_fail() {
                anyhow::bail!("injected failure before commit");
            }
            tx.commit().await?;
            self.meta.lock().unwrap().block = Some(head);
            self.after_write(|cache| cache.forget(diff));
            self.stats.flattens.fetch_add(1, Ordering::Relaxed);
        }
        self.evict().await?;
        Ok(())
    }

    async fn reset(&self, anchor: Head) -> anyhow::Result<()> {
        let _guard = self.writer.lock().await;
        let epoch = self.epoch() + 1;
        sqlx::query("UPDATE flat_meta SET epoch = ?, number = ?, hash = ?, parent = ? WHERE id = 1")
            .bind(epoch)
            .bind(i64::try_from(anchor.number)?)
            .bind(anchor.hash.as_slice())
            .bind(anchor.parent.as_slice())
            .execute(&self.pool)
            .await?;
        *self.meta.lock().unwrap() = Meta {
            block: Some(anchor),
            epoch,
        };
        self.after_write(|cache| *cache = Cache::default());
        *self.touched.lock().unwrap() = Touched::default();
        self.stale.store(true, Ordering::Relaxed);
        Ok(())
    }

    async fn learn(&self, at: B256, facts: &StateDiff) -> anyhow::Result<bool> {
        let _guard = self.writer.lock().await;
        if !self.block().is_some_and(|block| block.hash == at) {
            return Ok(false);
        }
        let epoch = self.epoch();
        let mut tx = self.pool.begin().await?;
        self.merge(&mut tx, facts, epoch).await?;
        if self.should_fail() {
            anyhow::bail!("injected failure before commit");
        }
        tx.commit().await?;
        self.after_write(|cache| cache.forget(facts));
        Ok(true)
    }

    async fn store_code(&self, code: Bytes) -> anyhow::Result<()> {
        let _guard = self.writer.lock().await;
        sqlx::query("INSERT OR IGNORE INTO flat_code(hash, code, last_used) VALUES (?, ?, ?)")
            .bind(keccak256(&code).as_slice())
            .bind(code.as_ref())
            .bind(now())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn complete(&self, account: B256) -> anyhow::Result<bool> {
        let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM flat_regions WHERE account = ? AND epoch = ? AND complete = 1")
            .bind(account.as_slice())
            .bind(self.epoch())
            .fetch_optional(&self.pool)
            .await?;
        Ok(found.is_some())
    }
}

/// Random rows of the disk layer, for integrity audits of held state.
impl FlatStore {
    /// The first key at or after a random point (wrapping around), so audits
    /// sample held rows without scanning the table.
    async fn random_row(&self, query: &str, wrapped: &str) -> anyhow::Result<Option<sqlx::sqlite::SqliteRow>> {
        let start: [u8; 32] = rand::random();
        let epoch = self.epoch();
        let row = sqlx::query(query).bind(epoch).bind(start.as_slice()).fetch_optional(&self.pool).await?;
        if row.is_some() {
            return Ok(row);
        }
        Ok(sqlx::query(wrapped).bind(epoch).fetch_optional(&self.pool).await?)
    }

    /// A random held account (hashed key).
    pub async fn random_account(&self) -> anyhow::Result<Option<B256>> {
        let row = self.random_row(
            "SELECT account FROM flat_accounts WHERE epoch = ? AND account >= ? ORDER BY account LIMIT 1",
            "SELECT account FROM flat_accounts WHERE epoch = ? ORDER BY account LIMIT 1",
        ).await?;
        row.map(|row| read_hash(&row.get::<Vec<u8>, _>("account"))).transpose()
    }

    /// A random held slot (hashed account, hashed slot).
    pub async fn random_slot(&self) -> anyhow::Result<Option<(B256, B256)>> {
        let row = self.random_row(
            "SELECT account, slot FROM flat_storage WHERE epoch = ? AND account >= ? ORDER BY account, slot LIMIT 1",
            "SELECT account, slot FROM flat_storage WHERE epoch = ? ORDER BY account, slot LIMIT 1",
        ).await?;
        row.map(|row| anyhow::Ok((read_hash(&row.get::<Vec<u8>, _>("account"))?, read_hash(&row.get::<Vec<u8>, _>("slot"))?)))
            .transpose()
    }

    /// A random account whose complete storage is held.
    pub async fn random_complete_account(&self) -> anyhow::Result<Option<B256>> {
        let row = self.random_row(
            "SELECT account FROM flat_regions WHERE epoch = ? AND complete = 1 AND account >= ? ORDER BY account LIMIT 1",
            "SELECT account FROM flat_regions WHERE epoch = ? AND complete = 1 ORDER BY account LIMIT 1",
        ).await?;
        row.map(|row| read_hash(&row.get::<Vec<u8>, _>("account"))).transpose()
    }

    /// Up to `limit` stored slots of `account` at the disk block (zero-value
    /// rows included: a BAL write of zero is a known zero).
    pub async fn slots_of(&self, account: B256, limit: usize) -> anyhow::Result<Vec<(B256, U256)>> {
        let rows = sqlx::query("SELECT slot, value FROM flat_storage WHERE account = ? AND epoch = ? ORDER BY slot LIMIT ?")
            .bind(account.as_slice())
            .bind(self.epoch())
            .bind(i64::try_from(limit)?)
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|row| Ok((read_hash(&row.get::<Vec<u8>, _>("slot"))?, read_word(&row.get::<Vec<u8>, _>("value"))?)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layers::{Account, LayerTree, account_key, tests::property_check};
    use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

    fn temp_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("flat-{}.sqlite3", rand::random::<u64>()))
    }

    async fn pool(path: &std::path::Path) -> SqlitePool {
        SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(path)
                    .create_if_missing(true)
                    .journal_mode(SqliteJournalMode::Wal)
                    .busy_timeout(std::time::Duration::from_secs(5)),
            )
            .await
            .unwrap()
    }

    async fn store(path: &std::path::Path, budget: u64) -> FlatStore {
        FlatStore::open(pool(path).await, Default::default(), 11155111, budget, HashSet::new())
            .await
            .unwrap()
    }

    fn head(number: u64) -> Head {
        let hash = |n: u64| B256::from(U256::from(n + 1_000));
        Head {
            number,
            hash: hash(number),
            parent: hash(number.wrapping_sub(1)),
        }
    }

    fn slots(account: B256, values: &[(u64, u64)]) -> StateDiff {
        let mut diff = StateDiff::default();
        for (slot, value) in values {
            diff.storage
                .entry(account)
                .or_default()
                .insert(B256::from(U256::from(*slot)), U256::from(*value));
        }
        diff
    }

    fn cleanup(path: &std::path::Path) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    #[tokio::test]
    async fn complete_coverage_persists_heals_and_is_invalidated_by_wipes() {
        let path = temp_path();
        let key = B256::repeat_byte(3);
        {
            let disk = store(&path, u64::MAX).await;
            disk.reset(head(10)).await.unwrap();
            let mut facts = slots(key, &[(1,7)]);
            facts.anchors.insert(key, crate::layers::StorageAnchor { number:10,block_hash:head(10).hash,
                state_root:B256::repeat_byte(42),storage_root:B256::repeat_byte(43) });
            facts.complete.insert(key);
            assert!(disk.learn(head(10).hash,&facts).await.unwrap());
            assert_eq!(disk.storage(key,B256::from(U256::from(2))).await.unwrap(),Some(U256::ZERO));
            disk.flatten(head(11),&slots(key,&[(1,0),(2,9)])).await.unwrap();
        }
        {
            let disk = store(&path,u64::MAX).await;
            assert_eq!(disk.storage(key,B256::from(U256::from(1))).await.unwrap(),Some(U256::ZERO));
            assert_eq!(disk.storage(key,B256::from(U256::from(2))).await.unwrap(),Some(U256::from(9)));
            assert_eq!(disk.storage(key,B256::from(U256::from(3))).await.unwrap(),Some(U256::ZERO));
            let mut wipe = StateDiff::default(); wipe.wiped.insert(key);
            disk.flatten(head(12),&wipe).await.unwrap();
            assert_eq!(disk.storage(key,B256::from(U256::from(2))).await.unwrap(),None);
            assert_eq!(disk.storage(key,B256::from(U256::from(3))).await.unwrap(),None);
        }
        cleanup(&path);
    }

    #[tokio::test]
    async fn property_holds_on_the_sqlite_disk_layer() {
        let paths = std::sync::Mutex::new(Vec::new());
        property_check(10, |_| {
            let path = temp_path();
            paths.lock().unwrap().push(path.clone());
            async move { Arc::new(store(&path, u64::MAX).await) as Arc<dyn DiskState> }
        })
        .await;
        for path in paths.into_inner().unwrap() {
            cleanup(&path);
        }
    }

    #[tokio::test]
    async fn data_block_and_epoch_survive_a_reopen_and_other_chains_are_refused() {
        let path = temp_path();
        let account = account_key(alloy_primitives::Address::repeat_byte(1));
        {
            let store = store(&path, u64::MAX).await;
            store.reset(head(10)).await.unwrap();
            let mut diff = slots(account, &[(1, 11)]);
            diff.accounts.insert(account, Account { balance: U256::from(5), nonce: 2, code_hash: B256::repeat_byte(3) }.into());
            store.flatten(head(11), &diff).await.unwrap();
            store.pool.close().await;
        }
        let reopened = store(&path, u64::MAX).await;
        assert_eq!(reopened.block(), Some(head(11)));
        assert_eq!(reopened.epoch(), 1);
        assert_eq!(reopened.storage(account, B256::from(U256::from(1))).await.unwrap(), Some(U256::from(11)));
        assert_eq!(reopened.account(account).await.unwrap().unwrap().nonce, Some(2));
        let other = FlatStore::open(reopened.pool.clone(), Default::default(), 1, u64::MAX, HashSet::new()).await;
        assert!(other.is_err(), "flat state of another chain must not be opened");
        reopened.pool.close().await;
        cleanup(&path);
    }

    #[tokio::test]
    async fn a_reset_hides_older_rows_at_once_and_flattens_delete_them() {
        let path = temp_path();
        let store = store(&path, u64::MAX).await;
        let account = account_key(alloy_primitives::Address::repeat_byte(2));
        store.reset(head(10)).await.unwrap();
        store.flatten(head(11), &slots(account, &[(1, 1), (2, 2)])).await.unwrap();
        assert_eq!(store.storage(account, B256::from(U256::from(1))).await.unwrap(), Some(U256::from(1)));
        store.reset(head(50)).await.unwrap();
        // Unknown immediately, cache included.
        assert_eq!(store.storage(account, B256::from(U256::from(1))).await.unwrap(), None);
        assert_eq!(store.row_counts().await.unwrap().1, 0);
        store.flatten(head(51), &StateDiff::default()).await.unwrap();
        assert!(store.stats.stale_rows_deleted.load(Ordering::Relaxed) >= 2);
        store.pool.close().await;
        cleanup(&path);
    }

    #[tokio::test]
    async fn a_failed_flatten_changes_nothing() {
        let path = temp_path();
        let store = store(&path, u64::MAX).await;
        let account = account_key(alloy_primitives::Address::repeat_byte(3));
        store.reset(head(10)).await.unwrap();
        store.flatten(head(11), &slots(account, &[(1, 1)])).await.unwrap();
        store.fail_next_commit();
        assert!(store.flatten(head(12), &slots(account, &[(1, 2)])).await.is_err());
        assert_eq!(store.block(), Some(head(11)));
        assert_eq!(store.storage(account, B256::from(U256::from(1))).await.unwrap(), Some(U256::from(1)));
        // And the same flatten succeeds afterwards.
        store.flatten(head(12), &slots(account, &[(1, 2)])).await.unwrap();
        assert_eq!(store.storage(account, B256::from(U256::from(1))).await.unwrap(), Some(U256::from(2)));
        store.pool.close().await;
        cleanup(&path);
    }

    /// A diff that makes `account` complete at `block`, with `values` as its slots.
    fn complete_diff(account: B256, block: Head, values: &[(u64, u64)]) -> StateDiff {
        let mut diff = slots(account, values);
        diff.anchors.insert(account, crate::layers::StorageAnchor {
            number: block.number,
            block_hash: block.hash,
            state_root: B256::repeat_byte(42),
            storage_root: B256::repeat_byte(43),
        });
        diff.complete.insert(account);
        diff
    }

    /// Reopens the file as a restart would, dropping every in-memory structure.
    async fn crash_and_reopen(store: FlatStore, path: &std::path::Path) -> FlatStore {
        store.pool.close().await;
        drop(store);
        self::store(path, u64::MAX).await
    }

    #[tokio::test]
    async fn a_crash_before_the_flatten_commit_leaves_neither_slots_nor_completeness() {
        let path = temp_path();
        let account = account_key(alloy_primitives::Address::repeat_byte(7));
        let first = store(&path, u64::MAX).await;
        first.reset(head(10)).await.unwrap();
        first.fail_next_commit();
        assert!(first.flatten(head(11), &complete_diff(account, head(11), &[(1, 1), (2, 2)])).await.is_err());
        let reopened = crash_and_reopen(first, &path).await;
        assert_eq!(reopened.block(), Some(head(10)));
        assert!(!reopened.complete(account).await.unwrap());
        assert_eq!(reopened.storage(account, B256::from(U256::from(1))).await.unwrap(), None);
        // The same flatten afterwards makes both durable together.
        reopened.flatten(head(11), &complete_diff(account, head(11), &[(1, 1), (2, 2)])).await.unwrap();
        let again = crash_and_reopen(reopened, &path).await;
        assert!(again.complete(account).await.unwrap());
        assert_eq!(again.storage(account, B256::from(U256::from(2))).await.unwrap(), Some(U256::from(2)));
        again.pool.close().await;
        cleanup(&path);
    }

    #[tokio::test]
    async fn a_crash_before_a_learn_commit_never_leaves_completeness_without_its_slots() {
        let path = temp_path();
        let account = account_key(alloy_primitives::Address::repeat_byte(8));
        let first = store(&path, u64::MAX).await;
        first.reset(head(10)).await.unwrap();
        first.fail_next_commit();
        assert!(first.learn(head(10).hash, &complete_diff(account, head(10), &[(1, 5)])).await.is_err());
        let reopened = crash_and_reopen(first, &path).await;
        assert!(!reopened.complete(account).await.unwrap());
        assert_eq!(reopened.storage(account, B256::from(U256::from(1))).await.unwrap(), None);
        assert!(reopened.learn(head(10).hash, &complete_diff(account, head(10), &[(1, 5)])).await.unwrap());
        let again = crash_and_reopen(reopened, &path).await;
        assert!(again.complete(account).await.unwrap());
        assert_eq!(again.storage(account, B256::from(U256::from(1))).await.unwrap(), Some(U256::from(5)));
        again.pool.close().await;
        cleanup(&path);
    }

    #[tokio::test]
    async fn a_wipe_that_fails_to_commit_keeps_coverage_and_one_that_commits_ends_it() {
        let path = temp_path();
        let account = account_key(alloy_primitives::Address::repeat_byte(9));
        let first = store(&path, u64::MAX).await;
        first.reset(head(10)).await.unwrap();
        first.flatten(head(11), &complete_diff(account, head(11), &[(1, 1)])).await.unwrap();
        let mut wipe = StateDiff::default();
        wipe.wiped.insert(account);
        first.fail_next_commit();
        assert!(first.flatten(head(12), &wipe).await.is_err());
        let reopened = crash_and_reopen(first, &path).await;
        assert_eq!(reopened.block(), Some(head(11)));
        assert!(reopened.complete(account).await.unwrap());
        assert_eq!(reopened.storage(account, B256::from(U256::from(1))).await.unwrap(), Some(U256::from(1)));
        reopened.flatten(head(12), &wipe).await.unwrap();
        let again = crash_and_reopen(reopened, &path).await;
        assert!(!again.complete(account).await.unwrap());
        assert_eq!(again.storage(account, B256::from(U256::from(1))).await.unwrap(), None);
        again.pool.close().await;
        cleanup(&path);
    }

    #[tokio::test]
    async fn a_reset_is_atomic_and_hides_older_completeness_after_a_restart() {
        let path = temp_path();
        let account = account_key(alloy_primitives::Address::repeat_byte(10));
        let first = store(&path, u64::MAX).await;
        first.reset(head(10)).await.unwrap();
        first.flatten(head(11), &complete_diff(account, head(11), &[(1, 1)])).await.unwrap();
        first.reset(head(500)).await.unwrap();
        let reopened = crash_and_reopen(first, &path).await;
        assert_eq!(reopened.block(), Some(head(500)));
        assert!(!reopened.complete(account).await.unwrap(), "coverage of an older epoch is not coverage");
        assert_eq!(reopened.storage(account, B256::from(U256::from(1))).await.unwrap(), None);
        reopened.pool.close().await;
        cleanup(&path);
    }

    #[tokio::test]
    async fn cached_reads_follow_writes_and_wipes() {
        let path = temp_path();
        let store = store(&path, u64::MAX).await;
        let account = account_key(alloy_primitives::Address::repeat_byte(4));
        let slot = B256::from(U256::from(1));
        store.reset(head(10)).await.unwrap();
        // Cached as unknown, then written.
        assert_eq!(store.storage(account, slot).await.unwrap(), None);
        store.flatten(head(11), &slots(account, &[(1, 7)])).await.unwrap();
        assert_eq!(store.storage(account, slot).await.unwrap(), Some(U256::from(7)));
        assert_eq!(store.storage(account, slot).await.unwrap(), Some(U256::from(7)));
        assert!(store.stats.cache_hits.load(Ordering::Relaxed) >= 1);
        let mut wipe = StateDiff::default();
        wipe.wiped.insert(account);
        store.flatten(head(12), &wipe).await.unwrap();
        assert_eq!(store.storage(account, slot).await.unwrap(), None);
        // A learned fact at the disk block is visible at once.
        assert!(store.learn(head(12).hash, &slots(account, &[(1, 9)])).await.unwrap());
        assert_eq!(store.storage(account, slot).await.unwrap(), Some(U256::from(9)));
        assert!(!store.learn(head(11).hash, &slots(account, &[(1, 1)])).await.unwrap());
        store.pool.close().await;
        cleanup(&path);
    }

    #[tokio::test]
    async fn presence_markers_persist_are_replaced_and_survive_a_reopen() {
        let path = temp_path();
        let key = |n: u8| account_key(alloy_primitives::Address::repeat_byte(n));
        let (absent, empty, unrecorded, funded) = (key(1), key(2), key(3), key(4));
        let store = store(&path, u64::MAX).await;
        store.reset(head(10)).await.unwrap();
        let mut facts = StateDiff::default();
        for account in [absent, empty, unrecorded] {
            facts.accounts.insert(account, Account::ABSENT.into());
        }
        facts.accounts.insert(funded, Account { balance: U256::from(1), ..Account::ABSENT }.into());
        facts.presence.extend([(absent, Presence::Absent), (empty, Presence::Present), (funded, Presence::Present)]);
        assert!(store.learn(head(10).hash, &facts).await.unwrap());
        assert_eq!(store.presence(absent).await.unwrap(), Some(Presence::Absent));
        assert_eq!(store.presence(empty).await.unwrap(), Some(Presence::Present));
        assert_eq!(store.presence(unrecorded).await.unwrap(), None);
        assert_eq!(store.lifecycle_states().await.unwrap(), LifecycleStates {
            absent: 1, present_empty: 1, present_nonempty: 1, empty_unrecorded: 1, ..Default::default() });

        // A block hides the present-and-empty account (LC9), decides the absent one again without
        // changing a field, and funds the unrecorded one.
        let mut block = StateDiff::default();
        block.unknown_accounts.insert(empty);
        block.wiped.insert(empty);
        block.presence.extend([(empty, Presence::Indeterminate), (absent, Presence::Absent), (unrecorded, Presence::Present)]);
        block.accounts.insert(unrecorded, AccountFields { balance: Some(U256::from(7)), ..Default::default() });
        store.flatten(head(11), &block).await.unwrap();
        assert_eq!(store.account(empty).await.unwrap(), None, "a hidden account holds no value");
        assert_eq!(store.presence(empty).await.unwrap(), Some(Presence::Indeterminate));
        assert_eq!(store.presence(absent).await.unwrap(), Some(Presence::Absent));
        assert_eq!(store.presence(unrecorded).await.unwrap(), Some(Presence::Present));
        assert_eq!(store.lifecycle_states().await.unwrap(), LifecycleStates {
            absent: 1, present_nonempty: 2, indeterminate: 1, ..Default::default() });

        // Evidence at the stored block establishes the hidden account as absent.
        let mut proven = StateDiff::default();
        proven.accounts.insert(empty, Account::ABSENT.into());
        proven.presence.insert(empty, Presence::Absent);
        assert!(store.learn(head(11).hash, &proven).await.unwrap());
        assert_eq!(store.account(empty).await.unwrap().and_then(|fields| fields.complete()), Some(Account::ABSENT));
        assert_eq!(store.presence(empty).await.unwrap(), Some(Presence::Absent));
        // Values learned without a marker leave "indeterminate" behind, not a stale answer.
        let mut hidden = StateDiff::default();
        hidden.unknown_accounts.insert(funded);
        hidden.presence.insert(funded, Presence::Indeterminate);
        store.flatten(head(12), &hidden).await.unwrap();
        let mut bare = StateDiff::default();
        bare.accounts.insert(funded, Account::ABSENT.into());
        assert!(store.learn(head(12).hash, &bare).await.unwrap());
        assert_eq!(store.presence(funded).await.unwrap(), None);

        // Markers are stored with the rows.
        store.pool.close().await;
        let reopened = self::store(&path, u64::MAX).await;
        assert_eq!(reopened.presence(absent).await.unwrap(), Some(Presence::Absent));
        assert_eq!(reopened.presence(empty).await.unwrap(), Some(Presence::Absent));
        reopened.pool.close().await;
        cleanup(&path);
    }

    #[tokio::test]
    async fn a_database_from_before_presence_markers_is_migrated_and_reads_as_unrecorded() {
        let path = temp_path();
        let pool = pool(&path).await;
        // The table as older builds created it.
        sqlx::query("CREATE TABLE flat_accounts (account BLOB PRIMARY KEY, balance BLOB, nonce INTEGER, code_hash BLOB, epoch INTEGER NOT NULL, pinned INTEGER NOT NULL, last_used INTEGER NOT NULL) WITHOUT ROWID")
            .execute(&pool).await.unwrap();
        let account = account_key(alloy_primitives::Address::repeat_byte(9));
        sqlx::query("INSERT INTO flat_accounts VALUES (?, ?, 0, ?, 0, 0, 0)")
            .bind(account.as_slice()).bind(word(U256::ZERO)).bind(alloy_primitives::KECCAK256_EMPTY.as_slice())
            .execute(&pool).await.unwrap();
        let store = FlatStore::open(pool, Default::default(), 11155111, u64::MAX, HashSet::new()).await.unwrap();
        assert_eq!(store.account(account).await.unwrap().and_then(|fields| fields.complete()), Some(Account::ABSENT));
        assert_eq!(store.presence(account).await.unwrap(), None);
        assert_eq!(store.lifecycle_states().await.unwrap().empty_unrecorded, 1);
        store.pool.close().await;
        cleanup(&path);
    }

    #[tokio::test]
    async fn eviction_keeps_pinned_rows_and_respects_the_budget() {
        let path = temp_path();
        let watched = account_key(alloy_primitives::Address::repeat_byte(5));
        let other = account_key(alloy_primitives::Address::repeat_byte(6));
        let store = store(&path, u64::MAX).await;
        store.pin(watched).await.unwrap();
        store.reset(head(10)).await.unwrap();
        let many: Vec<(u64, u64)> = (0..3_000).map(|i| (i, i + 1)).collect();
        let mut diff = slots(other, &many);
        diff.anchors.insert(other, crate::layers::StorageAnchor { number:11, block_hash:head(11).hash,
            state_root:B256::repeat_byte(42), storage_root:B256::repeat_byte(43) });
        diff.complete.insert(other);
        diff.storage.extend(slots(watched, &[(1, 1), (2, 2)]).storage);
        let watched_code = Bytes::from_static(&[0x60, 0x01]);
        let other_code = Bytes::from_static(&[0x60, 0x02]);
        let watched_code_hash = keccak256(&watched_code);
        diff.accounts.insert(watched, Account { balance: U256::from(1), nonce: 1, code_hash: watched_code_hash }.into());
        diff.codes.insert(watched_code_hash, watched_code.clone());
        diff.codes.insert(keccak256(&other_code), other_code.clone());
        store.flatten(head(11), &diff).await.unwrap();
        assert!(store.complete(other).await.unwrap());
        let before = store.used_bytes().await.unwrap();
        // Shrink the budget below current use: unpinned rows go first.
        let tight = FlatStore::open(store.pool.clone(), store.writer.clone(), 11155111, before / 4, [watched].into()).await.unwrap();
        let evicted = tight.evict().await.unwrap();
        assert!(evicted > 0);
        assert!(!tight.complete(other).await.unwrap());
        assert_eq!(tight.storage(other, B256::from(U256::from(3001))).await.unwrap(), None);
        assert!(tight.used_bytes().await.unwrap() < before);
        assert_eq!(tight.storage(watched, B256::from(U256::from(2))).await.unwrap(), Some(U256::from(2)));
        let (_, remaining, _) = tight.row_counts().await.unwrap();
        assert!(remaining < 3_002, "unpinned rows were evicted");
        // A budget only pinned rows could satisfy stops at the pinned rows.
        let none = FlatStore::open(store.pool.clone(), store.writer.clone(), 11155111, 0, [watched].into()).await.unwrap();
        none.evict().await.unwrap();
        assert_eq!(none.storage(watched, B256::from(U256::from(1))).await.unwrap(), Some(U256::from(1)));
        // The bytecode of a pinned account is kept; other code is evicted.
        assert_eq!(none.code(watched_code_hash).await.unwrap(), Some(watched_code));
        assert_eq!(none.code(keccak256(&other_code)).await.unwrap(), None);
        store.pool.close().await;
        cleanup(&path);
    }

    #[tokio::test]
    async fn a_layer_tree_on_sqlite_reads_through_layers_and_disk() {
        let path = temp_path();
        let disk = Arc::new(store(&path, u64::MAX).await);
        disk.reset(head(10)).await.unwrap();
        let tree = LayerTree::new(disk.clone(), 2);
        let account = account_key(alloy_primitives::Address::repeat_byte(7));
        for n in 11..=14u64 {
            tree.apply(head(n), slots(account, &[(n, n)])).await.unwrap();
            tree.cap().await.unwrap();
        }
        assert_eq!(disk.block(), Some(head(12)));
        let snapshot = tree.snapshot(head(14).hash).unwrap();
        for n in 11..=14u64 {
            assert_eq!(snapshot.storage(account, B256::from(U256::from(n))).await.unwrap(), Some(U256::from(n)));
        }
        disk.pool.close().await;
        cleanup(&path);
    }
}
