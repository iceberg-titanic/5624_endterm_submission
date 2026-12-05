//! Watch list and header archive for the verified local state.
//!
//! State values live in the layered verified state (`layers`, `flat_store`),
//! which shares this database. This store keeps which addresses are watched,
//! the verified headers of recent blocks (state roots for proofs, and hashes
//! for BLOCKHASH), and the history archive: a contiguous run of final headers
//! that log queries read instead of asking peers for them again.
//!
//! It also keeps the update archive (plan C-6, C-11, E-3): the raw block
//! access lists of recent blocks, as received. They are checked against the
//! header's commitment again whenever they are read, so a stored list is
//! never trusted for being stored.
//!
//! TUNABLE PARAMETERS: UPDATE_ARCHIVE_BLOCKS, UPDATE_ARCHIVE_BYTES (below).
use alloy_primitives::{Address, B256, U256};
use serde_json::{Value, json};
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};
use std::{collections::HashSet, path::Path, sync::Arc, time::Duration};

/// Bumped when stored state can no longer be trusted as-is (format change or
/// a stricter verification rule); opening an older store clears its state.
// 3: baselines are Merkle-proof verified; earlier ones were provider-trusted.
// 4: layered verified state (flat_* tables) replaces bal_state and bal_undo.
const SCHEMA_VERSION: i64 = 4;
/// Blocks whose access lists are kept (older ones are pruned). Covers the
/// 512-block unfinalized span plus the blocks back to a stored anchor.
pub const UPDATE_ARCHIVE_BLOCKS: u64 = 1_024;
/// Bytes of access lists kept; the oldest go first.
pub const UPDATE_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

/// Storage values are kept as 32-byte words, as `eth_getStorageAt` returns them.
pub fn word(value: U256) -> String {
    B256::from(value).to_string()
}

pub fn quantity(value: U256) -> String {
    format!("{value:#x}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Head {
    pub number: u64,
    pub hash: B256,
    pub parent: B256,
}

/// Adds a nullable text column to a table created by an earlier version.
pub(crate) async fn ensure_text_column(pool: &SqlitePool, table: &str, column: &str) -> anyhow::Result<()> {
    let present: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?")
        .bind(table)
        .bind(column)
        .fetch_one(pool)
        .await?;
    if present == 0 {
        // Names are constants of this program, never input.
        sqlx::query(&format!("ALTER TABLE {table} ADD COLUMN {column} TEXT")).execute(pool).await?;
    }
    Ok(())
}

pub struct StateStore {
    pool: SqlitePool,
    chain: String,
    // SQLite has one writer; serialising here keeps multi-statement updates atomic
    // without lock-upgrade failures. Shared with the flat state in this database.
    writer: Arc<tokio::sync::Mutex<()>>,
}

fn addr(address: Address) -> String {
    address.to_string().to_lowercase()
}

impl StateStore {
    pub async fn open(path: &Path, chain_id: u64) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(path)
                    .create_if_missing(true)
                    .journal_mode(SqliteJournalMode::Wal)
                    .synchronous(SqliteSynchronous::Normal)
                    .busy_timeout(Duration::from_secs(5)),
            )
            .await?;
        sqlx::query("CREATE TABLE IF NOT EXISTS bal_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL)")
            .execute(&pool)
            .await?;
        let version: Option<i64> =
            sqlx::query_scalar("SELECT value FROM bal_meta WHERE key='schema'")
                .fetch_optional(&pool)
                .await?;
        if version != Some(SCHEMA_VERSION) {
            // Watches are kept; state is rebuilt from the next verified head.
            for table in [
                "bal_state",
                "bal_heads",
                "bal_undo",
                "flat_meta",
                "flat_accounts",
                "flat_storage",
                "flat_code",
            ] {
                sqlx::query(&format!("DROP TABLE IF EXISTS {table}"))
                    .execute(&pool)
                    .await?;
            }
            sqlx::query("INSERT INTO bal_meta(key,value) VALUES('schema',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
                .bind(SCHEMA_VERSION)
                .execute(&pool)
                .await?;
        }
        for statement in [
            "CREATE TABLE IF NOT EXISTS bal_watch (chain TEXT NOT NULL, address TEXT NOT NULL, source TEXT NOT NULL, wallet TEXT, PRIMARY KEY(chain,address))",
            "CREATE TABLE IF NOT EXISTS bal_heads (chain TEXT NOT NULL, number INTEGER NOT NULL, hash TEXT NOT NULL, parent TEXT NOT NULL, header BLOB NOT NULL, PRIMARY KEY(chain,number))",
            // Not tied to the state schema: final headers stay valid across state rebuilds.
            "CREATE TABLE IF NOT EXISTS history_headers (chain TEXT NOT NULL, number INTEGER NOT NULL, header BLOB NOT NULL, PRIMARY KEY(chain,number))",
            // Evidence groups (plan C-1) anchored at finalized blocks: self-verifying,
            // so also independent of the state schema.
            "CREATE TABLE IF NOT EXISTS evidence_groups (chain TEXT NOT NULL, account TEXT NOT NULL, anchor_hash TEXT NOT NULL, anchor_number INTEGER NOT NULL, anchor_unix INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY(chain,account,anchor_hash))",
            // Raw block access lists (update archive): self-verifying against the header's commitment.
            "CREATE TABLE IF NOT EXISTS update_archive (chain TEXT NOT NULL, number INTEGER NOT NULL, hash TEXT NOT NULL, bytes INTEGER NOT NULL, body BLOB NOT NULL, PRIMARY KEY(chain,number))",
        ] {
            sqlx::query(statement).execute(&pool).await?;
        }
        ensure_text_column(&pool, "bal_watch", "wallet").await?;
        Ok(Self {
            pool,
            chain: chain_id.to_string(),
            writer: Default::default(),
        })
    }

    /// The database pool, shared with the flat state.
    pub fn pool(&self) -> SqlitePool {
        self.pool.clone()
    }

    /// The write lock, shared with the flat state.
    pub fn writer(&self) -> Arc<tokio::sync::Mutex<()>> {
        self.writer.clone()
    }

    #[cfg(test)]
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// Returns true when the address was not watched before. The wallet the
    /// current request named is remembered (the first one to name itself), so
    /// later background lookups of this address stay on its circuit.
    pub async fn watch(&self, address: Address, source: &str) -> anyhow::Result<bool> {
        let wallet = crate::net::named_wallet();
        let _guard = self.writer.lock().await;
        let done = sqlx::query("INSERT OR IGNORE INTO bal_watch(chain,address,source,wallet) VALUES(?,?,?,?)")
            .bind(&self.chain)
            .bind(addr(address))
            .bind(source)
            .bind(wallet.as_deref())
            .execute(&self.pool)
            .await?;
        let added = done.rows_affected() > 0;
        if let Some(wallet) = wallet.filter(|_| !added) {
            sqlx::query("UPDATE bal_watch SET wallet=? WHERE chain=? AND address=? AND wallet IS NULL")
                .bind(&*wallet)
                .bind(&self.chain)
                .bind(addr(address))
                .execute(&self.pool)
                .await?;
        }
        Ok(added)
    }

    /// Watched addresses with the wallet that named itself when adding each.
    pub async fn watched_owners(&self) -> anyhow::Result<Vec<(Address, Option<String>)>> {
        let rows = sqlx::query("SELECT address, wallet FROM bal_watch WHERE chain=? ORDER BY address")
            .bind(&self.chain)
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|row| Ok((row.get::<String, _>("address").parse()?, row.get("wallet"))))
            .collect()
    }

    pub async fn unwatch(&self, address: Address) -> anyhow::Result<bool> {
        let _guard = self.writer.lock().await;
        let done = sqlx::query("DELETE FROM bal_watch WHERE chain=? AND address=?")
            .bind(&self.chain)
            .bind(addr(address))
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    pub async fn watched(&self) -> anyhow::Result<HashSet<Address>> {
        let rows = sqlx::query_scalar::<_, String>("SELECT address FROM bal_watch WHERE chain=?")
            .bind(&self.chain)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(|row| Ok(row.parse()?)).collect()
    }

    /// Watched addresses with how they were added.
    pub async fn watch_list(&self) -> anyhow::Result<Vec<(Address, String)>> {
        let rows = sqlx::query("SELECT address, source FROM bal_watch WHERE chain=? ORDER BY address")
            .bind(&self.chain)
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|row| Ok((row.get::<String, _>("address").parse()?, row.get("source"))))
            .collect()
    }

    /// Records a verified header; a reorged block at the same height is replaced.
    pub async fn record_head(&self, head: Head, header: &[u8]) -> anyhow::Result<()> {
        let _guard = self.writer.lock().await;
        sqlx::query("INSERT OR REPLACE INTO bal_heads(chain,number,hash,parent,header) VALUES(?,?,?,?,?)")
            .bind(&self.chain)
            .bind(i64::try_from(head.number)?)
            .bind(head.hash.to_string())
            .bind(head.parent.to_string())
            .bind(header)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Forgets headers and archived access lists above `number` (after a reorg), in one transaction:
    /// neither is left describing the abandoned branch without the other (plan C-9).
    pub async fn truncate_heads(&self, number: u64) -> anyhow::Result<()> {
        let _guard = self.writer.lock().await;
        let mut tx = self.pool.begin().await?;
        for table in ["bal_heads", "update_archive"] {
            sqlx::query(&format!("DELETE FROM {table} WHERE chain=? AND number>?"))
                .bind(&self.chain)
                .bind(i64::try_from(number)?)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Starts the archive over at `anchor`.
    pub async fn reset_heads(&self, anchor: Head, header: &[u8]) -> anyhow::Result<()> {
        {
            let _guard = self.writer.lock().await;
            sqlx::query("DELETE FROM bal_heads WHERE chain=?")
                .bind(&self.chain)
                .execute(&self.pool)
                .await?;
        }
        self.record_head(anchor, header).await
    }

    /// Keeps the newest `keep` headers (BLOCKHASH reaches 256 blocks back).
    pub async fn prune_heads(&self, keep: u64) -> anyhow::Result<()> {
        let _guard = self.writer.lock().await;
        sqlx::query("DELETE FROM bal_heads WHERE chain=? AND number <= (SELECT max(number) FROM bal_heads WHERE chain=?) - ?")
            .bind(&self.chain)
            .bind(&self.chain)
            .bind(i64::try_from(keep)?)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The stored RLP header of a recorded block.
    pub async fn header(&self, hash: B256) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(
            sqlx::query_scalar("SELECT header FROM bal_heads WHERE chain=? AND hash=?")
                .bind(&self.chain)
                .bind(hash.to_string())
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// The recorded block at `number`, if any.
    #[cfg(test)]
    pub async fn head_at(&self, number: u64) -> anyhow::Result<Option<Head>> {
        let row = sqlx::query("SELECT number,hash,parent FROM bal_heads WHERE chain=? AND number=?")
            .bind(&self.chain)
            .bind(i64::try_from(number)?)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|row| {
            Ok(Head {
                number: u64::try_from(row.get::<i64, _>("number"))?,
                hash: row.get::<String, _>("hash").parse()?,
                parent: row.get::<String, _>("parent").parse()?,
            })
        })
        .transpose()
    }

    /// Recorded heads, newest first.
    pub async fn heads(&self) -> anyhow::Result<Vec<Head>> {
        let rows = sqlx::query("SELECT number,hash,parent FROM bal_heads WHERE chain=? ORDER BY number DESC")
            .bind(&self.chain)
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|row| {
                Ok(Head {
                    number: u64::try_from(row.get::<i64, _>("number"))?,
                    hash: row.get::<String, _>("hash").parse()?,
                    parent: row.get::<String, _>("parent").parse()?,
                })
            })
            .collect()
    }

    /// The lowest and highest block of the history archive.
    pub async fn history_bounds(&self) -> anyhow::Result<Option<(u64, u64)>> {
        let row = sqlx::query("SELECT min(number) AS low, max(number) AS high FROM history_headers WHERE chain=?")
            .bind(&self.chain)
            .fetch_one(&self.pool)
            .await?;
        match (row.get::<Option<i64>, _>("low"), row.get::<Option<i64>, _>("high")) {
            (Some(low), Some(high)) => Ok(Some((u64::try_from(low)?, u64::try_from(high)?))),
            _ => Ok(None),
        }
    }

    /// RLP headers `from..=to` of the history archive, oldest first.
    pub async fn history(&self, from: u64, to: u64) -> anyhow::Result<Vec<(u64, Vec<u8>)>> {
        let rows = sqlx::query("SELECT number, header FROM history_headers WHERE chain=? AND number BETWEEN ? AND ? ORDER BY number")
            .bind(&self.chain)
            .bind(i64::try_from(from)?)
            .bind(i64::try_from(to)?)
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|row| Ok((u64::try_from(row.get::<i64, _>("number"))?, row.get("header"))))
            .collect()
    }

    /// Startup integrity of the buffered heads (plan C-6): every stored
    /// header hashes to its recorded hash, carries its recorded number and
    /// parent, and links to the next lower stored head. Returns the problems.
    pub async fn check_heads(&self) -> anyhow::Result<Vec<String>> {
        use alloy_rlp::Decodable;
        let rows = sqlx::query("SELECT number, hash, parent, header FROM bal_heads WHERE chain=? ORDER BY number")
            .bind(&self.chain)
            .fetch_all(&self.pool)
            .await?;
        let mut problems = Vec::new();
        let mut previous: Option<(u64, B256)> = None;
        for row in &rows {
            let number = u64::try_from(row.get::<i64, _>("number"))?;
            let hash: B256 = row.get::<String, _>("hash").parse()?;
            let parent: B256 = row.get::<String, _>("parent").parse()?;
            let raw: Vec<u8> = row.get("header");
            match alloy_consensus::Header::decode(&mut raw.as_slice()) {
                Ok(header) => {
                    if header.hash_slow() != hash || header.number != number || header.parent_hash != parent {
                        problems.push(format!("stored head {number} does not match its header"));
                    }
                }
                Err(error) => problems.push(format!("stored head {number} does not decode: {error}")),
            }
            if let Some((below, below_hash)) = previous {
                if below + 1 == number && below_hash != parent {
                    problems.push(format!("stored head {number} does not link to {below}"));
                }
            }
            previous = Some((number, hash));
        }
        Ok(problems)
    }

    /// Every stored evidence group (plan C-6), for re-verification at startup.
    pub async fn all_evidence(&self) -> anyhow::Result<Vec<(u64, B256, String)>> {
        let rows = sqlx::query("SELECT anchor_number, anchor_hash, body FROM evidence_groups WHERE chain=?")
            .bind(&self.chain)
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|row| Ok((u64::try_from(row.get::<i64, _>("anchor_number"))?, row.get::<String, _>("anchor_hash").parse()?, row.get("body"))))
            .collect()
    }

    /// Stores a verified evidence group (plan C-1) under its account and anchor.
    pub async fn save_evidence(&self, account: B256, anchor_hash: B256, anchor_number: u64, anchor_unix: u64, body: &str) -> anyhow::Result<()> {
        sqlx::query("INSERT INTO evidence_groups(chain,account,anchor_hash,anchor_number,anchor_unix,body) VALUES(?,?,?,?,?,?) ON CONFLICT(chain,account,anchor_hash) DO UPDATE SET body=excluded.body")
            .bind(&self.chain)
            .bind(account.to_string())
            .bind(anchor_hash.to_string())
            .bind(i64::try_from(anchor_number)?)
            .bind(i64::try_from(anchor_unix)?)
            .bind(body)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Stored evidence for `account`, newest anchor first: (number, hash, unix time, body).
    pub async fn evidence(&self, account: B256) -> anyhow::Result<Vec<(u64, B256, u64, String)>> {
        let rows = sqlx::query("SELECT anchor_number, anchor_hash, anchor_unix, body FROM evidence_groups WHERE chain=? AND account=? ORDER BY anchor_number DESC")
            .bind(&self.chain)
            .bind(account.to_string())
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|row| Ok((
                u64::try_from(row.get::<i64, _>("anchor_number"))?,
                row.get::<String, _>("anchor_hash").parse()?,
                u64::try_from(row.get::<i64, _>("anchor_unix"))?,
                row.get("body"),
            )))
            .collect()
    }

    /// Accounts with stored evidence, and how many groups.
    pub async fn evidence_summary(&self) -> anyhow::Result<(i64, i64)> {
        let row = sqlx::query("SELECT count(DISTINCT account) AS accounts, count(*) AS groups FROM evidence_groups WHERE chain=?")
            .bind(&self.chain)
            .fetch_one(&self.pool)
            .await?;
        Ok((row.get("accounts"), row.get("groups")))
    }

    /// Drops evidence anchored before `oldest_unix` (retention, `MAX_ANCHOR_AGE`).
    pub async fn prune_evidence(&self, oldest_unix: u64) -> anyhow::Result<u64> {
        Ok(sqlx::query("DELETE FROM evidence_groups WHERE chain=? AND anchor_unix < ?")
            .bind(&self.chain)
            .bind(i64::try_from(oldest_unix)?)
            .execute(&self.pool)
            .await?
            .rows_affected())
    }

    /// The canonical header at `number` this store holds: a recent buffered
    /// head, or a final header of the history archive. Hash-linked by the
    /// sync, so its hash is authenticated by hash and ancestry.
    pub async fn canonical_header(&self, number: u64) -> anyhow::Result<Option<alloy_consensus::Header>> {
        let recent: Option<Vec<u8>> = sqlx::query_scalar("SELECT header FROM bal_heads WHERE chain=? AND number=?")
            .bind(&self.chain)
            .bind(i64::try_from(number)?)
            .fetch_optional(&self.pool)
            .await?;
        let raw = match recent {
            Some(raw) => Some(raw),
            None => sqlx::query_scalar("SELECT header FROM history_headers WHERE chain=? AND number=?")
                .bind(&self.chain)
                .bind(i64::try_from(number)?)
                .fetch_optional(&self.pool)
                .await?,
        };
        raw.map(|raw| {
            use alloy_rlp::Decodable;
            alloy_consensus::Header::decode(&mut raw.as_slice()).map_err(anyhow::Error::from)
        }).transpose()
    }

    /// Adds headers to the history archive in one transaction. The caller
    /// keeps the archive one hash-linked run.
    pub async fn add_history(&self, rows: &[(u64, Vec<u8>)]) -> anyhow::Result<()> {
        let _guard = self.writer.lock().await;
        let mut db = self.pool.begin().await?;
        for (number, header) in rows {
            sqlx::query("INSERT OR REPLACE INTO history_headers(chain,number,header) VALUES(?,?,?)")
                .bind(&self.chain)
                .bind(i64::try_from(*number)?)
                .bind(header)
                .execute(&mut *db)
                .await?;
        }
        db.commit().await?;
        Ok(())
    }

    pub async fn clear_history(&self) -> anyhow::Result<()> {
        let _guard = self.writer.lock().await;
        sqlx::query("DELETE FROM history_headers WHERE chain=?")
            .bind(&self.chain)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Keeps the raw access list of block `head` (the caller verified it against the header). A block at
    /// the same height on another branch is replaced. Then prunes to the block and byte bounds.
    pub async fn save_update(&self, head: Head, raw: &[u8]) -> anyhow::Result<()> {
        let _guard = self.writer.lock().await;
        sqlx::query("INSERT OR REPLACE INTO update_archive(chain,number,hash,bytes,body) VALUES(?,?,?,?,?)")
            .bind(&self.chain)
            .bind(i64::try_from(head.number)?)
            .bind(head.hash.to_string())
            .bind(i64::try_from(raw.len())?)
            .bind(raw)
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM update_archive WHERE chain=?1 AND number <= (SELECT max(number) FROM update_archive WHERE chain=?1) - ?2")
            .bind(&self.chain)
            .bind(i64::try_from(UPDATE_ARCHIVE_BLOCKS)?)
            .execute(&self.pool)
            .await?;
        // Over the byte bound: the oldest lists go until it holds (the newest list always stays).
        loop {
            let (count, bytes, lowest): (i64, Option<i64>, Option<i64>) =
                sqlx::query_as("SELECT count(*), sum(bytes), min(number) FROM update_archive WHERE chain=?")
                    .bind(&self.chain)
                    .fetch_one(&self.pool)
                    .await?;
            let (Some(bytes), Some(lowest)) = (bytes, lowest) else { break };
            if count <= 1 || u64::try_from(bytes)? <= UPDATE_ARCHIVE_BYTES {
                break;
            }
            sqlx::query("DELETE FROM update_archive WHERE chain=? AND number=?")
                .bind(&self.chain)
                .bind(lowest)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    /// Hashes of the blocks from `from` to `to` whose access lists are archived.
    pub async fn updates_held(&self, from: u64, to: u64) -> anyhow::Result<HashSet<B256>> {
        let rows: Vec<String> = sqlx::query_scalar("SELECT hash FROM update_archive WHERE chain=? AND number BETWEEN ? AND ?")
            .bind(&self.chain)
            .bind(i64::try_from(from)?)
            .bind(i64::try_from(to)?)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(|hash| Ok(hash.parse()?)).collect()
    }

    /// The stored raw access list of the block with this hash, unverified.
    pub async fn update(&self, hash: B256) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(sqlx::query_scalar("SELECT body FROM update_archive WHERE chain=? AND hash=?")
            .bind(&self.chain)
            .bind(hash.to_string())
            .fetch_optional(&self.pool)
            .await?)
    }

    /// The stored raw access list at `number` with the hash of the block it was stored for, unverified.
    pub async fn update_at(&self, number: u64) -> anyhow::Result<Option<(B256, Vec<u8>)>> {
        let row = sqlx::query("SELECT hash, body FROM update_archive WHERE chain=? AND number=?")
            .bind(&self.chain)
            .bind(i64::try_from(number)?)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|row| Ok((row.get::<String, _>("hash").parse()?, row.get("body")))).transpose()
    }

    /// The update archive: (lists, bytes, lowest block, highest block).
    pub async fn update_summary(&self) -> anyhow::Result<(u64, u64, Option<u64>, Option<u64>)> {
        let (count, bytes, lowest, highest): (i64, Option<i64>, Option<i64>, Option<i64>) =
            sqlx::query_as("SELECT count(*), sum(bytes), min(number), max(number) FROM update_archive WHERE chain=?")
                .bind(&self.chain)
                .fetch_one(&self.pool)
                .await?;
        Ok((u64::try_from(count)?, u64::try_from(bytes.unwrap_or(0))?,
            lowest.map(u64::try_from).transpose()?, highest.map(u64::try_from).transpose()?))
    }

    /// Bytes of archived access lists above block `number` (the unfinalized part, for plan C-5).
    pub async fn update_bytes_above(&self, number: u64) -> anyhow::Result<u64> {
        let bytes: Option<i64> = sqlx::query_scalar("SELECT sum(bytes) FROM update_archive WHERE chain=? AND number>?")
            .bind(&self.chain)
            .bind(i64::try_from(number)?)
            .fetch_one(&self.pool)
            .await?;
        Ok(u64::try_from(bytes.unwrap_or(0))?)
    }

    /// Bytes of every evidence group's body.
    pub async fn evidence_bytes(&self) -> anyhow::Result<u64> {
        let bytes: Option<i64> = sqlx::query_scalar("SELECT sum(length(body)) FROM evidence_groups WHERE chain=?")
            .bind(&self.chain)
            .fetch_one(&self.pool)
            .await?;
        Ok(u64::try_from(bytes.unwrap_or(0))?)
    }

    pub async fn summary(&self) -> anyhow::Result<Value> {
        Ok(Value::Array(
            self.watch_list()
                .await?
                .into_iter()
                .map(|(address, source)| json!({"address": address.to_string().to_lowercase(), "source": source}))
                .collect(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn temp() -> (StateStore, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("bal-state-{}.sqlite3", rand::random::<u64>()));
        (StateStore::open(&path, 11155111).await.unwrap(), path)
    }

    async fn cleanup(store: StateStore, path: std::path::PathBuf) {
        store.close().await;
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    fn head(number: u64, fork: u8) -> Head {
        let hash = |n: u64| {
            let mut bytes = [fork; 32];
            bytes[24..].copy_from_slice(&n.to_be_bytes());
            B256::from(bytes)
        };
        Head {
            number,
            hash: hash(number),
            parent: hash(number - 1),
        }
    }

    #[tokio::test]
    async fn startup_integrity_finds_tampered_and_unlinked_heads() {
        let (store, path) = temp().await;
        // A real chain of three headers.
        let mut parent = B256::ZERO;
        for number in 1..=3u64 {
            let header = alloy_consensus::Header { number, parent_hash: parent, ..Default::default() };
            let hash = header.hash_slow();
            store.record_head(Head { number, hash, parent }, &alloy_rlp::encode(&header)).await.unwrap();
            parent = hash;
        }
        assert!(store.check_heads().await.unwrap().is_empty());
        // A header whose recorded hash does not match it.
        let forged = alloy_consensus::Header { number: 4, parent_hash: parent, gas_limit: 1, ..Default::default() };
        store.record_head(Head { number: 4, hash: B256::repeat_byte(4), parent }, &alloy_rlp::encode(&forged)).await.unwrap();
        // A header that does not link to the one below it.
        let unlinked = alloy_consensus::Header { number: 5, parent_hash: B256::repeat_byte(9), ..Default::default() };
        store.record_head(Head { number: 5, hash: unlinked.hash_slow(), parent: B256::repeat_byte(9) }, &alloy_rlp::encode(&unlinked)).await.unwrap();
        let problems = store.check_heads().await.unwrap();
        assert!(problems.iter().any(|p| p.contains("stored head 4 does not match")), "{problems:?}");
        assert!(problems.iter().any(|p| p.contains("stored head 5 does not link")), "{problems:?}");
        cleanup(store, path).await;
    }

    #[tokio::test]
    async fn watches_are_added_once_and_removed() {
        let (store, path) = temp().await;
        let account = Address::repeat_byte(0xaa);
        assert!(store.watch(account, "test").await.unwrap());
        assert!(!store.watch(account, "again").await.unwrap());
        // Added without a wallet; the first request that names one claims it.
        let owner = |name: &str| crate::net::wallet_key(Some(name));
        assert_eq!(store.watched_owners().await.unwrap(), [(account, None)]);
        for name in ["default", "w1", "w2"] {
            assert!(!crate::net::with_wallet(owner(name), store.watch(account, "rpc")).await.unwrap());
        }
        assert_eq!(store.watched_owners().await.unwrap(), [(account, Some("w1".to_owned()))]);
        assert!(store.watched().await.unwrap().contains(&account));
        assert_eq!(store.watch_list().await.unwrap(), vec![(account, "test".to_owned())]);
        assert!(store.unwatch(account).await.unwrap());
        assert!(store.watched().await.unwrap().is_empty());
        cleanup(store, path).await;
    }

    #[tokio::test]
    async fn headers_are_recorded_truncated_reset_and_pruned() {
        let (store, path) = temp().await;
        store.reset_heads(head(100, 1), b"h100").await.unwrap();
        for number in 101..=110 {
            store.record_head(head(number, 1), b"h").await.unwrap();
        }
        assert_eq!(store.header(head(100, 1).hash).await.unwrap().unwrap(), b"h100");
        assert_eq!(store.head_at(105).await.unwrap(), Some(head(105, 1)));
        // A reorg replaces block 106 onwards.
        store.truncate_heads(105).await.unwrap();
        store.record_head(head(106, 2), b"fork").await.unwrap();
        assert_eq!(store.head_at(106).await.unwrap(), Some(head(106, 2)));
        assert_eq!(store.head_at(107).await.unwrap(), None);
        store.prune_heads(3).await.unwrap();
        let numbers: Vec<u64> = store.heads().await.unwrap().iter().map(|h| h.number).collect();
        assert_eq!(numbers, vec![106, 105, 104]);
        store.reset_heads(head(500, 3), b"anchor").await.unwrap();
        assert_eq!(store.heads().await.unwrap(), vec![head(500, 3)]);
        cleanup(store, path).await;
    }

    #[tokio::test]
    async fn the_update_archive_is_bounded_follows_reorganizations_and_survives_a_reopen() {
        let (store, path) = temp().await;
        assert_eq!(store.update_summary().await.unwrap(), (0, 0, None, None));
        for number in 100..=104 {
            store.save_update(head(number, 1), &vec![number as u8; 10]).await.unwrap();
        }
        assert_eq!(store.update_summary().await.unwrap(), (5, 50, Some(100), Some(104)));
        assert_eq!(store.update(head(102, 1).hash).await.unwrap(), Some(vec![102u8; 10]));
        assert_eq!(store.update_at(103).await.unwrap(), Some((head(103, 1).hash, vec![103u8; 10])));
        assert_eq!(store.update_bytes_above(102).await.unwrap(), 20);
        // A reorganization to block 102: the abandoned branch's lists and headers go together.
        store.record_head(head(103, 1), b"h").await.unwrap();
        store.truncate_heads(102).await.unwrap();
        assert_eq!(store.update_summary().await.unwrap().3, Some(102));
        assert_eq!(store.update(head(103, 1).hash).await.unwrap(), None);
        assert_eq!(store.head_at(103).await.unwrap(), None);
        // The new branch's block at the same height replaces nothing it should not.
        store.save_update(head(103, 2), b"fork").await.unwrap();
        assert_eq!(store.update_at(103).await.unwrap(), Some((head(103, 2).hash, b"fork".to_vec())));
        // Older than the block bound: pruned when a newer list arrives.
        store.save_update(head(100 + UPDATE_ARCHIVE_BLOCKS, 2), b"new").await.unwrap();
        assert_eq!(store.update_summary().await.unwrap().2, Some(101));
        store.close().await;
        let reopened = StateStore::open(&path, 11155111).await.unwrap();
        assert_eq!(reopened.update(head(103, 2).hash).await.unwrap(), Some(b"fork".to_vec()));
        cleanup(reopened, path).await;
    }

    #[tokio::test]
    async fn the_history_archive_is_stored_by_number_and_survives_a_state_rebuild() {
        let (store, path) = temp().await;
        assert_eq!(store.history_bounds().await.unwrap(), None);
        store.add_history(&[(12, b"h12".to_vec()), (11, b"h11".to_vec())]).await.unwrap();
        store.add_history(&[(10, b"h10".to_vec())]).await.unwrap();
        assert_eq!(store.history_bounds().await.unwrap(), Some((10, 12)));
        assert_eq!(store.history(11, 20).await.unwrap(), vec![(11, b"h11".to_vec()), (12, b"h12".to_vec())]);
        // A state rebuild (older schema) keeps the final headers.
        sqlx::query("UPDATE bal_meta SET value=3 WHERE key='schema'").execute(&store.pool).await.unwrap();
        store.close().await;
        let reopened = StateStore::open(&path, 11155111).await.unwrap();
        assert_eq!(reopened.history_bounds().await.unwrap(), Some((10, 12)));
        reopened.clear_history().await.unwrap();
        assert_eq!(reopened.history_bounds().await.unwrap(), None);
        cleanup(reopened, path).await;
    }

    #[tokio::test]
    async fn an_older_schema_is_cleared_but_watches_are_kept() {
        let (store, path) = temp().await;
        let account = Address::repeat_byte(0xee);
        store.watch(account, "test").await.unwrap();
        store.reset_heads(head(100, 1), b"h").await.unwrap();
        // Simulate a store written by an older release, with its old tables.
        sqlx::query("UPDATE bal_meta SET value=3 WHERE key='schema'").execute(&store.pool).await.unwrap();
        sqlx::query("CREATE TABLE bal_state (chain TEXT, address TEXT, key TEXT, value TEXT)").execute(&store.pool).await.unwrap();
        store.close().await;
        let reopened = StateStore::open(&path, 11155111).await.unwrap();
        assert!(reopened.heads().await.unwrap().is_empty());
        assert_eq!(reopened.watched().await.unwrap().len(), 1);
        let old: Option<String> = sqlx::query_scalar("SELECT name FROM sqlite_master WHERE name='bal_state'")
            .fetch_optional(&reopened.pool)
            .await
            .unwrap();
        assert!(old.is_none(), "v3 tables are dropped");
        cleanup(reopened, path).await;
    }
}
