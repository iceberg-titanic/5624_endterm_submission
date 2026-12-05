//! Activity history of watched addresses (plan 5.8; packages F-1a, F-2, F-3,
//! F-4 for live coverage, F-6).
//!
//! Classes and what each claims:
//! - H1 sent: transactions whose recovered sender is the address. Nonce
//!   changes in a block's access list are hints only; each is checked against
//!   the verified transaction at that position. A nonce change by an
//!   authorization or by the account's own code is recorded as such
//!   (`h1_other`) and is not a sent transaction. Every sent transaction
//!   changes its sender's nonce, so no sent transaction is missed over a
//!   covered range.
//! - H2 net native change: each position after which the address's balance
//!   differs from before it, as the post-position balance. Net changes only.
//! - H3 events: logs that carry the address as emitter or as a topic. The
//!   header's log bloom selects candidate blocks; their receipts are fetched,
//!   verified and filtered. Logs naming the address only in unindexed data
//!   are outside this class.
//! - H4 (addressed, no effect) is not supported: the history says so.
//!
//! Rules: an entry is built only from a block's verified transactions and
//! receipts (HS1). Coverage per address and class is a run of consecutive
//! blocks all of which were processed (HS2); outside it the history is
//! unknown, never "no activity". Entries carry their block hash and are
//! provisional until finalized (HS3); a reorganization removes them (F-6).
//!
//! TUNABLE PARAMETERS
//!   (none here; resolution retries and pacing are in `bal.rs`)
use crate::bal::VerifiedHeader;
use crate::eth_data::VerifiedBlock;
use alloy_eip7928::AccountChanges;
use alloy_primitives::{Address, B256, U256};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use std::collections::{BTreeSet, HashSet};

pub const CLASSES: [&str; 3] = ["h1", "h2", "h3"];

/// What one block suggests about the watched addresses (from its access
/// list and header only; nothing here is an entry yet).
#[derive(Debug, Clone, Default)]
pub struct Hints {
    /// (address, access-list index) where the address's nonce changed.
    pub nonces: Vec<(Address, u64)>,
    /// (address, access-list index, balance after that position).
    pub balances: Vec<(Address, u64, U256)>,
    /// Addresses whose emitter or topic bits are set in the log bloom.
    pub events: Vec<Address>,
}

impl Hints {
    pub fn is_empty(&self) -> bool {
        self.nonces.is_empty() && self.balances.is_empty() && self.events.is_empty()
    }
}

/// Hints for `watched` from a verified block access list and header.
pub fn hints(watched: &HashSet<Address>, header: &VerifiedHeader, bal: &[AccountChanges]) -> Hints {
    let mut hints = Hints::default();
    for change in bal.iter().filter(|change| watched.contains(&change.address)) {
        for entry in &change.nonce_changes {
            hints.nonces.push((change.address, entry.block_access_index.get()));
        }
        for entry in &change.balance_changes {
            hints.balances.push((change.address, entry.block_access_index.get(), entry.post_balance));
        }
    }
    let bloom = &header.header.logs_bloom;
    for address in watched {
        let as_topic = B256::left_padding_from(address.as_slice());
        let emitter = crate::bal::bloom_may_match(bloom, Some(&[*address]), &[]);
        let topic = crate::bal::bloom_may_match(bloom, None, &[Some(vec![as_topic])]);
        if emitter || topic {
            hints.events.push(*address);
        }
    }
    hints.nonces.sort();
    hints.balances.sort_by_key(|(address, index, _)| (*address, *index));
    hints.events.sort();
    hints
}

/// One history entry, built from a verified block.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub address: Address,
    pub class: &'static str,
    /// Position: access-list index for H1/H2, log index for H3.
    pub position: u64,
    pub transaction: Option<B256>,
    pub body: Value,
}

/// Builds the entries `hints` point to from the verified `block` (HS1).
pub fn entries(block: &VerifiedBlock, hints: &Hints) -> anyhow::Result<Vec<Entry>> {
    use alloy_consensus::Transaction as _;
    use reth_primitives_traits::SignerRecoverable as _;
    let transactions = &block.body.transactions;
    let at = |index: u64| (index >= 1 && index as usize <= transactions.len()).then(|| index as usize - 1);
    let mut out = Vec::new();
    for (address, index) in &hints.nonces {
        let Some(position) = at(*index) else {
            out.push(Entry { address: *address, class: "h1_other", position: *index, transaction: None,
                body: json!({"cause": "system_phase", "index": index}) });
            continue;
        };
        let tx = &transactions[position];
        if tx.recover_signer().ok() == Some(*address) {
            out.push(Entry { address: *address, class: "h1", position: *index, transaction: Some(*tx.hash()),
                body: block.receipt_json(position)? });
        } else {
            let cause = if tx.authorization_list().is_some_and(|list| list.iter().any(|auth| auth.recover_authority().ok() == Some(*address))) {
                "authorization"
            } else {
                "account_code"
            };
            out.push(Entry { address: *address, class: "h1_other", position: *index, transaction: Some(*tx.hash()),
                body: json!({"cause": cause, "index": index}) });
        }
    }
    for (address, index, balance) in &hints.balances {
        let transaction = at(*index).map(|position| *transactions[position].hash());
        out.push(Entry { address: *address, class: "h2", position: *index, transaction,
            body: json!({"balanceAfter": balance.to_string(), "index": index, "systemPhase": transaction.is_none()}) });
    }
    if !hints.events.is_empty() {
        for log in block.logs() {
            let emitter = log["address"].as_str().and_then(|s| s.parse::<Address>().ok());
            let topics: Vec<B256> = log["topics"].as_array().into_iter().flatten()
                .filter_map(|topic| topic.as_str().and_then(|s| s.parse().ok())).collect();
            for address in &hints.events {
                let as_topic = B256::left_padding_from(address.as_slice());
                if emitter == Some(*address) || topics.contains(&as_topic) {
                    let position = log["logIndex"].as_str().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
                    let transaction = log["transactionHash"].as_str().and_then(|s| s.parse().ok());
                    out.push(Entry { address: *address, class: "h3", position, transaction, body: log.clone() });
                }
            }
        }
    }
    Ok(out)
}

/// The history tables, in the state database.
pub struct HistoryStore {
    pool: SqlitePool,
    chain: String,
}

impl HistoryStore {
    pub async fn open(pool: SqlitePool, chain_id: u64) -> anyhow::Result<Self> {
        for statement in [
            "CREATE TABLE IF NOT EXISTS history_entries (chain TEXT NOT NULL, address TEXT NOT NULL, class TEXT NOT NULL, block_number INTEGER NOT NULL, block_hash TEXT NOT NULL, position INTEGER NOT NULL, tx_hash TEXT, body TEXT NOT NULL, PRIMARY KEY(chain,address,class,block_hash,position))",
            "CREATE INDEX IF NOT EXISTS history_entries_block ON history_entries(chain,address,block_number)",
            "CREATE TABLE IF NOT EXISTS history_coverage (chain TEXT NOT NULL, address TEXT NOT NULL, class TEXT NOT NULL, from_block INTEGER NOT NULL, to_block INTEGER NOT NULL, PRIMARY KEY(chain,address,class,from_block))",
        ] {
            sqlx::query(statement).execute(&pool).await?;
        }
        Ok(Self { pool, chain: chain_id.to_string() })
    }

    /// Records a processed block for `addresses`: its entries, and coverage
    /// extended by one block where the previous block was covered, else a new
    /// run started (HS2). One transaction.
    pub async fn record(&self, number: u64, hash: B256, addresses: &BTreeSet<Address>, entries: &[Entry]) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        for entry in entries {
            sqlx::query("INSERT OR REPLACE INTO history_entries(chain,address,class,block_number,block_hash,position,tx_hash,body) VALUES(?,?,?,?,?,?,?,?)")
                .bind(&self.chain).bind(entry.address.to_string()).bind(entry.class).bind(i64::try_from(number)?)
                .bind(hash.to_string()).bind(i64::try_from(entry.position)?).bind(entry.transaction.map(|h| h.to_string()))
                .bind(entry.body.to_string()).execute(&mut *tx).await?;
        }
        for address in addresses {
            for class in CLASSES {
                let extended = sqlx::query("UPDATE history_coverage SET to_block=? WHERE chain=? AND address=? AND class=? AND to_block=?")
                    .bind(i64::try_from(number)?).bind(&self.chain).bind(address.to_string()).bind(class)
                    .bind(i64::try_from(number)? - 1).execute(&mut *tx).await?.rows_affected();
                let already = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM history_coverage WHERE chain=? AND address=? AND class=? AND from_block<=? AND to_block>=?")
                    .bind(&self.chain).bind(address.to_string()).bind(class).bind(i64::try_from(number)?).bind(i64::try_from(number)?)
                    .fetch_one(&mut *tx).await?;
                if extended == 0 && already == 0 {
                    sqlx::query("INSERT OR REPLACE INTO history_coverage(chain,address,class,from_block,to_block) VALUES(?,?,?,?,?)")
                        .bind(&self.chain).bind(address.to_string()).bind(class).bind(i64::try_from(number)?).bind(i64::try_from(number)?)
                        .execute(&mut *tx).await?;
                }
            }
        }
        tx.commit().await?;
        Ok(())
    }

    /// A reorganization to `ancestor` (F-6): entries above it are removed and
    /// coverage is cut back to it.
    pub async fn truncate(&self, ancestor: u64) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        let at = i64::try_from(ancestor)?;
        sqlx::query("DELETE FROM history_entries WHERE chain=? AND block_number>?").bind(&self.chain).bind(at).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM history_coverage WHERE chain=? AND from_block>?").bind(&self.chain).bind(at).execute(&mut *tx).await?;
        sqlx::query("UPDATE history_coverage SET to_block=? WHERE chain=? AND to_block>?").bind(at).bind(&self.chain).bind(at).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    /// The history of `address` between `from` and `to`: covered ranges per
    /// class, entries inside them, and each entry's finality (HS3).
    pub async fn query(&self, address: Address, from: u64, to: u64, finalized: Option<u64>) -> anyhow::Result<Value> {
        let ranges = sqlx::query("SELECT class, from_block, to_block FROM history_coverage WHERE chain=? AND address=? AND to_block>=? AND from_block<=? ORDER BY class, from_block")
            .bind(&self.chain).bind(address.to_string()).bind(i64::try_from(from)?).bind(i64::try_from(to)?)
            .fetch_all(&self.pool).await?;
        let mut covered = serde_json::Map::new();
        for class in CLASSES {
            covered.insert(class.into(), json!([]));
        }
        for row in &ranges {
            let class: String = row.get("class");
            let range = json!([row.get::<i64, _>("from_block").max(from as i64), row.get::<i64, _>("to_block").min(to as i64)]);
            covered.entry(class).or_insert(json!([])).as_array_mut().unwrap().push(range);
        }
        let rows = sqlx::query("SELECT class, block_number, block_hash, position, tx_hash, body FROM history_entries WHERE chain=? AND address=? AND block_number BETWEEN ? AND ? ORDER BY block_number, class, position")
            .bind(&self.chain).bind(address.to_string()).bind(i64::try_from(from)?).bind(i64::try_from(to)?)
            .fetch_all(&self.pool).await?;
        let entries: Vec<Value> = rows.iter().map(|row| {
            let number = row.get::<i64, _>("block_number") as u64;
            json!({"class": row.get::<String, _>("class"), "block": number, "blockHash": row.get::<String, _>("block_hash"),
                "position": row.get::<i64, _>("position"), "transaction": row.get::<Option<String>, _>("tx_hash"),
                "final": finalized.is_some_and(|finalized| number <= finalized),
                "data": serde_json::from_str::<Value>(&row.get::<String, _>("body")).unwrap_or(Value::Null)})
        }).collect();
        Ok(json!({"address": address.to_string(), "from": from, "to": to, "covered": covered,
            "outsideCoverage": "unknown (not 'no activity')",
            "classes": {"h1": "sent transactions", "h2": "net native balance changes (not every internal movement)",
                "h3": "logs with the address as emitter or indexed topic", "h4": "not supported"},
            "entries": entries}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_eip7928::{BalanceChange, BlockAccessIndex, NonceChange};

    #[tokio::test]
    async fn coverage_runs_extend_break_and_roll_back() {
        let path = std::env::temp_dir().join(format!("history-{}.sqlite3", rand::random::<u64>()));
        let pool = sqlx::sqlite::SqlitePoolOptions::new().connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(&path).create_if_missing(true)).await.unwrap();
        let store = HistoryStore::open(pool, 11155111).await.unwrap();
        let address = Address::repeat_byte(7);
        let watched: BTreeSet<Address> = [address].into();
        let entry = Entry { address, class: "h1", position: 1, transaction: Some(B256::repeat_byte(1)), body: json!({"status": "0x1"}) };
        for number in 10..=12 {
            store.record(number, B256::repeat_byte(number as u8), &watched, if number == 11 { std::slice::from_ref(&entry) } else { &[] }).await.unwrap();
        }
        // A skipped block breaks the run (HS2): 13 is missing.
        store.record(14, B256::repeat_byte(14), &watched, &[]).await.unwrap();
        let view = store.query(address, 0, 100, Some(11)).await.unwrap();
        assert_eq!(view["covered"]["h1"], json!([[10, 12], [14, 14]]));
        assert_eq!(view["entries"][0]["final"], true);
        // A reorganization to 11 removes what lies above it (F-6).
        store.truncate(11).await.unwrap();
        let view = store.query(address, 0, 100, None).await.unwrap();
        assert_eq!(view["covered"]["h2"], json!([[10, 11]]));
        assert_eq!(view["entries"].as_array().unwrap().len(), 1);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn hints_come_from_the_access_list_and_the_log_bloom() {
        let watched_address = Address::repeat_byte(9);
        let watched: HashSet<Address> = [watched_address].into();
        let mut change = AccountChanges::new(watched_address);
        change.nonce_changes = vec![NonceChange::new(BlockAccessIndex::new(3), 5)];
        change.balance_changes = vec![BalanceChange::new(BlockAccessIndex::new(3), U256::from(1))];
        let other = AccountChanges::new(Address::repeat_byte(1));
        let mut header = alloy_consensus::Header::default();
        header.logs_bloom.accrue(alloy_primitives::BloomInput::Raw(B256::left_padding_from(watched_address.as_slice()).as_slice()));
        let verified = VerifiedHeader { head: crate::state_store::Head { number: 1, hash: B256::ZERO, parent: B256::ZERO }, bal_hash: None, header };
        let hints = hints(&watched, &verified, &[change, other]);
        assert_eq!(hints.nonces, vec![(watched_address, 3)]);
        assert_eq!(hints.balances, vec![(watched_address, 3, U256::from(1))]);
        assert_eq!(hints.events, vec![watched_address], "a topic hit in the bloom is an event candidate");
    }
}
