//! Durable RPC submission history and shared monotonic nonce floors.
//!
//! Nonce reservations of strict operations (plan 5.7, D-8). One reservation
//! per chain, outer sender and nonce (`strict_operations`), written before
//! the transaction can reach a peer. Its states:
//!
//! - `staged`: journaled, not yet given to a peer.
//! - `handed_off`: given to at least one peer.
//! - `delivery_unknown`: staged by a process that ended before a handoff was
//!   recorded, or included in a block that a reorganization removed. The same
//!   signed bytes are released again only after a fresh review.
//! - `consumed`: the authenticated account nonce at the served head has
//!   passed the reserved nonce (by this transaction or another cause). Not
//!   final: a reorganization returns it to `delivery_unknown`.
//! - `final`: the nonce is consumed at the authenticated finalized block.
//!   Terminal. Only this closes a reservation.
//!
//! Nothing else closes one: no timer, no expiry of the relay's copy, no
//! restart. A different transaction for a reserved nonce is always refused
//! (replacement candidates are not supported; the owner recovers by hand).
use alloy_consensus::{Transaction, Typed2718};
use alloy_primitives::{Address, B256};
use reth_primitives::TransactionSigned;
use reth_primitives_traits::SignerRecoverable;
use serde_json::{Value, json};
use sqlx::{
    Row, SqliteConnection, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};
use std::{path::Path, time::Duration};

pub struct Submissions {
    pool: SqlitePool,
}
/// A reservation that is not final yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictOperation {
    pub sender: Address,
    pub nonce: u64,
    pub hash: B256,
    pub state: String,
}

/// What the authenticated chain shows for a reserved nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consumption<'a> {
    /// The account nonce at the served head has not passed the reserved nonce.
    NotConsumed,
    /// Passed at the served head; `block` and `cause` when the block is still known (plan 5.7).
    Consumed { block: Option<u64>, cause: Option<&'a str>, finalized: bool },
}

pub struct Pending {
    pub hash: B256,
    pub sender: String,
    pub nonce: i64,
    pub status: String,
    /// The wallet that named itself when submitting.
    pub wallet: Option<String>,
}
impl Submissions {
    pub async fn open(path: &Path) -> anyhow::Result<Self> {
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
                    .synchronous(SqliteSynchronous::Full)
                    .busy_timeout(Duration::from_secs(5)),
            )
            .await?;
        sqlx::query("CREATE TABLE IF NOT EXISTS accounts (chain TEXT, sender TEXT, next_nonce INTEGER NOT NULL, PRIMARY KEY(chain,sender))").execute(&pool).await?;
        sqlx::query("CREATE TABLE IF NOT EXISTS rpc_transactions (chain TEXT NOT NULL, hash TEXT NOT NULL, sender TEXT NOT NULL, nonce INTEGER NOT NULL, source TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 1, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, metadata TEXT NOT NULL, error TEXT, receipt TEXT, peer_count INTEGER NOT NULL DEFAULT 0, next_check INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(chain,hash))").execute(&pool).await?;
        sqlx::query("CREATE INDEX IF NOT EXISTS rpc_transactions_pending ON rpc_transactions(chain,status,next_check)").execute(&pool).await?;
        sqlx::query("CREATE TABLE IF NOT EXISTS strict_operations (chain TEXT NOT NULL, sender TEXT NOT NULL, nonce INTEGER NOT NULL, hash TEXT NOT NULL, PRIMARY KEY(chain,sender,nonce))").execute(&pool).await?;
        // `staged`: journaled, not yet given to a peer. `handed_off`: given to a peer.
        // `delivery_unknown`: staged by a process that ended before handoff was recorded.
        // The error is expected (and ignored) once the column exists.
        let _ = sqlx::query("ALTER TABLE strict_operations ADD COLUMN state TEXT NOT NULL DEFAULT 'staged'").execute(&pool).await;
        sqlx::query("UPDATE strict_operations SET state='delivery_unknown' WHERE state='staged'").execute(&pool).await?;
        // Where and how the reserved nonce was consumed. As above, the errors mean the columns exist.
        let _ = sqlx::query("ALTER TABLE strict_operations ADD COLUMN block INTEGER").execute(&pool).await;
        let _ = sqlx::query("ALTER TABLE strict_operations ADD COLUMN cause TEXT").execute(&pool).await;
        crate::state_store::ensure_text_column(&pool, "rpc_transactions", "wallet").await?;
        Ok(Self { pool })
    }
    pub async fn received(
        &self,
        chain: u64,
        tx: &TransactionSigned,
        source: &str,
    ) -> anyhow::Result<()> {
        let mut db = self.pool.acquire().await?;
        Self::record_received(&mut db, chain, tx, source).await
    }

    async fn record_received(
        db: &mut SqliteConnection,
        chain: u64,
        tx: &TransactionSigned,
        source: &str,
    ) -> anyhow::Result<()> {
        let nonce = i64::try_from(tx.nonce())?;
        anyhow::ensure!(nonce < i64::MAX, "Nonce exceeds journal range");
        let sender = tx.recover_signer()?.to_string().to_lowercase();
        let metadata = json!({"hash":tx.tx_hash().to_string(),"chain":chain.to_string(),"sender":sender,
            "to":tx.to().map(|v|v.to_string()),"nonce":tx.nonce(),"value_wei":tx.value().to_string(),
            "gas":tx.gas_limit(),"type":tx.ty(),"max_fee_wei":tx.max_fee_per_gas().to_string(),
            "priority_fee_wei":tx.max_priority_fee_per_gas().map(|v|v.to_string()),
            "data":"0x".to_owned()+&hex::encode(tx.input()),"input_bytes":tx.input().len()});
        let now = chrono::Utc::now().to_rfc3339();
        let wallet = crate::net::named_wallet();
        sqlx::query("INSERT INTO rpc_transactions(chain,hash,sender,nonce,source,status,first_seen,last_seen,metadata,wallet) VALUES(?,?,?,?,?,'received',?,?,?,?) ON CONFLICT(chain,hash) DO UPDATE SET attempts=attempts+1,last_seen=excluded.last_seen,wallet=COALESCE(rpc_transactions.wallet,excluded.wallet)")
            .bind(chain.to_string()).bind(tx.tx_hash().to_string()).bind(sender).bind(nonce).bind(source).bind(&now).bind(&now).bind(metadata.to_string()).bind(wallet.as_deref()).execute(db).await?;
        Ok(())
    }
    pub async fn accepted(&self, chain: u64, tx: &TransactionSigned) -> anyhow::Result<()> {
        let mut db = self.pool.begin().await?;
        Self::mark_accepted(&mut db, chain, tx).await?;
        db.commit().await?;
        Ok(())
    }

    async fn mark_accepted(db: &mut SqliteConnection, chain: u64, tx: &TransactionSigned) -> anyhow::Result<()> {
        let sender = tx.recover_signer()?.to_string().to_lowercase();
        let next = i64::try_from(tx.nonce())?
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("Nonce overflow"))?;
        sqlx::query("UPDATE rpc_transactions SET status=CASE WHEN status IN ('observed','confirmed','reverted') THEN status ELSE 'submitted' END,error=NULL WHERE chain=? AND hash=?")
            .bind(chain.to_string()).bind(tx.tx_hash().to_string()).execute(&mut *db).await?;
        sqlx::query("INSERT INTO accounts(chain,sender,next_nonce) VALUES(?,?,?) ON CONFLICT(chain,sender) DO UPDATE SET next_nonce=MAX(accounts.next_nonce,excluded.next_nonce)")
            .bind(chain.to_string()).bind(sender).bind(next).execute(&mut *db).await?;
        Ok(())
    }

    pub async fn strict_hash(&self, chain: u64, sender: Address, nonce: u64) -> anyhow::Result<Option<B256>> {
        Ok(self.strict_operation(chain, sender, nonce).await?.map(|(hash, _)| hash))
    }

    /// The strict operation owning a sender nonce, and its delivery state.
    pub async fn strict_operation(&self, chain: u64, sender: Address, nonce: u64) -> anyhow::Result<Option<(B256, String)>> {
        let row: Option<(String, String)> = sqlx::query_as("SELECT hash, state FROM strict_operations WHERE chain=? AND sender=? AND nonce=?")
            .bind(chain.to_string()).bind(sender.to_string().to_lowercase()).bind(i64::try_from(nonce)?)
            .fetch_optional(&self.pool).await?;
        row.map(|(hash, state)| Ok((hash.parse()?, state))).transpose()
    }

    /// Records that a peer was given the bytes. Idempotent.
    pub async fn strict_handed_off(&self, hash: B256) -> anyhow::Result<()> {
        sqlx::query("UPDATE strict_operations SET state='handed_off' WHERE hash=? AND state IN ('staged','delivery_unknown')")
            .bind(hash.to_string()).execute(&self.pool).await?;
        Ok(())
    }

    /// Reservations that are not final (plan D-8): the ones to reconcile with the chain.
    pub async fn strict_open(&self, chain: u64) -> anyhow::Result<Vec<StrictOperation>> {
        let rows: Vec<(String, i64, String, String)> =
            sqlx::query_as("SELECT sender, nonce, hash, state FROM strict_operations WHERE chain=? AND state != 'final' ORDER BY sender, nonce")
                .bind(chain.to_string()).fetch_all(&self.pool).await?;
        rows.into_iter()
            .map(|(sender, nonce, hash, state)| Ok(StrictOperation { sender: sender.parse()?, nonce: u64::try_from(nonce)?, hash: hash.parse()?, state }))
            .collect()
    }

    /// Every reservation, newest nonce first, for inspection.
    pub async fn strict_list(&self, chain: u64, limit: i64) -> anyhow::Result<Value> {
        let rows = sqlx::query("SELECT sender, nonce, hash, state, block, cause FROM strict_operations WHERE chain=? ORDER BY rowid DESC LIMIT ?")
            .bind(chain.to_string()).bind(limit).fetch_all(&self.pool).await?;
        Ok(Value::Array(rows.iter().map(|row| json!({
            "sender": row.get::<String, _>("sender"), "nonce": row.get::<i64, _>("nonce"), "hash": row.get::<String, _>("hash"),
            "state": row.get::<String, _>("state"), "block": row.get::<Option<i64>, _>("block"), "cause": row.get::<Option<String>, _>("cause"),
        })).collect()))
    }

    /// Brings a reservation in line with the authenticated chain (plan D-8). Returns the transition
    /// made: `"consumed"`, `"final"`, `"reorganized"`, or `None`.
    /// - Consumed at the finalized block: `final`, whatever it was. Terminal.
    /// - Consumed at the head only: `consumed`.
    /// - Not consumed, but recorded as consumed: a reorganization removed it. The reservation
    ///   stays and becomes `delivery_unknown`; a recorded receipt of its transaction is withdrawn.
    pub async fn strict_reconcile(&self, chain: u64, hash: B256, seen: Consumption<'_>) -> anyhow::Result<Option<&'static str>> {
        let mut db = self.pool.begin().await?;
        let transition = match seen {
            Consumption::Consumed { block, cause, finalized: true } => {
                let changed = sqlx::query("UPDATE strict_operations SET state='final', block=COALESCE(?, block), cause=COALESCE(?, cause) WHERE chain=? AND hash=? AND state != 'final'")
                    .bind(block.map(i64::try_from).transpose()?).bind(cause).bind(chain.to_string()).bind(hash.to_string())
                    .execute(&mut *db).await?.rows_affected();
                (changed == 1).then_some("final")
            }
            Consumption::Consumed { block, cause, finalized: false } => {
                let changed = sqlx::query("UPDATE strict_operations SET state='consumed', block=COALESCE(?, block), cause=COALESCE(?, cause) WHERE chain=? AND hash=? AND state NOT IN ('final', 'consumed')")
                    .bind(block.map(i64::try_from).transpose()?).bind(cause).bind(chain.to_string()).bind(hash.to_string())
                    .execute(&mut *db).await?.rows_affected();
                (changed == 1).then_some("consumed")
            }
            Consumption::NotConsumed => {
                let changed = sqlx::query("UPDATE strict_operations SET state='delivery_unknown', block=NULL, cause=NULL WHERE chain=? AND hash=? AND state='consumed'")
                    .bind(chain.to_string()).bind(hash.to_string()).execute(&mut *db).await?.rows_affected();
                if changed == 1 {
                    // Its receipt was of a block that is no longer canonical.
                    sqlx::query("UPDATE rpc_transactions SET status='submitted', receipt=NULL WHERE chain=? AND hash=? AND status IN ('confirmed','reverted')")
                        .bind(chain.to_string()).bind(hash.to_string()).execute(&mut *db).await?;
                }
                (changed == 1).then_some("reorganized")
            }
        };
        db.commit().await?;
        Ok(transition)
    }

    /// A freshly reviewed retry of a `delivery_unknown` operation is staged again.
    pub async fn strict_resume(&self, hash: B256) -> anyhow::Result<bool> {
        Ok(sqlx::query("UPDATE strict_operations SET state='staged' WHERE hash=? AND state='delivery_unknown'")
            .bind(hash.to_string()).execute(&self.pool).await?.rows_affected() == 1)
    }

    /// One durable operation per account nonce, committed with its receipt history and nonce floor.
    pub async fn accept_strict(&self, chain: u64, sender: Address, tx: &TransactionSigned, source: &str) -> anyhow::Result<bool> {
        let mut db = self.pool.begin().await?;
        let inserted = sqlx::query("INSERT INTO strict_operations(chain,sender,nonce,hash) VALUES(?,?,?,?) ON CONFLICT DO NOTHING")
            .bind(chain.to_string()).bind(sender.to_string().to_lowercase()).bind(i64::try_from(tx.nonce())?)
            .bind(tx.tx_hash().to_string()).execute(&mut *db).await?.rows_affected() == 1;
        if inserted {
            Self::record_received(&mut db, chain, tx, source).await?;
            Self::mark_accepted(&mut db, chain, tx).await?;
        }
        db.commit().await?;
        Ok(inserted)
    }
    pub async fn rejected(&self, chain: u64, hash: B256, error: &str) -> anyhow::Result<()> {
        sqlx::query("UPDATE rpc_transactions SET status=CASE WHEN status IN ('submitted','observed','confirmed','reverted') THEN status ELSE 'rejected' END,error=? WHERE chain=? AND hash=?")
            .bind(error).bind(chain.to_string()).bind(hash.to_string()).execute(&self.pool).await?;
        Ok(())
    }
    pub async fn terminal(&self, chain: u64, hash: B256) -> anyhow::Result<Option<String>> {
        Ok(sqlx::query_scalar("SELECT status FROM rpc_transactions WHERE chain=? AND hash=? AND status IN ('confirmed','reverted')")
            .bind(chain.to_string()).bind(hash.to_string()).fetch_optional(&self.pool).await?)
    }
    /// Sender and nonce of a transaction this crawler accepted.
    pub async fn sender_nonce(&self, chain: u64, hash: B256) -> anyhow::Result<Option<(String, i64)>> {
        let row = sqlx::query("SELECT sender, nonce FROM rpc_transactions WHERE chain=? AND hash=?")
            .bind(chain.to_string())
            .bind(hash.to_string())
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|row| (row.get("sender"), row.get("nonce"))))
    }

    pub async fn next_nonce(&self, chain: u64, sender: &str) -> anyhow::Result<Option<u64>> {
        let nonce: Option<i64> =
            sqlx::query_scalar("SELECT next_nonce FROM accounts WHERE chain=? AND sender=?")
                .bind(chain.to_string())
                .bind(sender.to_lowercase())
                .fetch_optional(&self.pool)
                .await?;
        Ok(nonce.map(u64::try_from).transpose()?)
    }
    pub async fn list(&self, chain: u64, offset: i64, limit: i64) -> anyhow::Result<Value> {
        let total: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM rpc_transactions WHERE chain=? AND source!='queue'",
        )
        .bind(chain.to_string())
        .fetch_one(&self.pool)
        .await?;
        let rows=sqlx::query("SELECT r.*,a.next_nonce AS allocator_next_nonce FROM rpc_transactions r LEFT JOIN accounts a ON r.chain=a.chain AND r.sender=a.sender WHERE r.chain=? AND r.source!='queue' ORDER BY r.first_seen DESC,r.hash LIMIT ? OFFSET ?")
            .bind(chain.to_string()).bind(limit.clamp(1,50)).bind(offset.max(0)).fetch_all(&self.pool).await?;
        let mut result = Vec::new();
        for row in rows {
            let mut item: Value = serde_json::from_str(&row.get::<String, _>("metadata"))?;
            for key in ["source", "status", "first_seen", "last_seen"] {
                item[key] = json!(row.get::<String, _>(key));
            }
            item["attempts"] = json!(row.get::<i64, _>("attempts"));
            item["next_nonce"] = json!(row.get::<Option<i64>, _>("allocator_next_nonce"));
            item["observing_peers"] = json!(row.get::<i64, _>("peer_count"));
            item["error"] = json!(row.get::<Option<String>, _>("error"));
            item["receipt"] = row
                .get::<Option<String>, _>("receipt")
                .and_then(|v| serde_json::from_str(&v).ok())
                .unwrap_or(Value::Null);
            result.push(item);
        }
        Ok(
            json!({"transactions":result,"total":total,"offset":offset.max(0),"limit":limit.clamp(1,50)}),
        )
    }
    pub async fn pending(&self, chain: u64) -> anyhow::Result<Vec<Pending>> {
        let now = chrono::Utc::now().timestamp();
        let rows=sqlx::query("SELECT hash,sender,nonce,status,wallet FROM rpc_transactions WHERE chain=? AND source!='queue' AND status NOT IN ('confirmed','reverted') AND next_check<=? ORDER BY next_check,first_seen LIMIT 16")
            .bind(chain.to_string()).bind(now).fetch_all(&self.pool).await?;
        let mut result = Vec::new();
        for row in rows {
            let hash: String = row.get("hash");
            sqlx::query("UPDATE rpc_transactions SET next_check=? WHERE chain=? AND hash=?")
                .bind(now + 30)
                .bind(chain.to_string())
                .bind(&hash)
                .execute(&self.pool)
                .await?;
            result.push(Pending {
                hash: hash.parse()?,
                sender: row.get("sender"),
                nonce: row.get("nonce"),
                status: row.get("status"),
                wallet: row.get("wallet"),
            });
        }
        Ok(result)
    }
    pub async fn observed(&self, chain: u64, hash: B256, peers: u64) -> anyhow::Result<()> {
        sqlx::query("UPDATE rpc_transactions SET status='observed',peer_count=MAX(peer_count,?),error=NULL WHERE chain=? AND hash=? AND status IN ('submitted','observed')")
            .bind(peers as i64).bind(chain.to_string()).bind(hash.to_string()).execute(&self.pool).await?;
        Ok(())
    }
    pub async fn receipt(
        &self,
        chain: u64,
        pending: &Pending,
        receipt: Value,
    ) -> anyhow::Result<()> {
        let status = if receipt["status"] == "0x1" {
            "confirmed"
        } else {
            "reverted"
        };
        let mut db = self.pool.begin().await?;
        sqlx::query(
            "UPDATE rpc_transactions SET status=?,receipt=?,error=NULL WHERE chain=? AND hash=?",
        )
        .bind(status)
        .bind(receipt.to_string())
        .bind(chain.to_string())
        .bind(pending.hash.to_string())
        .execute(&mut *db)
        .await?;
        sqlx::query("INSERT INTO accounts VALUES(?,?,?) ON CONFLICT(chain,sender) DO UPDATE SET next_nonce=MAX(accounts.next_nonce,excluded.next_nonce)")
            .bind(chain.to_string()).bind(&pending.sender).bind(pending.nonce+1).execute(&mut *db).await?;
        db.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_eips::eip2718::Decodable2718;
    async fn cleanup(path: std::path::PathBuf) {
        for _ in 0..100 {
            if std::fs::remove_file(&path).is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("Temporary journal is still locked after pool shutdown");
    }
    fn fixture() -> TransactionSigned {
        let bytes=hex::decode("02f872018307910d808507204d2cb1827d0094388c818ca8b9251b393131c08a736a67ccb19297880320d04823e2701c80c001a0cf024f4815304df2867a1a74e9d2707b6abda0337d2d54a4438d453f4160f190a07ac0e6b3bc9395b5b9c8b9e6d77204a236577a5b18467b9175c01de4faa208d9").unwrap();
        TransactionSigned::decode_2718(&mut bytes.as_slice()).unwrap()
    }
    #[tokio::test]
    async fn accepted_submissions_persist_and_advance_nonce_exactly_once() {
        let path =
            std::env::temp_dir().join(format!("rpc-journal-{}.sqlite3", rand::random::<u64>()));
        let journal = Submissions::open(&path).await.unwrap();
        let tx = fixture();
        let sender = tx.recover_signer().unwrap().to_string();
        journal.received(1, &tx, "rpc").await.unwrap();
        assert_eq!(journal.next_nonce(1, &sender).await.unwrap(), None);
        journal
            .rejected(1, *tx.tx_hash(), "No peers")
            .await
            .unwrap();
        assert_eq!(journal.next_nonce(1, &sender).await.unwrap(), None);
        journal.accepted(1, &tx).await.unwrap();
        journal.received(1, &tx, "rpc").await.unwrap();
        journal.accepted(1, &tx).await.unwrap();
        assert_eq!(
            journal.next_nonce(1, &sender).await.unwrap(),
            Some(tx.nonce() + 1)
        );
        assert_eq!(journal.next_nonce(11155111, &sender).await.unwrap(), None);
        // The sender and nonce that locate its inclusion block.
        assert_eq!(journal.sender_nonce(1, *tx.tx_hash()).await.unwrap(), Some((sender.to_lowercase(), tx.nonce() as i64)));
        assert_eq!(journal.sender_nonce(11155111, *tx.tx_hash()).await.unwrap(), None);
        let page = journal.list(1, 0, 50).await.unwrap();
        assert_eq!(page["total"], 1);
        assert_eq!(page["transactions"][0]["attempts"], 2);
        assert!(page["transactions"][0].get("raw").is_none());
        journal.observed(1, *tx.tx_hash(), 2).await.unwrap();
        let pending = journal.pending(1).await.unwrap();
        journal.receipt(1,&pending[0],json!({"status":"0x1","blockNumber":"0x1","transactionHash":tx.tx_hash().to_string()})).await.unwrap();
        journal.pool.close().await;
        let reopened = Submissions::open(&path).await.unwrap();
        assert_eq!(
            reopened.list(1, 0, 50).await.unwrap()["transactions"][0]["status"],
            "confirmed"
        );
        assert_eq!(
            reopened.next_nonce(1, &sender).await.unwrap(),
            Some(tx.nonce() + 1)
        );
        reopened.pool.close().await;
        cleanup(path).await;
    }
    /// Plan D-8: a reservation is closed only by consumption at the finalized block; a
    /// reorganization, a restart or the passing of time never frees it, and another transaction for
    /// the same nonce is refused in every state.
    #[tokio::test]
    async fn a_reservation_is_closed_only_by_finalized_consumption() {
        let path = std::env::temp_dir().join(format!("strict-states-{}.sqlite3", rand::random::<u64>()));
        let journal = Submissions::open(&path).await.unwrap();
        let tx = fixture();
        let (sender, hash) = (tx.recover_signer().unwrap(), *tx.tx_hash());
        assert!(journal.accept_strict(1, sender, &tx, "rpc").await.unwrap());
        let state = |journal: &Submissions| {
            let pool = journal.pool.clone();
            async move { sqlx::query_scalar::<_, String>("SELECT state FROM strict_operations").fetch_one(&pool).await.unwrap() }
        };
        // Another transaction for the reserved nonce: the journal keeps the first, in every state below.
        let nonce = tx.nonce() as i64;
        let refused = |journal: &Submissions| {
            let pool = journal.pool.clone();
            async move {
                let taken = sqlx::query("INSERT INTO strict_operations(chain,sender,nonce,hash) VALUES('1',?,?,?) ON CONFLICT DO NOTHING")
                    .bind(sender.to_string().to_lowercase()).bind(nonce).bind(B256::repeat_byte(0xee).to_string())
                    .execute(&pool).await.unwrap().rows_affected();
                assert_eq!(taken, 0, "a second transaction took a reserved nonce");
            }
        };
        refused(&journal).await;
        assert_eq!(journal.strict_open(1).await.unwrap(), vec![StrictOperation { sender, nonce: tx.nonce(), hash, state: "staged".into() }]);
        journal.strict_handed_off(hash).await.unwrap();

        // Nothing consumed yet: reconciling changes nothing.
        assert_eq!(journal.strict_reconcile(1, hash, Consumption::NotConsumed).await.unwrap(), None);
        assert_eq!(state(&journal).await, "handed_off");
        // Included in an unfinalized block, with its receipt recorded.
        let seen = Consumption::Consumed { block: Some(90), cause: Some("candidate_included"), finalized: false };
        assert_eq!(journal.strict_reconcile(1, hash, seen).await.unwrap(), Some("consumed"));
        assert_eq!(journal.strict_reconcile(1, hash, seen).await.unwrap(), None, "idempotent");
        let pending = journal.pending(1).await.unwrap();
        journal.receipt(1, &pending[0], json!({"status":"0x1","blockNumber":"0x5a","transactionHash":hash.to_string()})).await.unwrap();
        refused(&journal).await;
        // A reorganization removes the block: still reserved, delivery unknown, receipt withdrawn.
        assert_eq!(journal.strict_reconcile(1, hash, Consumption::NotConsumed).await.unwrap(), Some("reorganized"));
        assert_eq!(state(&journal).await, "delivery_unknown");
        assert_eq!(journal.list(1, 0, 50).await.unwrap()["transactions"][0]["status"], "submitted");
        assert_eq!(journal.terminal(1, hash).await.unwrap(), None);
        refused(&journal).await;
        // Released again after a fresh review, then a restart before the handoff was recorded.
        assert!(journal.strict_resume(hash).await.unwrap());
        journal.pool.close().await;
        let journal = Submissions::open(&path).await.unwrap();
        assert_eq!(state(&journal).await, "delivery_unknown");
        refused(&journal).await;
        // Consumed by another transaction of the account, seen final without block details.
        assert_eq!(journal.strict_reconcile(1, hash, Consumption::Consumed { block: Some(95), cause: Some("other_transaction"), finalized: false }).await.unwrap(), Some("consumed"));
        assert_eq!(journal.strict_reconcile(1, hash, Consumption::Consumed { block: None, cause: None, finalized: true }).await.unwrap(), Some("final"));
        let listed = journal.strict_list(1, 10).await.unwrap();
        assert_eq!((listed[0]["state"].as_str(), listed[0]["block"].as_i64(), listed[0]["cause"].as_str()), (Some("final"), Some(95), Some("other_transaction")));
        // Final is terminal: no later view of the chain reopens it, and it is no longer open.
        assert_eq!(journal.strict_reconcile(1, hash, Consumption::NotConsumed).await.unwrap(), None);
        assert_eq!(journal.strict_reconcile(1, hash, seen).await.unwrap(), None);
        assert!(!journal.strict_resume(hash).await.unwrap());
        assert_eq!(state(&journal).await, "final");
        assert!(journal.strict_open(1).await.unwrap().is_empty());
        refused(&journal).await;
        journal.pool.close().await;
        cleanup(path).await;
    }

    #[tokio::test]
    async fn strict_reservation_rolls_back_with_nonce_failure_and_survives_lost_reply() {
        let path = std::env::temp_dir().join(format!("strict-rollback-{}.sqlite3", rand::random::<u64>()));
        let journal = Submissions::open(&path).await.unwrap();
        let tx = fixture();
        let sender = tx.recover_signer().unwrap();
        sqlx::query("CREATE TRIGGER fail_nonce BEFORE INSERT ON accounts BEGIN SELECT RAISE(ABORT,'injected nonce failure'); END")
            .execute(&journal.pool).await.unwrap();
        assert!(journal.accept_strict(1, sender, &tx, "rpc").await.is_err());
        assert_eq!(journal.strict_hash(1, sender, tx.nonce()).await.unwrap(), None);
        assert_eq!(journal.list(1, 0, 50).await.unwrap()["total"], 0);
        assert_eq!(journal.next_nonce(1, &sender.to_string()).await.unwrap(), None);
        sqlx::query("DROP TRIGGER fail_nonce").execute(&journal.pool).await.unwrap();
        assert!(journal.accept_strict(1, sender, &tx, "rpc").await.unwrap());
        journal.pool.close().await;
        let reopened = Submissions::open(&path).await.unwrap();
        assert!(!reopened.accept_strict(1, sender, &tx, "rpc").await.unwrap());
        assert_eq!(reopened.strict_hash(1, sender, tx.nonce()).await.unwrap(), Some(*tx.tx_hash()));
        assert_eq!(reopened.list(1, 0, 50).await.unwrap()["transactions"][0]["attempts"], 1);
        reopened.pool.close().await;
        cleanup(path).await;
    }

    #[tokio::test]
    async fn strict_delivery_state_survives_restart_and_unrecorded_handoff_becomes_unknown() {
        let path = std::env::temp_dir().join(format!("strict-delivery-{}.sqlite3", rand::random::<u64>()));
        let journal = Submissions::open(&path).await.unwrap();
        let tx = fixture();
        let sender = tx.recover_signer().unwrap();
        let hash = *tx.tx_hash();
        assert!(journal.accept_strict(1, sender, &tx, "rpc").await.unwrap());
        assert_eq!(journal.strict_operation(1, sender, tx.nonce()).await.unwrap(), Some((hash, "staged".into())));
        // A resume is refused unless delivery was unknown.
        assert!(!journal.strict_resume(hash).await.unwrap());
        journal.pool.close().await;

        let crashed = Submissions::open(&path).await.unwrap();
        assert_eq!(crashed.strict_operation(1, sender, tx.nonce()).await.unwrap(), Some((hash, "delivery_unknown".into())));
        assert!(crashed.strict_resume(hash).await.unwrap());
        crashed.strict_handed_off(hash).await.unwrap();
        crashed.strict_handed_off(hash).await.unwrap();
        crashed.pool.close().await;

        let delivered = Submissions::open(&path).await.unwrap();
        assert_eq!(delivered.strict_operation(1, sender, tx.nonce()).await.unwrap(), Some((hash, "handed_off".into())));
        delivered.pool.close().await;
        cleanup(path).await;
    }

    /// The database as a killed process leaves it: the main file and its write-ahead log, copied
    /// while a transaction is still open.
    fn crash_copy(path: &std::path::Path) -> std::path::PathBuf {
        let copy = std::env::temp_dir().join(format!("rpc-journal-crash-{}.sqlite3", rand::random::<u64>()));
        for suffix in ["", "-wal"] {
            let _ = std::fs::copy(format!("{}{suffix}", path.display()), format!("{}{suffix}", copy.display()));
        }
        copy
    }

    fn remove_with_companions(path: &std::path::Path) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    #[tokio::test]
    async fn a_failure_at_any_statement_of_a_strict_admission_leaves_no_partial_operation() {
        let path = std::env::temp_dir().join(format!("strict-statements-{}.sqlite3", rand::random::<u64>()));
        let journal = Submissions::open(&path).await.unwrap();
        let tx = fixture();
        let sender = tx.recover_signer().unwrap();
        // One statement of the admission after another fails; each must undo all the others.
        // Each failure has its own trigger name and is created and dropped on one connection.
        for (index, (event, table)) in [("INSERT", "strict_operations"), ("INSERT", "rpc_transactions"),
            ("UPDATE", "rpc_transactions"), ("INSERT", "accounts")].into_iter().enumerate() {
            let name = format!("fail_{index}");
            let mut ddl = journal.pool.acquire().await.unwrap();
            sqlx::query(&format!("CREATE TRIGGER {name} BEFORE {event} ON {table} BEGIN SELECT RAISE(ABORT,'injected failure'); END"))
                .execute(&mut *ddl).await.unwrap();
            drop(ddl);
            assert!(journal.accept_strict(1, sender, &tx, "rpc").await.is_err(), "{event} on {table}");
            assert_eq!(journal.strict_operation(1, sender, tx.nonce()).await.unwrap(), None, "{event} on {table}");
            assert_eq!(journal.list(1, 0, 50).await.unwrap()["total"], 0, "{event} on {table}");
            assert_eq!(journal.next_nonce(1, &sender.to_string()).await.unwrap(), None, "{event} on {table}");
            let mut ddl = journal.pool.acquire().await.unwrap();
            sqlx::query(&format!("DROP TRIGGER {name}")).execute(&mut *ddl).await.unwrap();
        }
        assert!(journal.accept_strict(1, sender, &tx, "rpc").await.unwrap());
        journal.pool.close().await;
        remove_with_companions(&path);
    }

    #[tokio::test]
    async fn an_admission_in_flight_at_a_kill_is_absent_and_a_committed_one_is_delivery_unknown() {
        let path = std::env::temp_dir().join(format!("strict-kill-{}.sqlite3", rand::random::<u64>()));
        let journal = Submissions::open(&path).await.unwrap();
        let tx = fixture();
        let sender = tx.recover_signer().unwrap();
        // The admission's statements run, then the process dies before the commit.
        let mut open = journal.pool.begin().await.unwrap();
        sqlx::query("INSERT INTO strict_operations(chain,sender,nonce,hash) VALUES(?,?,?,?)")
            .bind("1").bind(sender.to_string().to_lowercase()).bind(i64::try_from(tx.nonce()).unwrap())
            .bind(tx.tx_hash().to_string()).execute(&mut *open).await.unwrap();
        Submissions::record_received(&mut open, 1, &tx, "rpc").await.unwrap();
        Submissions::mark_accepted(&mut open, 1, &tx).await.unwrap();
        let killed = crash_copy(&path);
        drop(open);
        let recovered = Submissions::open(&killed).await.unwrap();
        assert_eq!(recovered.strict_operation(1, sender, tx.nonce()).await.unwrap(), None);
        assert_eq!(recovered.list(1, 0, 50).await.unwrap()["total"], 0);
        assert_eq!(recovered.next_nonce(1, &sender.to_string()).await.unwrap(), None);
        recovered.pool.close().await;
        remove_with_companions(&killed);

        // Control: killed right after the commit, the operation is there, and the restart marks its
        // delivery unknown because no handoff to a peer was recorded.
        assert!(journal.accept_strict(1, sender, &tx, "rpc").await.unwrap());
        let after_commit = crash_copy(&path);
        let restarted = Submissions::open(&after_commit).await.unwrap();
        assert_eq!(restarted.strict_operation(1, sender, tx.nonce()).await.unwrap(),
            Some((*tx.tx_hash(), "delivery_unknown".into())));
        assert_eq!(restarted.next_nonce(1, &sender.to_string()).await.unwrap(), Some(tx.nonce() + 1));
        restarted.pool.close().await;
        remove_with_companions(&after_commit);
        journal.pool.close().await;
        remove_with_companions(&path);
    }

    #[tokio::test]
    async fn a_failed_handoff_record_only_makes_a_retry_stricter() {
        let path = std::env::temp_dir().join(format!("strict-handoff-{}.sqlite3", rand::random::<u64>()));
        let journal = Submissions::open(&path).await.unwrap();
        let tx = fixture();
        let sender = tx.recover_signer().unwrap();
        assert!(journal.accept_strict(1, sender, &tx, "rpc").await.unwrap());
        sqlx::query("CREATE TRIGGER fail_handoff BEFORE UPDATE ON strict_operations BEGIN SELECT RAISE(ABORT,'injected failure'); END")
            .execute(&journal.pool).await.unwrap();
        assert!(journal.strict_handed_off(*tx.tx_hash()).await.is_err());
        // Unrecorded handoff: still staged, never wrongly `handed_off`.
        assert_eq!(journal.strict_operation(1, sender, tx.nonce()).await.unwrap(), Some((*tx.tx_hash(), "staged".into())));
        sqlx::query("DROP TRIGGER fail_handoff").execute(&journal.pool).await.unwrap();
        journal.pool.close().await;
        let reopened = Submissions::open(&path).await.unwrap();
        assert_eq!(reopened.strict_operation(1, sender, tx.nonce()).await.unwrap(),
            Some((*tx.tx_hash(), "delivery_unknown".into())));
        reopened.pool.close().await;
        remove_with_companions(&path);
    }

    #[tokio::test]
    async fn queue_source_is_not_duplicated_in_external_history() {
        let path = std::env::temp_dir().join(format!(
            "rpc-queue-journal-{}.sqlite3",
            rand::random::<u64>()
        ));
        let journal = Submissions::open(&path).await.unwrap();
        let tx = fixture();
        journal.received(1, &tx, "queue").await.unwrap();
        journal.accepted(1, &tx).await.unwrap();
        assert_eq!(journal.list(1, 0, 50).await.unwrap()["total"], 0);
        assert!(journal.pending(1).await.unwrap().is_empty());
        journal.pool.close().await;
        cleanup(path).await;
    }
}
