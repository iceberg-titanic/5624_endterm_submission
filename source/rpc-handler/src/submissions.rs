//! Durable RPC submission history and shared monotonic nonce floors.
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

#[derive(Clone)]
pub struct Submissions {
    pool: SqlitePool,
}
pub struct Pending {
    pub hash: B256,
    pub sender: String,
    pub nonce: i64,
    pub status: String,
    /// The wallet that named itself when submitting.
    pub wallet: Option<String>,
    /// "tor" or "direct" once sent.
    pub route: Option<String>,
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
        crate::state_store::ensure_text_column(&pool, "rpc_transactions", "wallet").await?;
        // How it was sent, and the three states of a Tor broadcast: body
        // served to a peer, seen by the main node, included (the receipt).
        for column in ["route", "served_at", "main_seen_at"] {
            crate::state_store::ensure_text_column(&pool, "rpc_transactions", column).await?;
        }
        crate::state_store::ensure_column(&pool, "rpc_transactions", "served_peers", "INTEGER NOT NULL DEFAULT 0").await?;
        crate::state_store::ensure_column(&pool, "rpc_transactions", "pushed_unasked", "INTEGER NOT NULL DEFAULT 0").await?;
        sqlx::query("CREATE TABLE IF NOT EXISTS strict_operations (chain TEXT NOT NULL, sender TEXT NOT NULL, nonce INTEGER NOT NULL, hash TEXT NOT NULL, PRIMARY KEY(chain,sender,nonce))").execute(&pool).await?;
        // `staged`: journaled, not yet given to a peer. `handed_off`: given to a peer.
        // `delivery_unknown`: staged by a process that ended before handoff was recorded.
        // The error is expected (and ignored) once the column exists.
        let _ = sqlx::query("ALTER TABLE strict_operations ADD COLUMN state TEXT NOT NULL DEFAULT 'staged'").execute(&pool).await;
        sqlx::query("UPDATE strict_operations SET state='delivery_unknown' WHERE state='staged'").execute(&pool).await?;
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
    /// How the transaction was sent: "tor" or "direct".
    pub async fn route(&self, chain: u64, hash: B256, route: &str) -> anyhow::Result<()> {
        sqlx::query("UPDATE rpc_transactions SET route=? WHERE chain=? AND hash=?")
            .bind(route).bind(chain.to_string()).bind(hash.to_string()).execute(&self.pool).await?;
        Ok(())
    }

    /// A Tor session delivered the body: asked for by the peer (`pulled`) or
    /// sent unasked after the pull timeout.
    pub async fn served(&self, chain: u64, hash: B256, pulled: bool) -> anyhow::Result<()> {
        let now = chrono::Utc::now().to_rfc3339();
        let column = if pulled { "served_peers" } else { "pushed_unasked" };
        sqlx::query(&format!("UPDATE rpc_transactions SET {column}={column}+1,served_at=COALESCE(served_at,?) WHERE chain=? AND hash=?"))
            .bind(now).bind(chain.to_string()).bind(hash.to_string()).execute(&self.pool).await?;
        Ok(())
    }

    /// The main node's peers announced or sent it.
    pub async fn main_seen(&self, chain: u64, hash: B256, peers: u64) -> anyhow::Result<()> {
        let now = chrono::Utc::now().to_rfc3339();
        sqlx::query("UPDATE rpc_transactions SET main_seen_at=COALESCE(main_seen_at,?),peer_count=MAX(peer_count,?),status=CASE WHEN status='submitted' THEN 'observed' ELSE status END WHERE chain=? AND hash=?")
            .bind(now).bind(peers as i64).bind(chain.to_string()).bind(hash.to_string()).execute(&self.pool).await?;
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

    /// A journaled strict operation that neither route released: a retry with a fresh review resumes it.
    pub async fn strict_unreleased(&self, hash: B256) -> anyhow::Result<()> {
        sqlx::query("UPDATE strict_operations SET state='delivery_unknown' WHERE hash=? AND state='staged'")
            .bind(hash.to_string()).execute(&self.pool).await?;
        Ok(())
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
            item["route"] = json!(row.get::<Option<String>, _>("route"));
            item["served_peers"] = json!(row.get::<i64, _>("served_peers"));
            item["pushed_unasked"] = json!(row.get::<i64, _>("pushed_unasked"));
            item["served_at"] = json!(row.get::<Option<String>, _>("served_at"));
            item["main_seen_at"] = json!(row.get::<Option<String>, _>("main_seen_at"));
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
        let rows=sqlx::query("SELECT hash,sender,nonce,status,wallet,route FROM rpc_transactions WHERE chain=? AND source!='queue' AND status NOT IN ('confirmed','reverted') AND next_check<=? ORDER BY next_check,first_seen LIMIT 16")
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
                route: row.get("route"),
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
