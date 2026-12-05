"""Durable Ethereum-protocol transaction queue. Default invocation only validates."""
import argparse
from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sqlite3
import time
import tomllib
from urllib.error import URLError

from crawler_process import ROOT, running_crawler
from wallet import fee_wei, rpc, settings


@dataclass
class QueueConfig:
    chain_id: int
    rpc_url: str
    key_env: str
    state_file: Path
    stable_seconds: int
    retry_seconds: int
    poll_seconds: int
    max_attempts: int
    initial_nonce: int | None
    transactions: list


def load_config(path):
    path = Path(path).resolve()
    with path.open("rb") as source:
        config = tomllib.load(source)
    queue = config["queue"]
    chain = queue["chain_id"]
    if not isinstance(chain, int) or isinstance(chain, bool) or not 0 < chain < 2**64:
        raise ValueError("chain_id must be a positive 64-bit value")
    jobs = config.get("transactions", [])
    seen = set()
    for job in jobs:
        if not isinstance(job.get("id"), str) or not job["id"] or job["id"] in seen:
            raise ValueError("Every transaction requires a unique nonempty id")
        seen.add(job["id"])
        if "nonce" in job or "private_key" in job:
            raise ValueError("Do not put nonces or private keys in transaction entries")
        if not isinstance(job.get("enabled", False), bool):
            raise ValueError("enabled must be a boolean")
        # Validate disabled templates too; dry-run never needs the wallet key.
        transaction(job, "0x" + "11" * 20, chain)
    initial = queue.get("initial_nonce")
    if initial is not None and (not isinstance(initial, int) or isinstance(initial, bool) or initial < 0):
        raise ValueError("initial_nonce must be a nonnegative integer")
    values = [queue.get(name, default) for name, default in
        [("stable_seconds", 30), ("retry_seconds", 30), ("poll_seconds", 5), ("max_attempts", 0)]]
    if any(not isinstance(value, int) or isinstance(value, bool) for value in values) or min(values[:3]) < 1 or values[3] < 0:
        raise ValueError("Intervals must be positive; max_attempts must be nonnegative")
    return QueueConfig(chain, queue.get("rpc_url", "http://127.0.0.1:8000/rpc"),
        queue.get("private_key_env", "PRIVATE_KEY"),
        path.parent / queue.get("state_file", ".state/transactions.sqlite3"),
        *values, initial, jobs)


def transaction(job, address, chain):
    to = job.get("to", "self")
    if to == "self":
        to = address
    elif to:
        from eth_utils import to_checksum_address
        to = to_checksum_address(to)
    data = job.get("data", "0x")
    if not isinstance(data, str) or not data.startswith("0x") or len(data) % 2:
        raise ValueError("data must be even-length 0x-prefixed hex")
    bytes.fromhex(data[2:])
    value = job.get("value_wei", "0")
    if isinstance(value, (float, bool)) or str(int(value)) != str(value) or int(value) < 0:
        raise ValueError("value_wei must be a nonnegative integer or integer string")
    gas = job.get("gas", 21000)
    if not isinstance(gas, int) or isinstance(gas, bool) or gas < 21000:
        raise ValueError("gas must be an integer of at least 21000")
    base = {"chainId": chain, "to": to or None, "value": int(value), "gas": gas, "data": data}
    kind = job.get("type", "eip1559")
    if kind == "legacy":
        return base | {"gasPrice": fee_wei(str(job["gas_price_gwei"]))}
    if kind != "eip1559":
        raise ValueError("Supported transaction types are eip1559 and legacy")
    maximum = fee_wei(str(job["max_fee_gwei"]))
    tip = fee_wei(str(job["priority_fee_gwei"])) if str(job["priority_fee_gwei"]) not in ("0", "0.0") else 0
    if tip > maximum:
        raise ValueError("priority fee exceeds max fee")
    return base | {"type": 2, "maxFeePerGas": maximum, "maxPriorityFeePerGas": tip}



class SingleWriter:
    """OS lock automatically released on process exit, including a crash."""
    def __init__(self, path):
        self.path = Path(str(path) + ".lock")

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.file = self.path.open("a+b")
        if self.file.tell() == 0:
            self.file.write(b"0")
            self.file.flush()
        self.file.seek(0)
        try:
            if __import__("os").name == "nt":
                import msvcrt
                msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.file.close()
            raise RuntimeError("Another queue worker is using this state file") from None
        return self

    def __exit__(self, *args):
        self.file.close()


def queue_rpc(url,method,params):
    return rpc(url,method,params,source='queue')


class QueueWorker:
    def __init__(self, config, account, call=queue_rpc, report=print):
        self.report = report
        self.config, self.account, self.call = config, account, call
        config.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(config.state_file, timeout=5)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS accounts (
                chain TEXT, sender TEXT, next_nonce INTEGER NOT NULL,
                PRIMARY KEY(chain,sender));
            CREATE TABLE IF NOT EXISTS transactions (
                chain TEXT, sender TEXT, id TEXT, fingerprint TEXT NOT NULL,
                nonce INTEGER NOT NULL, raw BLOB NOT NULL, hash TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'signed', attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt REAL NOT NULL DEFAULT 0, error TEXT,
                PRIMARY KEY(chain,sender,id), UNIQUE(chain,sender,nonce));
        """)
        self.identity = (str(config.chain_id), account.address.lower())

    def close(self):
        self.db.close()

    def query(self, method, params):
        return self.call(self.config.rpc_url, method, params)

    def optional_query(self, method, params):
        try:
            return self.query(method, params)
        except (RuntimeError, URLError, TimeoutError, ConnectionError):
            return None

    def reserve(self, job, pending_nonce):
        tx = transaction(job, self.account.address, self.config.chain_id)
        digest = hashlib.sha256(json.dumps(tx, sort_keys=True).encode()).hexdigest()
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute("SELECT * FROM transactions WHERE chain=? AND sender=? AND id=?",
                (*self.identity, job["id"])).fetchone()
            if row:
                if row["fingerprint"] != digest:
                    raise ValueError(f"Transaction {job['id']} was already signed with different fields; use a new id")
                return row
            account = self.db.execute("SELECT next_nonce FROM accounts WHERE chain=? AND sender=?", self.identity).fetchone()
            nonce = account[0] if account else self.config.initial_nonce
            if pending_nonce is not None:
                nonce = max(nonce or 0, pending_nonce)
            if nonce is None:
                raise ValueError("No account state available: set queue.initial_nonce ONCE to the next unused sender nonce")
            tx["nonce"] = nonce
            signed = self.account.sign_transaction(tx)
            raw, tx_hash = bytes(signed.raw_transaction), "0x" + bytes(signed.hash).hex()
            self.db.execute("INSERT INTO transactions(chain,sender,id,fingerprint,nonce,raw,hash) VALUES(?,?,?,?,?,?,?)",
                (*self.identity, job["id"], digest, nonce, raw, tx_hash))
            self.db.execute("INSERT INTO accounts VALUES(?,?,?) ON CONFLICT(chain,sender) DO UPDATE SET next_nonce=excluded.next_nonce",
                (*self.identity, nonce + 1))
        return self.db.execute("SELECT * FROM transactions WHERE chain=? AND sender=? AND id=?", (*self.identity, job["id"])).fetchone()

    def update(self, job_id, **fields):
        with self.db:
            self.db.execute("UPDATE transactions SET " + ",".join(name + "=?" for name in fields) + " WHERE chain=? AND sender=? AND id=?",
                (*fields.values(), *self.identity, job_id))

    def cycle(self, cancelled=None):
        if int(self.query("eth_chainId", []), 16) != self.config.chain_id:
            raise ValueError("RPC chain ID does not match queue configuration; refusing to sign")
        ready = self.query("crawler_peerStatus", [self.config.stable_seconds])["ready"]
        pending = self.optional_query("eth_getTransactionCount", [self.account.address, "pending"])
        pending = int(pending, 16) if pending is not None else None
        local_floor = self.optional_query('crawler_nextNonce',[self.account.address])
        if local_floor is not None:
            pending = max(pending or 0,int(local_floor,16))
        for job in self.config.transactions:
            if cancelled and cancelled():
                return
            if not job.get("enabled", False):
                continue
            # Do not allocate a new nonce or sign while disconnected.
            row = self.db.execute("SELECT * FROM transactions WHERE chain=? AND sender=? AND id=?",
                (*self.identity, job["id"])).fetchone()
            if row is None and not ready:
                continue
            row = self.reserve(job, pending)
            if row["status"] in ("confirmed", "reverted", "nonce_conflict"):
                self.optional_query('crawler_retireTransaction',[row['hash']])
                continue
            receipt = self.optional_query("eth_getTransactionReceipt", [row["hash"]])
            if receipt and receipt.get("blockNumber") is not None:
                status = "confirmed" if int(receipt["status"], 16) == 1 else "reverted"
                self.update(job["id"], status=status, error=None)
                self.optional_query('crawler_retireTransaction',[row['hash']])
                self.report(job["id"], status, row["hash"])
                continue
            latest = self.optional_query("eth_getTransactionCount", [self.account.address, "latest"])
            if latest is not None and int(latest, 16) > row["nonce"]:
                self.update(job["id"], status="nonce_conflict", error="Nonce consumed without this transaction's receipt; inspect the account")
                self.optional_query('crawler_retireTransaction',[row['hash']])
                self.report(job["id"], "nonce consumed; inspect chain history before editing the queue")
                continue
            # Seeing the body returned by another peer proves propagation, not
            # execution. Persist this state so restarts do not resume retries.
            if row['status'] == 'observed':
                continue
            observation = self.optional_query('crawler_transactionStatus',[row['hash']])
            if observation and observation.get('peer_seen'):
                self.update(job['id'],status='observed',error=None)
                self.report(job['id'],'seen at another peer; stopped retries, awaiting receipt',row['hash'])
                continue
            if not ready or row["next_attempt"] > time.time():
                continue
            if self.config.max_attempts and row["attempts"] >= self.config.max_attempts:
                continue
            if cancelled and cancelled():
                return
            # Commit the attempt before contacting RPC. Any crash/timeout retries
            # the same persisted signed bytes, never another nonce or payment.
            self.update(job["id"], attempts=row["attempts"] + 1,
                next_attempt=time.time() + self.config.retry_seconds)
            try:
                result = self.query("eth_sendRawTransaction", ["0x" + row["raw"].hex()])
                if result.lower() != row["hash"].lower():
                    raise RuntimeError("Unexpected RPC transaction hash")
                self.update(job["id"], status="broadcast", error=None)
                self.report(job["id"], "broadcast queued", "nonce", row["nonce"], row["hash"])
            except (RuntimeError, URLError, TimeoutError, ConnectionError) as error:
                self.update(job["id"], error=str(error))
                self.report(job["id"], "retry scheduled for the same transaction hash", row["hash"])


def has_queue_schema(database):
    return database.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'transactions'"
    ).fetchone() is not None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "transactions.toml")
    parser.add_argument("--env-file", type=Path, default=ROOT / ".env")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--run", action="store_true", help="Continuously sign/broadcast enabled entries")
    mode.add_argument("--once", action="store_true", help="Run one real signing/broadcast cycle")
    mode.add_argument("--status", action="store_true", help="Show persisted transaction states without signing")
    parser.add_argument("--start-crawler", type=Path, help="Start and stop a dedicated crawler using this config")
    parser.add_argument("--no-build", action="store_true")
    args = parser.parse_args()
    config = load_config(args.config)
    enabled = [job["id"] for job in config.transactions if job.get("enabled", False)]
    print("Chain:", config.chain_id, "enabled entries:", enabled)
    if args.status:
        if not config.state_file.exists():
            print("No persisted queue state yet")
            return
        with sqlite3.connect(config.state_file.resolve().as_uri() + "?mode=ro", uri=True) as database:
            if not has_queue_schema(database):
                print("No persisted queue state yet")
                return
            database.row_factory = sqlite3.Row
            for row in database.execute("SELECT id,sender,nonce,status,attempts,hash FROM transactions WHERE chain=? ORDER BY sender,nonce", (str(config.chain_id),)):
                print(json.dumps(dict(row)))
        return
    if not (args.run or args.once):
        print("Configuration valid. No signing or network requests. Use --run or --once to send.")
        return
    if not enabled and args.once:
        raise ValueError("No enabled transactions; nothing will be signed")
    from eth_account import Account
    values = settings(args.env_file)
    try:
        account = Account.from_key(values.get(config.key_env) or "")
    except Exception:
        raise ValueError(f"Set a valid {config.key_env} locally in .env") from None
    print("Sender:", account.address, "state:", config.state_file)
    original = (config.chain_id, config.key_env, config.state_file, config.rpc_url)
    with ExitStack() as stack:
        stack.enter_context(SingleWriter(config.state_file))
        process = None
        if args.start_crawler:
            config.rpc_url, process = stack.enter_context(running_crawler(args.start_crawler, args.no_build, secret_names=(config.key_env,)))
        worker = QueueWorker(config, account)
        stack.callback(worker.close)
        while True:
            try:
                refreshed = load_config(args.config)
            except (tomllib.TOMLDecodeError, OSError):
                print("Waiting for a complete valid transaction configuration")
                time.sleep(config.poll_seconds)
                continue
            if (refreshed.chain_id, refreshed.key_env, refreshed.state_file, refreshed.rpc_url) != original:
                raise ValueError("Changing chain, wallet, RPC URL or state path requires restarting the worker")
            refreshed.rpc_url = config.rpc_url
            worker.config = refreshed
            if process and process.poll() is not None:
                raise RuntimeError("Crawler process exited; queue state has been preserved")
            try:
                worker.cycle()
            except (RuntimeError, URLError, TimeoutError, ConnectionError) as error:
                print("Waiting for crawler/peers:", str(error))
            if args.once:
                if process:
                    time.sleep(10)  # Allow queued P2P messages to flush before shutdown.
                break
            time.sleep(worker.config.poll_seconds)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Stopped; signed transactions and next nonce are saved")
