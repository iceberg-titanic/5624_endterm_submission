"""Dashboard models: atomic draft editing, public history and owned queue worker."""
from collections import deque
from contextlib import closing
from decimal import Decimal
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import tomllib

from eth_account import Account
from eth_utils import to_checksum_address
from hexbytes import HexBytes
import tomlkit

from transaction_queue import QueueWorker, SingleWriter, has_queue_schema, load_config, transaction
from wallet import ROOT, settings

_SESSION_KEYS = {}


def wallet_key(config):
    return _SESSION_KEYS.get(config.key_env) or settings().get(config.key_env)


def configure_wallet(key_env, key, persist=False):
    try:
        account = Account.from_key(key.strip())
    except Exception:
        raise ValueError("Enter a valid 32-byte wallet private key") from None
    if persist:
        from dotenv import set_key
        try:
            set_key(str(ROOT / '.env'), key_env, key.strip(), quote_mode='always')
        except Exception:
            raise ValueError("Could not save the key to the local .env file") from None
    _SESSION_KEYS[key_env] = key.strip()
    return account.address


def eth_to_wei(value):
    amount = Decimal(value or "0") * 10**18
    if not amount.is_finite() or amount < 0 or amount != amount.to_integral_value():
        raise ValueError("ETH value must be nonnegative with at most 18 decimal places")
    return str(int(amount))


def amount_eth(value):
    return format(Decimal(str(value or 0)) / 10**18, "f")


class QueueDocument:
    def __init__(self, path, chain_id=11155111):
        self.path = Path(path).resolve()
        if not self.path.exists():
            document = tomlkit.parse((ROOT / "transactions.toml").read_text(encoding="utf-8"))
            document["queue"]["chain_id"] = chain_id
            if chain_id != 11155111:
                document["queue"]["private_key_env"] = {1:"MAINNET_PRIVATE_KEY",560048:"HOODI_PRIVATE_KEY"}.get(chain_id,"PRIVATE_KEY")
            self.path.parent.mkdir(parents=True, exist_ok=True)
            # Exclusive creation never replaces a user's existing config.
            try:
                with self.path.open("x", encoding="utf-8") as file:
                    file.write(tomlkit.dumps(document))
            except FileExistsError:
                pass

    def config(self):
        return load_config(self.path)

    def mutate(self, change):
        # Queue daemon readers see either the complete old file or complete new file.
        import hashlib
        lock = ROOT / ".state" / ("edit-" + hashlib.sha256(str(self.path).encode()).hexdigest()[:16])
        with SingleWriter(lock):
            original = self.path.read_text(encoding="utf-8")
            document = tomlkit.parse(original)
            change(document)
            name = None
            try:
                with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", prefix=".draft-",
                        dir=self.path.parent, encoding="utf-8", delete=False) as file:
                    name = Path(file.name)
                    file.write(tomlkit.dumps(document))
                    file.flush()
                    os.fsync(file.fileno())
                load_config(name)
                if self.path.read_text(encoding="utf-8") != original:
                    raise ValueError("Queue file changed elsewhere. Refresh and retry.")
                os.replace(name, self.path)
            finally:
                if name and name.exists():
                    name.unlink()

    def add_draft(self, entry):
        entry = dict(entry, enabled=False)
        transaction(entry, "0x" + "11" * 20, self.config().chain_id)
        def change(document):
            entries = document.get("transactions", tomlkit.aot())
            if any(item["id"] == entry["id"] for item in entries):
                raise ValueError("That transaction ID already exists. Choose a new ID.")
            table = tomlkit.table()
            table.update(entry)
            entries.append(table)
            document["transactions"] = entries
        self.mutate(change)

    def set_enabled(self, identifier, enabled):
        def change(document):
            for item in document.get("transactions", []):
                if item["id"] == identifier:
                    item["enabled"] = enabled
                    return
            raise ValueError("Transaction is no longer in the queue")
        self.mutate(change)

    def set_initial_nonce(self, nonce):
        if not nonce.strip():
            return
        value = int(nonce)
        if value < 0:
            raise ValueError("Starting nonce must be nonnegative")
        self.mutate(lambda document: document["queue"].__setitem__("initial_nonce", value))


def decode_history(row):
    result = dict(row)
    raw = result.pop("raw", None)
    if raw:
        try:
            if raw[0] <= 0x7f:
                from eth_account.typed_transactions import TypedTransaction
                decoded = TypedTransaction.from_bytes(HexBytes(raw)).as_dict()
            else:
                from eth_account._utils.legacy_transactions import Transaction
                decoded = Transaction.from_bytes(raw).as_dict()
            to = decoded.get("to")
            result.update(to=to_checksum_address(to) if to else "Contract creation",
                value_wei=str(decoded["value"]), gas=decoded["gas"],
                data="0x" + bytes(decoded.get("data", b"")).hex(),
                max_fee_wei=decoded.get("maxFeePerGas", decoded.get("gasPrice")),
                priority_fee_wei=decoded.get("maxPriorityFeePerGas"))
        except Exception:
            result["decode_note"] = "Stored transaction metadata could not be decoded"
    return result


def read_history(config, page=0, limit=100, all_networks=False):
    if not config.state_file.exists():
        return [], 0
    with closing(sqlite3.connect(config.state_file.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as database:
        if not has_queue_schema(database):
            return [], 0
        database.row_factory = sqlite3.Row
        where, params = ("", ()) if all_networks else ("WHERE chain=?", (str(config.chain_id),))
        total = database.execute("SELECT count(*) FROM transactions " + where, params).fetchone()[0]
        rows = database.execute("SELECT * FROM transactions " + where + " ORDER BY rowid DESC LIMIT ? OFFSET ?",
            (*params, limit, page * limit)).fetchall()
        return [decode_history(row) for row in rows], total


def read_queue_records(config, sender):
    if not sender or not config.state_file.exists():
        return []
    with closing(sqlite3.connect(config.state_file.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as database:
        if not has_queue_schema(database):
            return []
        database.row_factory = sqlite3.Row
        rows = database.execute("SELECT * FROM transactions WHERE chain=? AND sender=?",
            (str(config.chain_id), sender.lower())).fetchall()
        ids = {entry["id"] for entry in config.transactions}
        return [decode_history(row) for row in rows if row["id"] in ids]


def wallet_address(config):
    key = wallet_key(config)
    if not key:
        return None
    try:
        return Account.from_key(key).address
    except Exception:
        raise ValueError("Wallet key is invalid. Check it locally in .env.") from None


class QueueService:
    def __init__(self, document, rpc_url):
        self.document, self.rpc_url = document, rpc_url
        self.stop_event = threading.Event()
        self.thread = None
        self.status = "Paused"
        self.messages = deque(maxlen=100)

    @property
    def running(self):
        return bool(self.thread and self.thread.is_alive())

    def report(self, *items):
        self.messages.append(" ".join(map(str, items)))

    def start(self):
        if self.running:
            return
        self.stop_event.clear()
        self.status = "Starting"
        self.thread = threading.Thread(target=self._run, name="dashboard-queue", daemon=True)
        self.thread.start()

    def _run(self):
        worker = None
        try:
            config = self.document.config()
            original = (config.chain_id, config.key_env, config.state_file, config.rpc_url)
            try:
                account = Account.from_key(wallet_key(config) or "")
            except Exception:
                raise ValueError("A valid wallet key is required in the local .env file") from None
            with SingleWriter(config.state_file):
                config.rpc_url = self.rpc_url
                worker = QueueWorker(config, account, report=self.report)
                while not self.stop_event.is_set():
                    try:
                        refreshed = self.document.config()
                    except (OSError, tomllib.TOMLDecodeError):
                        self.status = "Waiting for valid queue config"
                        self.stop_event.wait(2)
                        continue
                    if (refreshed.chain_id, refreshed.key_env, refreshed.state_file, refreshed.rpc_url) != original:
                        raise ValueError("Network, wallet or state path changed. Restart the worker.")
                    refreshed.rpc_url = self.rpc_url
                    worker.config = refreshed
                    self.status = "Running / waiting for stable peers"
                    try:
                        worker.cycle(cancelled=self.stop_event.is_set)
                    except (RuntimeError, OSError, TimeoutError):
                        self.status = "Waiting for crawler / connection"
                    self.stop_event.wait(refreshed.poll_seconds)
        except Exception as error:
            self.status = "Stopped: " + str(error)
            self.report(self.status)
        finally:
            if worker:
                worker.close()
            if self.stop_event.is_set():
                self.status = "Paused"

    def stop(self):
        self.stop_event.set()

    def close(self):
        self.stop()
        if self.thread:
            self.thread.join(timeout=12)
