from dataclasses import replace
from pathlib import Path
import tempfile
import time
import unittest
from urllib.error import URLError

from eth_account import Account
from eth_utils import keccak
from transaction_queue import QueueConfig, QueueWorker, SingleWriter, load_config


def job(name):
    return {"id": name, "enabled": True, "to": "self", "value_wei": "0",
        "gas": 21000, "max_fee_gwei": "2", "priority_fee_gwei": "1", "data": "0x"}


class FakeRPC:
    def __init__(self):
        self.ready = 1
        self.chain = 11155111
        self.pending = None
        self.latest = None
        self.receipts = {}
        self.sent = []
        self.fail = False
        self.observed = set()
        self.retired = []

    def __call__(self, url, method, params):
        if method == 'crawler_transactionStatus':
            return {'peer_seen':params[0] in self.observed}
        if method == 'crawler_nextNonce': return getattr(self,'local_nonce',None)
        if method == 'crawler_retireTransaction':
            self.retired.append(params[0])
            return True
        if method == "eth_chainId":
            return hex(self.chain)
        if method == "crawler_peerStatus":
            return {"ready": self.ready}
        if method == "eth_getTransactionCount":
            value = self.pending if params[1] == "pending" else self.latest
            if value is None:
                raise RuntimeError("No state backend")
            return hex(value)
        if method == "eth_getTransactionReceipt":
            return self.receipts.get(params[0])
        if method == "eth_sendRawTransaction":
            self.sent.append(params[0])
            if self.fail:
                raise URLError("Simulated lost acknowledgement")
            return "0x" + keccak(bytes.fromhex(params[0][2:])).hex()
        raise AssertionError(method)


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.account = Account.create()  # Throwaway, unfunded test account.
        self.config = QueueConfig(11155111, "http://unused", "PRIVATE_KEY",
            Path(self.directory.name) / "state.sqlite", 30, 1, 1, 0, 7, [job("first"), job("second")])
        self.rpc = FakeRPC()

    def worker(self, config=None):
        worker = QueueWorker(config or self.config, self.account, self.rpc)
        self.addCleanup(worker.close)
        return worker

    def retry_now(self, worker):
        with worker.db:
            worker.db.execute("UPDATE transactions SET next_attempt=0")

    def test_dashboard_pause_prevents_signing_and_submission(self):
        worker = self.worker()
        worker.cycle(cancelled=lambda: True)
        self.assertEqual(self.rpc.sent, [])
        self.assertEqual(worker.db.execute("SELECT count(*) FROM transactions").fetchone()[0], 0)
        worker.cycle()
        self.assertEqual(len(self.rpc.sent), 2)

    def test_external_nonce_floor_advances_new_queue_jobs(self):
        self.rpc.local_nonce='0xc'
        worker=self.worker();worker.cycle()
        self.assertEqual([row[0] for row in worker.db.execute('SELECT nonce FROM transactions ORDER BY nonce')],[12,13])

    def test_nonces_advance_once_and_retries_reuse_exact_signed_bytes(self):
        worker = self.worker()
        worker.cycle()
        original = self.rpc.sent.copy()
        self.assertEqual([row[0] for row in worker.db.execute("SELECT nonce FROM transactions ORDER BY nonce")], [7, 8])
        self.assertEqual(worker.db.execute("SELECT next_nonce FROM accounts").fetchone()[0], 9)
        self.retry_now(worker)
        worker.cycle()
        self.assertEqual(self.rpc.sent[2:], original)
        self.assertEqual(worker.db.execute("SELECT next_nonce FROM accounts").fetchone()[0], 9)

    def test_restart_after_timeout_does_not_duplicate_payment_or_nonce(self):
        worker = self.worker()
        self.rpc.fail = True
        worker.cycle()
        original = self.rpc.sent.copy()
        self.retry_now(worker)
        worker.db.close()
        self.rpc.fail = False
        restarted = self.worker()
        restarted.cycle()
        self.assertEqual(self.rpc.sent[2:], original)
        restarted.config.transactions.append(job("third"))
        restarted.cycle()
        self.assertEqual(restarted.db.execute("SELECT nonce FROM transactions WHERE id='third'").fetchone()[0], 9)

    def test_wrong_chain_and_no_peers_never_allocate_nonce(self):
        worker = self.worker()
        self.rpc.chain = 1
        with self.assertRaisesRegex(ValueError, "chain ID"):
            worker.cycle()
        self.rpc.chain = 11155111
        self.rpc.ready = 0
        worker.cycle()
        self.assertEqual(worker.db.execute("SELECT count(*) FROM accounts").fetchone()[0], 0)
        self.assertEqual(self.rpc.sent, [])

    def test_own_node_nonce_initializes_and_receipt_stops_rebroadcast(self):
        self.rpc.pending = 20
        worker = self.worker()
        worker.cycle()
        rows = worker.db.execute("SELECT * FROM transactions ORDER BY nonce").fetchall()
        self.assertEqual([row["nonce"] for row in rows], [20, 21])
        self.rpc.receipts[rows[0]["hash"]] = {"blockNumber": "0x1", "status": "0x1"}
        self.rpc.receipts[rows[1]["hash"]] = {"blockNumber": "0x1", "status": "0x0"}
        self.retry_now(worker)
        worker.cycle()
        self.assertEqual(len(self.rpc.sent), 2)
        self.assertEqual([row[0] for row in worker.db.execute("SELECT status FROM transactions ORDER BY nonce")], ["confirmed", "reverted"])
        self.assertEqual(len(self.rpc.retired),2)

    def test_peer_observation_stops_retries_across_restart_without_claiming_confirmation(self):
        worker = self.worker()
        worker.cycle()
        hashes = [row[0] for row in worker.db.execute('SELECT hash FROM transactions')]
        self.rpc.observed.update(hashes)
        self.retry_now(worker)
        worker.cycle()
        self.assertEqual([row[0] for row in worker.db.execute('SELECT status FROM transactions')],['observed','observed'])
        self.assertEqual(len(self.rpc.sent),2)
        self.assertEqual(self.rpc.retired,[])
        worker.close()
        self.rpc.observed.clear()  # Simulate a new crawler with no observation memory.
        restarted = self.worker()
        restarted.cycle()
        self.assertEqual(len(self.rpc.sent),2)
        self.rpc.receipts[hashes[0]] = {'blockNumber':'0x1','status':'0x1'}
        restarted.cycle()
        self.assertEqual(restarted.db.execute('SELECT status FROM transactions WHERE hash=?',(hashes[0],)).fetchone()[0],'confirmed')
        self.assertEqual(self.rpc.retired,[hashes[0]])

    def test_signed_id_cannot_be_changed_and_chain_nonce_isolated(self):
        worker = self.worker()
        worker.cycle()
        worker.config.transactions[0]["value_wei"] = "1"
        with self.assertRaisesRegex(ValueError, "different fields"):
            worker.cycle()
        other = self.worker(replace(self.config, chain_id=1, transactions=[job("first")], initial_nonce=2))
        self.rpc.chain = 1
        other.cycle()
        self.assertEqual(other.db.execute("SELECT next_nonce FROM accounts WHERE chain='1'").fetchone()[0], 3)

    def test_without_state_or_initial_nonce_refuses_to_guess(self):
        worker = self.worker(replace(self.config, initial_nonce=None))
        with self.assertRaisesRegex(ValueError, "initial_nonce"):
            worker.cycle()
        self.assertEqual(self.rpc.sent, [])

    def test_single_writer_lock_released_when_context_exits(self):
        with SingleWriter(self.config.state_file):
            with self.assertRaisesRegex(RuntimeError, "Another queue worker"):
                with SingleWriter(self.config.state_file):
                    pass
        with SingleWriter(self.config.state_file):
            pass

    def test_checked_in_config_is_disabled_by_default(self):
        config = load_config(Path(__file__).resolve().parents[1] / "transactions.toml")
        self.assertFalse(any(item.get("enabled", False) for item in config.transactions))

    def test_legacy_transaction_uses_the_same_durable_nonce_allocator(self):
        entry = job("legacy") | {"type": "legacy", "gas_price_gwei": "2"}
        worker = self.worker(replace(self.config, chain_id=1, transactions=[entry]))
        self.rpc.chain = 1
        worker.cycle()
        self.assertEqual(worker.db.execute("SELECT nonce FROM transactions").fetchone()[0], 7)
        self.assertEqual(Account.recover_transaction(self.rpc.sent[0]), self.account.address)


if __name__ == "__main__":
    unittest.main()
