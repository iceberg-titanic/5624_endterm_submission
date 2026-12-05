"""The strict-review client against a stub crawler. Nothing is signed or sent."""
import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from policy_wallet import strict_review  # noqa: E402
from policy_wallet.rpc import Rpc  # noqa: E402

SENDER = "0x" + "11" * 20
SIGNING_HASH = "0x" + "ab" * 32
BLOCK = "0x" + "cd" * 32
TX = {"type": 2, "chainId": 11155111, "nonce": 4, "to": "0x" + "90" * 20, "value": 0, "gas": 180000,
      "maxFeePerGas": 20, "maxPriorityFeePerGas": 2, "data": "0x3b89bb86", "accessList": []}


class Crawler(BaseHTTPRequestHandler):
    behavior = {}
    seen = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Crawler.seen.append(body)
        method = body["method"]
        outcome = Crawler.behavior.get(method)
        if isinstance(outcome, str):
            reply = {"jsonrpc": "2.0", "id": body["id"], "error": {"code": -32000, "message": outcome}}
        else:
            reply = {"jsonrpc": "2.0", "id": body["id"], "result": outcome}
        data = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class StrictReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Crawler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        Crawler.behavior = {}
        Crawler.seen = []
        self.review = strict_review.StrictReview(Rpc(self.url, retry=False))

    def test_the_draft_uses_the_crawlers_field_names_and_quantities(self):
        draft = strict_review.draft(TX)
        self.assertEqual(draft["input"], "0x3b89bb86")
        self.assertEqual((draft["gas"], draft["nonce"], draft["value"]), ("0x2bf20", "0x4", "0x0"))
        self.assertNotIn("data", draft)

    def test_a_matching_review_is_kept_and_checked_again_before_signing(self):
        Crawler.behavior = {"crawler_prepareOperation": {"signingHash": SIGNING_HASH, "sender": SENDER, "blockHash": BLOCK},
                            "crawler_validateTransferReview": True}
        self.assertEqual(self.review.prepare(SENDER, TX, SIGNING_HASH)["blockHash"], BLOCK)
        self.assertIsNone(self.review.check_before_signing(SENDER, SIGNING_HASH))
        validate = [m for m in Crawler.seen if m["method"] == "crawler_validateTransferReview"][0]
        self.assertEqual(validate["params"], [SENDER, SIGNING_HASH, BLOCK])

    def test_a_review_of_a_different_transaction_is_refused(self):
        Crawler.behavior = {"crawler_prepareOperation": {"signingHash": "0x" + "00" * 32, "sender": SENDER, "blockHash": BLOCK}}
        with self.assertRaisesRegex(strict_review.StrictReviewRefused, "different transaction"):
            self.review.prepare(SENDER, TX, SIGNING_HASH)
        self.assertIn("no verification", self.review.check_before_signing(SENDER, SIGNING_HASH))

    def test_crawler_reasons_become_plain_messages(self):
        for code, words in (("unsupported_scope", "outside what strict mode"),
                            ("peer_data_unavailable", "network peers"),
                            ("no_fresh_verified_state", "stale"),
                            ("review_orphaned", "reorganisation")):
            Crawler.behavior = {"crawler_prepareOperation": f"{code}: detail"}
            with self.assertRaisesRegex(strict_review.StrictReviewRefused, words):
                self.review.prepare(SENDER, TX, SIGNING_HASH)

    def test_an_expired_or_orphaned_review_blocks_signing(self):
        Crawler.behavior = {"crawler_prepareOperation": {"signingHash": SIGNING_HASH, "sender": SENDER, "blockHash": BLOCK},
                            "crawler_validateTransferReview": "review_orphaned: invalid strict operation pin: orphaned_pin"}
        self.review.prepare(SENDER, TX, SIGNING_HASH)
        why = self.review.check_before_signing(SENDER, SIGNING_HASH)
        self.assertIn("reorganisation", why)
        self.assertIn("nothing was signed", why)
        Crawler.behavior["crawler_validateTransferReview"] = False
        self.assertIn("no longer valid", self.review.check_before_signing(SENDER, SIGNING_HASH))

    def test_an_unreachable_crawler_never_allows_signing(self):
        dead = strict_review.StrictReview(Rpc("http://127.0.0.1:9", retry=False, timeout=1))
        with self.assertRaises(strict_review.StrictReviewRefused):
            dead.prepare(SENDER, TX, SIGNING_HASH)
        self.assertIn("nothing was signed", dead.check_before_signing(SENDER, SIGNING_HASH))


if __name__ == "__main__":
    unittest.main()
