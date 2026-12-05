import contextlib
import io
import os
import unittest
from unittest.mock import patch

from sepolia_tools import CHAIN_ID, fee_wei, submit_test
from test_sepolia import rust_environment
from crawler_process import rpc_endpoint
from workload import Workload, percentile


class SigningTests(unittest.TestCase):
    def test_dashboard_rpc_port_is_stable_and_test_port_can_be_ephemeral(self):
        self.assertEqual(rpc_endpoint({'rpc_listen_addr':'127.0.0.1:8000'},True),
            ('127.0.0.1:8000','http://127.0.0.1:8000/rpc'))
        self.assertEqual(rpc_endpoint({'rpc_listen_addr':'[::]:8000'},True)[1],'http://[::1]:8000/rpc')
        address,url = rpc_endpoint({},False)
        self.assertTrue(address.startswith('127.0.0.1:'))
        self.assertNotEqual(address,'127.0.0.1:0')
        self.assertEqual(url,'http://'+address+'/rpc')
    def test_workload_reads_the_served_block_of_either_status_format(self):
        head = {'number': 5, 'hash': '0xab'}
        # Current builds report served_head; earlier ones only the store tip.
        self.assertEqual(Workload.served({'serving_local': True, 'served_head': head, 'tip': {'number': 6, 'hash': '0xcd'}}), (5, '0xab'))
        self.assertEqual(Workload.served({'serving_local': True, 'tip': head}), (5, '0xab'))
        self.assertIsNone(Workload.served({'serving_local': False, 'served_head': head}))
        self.assertIsNone(Workload.served({'serving_local': True, 'served_head': None}))
        self.assertEqual(percentile(list(range(1, 101)), 0.5), 51)
        self.assertEqual(percentile(list(range(1, 101)), 0.95), 95)
        self.assertIsNone(percentile([], 0.5))
    def test_fee_precision(self):
        self.assertEqual(fee_wei("0.000000001"), 1)
        for invalid in ("0", "-1", "NaN", "0.0000000001"):
            with self.assertRaises(ValueError):
                fee_wei(invalid)

    def test_private_key_is_not_in_rust_environment(self):
        with patch.dict(os.environ, {"SEPOLIA_PRIVATE_KEY": "secret-test-sentinel"}):
            self.assertNotIn("SEPOLIA_PRIVATE_KEY", rust_environment())

    def test_mainnet_is_rejected_before_signing(self):
        with patch("sepolia_tools.rpc", return_value="0x1"):
            with self.assertRaisesRegex(RuntimeError, "not Sepolia"):
                submit_test("http://unused", {}, yes=True)

    def test_signs_exactly_one_sepolia_self_transfer_without_logging_key(self):
        from eth_account import Account
        from eth_utils import keccak
        # Synthetic throwaway key. Never funded or used on a network.
        account = Account.create()
        values = {"SEPOLIA_PRIVATE_KEY": account.key.hex(), "SEPOLIA_NONCE": "0"}
        sent = []

        def fake_rpc(url, method, params):
            if method == "eth_chainId":
                return hex(CHAIN_ID)
            if method == "crawler_peerStatus":
                return {"ready": 1}
            self.assertEqual(method, "eth_sendRawTransaction")
            raw = bytes.fromhex(params[0][2:])
            sent.append(raw)
            self.assertEqual(Account.recover_transaction(raw), account.address)
            return "0x" + keccak(raw).hex()

        output = io.StringIO()
        with patch("sepolia_tools.rpc", side_effect=fake_rpc), contextlib.redirect_stdout(output):
            self.assertIsNotNone(submit_test("http://unused", values, yes=True))
        self.assertEqual(len(sent), 1)
        self.assertNotIn(account.key.hex(), output.getvalue())


if __name__ == "__main__":
    unittest.main()
