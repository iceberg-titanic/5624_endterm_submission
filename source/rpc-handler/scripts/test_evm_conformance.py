import unittest
from unittest.mock import patch

from evm_conformance import ReferenceHeadMismatch, compare_reverted_access_list, reference_at_head


class VerifiedReferenceTests(unittest.TestCase):
    def test_reference_compares_only_on_the_same_block(self):
        head = {"result": {"hash": "0x11"}}
        answer = {"result": {"accessList": [], "gasUsed": "0x5208"}}
        with patch("evm_conformance.call", side_effect=[head, answer, head]) as call:
            self.assertEqual(reference_at_head("node", "eth_createAccessList", {}, (10, "0x11")), answer)
        self.assertEqual([item.args[1:] for item in call.call_args_list], [
            ("eth_getBlockByNumber", ["0xa", False]),
            ("eth_createAccessList", [{}, "0xa"]),
            ("eth_getBlockByNumber", ["0xa", False]),
        ])

    def test_reference_reorg_discards_the_answer(self):
        with patch("evm_conformance.call", side_effect=[
            {"result": {"hash": "0x11"}}, {"result": "0x"}, {"result": {"hash": "0x22"}},
        ]), self.assertRaises(ReferenceHeadMismatch):
            reference_at_head("node", "eth_call", {}, (10, "0x11"))

    def test_reverted_call_confirms_gas_with_the_generated_list(self):
        access_list = [{"address": "0x11", "storageKeys": ["0x22"]}]
        local = {"result": {"accessList": access_list, "gasUsed": "0x6e0b", "error": "execution reverted"}}
        first = {"result": {**local["result"], "gasUsed": "0x50b7"}}
        with patch("evm_conformance.reference_at_head", return_value=local) as reference:
            seeded = compare_reverted_access_list("node", {"data": "0x"}, (10, "0x11"), local, first, "gasUsed 28171 vs 20663")
            self.assertEqual(seeded, local)
            self.assertEqual(reference.call_args.args[2]["accessList"], access_list)

    def test_different_seeded_gas_is_still_a_mismatch(self):
        local = {"result": {"accessList": [], "gasUsed": "0x6e0b", "error": "execution reverted"}}
        reference = {"result": {**local["result"], "gasUsed": "0x50b7"}}
        with patch("evm_conformance.reference_at_head", return_value=reference):
            self.assertIsNone(compare_reverted_access_list("node", {}, (10, "0x11"), local, reference,
                                                         "gasUsed 28171 vs 20663"))
