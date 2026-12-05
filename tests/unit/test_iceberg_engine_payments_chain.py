"""payments_chain: the session wallet's payments from the contract's events, merged with the local log. Fake RPC."""

# TUNABLE PARAMETERS
DEPLOY = 5_000
TIP = 60_000
RANGE_CAP = 3_000         # the fake provider refuses an eth_getLogs range wider than this

import pytest

from iceberg_engine import payments_chain as pc
from policy_wallet import abi
from policy_wallet import rpc as rpcm

WALLET = "0x" + "aa" * 20
BOB = "0x" + "b0" * 20
T_EXEC, T_MANDATE = abi.event_topic("Executed"), abi.event_topic("MandatePaid")


def _word(n: int) -> str:
    return format(n, "064x")


def _topic_addr(a: str) -> str:
    return "0x" + "0" * 24 + a[2:]


def _exec_log(block: int, tx: str, wei: int, via_session: bool = True) -> dict:
    return {"blockNumber": hex(block), "logIndex": "0x0", "transactionHash": tx,
            "topics": [T_EXEC, _topic_addr("0x" + "5e" * 20), _topic_addr(BOB)],
            "data": "0x" + _word(wei) + _word(int(via_session))}


class FakeRpc:
    url = "fake://rpc"

    def __init__(self, logs, receipts=None):
        self.logs, self.receipts, self.requests, self.ranges = logs, receipts or {}, 0, []

    def batch(self, calls):
        self.requests += 1
        return [self._one(m, p) for m, p in calls]

    def _one(self, method, params):
        if method == "eth_chainId":
            return hex(11155111)
        if method == "eth_blockNumber":
            return hex(TIP)
        if method == "eth_getCode":
            return "0x6080" if int(params[1], 16) >= DEPLOY else "0x"
        if method == "eth_getLogs":
            lo, hi = int(params[0]["fromBlock"], 16), int(params[0]["toBlock"], 16)
            if hi - lo + 1 > RANGE_CAP:
                return rpcm.RpcError("range too wide")
            self.ranges.append((lo, hi))
            return [x for x in self.logs if lo <= int(x["blockNumber"], 16) <= hi]
        if method == "eth_getBlockByNumber":
            return {"timestamp": hex(1_700_000_000 + int(params[0], 16) * 12)}
        if method == "eth_getTransactionReceipt":
            return self.receipts.get(params[0])
        raise AssertionError(method)


class Profiles:
    def __init__(self, known=None):
        self.known, self.saved = known, None

    def deploy_block(self, pid, wallet, chain):
        return self.known

    def remember_deploy_block(self, pid, wallet, chain, block):
        self.saved = block


@pytest.fixture(autouse=True)
def _fresh_cache():
    pc._CACHE.clear()
    pc._TIMES.clear()


def _local(tx, to=BOB, amount="0.5"):
    return {"tx": tx, "to": to, "name": "bob", "amount_eth": amount, "time": None, "kind": "payment",
            "by": "session", "status": "sent", "source": "local"}


def test_finds_the_deploy_block_and_every_payment_event():
    tx = "0x" + "11" * 32
    r, prof = FakeRpc([_exec_log(20_000, tx, 10 ** 18)]), Profiles()
    out = pc.chain("w1", WALLET, 11155111, r, rpcm, prof, [], {BOB: "bob"})
    assert prof.saved == DEPLOY and out["from_block"] == DEPLOY and out["complete"]
    [row] = out["rows"]
    assert (row["tx"], row["name"], row["amount_eth"], row["status"], row["source"], row["by"]) == \
           (tx, "bob", "1", "confirmed", "chain", "session")
    assert min(a for a, _ in r.ranges) == DEPLOY and max(b for _, b in r.ranges) == TIP   # nothing before the deploy


def test_refused_ranges_are_split_and_the_scan_still_covers_every_block():
    r = FakeRpc([])
    pc.chain("w1", WALLET, 11155111, r, rpcm, Profiles(DEPLOY), [], {})
    covered = sorted(r.ranges)
    assert covered[0][0] == DEPLOY and covered[-1][1] == TIP
    assert all(b + 1 == a for (_, b), (a, _) in zip(covered, covered[1:]))     # contiguous, no gap
    assert all(hi - lo + 1 <= RANGE_CAP for lo, hi in covered)


def test_a_second_check_only_scans_blocks_after_the_cached_ones():
    r = FakeRpc([])
    pc.chain("w1", WALLET, 11155111, r, rpcm, Profiles(DEPLOY), [], {})
    r2 = FakeRpc([])
    pc.chain("w1", WALLET, 11155111, r2, rpcm, Profiles(DEPLOY), [], {})
    assert min(a for a, _ in r2.ranges) == TIP - pc.CONFIRMATIONS + 1 and r2.requests <= 2


def test_local_payments_without_an_event_are_pending_or_failed():
    sent, pending, failed = "0x" + "11" * 32, "0x" + "22" * 32, "0x" + "33" * 32
    r = FakeRpc([_exec_log(20_000, sent, 5 * 10 ** 17)],
                receipts={failed: {"status": "0x0", "blockNumber": hex(30_000)}})
    out = pc.chain("w1", WALLET, 11155111, r, rpcm, Profiles(DEPLOY),
                   [_local(pending), _local(failed), _local(sent)], {})
    status = {x["tx"]: (x["status"], x["source"]) for x in out["rows"]}
    assert status == {sent: ("confirmed", "both"), pending: ("pending", "local"), failed: ("failed", "local")}
    assert out["rows"][0]["tx"] == pending                                        # pending sorts first


def test_wrong_chain_is_refused():
    with pytest.raises(Exception, match="chain"):
        pc.chain("w1", WALLET, 1, FakeRpc([]), rpcm, Profiles(DEPLOY), [], {})


USDC = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238"     # Sepolia USDC in wallet/assets.sepolia.json (6 decimals)


def test_token_and_swap_events_are_decoded_with_the_token_list():
    sent, swapped = "0x" + "44" * 32, "0x" + "55" * 32
    token_log = {"blockNumber": hex(21_000), "logIndex": "0x0", "transactionHash": sent,
                 "topics": [abi.event_topic("TokenSent"), _topic_addr("0x" + "5e" * 20), _topic_addr(USDC.lower()),
                            _topic_addr(BOB)], "data": "0x" + _word(5 * 10 ** 6) + _word(1)}
    swap_log = {"blockNumber": hex(22_000), "logIndex": "0x0", "transactionHash": swapped,
                "topics": [abi.event_topic("Swapped"), _topic_addr("0x" + "5e" * 20), _topic_addr("0x" + "00" * 20),
                           _topic_addr(USDC.lower())],
                "data": "0x" + _word(10 ** 16) + _word(20 * 10 ** 6) + _word(1)}
    out = pc.chain("w1", WALLET, 11155111, FakeRpc([token_log, swap_log]), rpcm, Profiles(DEPLOY), [], {BOB: "bob"})
    rows = {r["tx"]: r for r in out["rows"]}
    assert (rows[sent]["kind"], rows[sent]["name"], rows[sent]["amount"], rows[sent]["amount_eth"]) == \
           ("token", "bob", "5 USDC", None)
    assert (rows[swapped]["kind"], rows[swapped]["to"], rows[swapped]["amount"]) == ("swap", None, "0.01 ETH -> 20 USDC")



def test_wrap_and_unwrap_events_are_listed_as_wraps_with_no_recipient():
    wrapped, unwrapped = "0x" + "66" * 32, "0x" + "77" * 32
    logs = [{"blockNumber": hex(23_000), "logIndex": "0x0", "transactionHash": wrapped,
             "topics": [abi.event_topic("Wrapped"), _topic_addr("0x" + "5e" * 20)],
             "data": "0x" + _word(5 * 10 ** 17) + _word(1)},
            {"blockNumber": hex(24_000), "logIndex": "0x0", "transactionHash": unwrapped,
             "topics": [abi.event_topic("Unwrapped"), _topic_addr("0x" + "0a" * 20)],
             "data": "0x" + _word(10 ** 17) + _word(0)}]
    out = pc.chain("w1", WALLET, 11155111, FakeRpc(logs), rpcm, Profiles(DEPLOY), [], {})
    rows = {r["tx"]: r for r in out["rows"]}
    assert (rows[wrapped]["kind"], rows[wrapped]["to"], rows[wrapped]["amount"], rows[wrapped]["by"],
            rows[wrapped]["amount_eth"]) == ("wrap", None, "0.5 ETH -> 0.5 WETH", "session", None)
    assert (rows[unwrapped]["amount"], rows[unwrapped]["by"]) == ("0.1 WETH -> 0.1 ETH", "owner")


def test_local_rows_include_token_payments_and_swaps(tmp_path):
    import json
    audit = tmp_path / "audit.jsonl"
    lines = [
        {"event": "prepared", "pendingId": "a", "kind": "send", "to": BOB, "valueWei": str(10 ** 17)},
        {"event": "sent", "pendingId": "a", "kind": "send", "sentTx": "0xa", "ts": "2026-11-28T10:00:00+00:00"},
        {"event": "prepared", "pendingId": "b", "kind": "token", "to": BOB, "asset": "USDC", "amount": "2500000",
         "decimals": 6},
        {"event": "sent", "pendingId": "b", "kind": "token", "sentTx": "0xb"},
        {"event": "prepared", "pendingId": "c", "kind": "swap", "assetIn": "ETH", "assetOut": "USDC",
         "amountIn": str(10 ** 16), "minOut": "19900000", "decimalsIn": 18, "decimalsOut": 6},
        {"event": "sent", "pendingId": "c", "kind": "swap", "sentTx": "0xc"},
        {"event": "prepared", "pendingId": "d", "kind": "swap", "assetIn": "ETH", "assetOut": "USDC",
         "amountIn": "1", "minOut": "1", "decimalsIn": 18, "decimalsOut": 6},
        {"event": "declined", "pendingId": "d", "kind": "swap"},
    ]
    audit.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    rows = pc.local(audit, {BOB: "bob"})
    assert [(r["tx"], r["kind"], r["name"], r["amount"], r["amount_eth"]) for r in rows] == [
        ("0xc", "swap", None, "0.01 ETH -> at least 19.9 USDC", None),
        ("0xb", "token", "bob", "2.5 USDC", None),
        ("0xa", "payment", "bob", "0.1 ETH", "0.1"),
    ]
