"""receive.fetch_events: block ranges sent to eth_getLogs when the head comes from a different backend than the logs."""

# TUNABLE PARAMETERS
HEAD = 100_005
FROM = 20_000

from policy_wallet import receive


class FakeRpc:
    def __init__(self):
        self.calls = []

    def call(self, method, params):
        self.calls.append((method, params))
        return hex(HEAD) if method == "eth_blockNumber" else []


def _ranges(rpc):
    return [(p[0]["fromBlock"], p[0]["toBlock"]) for m, p in rpc.calls if m == "eth_getLogs"]


def test_last_range_ends_at_latest_so_a_lagging_provider_does_not_refuse_it():
    rpc = FakeRpc()
    receive.fetch_events(rpc, {"address": "0x" + "11" * 20, "from_block": FROM})
    ranges = _ranges(rpc)
    assert ranges[-1][1] == "latest"
    assert all(to != "latest" for _, to in ranges[:-1])
    # contiguous, no gaps or overlaps, chunks no larger than LOG_CHUNK_BLOCKS
    assert int(ranges[0][0], 16) == FROM
    for (a, b), (c, _) in zip(ranges, ranges[1:]):
        assert int(c, 16) == int(b, 16) + 1 and int(b, 16) - int(a, 16) + 1 <= receive.LOG_CHUNK_BLOCKS


class PrunedRpc(FakeRpc):
    """A provider that pruned the vault's blocks, until `heals_after` refused attempts (the archive caught up)."""
    def __init__(self, heals_after):
        super().__init__()
        self.left = heals_after

    def call(self, method, params):
        if method == "eth_getLogs" and self.left > 0:
            self.left -= 1
            self.calls.append((method, params))
            raise RuntimeError("pruned history unavailable")
        return super().call(method, params)


def test_missing_history_is_retried_then_explained(monkeypatch):
    import pytest
    monkeypatch.setattr(receive.time, "sleep", lambda s: None)
    rpc = PrunedRpc(heals_after=receive.HISTORY_RETRIES)
    receive.fetch_events(rpc, {"address": "0x" + "11" * 20, "from_block": FROM})     # recovered on the last retry
    rpc = PrunedRpc(heals_after=receive.HISTORY_RETRIES + 1)
    with pytest.raises(receive.ReceiveError, match=f"no history for blocks from {FROM}.*Admin → Network"):
        receive.fetch_events(rpc, {"address": "0x" + "11" * 20, "from_block": FROM})


def test_other_rpc_errors_are_not_retried():
    import pytest

    class Down(FakeRpc):
        def call(self, method, params):
            if method == "eth_getLogs":
                raise RuntimeError("connection refused")
            return super().call(method, params)
    with pytest.raises(RuntimeError, match="connection refused"):
        receive.fetch_events(Down(), {"address": "0x" + "11" * 20, "from_block": FROM})
