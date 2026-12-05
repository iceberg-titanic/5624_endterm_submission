"""A local anvil fork of mainnet, pinned to FORK_BLOCK: the real Universal Router, Permit2, Uniswap v3/v4
pools, USDC and Chainlink, with deterministic prices.

    from access_layer.chain.fork import Fork
    f = Fork.ensure()          # reuse a running fork on ACCESS_LAYER_RPC, or start anvil
    f.fund(user, eth="2", usdc="1000")
    with f.sandbox():          # evm_snapshot / evm_revert around a block of work
        ...
"""
from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import time
from decimal import Decimal

from .registry import CHAIN_ID, FORK_BLOCK, FORK_URL, USDC
from .rpc import RPC, RPCError

# anvil's first dev account: the wallet that "signs" in this prototype (it is unlocked on the fork)
USER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
OTHER_DEV = "0x70997970C51812dc3A010C7d01b50e0d17dC79C8"


class Fork:
    _proc = None

    def __init__(self, rpc: RPC):
        self.rpc = rpc

    @classmethod
    def ensure(cls, url: str | None = None, start: bool = True, timeout_s: float = 90) -> "Fork":
        from api.dev_rpc import AnvilWalletRPC
        rpc = AnvilWalletRPC(url) if url else AnvilWalletRPC()
        if cls._alive(rpc):
            f = cls(rpc)
            f.pin_clock()
            return f
        if not start:
            raise RPCError("no fork running and start=False")
        exe = shutil.which("anvil") or os.path.expanduser("~/.foundry/bin/anvil.exe")
        if not os.path.exists(exe) and not shutil.which("anvil"):
            raise RPCError("anvil not found: install Foundry, or point ACCESS_LAYER_RPC at a running fork")
        port = rpc.url.rsplit(":", 1)[-1].strip("/")
        cls._proc = subprocess.Popen([exe, "--fork-url", os.environ.get("ACCESS_LAYER_FORK_URL", FORK_URL), "--fork-block-number", str(FORK_BLOCK),
                                      "--port", port, "--chain-id", str(CHAIN_ID), "--silent"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        t0 = time.time()
        while time.time() - t0 < timeout_s:
            if cls._alive(rpc):
                f = cls(rpc)
                f.pin_clock()
                return f
            time.sleep(0.5)
        raise RPCError("anvil did not come up (is the fork RPC reachable?)")

    @staticmethod
    def _alive(rpc) -> bool:
        try:
            return rpc.chain_id() == CHAIN_ID and int(rpc.block()["number"], 16) >= FORK_BLOCK
        except RPCError:
            return False

    def pin_clock(self):
        """Keep chain time next to the latest block's time. anvil stamps new blocks with the wall clock, which on a
        fork pinned days ago would make every deadline already past and the oracle look stale."""
        latest = self.rpc.timestamp()
        with contextlib.suppress(RPCError):
            self.rpc.call("anvil_setTime", latest + 1)

    def fund(self, who=USER, eth: str = "2", usdc: str = "1000", clear_code: bool = True):
        """A fresh test wallet. On mainnet every well-known dev account (keys are public) carries an EIP-7702 delegation
        to a sweeper contract; clear_code removes it so the account behaves as the plain EOA a real user would have.
        Gate 2 refuses a sender that still carries an unknown delegation."""
        if clear_code:
            self.rpc.call("anvil_setCode", who, "0x")
        self.rpc.call("anvil_setBalance", who, hex(int(Decimal(eth) * 10**18)))
        self.rpc.call("anvil_dealERC20", who, USDC, hex(int(Decimal(usdc) * 10**6)))

    @contextlib.contextmanager
    def sandbox(self):
        sid = self.rpc.snapshot()
        try:
            yield self.rpc
        finally:
            self.rpc.revert(sid)
