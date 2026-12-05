"""Minimal JSON-RPC client for an Ethereum node (standard library only).

The access layer reads chain state from its own node, never from a model. In this prototype the node is a
local anvil fork of mainnet pinned to one block (chain/fork.py); in production it is the operator's node or a
quorum of providers (QuorumRPC).

  rpc.at(block)   a view of the node where every read refers to that one block: a quote, a balance, an oracle
                  answer and a simulation can never describe different states (S04)
  QuorumRPC       the same reads from independent providers at the same block; any disagreement refuses (S05)
  clean(text)     provider text (errors, revert strings) is data: control, bidi and invisible characters are
                  removed and the length capped before it appears in any message (S02)"""
from __future__ import annotations

import copy
import json
from ipaddress import ip_address
import os
import re
import urllib.error
import urllib.request
from urllib.parse import urlsplit

DEFAULT_URL = os.environ.get("ACCESS_LAYER_RPC", "http://127.0.0.1:8545")
TIMEOUT_S = float(os.environ.get("ACCESS_LAYER_RPC_TIMEOUT", "20"))
_UNSAFE = re.compile("[\x00-\x1f\x7f​-‏ -‮⁠-⁩﻿\U000e0000-\U000e007f]")


def clean(text, limit: int = 160) -> str:
    """Provider-supplied text, made safe to show: never instructions, never formatting tricks."""
    t = _UNSAFE.sub(" ", str(text))
    t = re.sub(r"\s+", " ", t).strip()
    return (t[:limit] + "…") if len(t) > limit else t


class RPCError(Exception):
    def __init__(self, message, *, code=None):
        super().__init__(message)
        self.code = code


class RPCDisagreement(RPCError):
    """Independent providers returned different answers for the same read at the same block."""


READS = {"eth_call", "eth_getCode", "eth_getBalance", "eth_getTransactionCount", "eth_getBlockByNumber", "eth_chainId", "eth_simulateV1", "eth_getStorageAt"}


class RPC:
    def __init__(self, url: str = DEFAULT_URL, timeout: float = TIMEOUT_S, *, simulation_url: str | None = None):
        self.url, self.timeout, self._id, self.tag = url, timeout, 0, "latest"
        self.simulation = LocalSimulationRPC(simulation_url, timeout) if simulation_url else None

    def _open(self, request, timeout):
        return urllib.request.urlopen(request, timeout=timeout)

    def at(self, block: int) -> "RPC":
        v = copy.copy(self)
        v.tag = hex(block)
        return v

    def call(self, method, *params, timeout: float | None = None):
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method, "params": list(params)}).encode()
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
        try:
            with self._open(req, timeout or self.timeout) as r:
                out = json.loads(r.read())
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise RPCError(f"{method}: node unreachable or malformed answer ({clean(e, 80)})") from None
        if not isinstance(out, dict) or ("result" not in out and "error" not in out):
            raise RPCError(f"{method}: malformed answer")
        if "error" in out:
            err = out["error"] if isinstance(out["error"], dict) else {"message": out["error"]}
            raise RPCError(f"{method}: {clean(err.get('message'))} {clean(err.get('data') or '', 80)}".strip(),
                           code=err.get("code"))
        return out["result"]

    # ---------------------------------------------------------- reads, all at self.tag
    def chain_id(self) -> int:
        return int(self.call("eth_chainId"), 16)

    def block(self, tag=None) -> dict:
        b = self.call("eth_getBlockByNumber", tag or self.tag, False)
        if not b:
            raise RPCError("block not found")
        return b

    def block_number(self) -> int:
        return int(self.block("latest")["number"], 16)

    def timestamp(self) -> int:
        return int(self.block()["timestamp"], 16)

    def code(self, addr) -> str:
        return self.call("eth_getCode", addr, self.tag)

    def balance(self, addr) -> int:
        return int(self.call("eth_getBalance", addr, self.tag), 16)

    def nonce(self, addr) -> int:
        return int(self.call("eth_getTransactionCount", addr, self.tag), 16)

    def eth_call(self, to, data, frm=None, value=0) -> str:
        tx = {"to": to, "data": data}
        if frm:
            tx["from"] = frm
        if value:
            tx["value"] = hex(value)
        return self.call("eth_call", tx, self.tag)

    def simulate(self, calls, overrides=None) -> list:
        blk = {"calls": calls}
        if overrides:
            blk["stateOverrides"] = overrides
        payload = {"blockStateCalls": [blk], "traceTransfers": True, "validation": False}
        if self.simulation is None:
            return self.call("eth_simulateV1", payload, self.tag)[0]["calls"]

        if not re.fullmatch(r"0x(?:0|[1-9a-f][0-9a-f]*)", self.tag):
            raise RPCError("Local simulation requires a pinned parent block")
        local = self.simulation.at(int(self.tag, 16))
        if local.chain_id() != self.chain_id():
            raise RPCDisagreement("Local simulation RPC is on a different chain")
        expected = self.block().get("hash")
        if not isinstance(expected, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", expected):
            raise RPCError("The reviewed block is missing a valid hash")
        if local.parent_hash() != expected:
            raise RPCDisagreement("Local simulation RPC has a different parent block")
        result = local.call("eth_simulateV1", payload, self.tag)
        if local.parent_hash() != expected:
            raise RPCDisagreement("The local simulation parent block changed")
        if not isinstance(result, list) or len(result) != 1 or not isinstance(result[0], dict):
            raise RPCError("Local simulation returned an invalid block result")
        results = result[0].get("calls")
        if not isinstance(results, list) or len(results) != len(calls) or any(not isinstance(row, dict) for row in results):
            raise RPCError("Local simulation returned the wrong call results")
        return results

    def base_fee(self) -> int:
        return int(self.block().get("baseFeePerGas", "0x0"), 16)

    # ---------------------------------------------------------- wallet (anvil dev accounts stand in for the external wallet)
    WALLET_TIMEOUT = float(os.environ.get("ACCESS_LAYER_WALLET_TIMEOUT", "120"))   # sending and mining are slower than reads


    def receipt(self, h) -> dict | None:
        return self.call("eth_getTransactionReceipt", h, timeout=self.WALLET_TIMEOUT)

    def tx(self, h) -> dict | None:
        return self.call("eth_getTransactionByHash", h)

    def wait(self, h, timeout_s: float = 120.0) -> dict:
        """The receipt, mining a block on a dev node if the transaction is still pending."""
        import time
        t0 = time.time()
        while time.time() - t0 < timeout_s:
            r = self.receipt(h)
            if r:
                return r
            try:
                self.call("evm_mine", timeout=self.WALLET_TIMEOUT)
            except RPCError:
                pass
            time.sleep(0.05)
        raise RPCError(f"no receipt for {h} after {timeout_s} s")


    def estimate_gas(self, tx: dict) -> int:
        t = {k: (hex(v) if isinstance(v, int) else v) for k, v in tx.items() if v is not None}
        return int(self.call("eth_estimateGas", t), 16)

    # ---------------------------------------------------------- simulation on the fork
    def snapshot(self) -> str:
        return self.call("evm_snapshot")

    def revert(self, sid) -> bool:
        return self.call("evm_revert", sid)


class RefuseRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class LocalSimulationRPC(RPC):
    def __init__(self, url: str, timeout: float):
        try:
            parts = urlsplit(url)
            valid = (parts.scheme == "http" and ip_address(parts.hostname or "").is_loopback
                     and not parts.username and not parts.password and not parts.fragment)
        except ValueError:
            valid = False
        if not valid:
            raise RPCError("ACCESS_LAYER_SIMULATION_RPC must be an HTTP endpoint on a numeric loopback address")
        super().__init__(url, timeout)
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), RefuseRedirects())

    def _open(self, request, timeout):
        return self.opener.open(request, timeout=timeout)

    def parent_hash(self):
        try:
            return self.call("crawler_simulationParent", self.tag)
        except RPCError as error:
            if error.code != -32601:
                raise
            return self.block().get("hash")


class QuorumRPC(RPC):
    """Reads from a primary and one or more independent providers; every read must agree, at the same block.
    Writes (sending, signing) go to the primary only."""

    def __init__(self, primary: RPC, others: list[RPC]):
        self.__dict__.update(primary.__dict__)
        self.primary, self.others = primary, others

    def at(self, block: int) -> "QuorumRPC":
        return QuorumRPC(self.primary.at(block), [o.at(block) for o in self.others])

    def call(self, method, *params, timeout: float | None = None):
        a = self.primary.call(method, *params, timeout=timeout)
        if method in READS:
            for o in self.others:
                b = o.call(method, *params, timeout=timeout)
                if _norm(a, method) != _norm(b, method):
                    raise RPCDisagreement(f"{method}: providers disagree at block {self.primary.tag}")
        return a


def _norm(x, method):
    if method == "eth_getBlockByNumber" and isinstance(x, dict):
        return (x.get("hash"), x.get("stateRoot"))
    return x


def from_env(url: str | None = None) -> RPC:
    """The node, plus every provider in ACCESS_LAYER_RPC_QUORUM (comma-separated) as an independent cross-check."""
    primary = RPC(url or DEFAULT_URL, simulation_url=os.environ.get("ACCESS_LAYER_SIMULATION_RPC"))
    extra = [u.strip() for u in os.environ.get("ACCESS_LAYER_RPC_QUORUM", "").split(",") if u.strip()]
    return QuorumRPC(primary, [RPC(u) for u in extra]) if extra else primary
