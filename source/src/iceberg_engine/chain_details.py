# TUNABLE PARAMETERS
SNAPSHOT_LAG_BLOCKS = 2         # read this many blocks behind the tip: load-balanced RPCs may not all have the newest one
CONFIRMATIONS = 64              # events at least this deep are cached; newer ones are read again on every open
LOG_CHUNK_BLOCKS = 10_000       # first eth_getLogs range; halved after a provider error ...
MIN_LOG_CHUNK_BLOCKS = 250      # ... down to this, then the allowlist is reported as unavailable
MAX_LOG_REQUESTS = 400          # eth_getLogs calls per open (failed ones count); beyond it the list is marked incomplete
MAX_MANDATES_READ = 50          # subscriptions read in full (the contract allows 3 active, more in total over time)
MAX_ALLOWLIST_VERIFY = 500      # allowlisted addresses confirmed with isAllowedRecipient at the snapshot block
VERIFY_BATCH = 50               # isAllowedRecipient reads per JSON-RPC batch

"""Exact on-chain state of one PolicyWallet for the admin panel (`admin.chain.details`).

Everything is read at ONE block (the snapshot), so the numbers belong together:
    balance, code size and hash (and whether it matches this repo's shipped artifact or a local `forge build`), owner, guardian, paused,
    session key / expiry / limits, today's spend, private vault and its limits, every subscription (mandate),
    and the full recipient allowlist.

The allowlist is not readable as a list from the contract. It is rebuilt from the contract's own RecipientSet events
(the latest event per address wins) and each allowed address is confirmed with isAllowedRecipient at the snapshot.

What leaves this computer: the wallet address (the RPC already knows it) and the addresses
that are allowlisted, which are public on-chain anyway. Address-book contacts are NEVER sent: names are matched to
the allowlist here, locally.
"""

import threading
import time
from pathlib import Path

import app_paths

from . import EngineError

REPO_ROOT = app_paths.app_root()
BUILDS = (REPO_ROOT / "contracts" / "artifacts" / "PolicyWallet.json",          # what Admin deploys
          REPO_ROOT / "contracts" / "out" / "PolicyWallet.sol" / "PolicyWallet.json")  # a local forge build
ZERO = "0x" + "0" * 40
ZERO_TOPIC = "0x" + "0" * 64

# (rpc url, chain id, wallet lower) -> {"from": deploy block, "to": last cached block, "last": {addr: (block, index, allowed)}}
_CACHE: dict[tuple, dict] = {}
_LOCK = threading.Lock()


def forget() -> None:
    with _LOCK:
        _CACHE.clear()


def _utc(ts: int) -> str | None:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts)) if ts else None


def _int(v, what: str) -> int:
    if not isinstance(v, str) or not v.startswith("0x"):
        raise EngineError("rpc", f"The RPC sent a malformed {what}.")
    return int(v, 16)


def _build_codes() -> set[str]:
    """Runtime bytecode of this repo's PolicyWallet builds: the shipped artifact and a local forge build. They
    differ only in the embedded metadata hash (source paths), so a wallet matches one of them, not both."""
    import json
    out = set()
    for path in BUILDS:
        try:
            obj = json.loads(path.read_text(encoding="utf-8"))["deployedBytecode"]
        except (OSError, ValueError, KeyError, TypeError):
            continue
        obj = obj.get("object") if isinstance(obj, dict) else obj   # forge nests it; the artifact does not
        if isinstance(obj, str) and obj.startswith("0x") and len(obj) > 2:
            out.add(obj.lower())
    return out


# ---------------------------------------------------------------- events

def _logs(r, wallet: str, lo: int, hi: int, topics: list) -> list[dict]:
    out = r.call("eth_getLogs", [{"address": wallet, "fromBlock": hex(lo), "toBlock": hex(hi), "topics": topics}])
    if not isinstance(out, list):
        raise ValueError("eth_getLogs did not return a list")
    return [x for x in out if isinstance(x, dict) and not x.get("removed")]


class _Budget:
    def __init__(self):
        self.used = 0

    def take(self) -> bool:
        self.used += 1
        return self.used <= MAX_LOG_REQUESTS


def _scan(r, rpc, wallet: str, lo: int, hi: int, budget: _Budget, *, backward: bool = False):
    """eth_getLogs over [lo, hi] in chunks that shrink after a provider error (ranges are often capped).
    Forward: returns (RecipientSet logs, None). Backward (deploy block unknown): walks down from `hi` and stops at
    the constructor's OwnershipTransferred(0x0 -> owner); returns (RecipientSet logs from the deploy block on,
    deploy block). Raises _ScanError with what went wrong; logs found so far are attached to it."""
    want = [[_topic("RecipientSet"), _topic("OwnershipTransferred")]] if backward else [_topic("RecipientSet")]
    size, found = LOG_CHUNK_BLOCKS, []
    cursor = hi if backward else lo
    while (cursor >= lo) if backward else (cursor <= hi):
        a, b = (max(lo, cursor - size + 1), cursor) if backward else (cursor, min(hi, cursor + size - 1))
        if not budget.take():
            raise _ScanError(f"stopped after {MAX_LOG_REQUESTS} log requests", found)
        try:
            chunk = _logs(r, wallet, a, b, want)
        except (rpc.RpcError, ValueError) as e:
            if size > MIN_LOG_CHUNK_BLOCKS:
                size = max(MIN_LOG_CHUNK_BLOCKS, size // 2)
                continue
            raise _ScanError(f"the RPC refused the event query: {e}", found) from None
        sets = [x for x in chunk if (x.get("topics") or [None])[0] == _topic("RecipientSet")]
        if backward:
            born = [x for x in chunk if (x.get("topics") or [None])[0] == _topic("OwnershipTransferred")
                    and len(x["topics"]) > 1 and x["topics"][1] == ZERO_TOPIC]
            if born:
                deploy = min(_int(x.get("blockNumber"), "block number") for x in born)
                found += [x for x in sets if _int(x.get("blockNumber"), "block number") >= deploy]
                return found, deploy
            found += sets
            cursor = a - 1
        else:
            found += sets
            cursor = b + 1
    if backward:   # no constructor event seen: the RPC prunes old logs, or this is not a PolicyWallet
        raise _ScanError("the contract's creation event was not found (the RPC may not keep old logs)", found)
    return found, None


class _ScanError(Exception):
    def __init__(self, message: str, found: list):
        super().__init__(message)
        self.found = found


def _topic(name: str) -> str:
    from policy_wallet import abi
    return abi.event_topic(name)


def _apply(last: dict, logs: list[dict]) -> None:
    """Fold RecipientSet logs into {address: (block, log index, allowed)}; the latest event per address wins."""
    for x in logs:
        topics = x.get("topics") or []
        if len(topics) < 2 or not isinstance(topics[1], str) or len(topics[1]) != 66:
            continue
        addr = "0x" + topics[1][-40:].lower()
        data = x.get("data") or "0x"
        allowed = isinstance(data, str) and data.startswith("0x") and len(data) >= 3 and int(data, 16) != 0
        key = (_int(x.get("blockNumber"), "block number"), _int(x.get("logIndex"), "log index"))
        if addr not in last or key > last[addr][:2]:
            last[addr] = (*key, allowed)


def _from_disk(pid: str, wallet: str, chain: int) -> dict | None:
    """The saved deep RecipientSet state (history_cache, sealed), or None."""
    from . import history_cache
    d = history_cache.load(pid, "allowlist", wallet, chain)
    try:
        last = {str(a).lower(): (int(v[0]), int(v[1]), bool(v[2])) for a, v in d["last"].items()}
        return {"from": int(d["from"]), "to": int(d["to"]), "last": last}
    except (TypeError, KeyError, ValueError, AttributeError, IndexError):
        return None


def _allowlist(r, rpc, profiles, pid: str, wallet: str, chain: int, snap: int) -> dict:
    """{"addresses": [checksummed], "complete", "error", "from_block", "requests"}."""
    from eth_utils import to_checksum_address
    key = (r.url, chain, wallet.lower())
    safe = snap - CONFIRMATIONS
    budget = _Budget()
    with _LOCK:
        c = _CACHE.get(key)
        c = {"from": c["from"], "to": c["to"], "last": dict(c["last"])} if c else None
    if c is None:
        c = _from_disk(pid, wallet, chain)
    cached_to = c["to"] if c else None
    error = None
    last: dict = dict(c["last"]) if c else {}
    try:
        # One scan up to the snapshot. Only events at least CONFIRMATIONS deep go into the cache; newer ones are
        # used for this answer and read again next time (a reorg could still remove them).
        if c is None:
            deploy = profiles.deploy_block(pid, wallet, chain)
            if deploy is None:
                logs, deploy = _scan(r, rpc, wallet, 0, snap, budget, backward=True)
                try:
                    profiles.remember_deploy_block(pid, wallet, chain, deploy)
                except OSError:
                    pass   # only an optimisation: the next open searches again
            else:
                logs, _ = _scan(r, rpc, wallet, deploy, snap, budget) if snap >= deploy else ([], None)
            c = {"from": deploy, "to": deploy - 1, "last": {}}
        else:
            logs, _ = _scan(r, rpc, wallet, c["to"] + 1, snap, budget) if snap > c["to"] else ([], None)
        deep = [x for x in logs if _int(x.get("blockNumber"), "block number") <= safe]
        _apply(c["last"], deep)
        c["to"] = max(c["to"], min(safe, snap))
        with _LOCK:
            _CACHE[key] = c
        if c["to"] != cached_to:
            from . import history_cache
            history_cache.save(pid, "allowlist", wallet, chain,
                               {"from": c["from"], "to": c["to"], "last": {a: list(v) for a, v in c["last"].items()}})
        _apply(last, logs)
    except _ScanError as e:   # nothing cached: the next open starts again from the last complete state
        error = str(e)
        _apply(last, e.found)

    # Confirm every candidate at the snapshot block. The contract is the truth; events only say where to look.
    candidates = sorted(a for a, v in last.items() if v[2])
    checked, allowed = candidates[:MAX_ALLOWLIST_VERIFY], []
    for i in range(0, len(checked), VERIFY_BATCH):
        part = checked[i:i + VERIFY_BATCH]
        res = r.batch([_read_at(r, wallet, snap, "isAllowedRecipient", a) for a in part])
        for a, v in zip(part, res):
            if isinstance(v, rpc.RpcError):
                raise EngineError("rpc", f"Could not confirm the allowlist through the RPC: {v}")
            if r.decode_read(wallet, "isAllowedRecipient", v)[0]:
                allowed.append(to_checksum_address(a))
    if len(candidates) > MAX_ALLOWLIST_VERIFY and error is None:
        error = f"only the first {MAX_ALLOWLIST_VERIFY} of {len(candidates)} addresses were confirmed"
    return {"addresses": allowed, "complete": error is None, "error": error,
            "from_block": c["from"] if c else None, "requests": budget.used}


# ---------------------------------------------------------------- snapshot

def _read_at(r, wallet: str, block: int, name: str, *args) -> tuple[str, list]:
    from policy_wallet import abi
    return "eth_call", [{"to": wallet, "data": abi.encode_call(name, *args)}, hex(block)]


_VIEWS = ("owner", "guardian", "paused", "session", "remainingToday", "spendDay", "spentToday", "privateVault",
          "vaultDailyLimit", "vaultRemainingToday", "vaultSpendDay", "vaultSpentToday", "mandateCount",
          "activeMandates")


def _snapshot(r, rpc, wallet: str, snap: int, block_time: int | None = None) -> dict:
    """`block_time` is the snapshot block's timestamp when it is already known, so the block is not fetched."""
    calls = [("eth_getBalance", [wallet, hex(snap)]),
             ("eth_getCode", [wallet, hex(snap)]), *(_read_at(r, wallet, snap, n) for n in _VIEWS)]
    if block_time is None:
        calls.insert(0, ("eth_getBlockByNumber", [hex(snap), False]))
    res = r.batch(calls)
    if block_time is not None:
        res.insert(0, {"timestamp": hex(block_time)})
    for v in res[:3]:
        if isinstance(v, rpc.RpcError):
            raise v
    block, balance, code = res[:3]
    if not isinstance(block, dict):
        raise rpc.RpcError(f"block {snap} is not available from this RPC")
    if not isinstance(code, str) or code in ("0x", ""):
        raise EngineError("refused", f"There is no contract at {wallet} on this chain.")
    views = {n: r.decode_read(wallet, n, v) for n, v in zip(_VIEWS, res[3:])}   # raises on an error item
    return {"block": block, "balance": _int(balance, "balance"), "code": code.lower(), "views": views}


def read(pid: str, r, rpc, profiles, signer_policy, info: dict, expected_chain: int | None,
         served: tuple[int, int] | None = None) -> dict:
    """`served` is (number, unix time) of the block the local RPC Handler answers from. The snapshot is then
    taken at that block: the handler answers reads of its own block from verified local state, and forwards
    reads of any other block (such as the usual lagged one) to its provider."""
    from eth_utils import keccak, to_checksum_address
    wallet = info.get("wallet")
    if not wallet:
        raise EngineError("refused", "This wallet has no contract yet. Deploy one or enter its address first.")
    wallet = to_checksum_address(wallet)
    if served is None:
        chain_hex, latest = r.batch([("eth_chainId", []), ("eth_blockNumber", [])])
    else:   # the handler's own block is the one to read at; its provider is not asked for the newest
        chain_hex, latest = r.call("eth_chainId", []), hex(served[0])
    for v in (chain_hex, latest):
        if isinstance(v, rpc.RpcError):
            raise v
    chain = _int(chain_hex, "chain id")
    if expected_chain is not None and chain != expected_chain:
        raise EngineError("refused", f"The RPC is on chain {chain}, but this wallet is on chain {expected_chain}. "
                                     "Choose an RPC for the wallet's network in Network above.")
    tip = _int(latest, "block number")
    snap = tip if served is not None else max(0, tip - SNAPSHOT_LAG_BLOCKS)
    try:
        s = _snapshot(r, rpc, wallet, snap, served[1] if served is not None else None)
    except EngineError:
        if snap == tip:
            raise
        snap = tip   # deployed within the last few blocks: no code yet at the lagged block, so read at the tip
        s = _snapshot(r, rpc, wallet, snap)
    v, eth = s["views"], signer_policy.wei_to_eth
    ts = _int(s["block"].get("timestamp"), "block time")
    today = ts // 86400

    key, expiry, per_tx, daily = v["session"]
    session = None if key == ZERO else {
        "key": key, "is_ours": key.lower() == str(info.get("session_address") or "").lower(),
        "expires": expiry, "expires_at": _utc(expiry), "expired": expiry <= ts,
        "per_tx_eth": eth(per_tx), "daily_eth": eth(daily),
        "spent_today_eth": eth(v["spentToday"][0] if v["spendDay"][0] == today else 0),
        "remaining_today_eth": eth(v["remainingToday"][0]),
    }
    vault_addr = v["privateVault"][0]
    vault = None if vault_addr == ZERO else {
        "address": vault_addr, "daily_eth": eth(v["vaultDailyLimit"][0]),
        "spent_today_eth": eth(v["vaultSpentToday"][0] if v["vaultSpendDay"][0] == today else 0),
        "remaining_today_eth": eth(v["vaultRemainingToday"][0]),
    }

    count = v["mandateCount"][0]
    items = []
    if count:
        ids = list(range(max(0, count - MAX_MANDATES_READ), count))   # the newest ones
        res = r.batch([_read_at(r, wallet, snap, "mandates", i) for i in ids])
        for i, out in zip(ids, res):
            to, amount, period, total, paid, due, cancelled = r.decode_read(wallet, "mandates", out)
            items.append({"id": i, "to": to, "amount_eth": eth(amount), "period_s": period, "total": total,
                          "paid": paid, "next_due_at": _utc(due), "due_now": not cancelled and paid < total and due <= ts,
                          "cancelled": cancelled, "finished": paid >= total})

    builds = _build_codes()
    allow = _allowlist(r, rpc, profiles, pid, wallet, chain, snap)
    return {
        "wallet": wallet, "chain_id": chain, "block": snap, "block_time": _utc(ts),
        "code": {"size": (len(s["code"]) - 2) // 2, "hash": "0x" + keccak(hexstr=s["code"]).hex(),
                 "matches_build": None if not builds else s["code"] in builds},
        "balance_eth": eth(s["balance"]),
        "owner": v["owner"][0], "owner_expected": info.get("owner"),
        "guardian": None if v["guardian"][0] == ZERO else v["guardian"][0],
        "paused": bool(v["paused"][0]),
        "session": session, "vault": vault,
        "mandates": {"count": count, "active": v["activeMandates"][0], "items": items,
                     "shown_from": items[0]["id"] if items else None},
        "allowlist": allow,
    }
