# TUNABLE PARAMETERS
MAX_ROWS = 200                  # payments shown, newest first
CONFIRMATIONS = 64              # events at least this deep are cached; newer ones are read again on every check
LOG_CHUNK_BLOCKS = 10_000       # first eth_getLogs range; halved for a range the provider refuses ...
MIN_LOG_CHUNK_BLOCKS = 250      # ... down to this, then the check is reported as incomplete
LOG_RANGES_PER_REQUEST = 10     # eth_getLogs ranges sent together in one JSON-RPC batch (one HTTP request)
BLOCKS_PER_REQUEST = 50         # eth_getBlockByNumber (for timestamps) per batch
DEPLOY_PROBES = 16              # eth_getCode probes per batch while searching the deploy block (~6 rounds on Sepolia)
TIME_BUDGET_S = 20.0            # stop scanning after this long and return what was found, marked incomplete

"""Payments of the logged-in session's PolicyWallet: the local list (audit.jsonl) and, on request, the chain.

local()  the signer's own log of what it broadcast: ETH and token payments and swaps (policy_wallet.history.activity).
         No RPC.
chain()  the contract's Executed, MandatePaid, TokenSent, Swapped, Lent, Wrapped and Unwrapped events from its deploy
         block, merged with the
         local list by
         transaction hash. Every payment out of the wallet is there, also ones the owner sent from MetaMask.
         A local payment with no event gets its receipt read, to tell "pending" from "failed".

Speed: eth_getLogs ranges go LOG_RANGES_PER_REQUEST to one HTTP request; events CONFIRMATIONS deep and block
timestamps are cached in memory, so a second check only scans the blocks since the last one; the deploy block is
found once (batched binary search) and saved; the whole check stops after TIME_BUDGET_S. The deep events and their
block times are also saved, sealed, in the wallet's folder (history_cache), so after a restart too only the blocks
since the last check are asked for.

What leaves this computer: the wallet address and block ranges (event query), block numbers
(timestamps) and the hashes of local payments that have no event (receipts). The address book never leaves.
"""

import threading
import time
from decimal import Decimal

from . import EngineError

# (rpc url, chain id, wallet lower) -> {"from": deploy block, "to": last cached block, "logs": [deep logs]}
_CACHE: dict[tuple, dict] = {}
_TIMES: dict[tuple, int] = {}   # (rpc url, chain id, block) -> unix time; only for blocks CONFIRMATIONS deep
_LOCK = threading.Lock()


def _eth(wei: int) -> str:
    return format(Decimal(wei).scaleb(-18).normalize(), "f")


def _utc(ts: int | None) -> str | None:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts)) if ts else None


def _hex_int(v, what: str) -> int:
    if not isinstance(v, str) or not v.startswith("0x"):
        raise EngineError("rpc", f"The RPC sent a malformed {what}.")
    return int(v, 16)


def local(audit_path, names: dict[str, str]) -> list[dict]:
    """Rows from the signer's log, newest first. `names`: lowercase address -> contact name."""
    from policy_wallet.history import activity
    rows = []
    for h in reversed(activity(audit_path)):
        to = h["to"]
        rows.append({"tx": h["tx"], "to": to, "name": names.get(to.lower()) if to else None,
                     "amount_eth": h["amount_eth"], "amount": h["amount"],
                     "time": _local_time(h.get("confirmed_at")), "kind": _LOCAL_KINDS[h["kind"]], "by": "session",
                     "status": "sent", "source": "local"})
    return rows[:MAX_ROWS]


_LOCAL_KINDS = {"send": "payment", "token": "token", "swap": "swap", "lend": "aave", "wrap": "wrap"}


def _local_time(ts) -> str | None:
    if not isinstance(ts, str):
        return None
    try:
        from datetime import datetime, timezone
        return datetime.fromisoformat(ts).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return None


# ---------------------------------------------------------------- chain

class _Clock:
    def __init__(self):
        self.t0 = time.monotonic()
        self.requests = 0

    def left(self) -> bool:
        return time.monotonic() - self.t0 < TIME_BUDGET_S

    def batch(self, r, calls):
        self.requests += 1
        return r.batch(calls)


def _deploy_block(r, rpc, clock: _Clock, wallet: str, tip: int) -> int:
    """First block with code at `wallet`: a binary search that probes DEPLOY_PROBES blocks per request."""
    lo, hi = 0, tip                 # code at hi, none before lo is unknown: invariant "first code block in [lo, hi]"
    while lo < hi:
        if not clock.left():
            raise EngineError("rpc", "Finding the wallet's creation block took too long; try again.")
        step = max(1, (hi - lo) // (DEPLOY_PROBES + 1))
        probes = list(range(lo + step - 1, hi, step))[:DEPLOY_PROBES] or [lo]
        res = clock.batch(r, [("eth_getCode", [wallet, hex(b)]) for b in probes])
        for b, code in zip(probes, res):
            if isinstance(code, rpc.RpcError):
                raise EngineError("rpc", f"The RPC could not read old blocks: {code}")
            if isinstance(code, str) and code not in ("0x", ""):
                hi = b
                break
            lo = b + 1
    return lo


def _scan(r, rpc, clock: _Clock, wallet: str, lo: int, hi: int, topics: list) -> tuple[list, int, str | None]:
    """eth_getLogs over [lo, hi]. Returns (logs, last block scanned, error). Ranges are sent several per request;
    a refused range is split in two and tried again (providers cap the range or the result size)."""
    pending = []
    b = lo
    while b <= hi:
        pending.append((b, min(hi, b + LOG_CHUNK_BLOCKS - 1)))
        b += LOG_CHUNK_BLOCKS
    logs, done = [], []
    while pending:
        if not clock.left():
            return logs, _contiguous(lo, done), f"stopped after {TIME_BUDGET_S:g}s"
        part, pending = pending[:LOG_RANGES_PER_REQUEST], pending[LOG_RANGES_PER_REQUEST:]
        res = clock.batch(r, [("eth_getLogs", [{"address": wallet, "fromBlock": hex(a), "toBlock": hex(z),
                                                "topics": topics}]) for a, z in part])
        retry = []
        for (a, z), out in zip(part, res):
            if isinstance(out, list):
                logs += [x for x in out if isinstance(x, dict) and not x.get("removed")]
                done.append((a, z))
            elif z - a + 1 > MIN_LOG_CHUNK_BLOCKS:
                mid = (a + z) // 2
                retry += [(a, mid), (mid + 1, z)]
            else:
                return logs, _contiguous(lo, done), f"the RPC refused the event query: {out}"
        pending = retry + pending
    return logs, hi, None


def _contiguous(lo: int, done: list) -> int:
    """Last block such that every block in [lo, it] was scanned."""
    end = lo - 1
    for a, z in sorted(done):
        if a > end + 1:
            break
        end = max(end, z)
    return end


def _from_disk(pid: str, wallet: str, chain: int, url: str) -> dict | None:
    """The saved deep events (history_cache), their block times put into _TIMES; None when there are none."""
    from . import history_cache
    d = history_cache.load(pid, "payments", wallet, chain)
    try:
        c = {"from": int(d["from"]), "to": int(d["to"]), "logs": [x for x in d["logs"] if isinstance(x, dict)]}
        times = {int(b): int(t) for b, t in d.get("times", {}).items()}
    except (TypeError, KeyError, ValueError, AttributeError):
        return None
    with _LOCK:
        for b, t in times.items():
            _TIMES[(url, chain, b)] = t
    return c


def _to_disk(pid: str, wallet: str, chain: int, url: str, c: dict) -> None:
    from . import history_cache
    blocks = {_hex_int(x.get("blockNumber"), "block number") for x in c["logs"]}
    with _LOCK:
        times = {str(b): _TIMES[(url, chain, b)] for b in blocks if (url, chain, b) in _TIMES}
    history_cache.save(pid, "payments", wallet, chain, {**c, "times": times})


def _times(r, rpc, clock: _Clock, url: str, chain: int, blocks: set[int], safe: int) -> dict[int, int]:
    out = {}
    with _LOCK:
        for b in blocks:
            if (url, chain, b) in _TIMES:
                out[b] = _TIMES[(url, chain, b)]
    todo = sorted(blocks - out.keys())
    for i in range(0, len(todo), BLOCKS_PER_REQUEST):
        if not clock.left():
            break
        part = todo[i:i + BLOCKS_PER_REQUEST]
        for b, blk in zip(part, clock.batch(r, [("eth_getBlockByNumber", [hex(b), False]) for b in part])):
            if isinstance(blk, dict) and isinstance(blk.get("timestamp"), str):
                out[b] = int(blk["timestamp"], 16)
                if b <= safe:
                    with _LOCK:
                        _TIMES[(url, chain, b)] = out[b]
    return out


def _token_amount(reg, address: str, units: int) -> str:
    """'5 USDC' for a token in the registry, ETH for address(0), else the raw units and the token address."""
    if int(address, 16) == 0:
        return f"{_eth(units)} ETH"
    t = reg.by_address(address) if reg is not None else None
    if t is None:
        return f"{units} units of {address}"
    return f"{format(Decimal(units).scaleb(-t.decimals).normalize(), 'f')} {t.symbol}"


def _decode(x: dict, topics_by_name: dict, reg=None) -> dict | None:
    topics, data = x.get("topics") or [], x.get("data") or "0x"
    if len(topics) < 2 or not isinstance(data, str) or not data.startswith("0x"):
        return None
    words = [data[2 + 64 * i: 2 + 64 * (i + 1)] for i in range((len(data) - 2) // 64)]
    if topics[0] in (topics_by_name.get("Wrapped"), topics_by_name.get("Unwrapped")) and len(words) >= 2:
        n = _eth(int(words[0], 16))     # ETH <-> WETH inside the wallet: nothing left it
        a, b = ("ETH", "WETH") if topics[0] == topics_by_name["Wrapped"] else ("WETH", "ETH")
        return {"to": None, "wei": None, "kind": "wrap", "by": "session" if int(words[1], 16) else "owner",
                "amount": f"{n} {a} -> {n} {b}"}
    if len(topics) < 3:
        return None
    to = "0x" + topics[2][-40:]
    t = topics[0]
    if t == topics_by_name["Executed"] and len(words) >= 2:
        wei = int(words[0], 16)
        return {"to": to, "wei": wei, "amount": f"{_eth(wei)} ETH", "kind": "payment",
                "by": "session" if int(words[1], 16) else "owner"}
    if t == topics_by_name["MandatePaid"] and len(words) >= 1:
        wei = int(words[0], 16)
        return {"to": to, "wei": wei, "amount": f"{_eth(wei)} ETH", "kind": "subscription", "by": "subscription"}
    if len(topics) < 4:
        return None
    if t == topics_by_name["TokenSent"] and len(words) >= 2:
        token = "0x" + topics[2][-40:]
        return {"to": "0x" + topics[3][-40:], "wei": None, "amount": _token_amount(reg, token, int(words[0], 16)),
                "kind": "token", "by": "session" if int(words[1], 16) else "owner"}
    if t == topics_by_name["Swapped"] and len(words) >= 3:
        tin, tout = "0x" + topics[2][-40:], "0x" + topics[3][-40:]
        return {"to": None, "wei": None, "kind": "swap", "by": "session" if int(words[2], 16) else "owner",
                "amount": f"{_token_amount(reg, tin, int(words[0], 16))} -> {_token_amount(reg, tout, int(words[1], 16))}"}
    if t == topics_by_name["Lent"] and len(words) >= 2:
        action = _LEND_ACTIONS.get(int(topics[2], 16), "action")
        asset, units = "0x" + topics[3][-40:], int(words[0], 16)
        supplied_eth = action == "supply" and int(asset, 16) == 0
        return {"to": None, "wei": units if supplied_eth else None, "kind": "aave",
                "by": "session" if int(words[1], 16) else "owner",
                "amount": f"Aave {action} {_lending_amount(reg, asset, units)}"}
    return None


_LEND_ACTIONS = {0: "supply", 1: "withdraw", 2: "borrow", 3: "repay"}   # PolicyWallet._lend action codes


def _lending_amount(reg, address: str, units: int) -> str:
    """Lent's asset: address(0) is ETH; others are the Aave pool's own tokens (assets.Lending), not payment tokens."""
    lend = getattr(reg, "lending", None)
    t = next((x for x in (lend.borrow.values() if lend else ()) if x.address.lower() == address.lower()), None)
    if t is None:
        return _token_amount(reg, address, units)
    return f"{format(Decimal(units).scaleb(-t.decimals).normalize(), 'f')} {lend.label(t.symbol)}"


def chain(pid: str, wallet: str, expected_chain: int | None, r, rpc, profiles, local_rows: list[dict],
          names: dict[str, str]) -> dict:
    from eth_utils import to_checksum_address
    from policy_wallet import abi, assets
    clock = _Clock()
    chain_hex, latest = clock.batch(r, [("eth_chainId", []), ("eth_blockNumber", [])])
    for v in (chain_hex, latest):
        if isinstance(v, rpc.RpcError):
            raise EngineError("rpc", f"The RPC did not answer: {v}")
    chain_id, tip = _hex_int(chain_hex, "chain id"), _hex_int(latest, "block number")
    if expected_chain is not None and chain_id != expected_chain:
        raise EngineError("refused", f"The RPC is on chain {chain_id}, but this wallet is on chain {expected_chain}.")
    wallet = to_checksum_address(wallet)
    key, safe = (r.url, chain_id, wallet.lower()), tip - CONFIRMATIONS

    with _LOCK:
        c = _CACHE.get(key)
        c = {"from": c["from"], "to": c["to"], "logs": list(c["logs"])} if c else None
    if c is None:
        c = _from_disk(pid, wallet, chain_id, r.url)
    if c is None:
        deploy = profiles.deploy_block(pid, wallet, chain_id)
        if deploy is None:
            deploy = _deploy_block(r, rpc, clock, wallet, tip)
            try:
                profiles.remember_deploy_block(pid, wallet, chain_id, deploy)
            except OSError:
                pass   # only an optimisation
        c = {"from": deploy, "to": deploy - 1, "logs": []}

    topics_by_name = {n: abi.event_topic(n) for n in ("Executed", "MandatePaid", "TokenSent", "Swapped", "Lent",
                                                       "Wrapped", "Unwrapped")}
    reg = assets.for_chain(chain_id)
    new, scanned_to, error = _scan(r, rpc, clock, wallet, c["to"] + 1, tip, [list(topics_by_name.values())]) \
        if tip > c["to"] else ([], c["to"], None)
    deep_to = min(scanned_to, safe)
    deep = [x for x in new if _hex_int(x.get("blockNumber"), "block number") <= deep_to]
    grown = deep_to > c["to"]
    if grown:
        with _LOCK:
            _CACHE[key] = {"from": c["from"], "to": deep_to, "logs": c["logs"] + deep}
    logs = c["logs"] + new

    events = {}
    for x in logs:
        d = _decode(x, topics_by_name, reg)
        tx = x.get("transactionHash")
        if d is None or not isinstance(tx, str):
            continue
        d["block"] = _hex_int(x.get("blockNumber"), "block number")
        events[(tx.lower(), _hex_int(x.get("logIndex"), "log index"))] = (tx, d)
    times = _times(r, rpc, clock, r.url, chain_id, {d["block"] for _, d in events.values()}, safe)
    if grown:
        _to_disk(pid, wallet, chain_id, r.url, {"from": c["from"], "to": deep_to, "logs": c["logs"] + deep})

    rows, seen = [], set()
    for (txl, _), (tx, d) in sorted(events.items(), key=lambda kv: kv[1][1]["block"], reverse=True):
        seen.add(txl)
        to = to_checksum_address(d["to"]) if d["to"] else None
        rows.append({"tx": tx, "to": to, "name": names.get(d["to"].lower()) if d["to"] else None,
                     "amount_eth": _eth(d["wei"]) if d["wei"] is not None else None, "amount": d["amount"],
                     "time": _utc(times.get(d["block"])), "block": d["block"],
                     "kind": d["kind"], "by": d["by"], "status": "confirmed",
                     "source": "both" if any(l["tx"].lower() == txl for l in local_rows) else "chain"})

    # Local payments with no event: read their receipts (one request) to tell pending from failed.
    missing = [l for l in local_rows if l["tx"].lower() not in seen and l["tx"].startswith("0x") and len(l["tx"]) == 66]
    receipts = clock.batch(r, [("eth_getTransactionReceipt", [l["tx"]]) for l in missing]) if missing else []
    for l, rc in zip(missing, receipts):
        block = int(rc["blockNumber"], 16) if isinstance(rc, dict) and isinstance(rc.get("blockNumber"), str) else None
        if isinstance(rc, rpc.RpcError):
            status = "unknown"
        elif rc is None:
            status = "pending"
        elif isinstance(rc, dict) and rc.get("status") == "0x0":
            status = "failed"
        elif block is not None and block > scanned_to:
            status = "confirmed"   # mined after the scanned range (the scan stopped early)
        else:
            status = "no payment event"
        rows.append({**l, "status": status, "source": "local", "block": block})
    rows.sort(key=lambda x: x["block"] if x.get("block") is not None else tip + 1, reverse=True)   # pending first

    return {"rows": rows[:MAX_ROWS], "block": tip, "from_block": c["from"], "complete": error is None,
            "error": error, "requests": clock.requests, "seconds": round(time.monotonic() - clock.t0, 2)}
