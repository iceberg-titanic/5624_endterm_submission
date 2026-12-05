# TUNABLE PARAMETERS
WARM_TIMEOUT_S = 30.0           # per request; the warm-up runs in the background and nothing waits for it
QUOTE_AMOUNT = 10 ** 15         # 0.001 WETH: the amount in each neutral swap quote

"""Warms the local RPC Handler for a wallet that just logged in (Faults.md 3.3), so its first action does not wait
for state the handler has not fetched yet, and does not have to send the provider the full call.

1. Watches the PolicyWallet and its session key (crawler_watchAddress, sent as that wallet's work: X-Iceberg-Wallet,
   so the handler fetches them on that wallet's own Tor circuit). The handler then keeps them current from each
   block's access list. The watch list is saved by the handler; a second watch changes nothing.
2. Neutral reads of EVERY contract in the chain's registry: each token's totalSupply, a WETH->token quote per token,
   and every Aave reserve and price. They carry no wallet address and are the same for every wallet, so they reveal
   nothing about which tokens or protocols this wallet uses (they go on the wallet's circuit like its other reads).
   Running them makes the handler fetch the code and the shared storage (pool state, reserve data) that real actions
   read.

Only when the app's RPC is the local handler (another RPC keeps no state). Once per wallet per engine run. Not at
all with ICEBERG_NO_HANDLER_WARMUP set (the tests: they must never reach the developer's running handler).

What leaves this computer: the handler fetches the watched accounts from SNAP peers or the
proof endpoints, as it would at the wallet's first action anyway; a neutral read it cannot answer yet goes to the
provider in full, showing only that an Iceberg app started.
"""

import os
import threading

_LOCK = threading.Lock()
_DONE: set[tuple] = set()       # (rpc url, wallet id)


def start(pid: str, wallet: str | None, session: str | None) -> bool:
    """Starts the warm-up in a background thread; False when it is not run (another RPC, already done)."""
    if os.environ.get("ICEBERG_NO_HANDLER_WARMUP"):
        return False
    from policy_wallet import config
    url = config.rpc_url()
    if url.rstrip("/") != config.LOCAL_RPC_HANDLER_URL.rstrip("/"):
        return False
    with _LOCK:
        if (url, pid) in _DONE:
            return False
        _DONE.add((url, pid))
    threading.Thread(target=run, args=(url, pid, wallet, session), name="handler-warmup", daemon=True).start()
    return True


def public_reads(reg) -> list[tuple[str, list]]:
    """The neutral eth_calls for one registry: the same list for every wallet."""
    from policy_wallet.rpc import Rpc
    reads = [Rpc.read_req(t.address, "totalSupply") for t in reg.tokens.values()]
    weth = reg.weth
    if reg.quoter and weth is not None:
        reads += [Rpc.read_req(reg.quoter, "quoteExactInputSingle", (weth.address, t.address, QUOTE_AMOUNT, reg.fee, 0))
                  for t in reg.tokens.values() if t.address.lower() != weth.address.lower()]
    lend = reg.lending
    if lend is not None:
        for t in [lend.weth, *lend.borrow.values()]:
            reads += [Rpc.read_req(lend.pool, "getReserveData", t.address),
                      Rpc.read_req(lend.oracle, "getAssetPrice", t.address)]
    return reads


def run(url: str, pid: str, wallet: str | None, session: str | None) -> dict:
    """The warm-up itself (synchronous). Every failure is ignored: it is only an optimisation."""
    from policy_wallet import assets
    from policy_wallet import rpc as rpcm
    out = {"watched": 0, "reads": 0}
    r = rpcm.Rpc(url, timeout=WARM_TIMEOUT_S, retry=False, wallet=pid)
    try:
        for address in (wallet, session):
            if address:
                try:
                    r.call("crawler_watchAddress", [address])
                    out["watched"] += 1
                except (rpcm.RpcError, ValueError, OSError):
                    pass
        try:
            reg = assets.for_chain(r.chain_id())
            reads = public_reads(reg) if reg is not None else []
            if reads:
                r.batch(reads)
                out["reads"] = len(reads)
        except (rpcm.RpcError, ValueError, OSError):
            pass
    finally:
        r.close()
    return out
