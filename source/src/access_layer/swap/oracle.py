"""USD prices from Chainlink on the fork (the layer's own node). Used for the USD budget (Gate 1) and the price
sanity check (Gate 2), never the swap quote: a manipulated pool must not be able to vouch for itself."""
from __future__ import annotations

from decimal import Decimal

from ..chain import abi
from ..chain.registry import CONTRACTS
from ..chain.rpc import RPCDisagreement, RPCError

FEEDS = {"ETH": CONTRACTS["chainlink_eth_usd"], "USDC": CONTRACTS["chainlink_usdc_usd"]}


def prices(rpc) -> dict:
    """{"ETH": Decimal, "USDC": Decimal, "age_s": {sym: seconds}, "ok": bool, "error": str|None}"""
    out, ages, now = {}, {}, rpc.timestamp()
    try:
        for sym, feed in FEEDS.items():
            w = abi.words(rpc.eth_call(feed, abi.call_data("latestRoundData()")))
            dec = abi.words(rpc.eth_call(feed, abi.call_data("decimals()")))[0]
            answer, updated = w[1], w[3]
            if answer <= 0 or answer >> 255:
                return {"ok": False, "error": f"{sym}/USD feed returned a non-positive answer"}
            out[sym] = Decimal(answer) / (Decimal(10) ** dec)
            ages[sym] = now - updated
    except RPCDisagreement:
        raise
    except (RPCError, IndexError) as e:
        return {"ok": False, "error": f"oracle unreachable: {e}"}
    return {"ok": True, "error": None, **out, "age_s": ages}


def usd(p: dict, sym: str, units: int) -> Decimal:
    from .builder import TOKENS
    return Decimal(units) / (Decimal(10) ** TOKENS[sym]["decimals"]) * p[sym]
