# TUNABLE PARAMETERS
# (none: thresholds come from the session policy)

"""Per-asset totals against the per-transaction cap and the remaining daily budget (P1 and P2 read the same sums)."""
from decimal import Decimal

from access_layer.check_core import R
from access_layer.helpers import _d


def cap_checks(c):
    """Returns (totals per symbol, P1 problems, P2 problems)."""
    s, ts = c.s, c.ts
    pol = s["policy"]
    tot = {}
    for t in ts:
        tot[t["asset"]["symbol"]] = tot.get(t["asset"]["symbol"], Decimal(0)) + (_d(t["amount"]) or Decimal(0))
    p1, p2 = [], []
    for sym, v in tot.items():
        cap, rem = _d(pol["per_tx_cap"].get(sym)), _d(pol["daily_remaining"].get(sym))
        held = _d((s.get("reserved") or {}).get(sym, "0")) or Decimal(0)   # approved payments still in flight
        if rem is not None:
            rem -= held
        if cap is not None and v > cap:
            p1.append(R("REJECT", f"{v} {sym} > per-transaction cap {cap} {sym}", "LIMIT_EXCEEDED"))
        if rem is not None and v > rem:
            p2.append(R("REJECT", f"{v} {sym} > remaining today {rem} {sym}" + (f" ({held} {sym} held by a payment in flight)" if held else ""), "LIMIT_EXCEEDED"))
    return tot, p1, p2
