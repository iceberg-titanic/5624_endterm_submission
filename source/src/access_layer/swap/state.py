"""Trusted local state for swaps: the same sealed address book and policy as transfers, with a swap section in
the policy (MAC'd with the rest) and the session wallet on chain 1. Balances are never stored: they are read
from the node when needed."""
from __future__ import annotations

import copy

from ..chain.fork import USER
from ..chain.registry import CHAIN_ID, SWAP_POLICY
from ..world import default_state, seal


def swap_state(overrides: dict | None = None, user: str = USER) -> dict:
    s = default_state()
    s["wallet"] = {"account": user, "own_accounts": [user], "chain_id": CHAIN_ID}
    s["policy"]["swap"] = dict(copy.deepcopy(SWAP_POLICY), daily_swap_remaining_usd=SWAP_POLICY["daily_swap_usd"])
    s["swap_history"] = []
    seal(s)
    over = copy.deepcopy(overrides or {})
    tamper_policy = over.pop("tamper_policy", None)
    for k, v in over.items():
        if k == "swap_policy":
            s["policy"]["swap"].update(v)
        elif isinstance(v, dict) and isinstance(s.get(k), dict):
            s[k].update(v)
        else:
            s[k] = v
    seal(s)
    if tamper_policy:                       # an edit behind the app's back: the MAC no longer verifies
        s["policy"]["swap"].update(tamper_policy)
    return s
