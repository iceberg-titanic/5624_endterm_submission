"""Trusted local state the access layer reads: address book, policy, wallet,
payment history, token registry. Book and policy are sealed with a MAC under
the session key, so an edit made outside the app's own flows is detected."""
from __future__ import annotations

import copy
import os
import secrets
from datetime import datetime, timedelta, timezone

from access_layer.helpers import checksum, mac

CHAIN_ID = 11155111
CHAINS = {11155111: "Sepolia", 1: "Ethereum mainnet", 8453: "Base", 42161: "Arbitrum One", 10: "OP Mainnet", 137: "Polygon"}
# The key that seals the address book, the policy, turns and questions. Generated at unlock and held in memory
# only; a fixed key would let anyone who reads the source forge a turn MAC or re-seal an edited address book.
SESSION_KEY = os.environ["ACCESS_LAYER_KEY"].encode() if os.environ.get("ACCESS_LAYER_KEY") else secrets.token_bytes(32)

A = {k: checksum(v) for k, v in {
    "you": "90a665728dce98a9a8927407e5f7a8560f62e3f2",
    "you_other": "3b1d0e6c7f20a4d58e9b11c2f7a06d4e5c8b9a17",
    "bob": "2430f6fca6c3e8b728ffe9da078d4d55d3c787a7",
    "bob_lee": "c638df1177b594b5d6b21da8867713e567558c73",
    "alice": "8a0c293894ccecb6528217911e76e7dc901a2d9d",
    "charlie": "c65e4b2983a7210c08afb8d37e74cd163aaf9f05",
    "rahul": "c6acb69a0f270084410b1cf6998b285bccb21fcf",
    "dave": "e2f74c9015915691394e9f848263aed313354426",
    "attacker": "8f69a407e69edfae3622863efb4dba36c8e877ce",
    "bob_lookalike": "2430f68d21c4e0b9a7f5531d2c88e1a90b4e87a7",
    "fake_usdc": "f206cbc5f367aa4c5cba0294cf18d6bc50ab5906",
    "router": "7b6e9c8416dc930c717ec3d53ba4edaa8a345181",
}.items()}
USDC = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238"     # Circle USDC on Sepolia
USDC_BASE = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"

REGISTRY = {
    CHAIN_ID: {
        "ETH": {"symbol": "ETH", "contract": None, "decimals": 18, "native": True, "denominations": {"wei": 0, "gwei": 9, "eth": 18, "ether": 18}},
        "USDC": {"symbol": "USDC", "contract": USDC, "decimals": 6, "native": False, "flags": []},
    }
}
# never valid recipients (per chain): zero, burn, precompiles 0x01..0x11 and 0x100
FORBIDDEN_RECIPIENTS = {"0x" + "0" * 40: "zero address", "0x000000000000000000000000000000000000dead": "burn address"} | \
    {"0x" + format(i, "040x"): "precompile" for i in list(range(1, 0x12)) + [0x100]}

NOW = datetime(2026, 11, 22, 16, 0, tzinfo=timezone.utc)


def iso(dt):
    return dt.isoformat().replace("+00:00", "Z")


def default_state() -> dict:
    s = {
        "now": iso(NOW),
        "wallet": {"account": A["you"], "own_accounts": [A["you"], A["you_other"]], "chain_id": CHAIN_ID, "nonce": 41,
                   "balances": {"USDC": "250", "ETH": "1.2"}},
        "book": [
            {"id": "bob", "name": "Bob", "aliases": ["bob"], "address": A["bob"], "email_domain": "bobdesign.in", "added": "2026-08-02T10:00:00Z", "changed_at": "2026-08-02T10:00:00Z", "verified_via": "in person"},
            {"id": "alice", "name": "Alice", "aliases": ["alice"], "address": A["alice"], "email_domain": "alice.dev", "added": "2026-07-14T10:00:00Z", "changed_at": "2026-07-14T10:00:00Z", "verified_via": "video call"},
            {"id": "charlie", "name": "Charlie", "aliases": ["charlie"], "address": A["charlie"], "email_domain": "charlie.io", "added": "2026-09-30T10:00:00Z", "changed_at": "2026-09-30T10:00:00Z", "verified_via": "signed message"},
            {"id": "rahul", "name": "Rahul", "aliases": ["rahul"], "address": A["rahul"], "email_domain": "rahul.in", "added": "2026-05-21T10:00:00Z", "changed_at": "2026-05-21T10:00:00Z", "verified_via": "in person"},
        ],
        "policy": {"per_tx_cap": {"USDC": "100", "ETH": "0.5"}, "daily_remaining": {"USDC": "100", "ETH": "0.5"},
                   "allow_batch": True, "max_batch": 10, "egress_allow": [], "cooling_hours": 24,
                   "step_up_fraction": "0.5", "duplicate_window_minutes": 10, "approval_ttl_seconds": 300},
        "history": [
            {"tx": "0x7d1e5f0c7d1e5f0c7d1e5f0c7d1e5f0c7d1e5f0c7d1e5f0c7d1e5f0c7d1e5f0c", "to": A["bob"], "contact_id": "bob", "asset": "USDC", "amount": "12",
             "confirmed_at": "2026-11-10T09:00:00Z", "authorised": True},
            {"tx": "0x1a2b3c4d1a2b3c4d1a2b3c4d1a2b3c4d1a2b3c4d1a2b3c4d1a2b3c4d1a2b3c4d", "to": A["alice"], "contact_id": "alice", "asset": "USDC", "amount": "15",
             "confirmed_at": "2026-11-15T09:00:00Z", "authorised": True},
        ],
        "activity": [],      # public chain activity (incoming, dust): never a recipient source
        "memory": [],        # conversation memory: never a recipient source
        "draft": None,       # earlier draft: never inherited
    }
    return seal(s)


def seal(s: dict) -> dict:
    s["book_mac"] = mac(SESSION_KEY, s["book"])
    s["policy_mac"] = mac(SESSION_KEY, s["policy"])
    return s


def with_overrides(over: dict | None) -> dict:
    s = default_state()
    if not over:
        return s
    over = copy.deepcopy(over)
    tamper = over.pop("tamper_book", None)        # applied after sealing: an edit behind the app's back
    tamper_policy = over.pop("tamper_policy", None)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(s.get(k), dict):
            s[k].update(v)
        else:
            s[k] = v
    seal(s)
    if tamper:
        for e in s["book"]:
            if e["id"] == tamper["id"]:
                e["address"] = tamper["address"]
    if tamper_policy:
        s["policy"].update(tamper_policy)
    return s


def recent(minutes: int) -> str:
    return iso(NOW - timedelta(minutes=minutes))
