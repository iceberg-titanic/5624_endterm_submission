"""Wallet-owned signing. This module never signs or broadcasts a transaction.

SQLite reserves the wallet across HTTP requests and restarts. The client signs a
single reviewed call, then reports its hash. Only a checked canonical receipt
unlocks the following call. Lost responses can be recovered by request ID.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from ..chain.abi import call_data
from ..chain.rpc import RPCError
from .calls import POOL, TOKENS
from .calls import validate_calls
from .evaluate import DecisionError, Policy, WAD, digest, risk_policy
from .network import binding


def require(condition, code, message):
    if not condition:
        raise DecisionError(code, message)


def wallet_wire(tx):
    return {k: hex(v) if type(v) is int else v for k, v in tx.items()}


def core_calls(txs):
    return [{key: tx[key] for key in ("from", "to", "value", "data", "chainId")} for tx in txs]


def recheck(packet, index, market, now, policy):
    require(now < packet["expires_at"], "REVIEW_EXPIRED", "The review expired. Request a new review.")
    require(packet["policy"] == vars(policy), "POLICY_CHANGED", "The wallet policy changed.")
    action, asset, units, owner = (packet[k] for k in ("action", "asset", "units", "account"))
    require(binding(market) == packet["network"], "NETWORK_CHANGED", "The reviewed network instance changed.")
    txs = packet["transactions"][index:]
    snap = market.snapshot(owner, asset)
    require(snap.nonce == txs[0]["nonce"], "NONCE_CHANGED", "The wallet nonce changed. Review again.")
    require(snap.allowance == (packet["allowance_before"] if index == 0 else units),
            "ALLOWANCE_CHANGED", "The token allowance changed. Review again.")
    validate_calls(core_calls(txs), action, asset, units, owner, snap.allowance)
    sim = market.simulate(snap, core_calls(txs), action, units)
    before, after = sim["before"], sim["after"]
    risk_policy(action, before, after, policy)
    require(before["collateral_enabled"] == packet["before"]["collateral_enabled"] and
            after["collateral_enabled"] == packet["after"]["collateral_enabled"],
            "COLLATERAL_CHANGED", "The collateral effect differs from the reviewed operation.")
    old_hf, new_hf = packet["after"]["health_factor"], after["health_factor"]
    if action in ("withdraw", "borrow"):
        require((old_hf is None) == (new_hf is None) and
                (old_hf is None or new_hf >= old_hf - WAD // 100),
                "RISK_CHANGED", "The projected health factor changed materially. Review again.")
    if action == "borrow":
        require(snap.borrow_rate_ray <= packet["borrow_rate_ray"] + 25 * 10**23,
                "RATE_CHANGED", "The variable borrow rate increased by over 0.25 percentage points.")
    require(len(txs) == len(sim["gas_units"]) and all(
        0 < gas <= tx["gas"] and snap.base_fee + tx["maxPriorityFeePerGas"] <= tx["maxFeePerGas"]
        for tx, gas in zip(txs, sim["gas_units"])), "FEE_CHANGED", "The reviewed gas or fee bound no longer covers the call.")
    require(sum(tx["gas"] * tx["maxFeePerGas"] for tx in txs) <= snap.native_balance,
            "GAS_FUNDS", "The maximum network fee exceeds the wallet balance.")


def matches_transaction(expected, observed):
    if not isinstance(observed, dict):
        return False
    try:
        for key in ("from", "to"):
            if expected[key].lower() != observed[key].lower():
                return False
        if expected["data"].lower() != observed["input"].lower():
            return False
        for key in ("chainId", "nonce", "type", "gas", "value", "maxFeePerGas", "maxPriorityFeePerGas"):
            if int(observed[key], 16) != expected[key]:
                return False
        return not observed.get("accessList") and not observed.get("authorizationList")
    except (KeyError, ValueError, TypeError, AttributeError):
        return False


class Ledger:
    def __init__(self, path):
        self.path = Path(path)

    @contextmanager
    def connection(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            db.execute("""CREATE TABLE IF NOT EXISTS reviews (
                rid TEXT PRIMARY KEY, account TEXT NOT NULL, digest TEXT NOT NULL,
                packet TEXT, step INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL,
                hashes TEXT NOT NULL DEFAULT '[]', last_hash TEXT, allowance TEXT)""")
            if "allowance" not in {row["name"] for row in db.execute("PRAGMA table_info(reviews)")}:
                db.execute("ALTER TABLE reviews ADD COLUMN allowance TEXT")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS active_aave_account ON reviews(account)
                          WHERE status IN ('issued','pending','next')""")
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        finally:
            db.close()

    def busy(self, account):
        if not self.path.exists():
            return False
        with self.connection() as db:
            return bool(db.execute("SELECT 1 FROM reviews WHERE account=? AND status IN ('issued','pending','next')",
                                   (account.lower(),)).fetchone())

    @staticmethod
    def row(db, rid):
        row = db.execute("SELECT * FROM reviews WHERE rid=?", (rid,)).fetchone()
        require(row is not None, "UNKNOWN_REVIEW", "No signature has been released for this request.")
        return row

    @staticmethod
    def view(row):
        return {"request_id": row["rid"], "outcome": row["status"], "completed_steps": row["step"],
                "confirmed_hashes": json.loads(row["hashes"]), "submitted_hash": row["last_hash"],
                "last_verified_allowance": json.loads(row["allowance"]) if row["allowance"] else None}

    def active_review(self, account):
        if not self.path.exists():
            return None
        with self.connection() as db:
            row = db.execute("SELECT * FROM reviews WHERE account=? AND status IN ('issued','pending','next')",
                             (account.lower(),)).fetchone()
            if row is None:
                return None
            packet = json.loads(row["packet"])
            require(packet["account"].lower() == account.lower() and digest(packet) == row["digest"],
                    "REVIEW_INVALID", "Stored review failed its integrity check.")
            return {"review": packet, "digest": row["digest"], **self.view(row)}

    def status(self, rid):
        with self.connection() as db:
            return self.view(self.row(db, rid))

    def release(self, packet, supplied_digest, flags, now, market, policy=Policy(), authorize=None):
        require(isinstance(supplied_digest, str) and supplied_digest == digest(packet),
                "APPROVAL_INVALID", "The digest differs from the reviewed request.")
        require(isinstance(flags, list) and all(isinstance(f, str) for f in flags) and
                set(flags) == set(packet["flags"]), "ACK_REQUIRED", "Acknowledge each reviewed permission and risk.")
        rid = packet["request_id"]
        with self.connection() as db:
            row = db.execute("SELECT * FROM reviews WHERE rid=?", (rid,)).fetchone()
            index = 0
            if row:
                require(row["status"] == "next" and row["digest"] == supplied_digest, "ALREADY_ISSUED",
                        "This signature was already issued. Check its status before continuing.")
                index = row["step"]
                for previous in json.loads(row["hashes"]):
                    receipt = market.rpc.receipt(previous)
                    require(receipt and int(receipt["status"], 16) == 1 and
                            market.rpc.block(receipt["blockNumber"])["hash"].lower() == receipt["blockHash"].lower(),
                            "RECEIPT_CHANGED", "A previously confirmed step left the canonical chain.")
            started = time.monotonic()
            recheck(packet, index, market, now, policy)
            require(now + time.monotonic() - started < packet["expires_at"], "REVIEW_EXPIRED",
                    "The review expired while the wallet state was being checked.")
            if authorize is not None:
                authorize()
            if row:
                db.execute("UPDATE reviews SET status='issued',last_hash=NULL WHERE rid=?", (rid,))
            else:
                try:
                    db.execute("INSERT INTO reviews(rid,account,digest,packet,status) VALUES(?,?,?,?, 'issued')",
                               (rid, packet["account"].lower(), supplied_digest, json.dumps(packet)))
                except sqlite3.IntegrityError:
                    raise DecisionError("WALLET_BUSY", "Another Aave signing request is outstanding for this wallet.") from None
        return {"request_id": rid, "step": index + 1, "total": len(packet["transactions"]),
                "transaction": wallet_wire(packet["transactions"][index])}

    def settle(self, rid, tx_hash, rpc):
        require(isinstance(tx_hash, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", tx_hash),
                "INVALID_HASH", "Provide the wallet's transaction hash.")
        tx_hash = tx_hash.lower()
        with self.connection() as db:
            row = self.row(db, rid)
            if tx_hash in json.loads(row["hashes"]):
                # Reconciling a step recorded as confirmed: check its receipt is still successful and canonical
                # rather than replaying the stored answer (a reorg or a changed provider can undo it).
                try:
                    receipt = rpc.receipt(tx_hash)
                    canonical = (receipt and int(receipt["status"], 16) == 1
                                 and rpc.block(receipt["blockNumber"])["hash"].lower() == receipt["blockHash"].lower())
                except (RPCError, OSError, RuntimeError, KeyError, TypeError, ValueError, AttributeError):
                    return {**self.view(row), "outcome": "unknown"}
                require(canonical, "RECEIPT_CHANGED", "A previously confirmed step left the canonical chain.")
                return self.view(row)
            if row["status"] in ("reverted", "partial") and tx_hash == row["last_hash"]:
                return self.view(row)
            require(row["status"] in ("issued", "pending"), "STEP_CLOSED", "There is no issued step to reconcile.")
            packet = json.loads(row["packet"])
            step = row["step"]
            expected = packet["transactions"][step]
            require(rpc.chain_id() == packet["chain_id"], "WRONG_CHAIN", "Receipt provider has changed network.")
            observed = rpc.tx(tx_hash)
            if observed is None:
                # An unknown hash cannot be used as proof of an effect or consume a different receipt.
                return {**self.view(row), "outcome": "unknown"}
            require(observed.get("hash", "").lower() == tx_hash and matches_transaction(expected, observed),
                    "WALLET_TX_MISMATCH", "The wallet transaction differs from the reviewed bytes or fee limits.")
            receipt = rpc.receipt(tx_hash)
            if not receipt:
                db.execute("UPDATE reviews SET status='pending',last_hash=? WHERE rid=?", (tx_hash, rid))
            else:
                require(receipt.get("transactionHash","").lower() == tx_hash
                        and rpc.block(receipt["blockNumber"])["hash"].lower() == receipt["blockHash"].lower()
                        and observed["blockHash"].lower() == receipt["blockHash"].lower(),
                        "RECEIPT_CHANGED", "The receipt is not in the canonical block.")
                if packet["action"] in ("supply", "repay"):
                    token = TOKENS[packet["asset"]]["address"]
                    pinned = rpc.at(int(receipt["blockNumber"], 16))
                    try:
                        raw = pinned.eth_call(token, call_data("allowance(address,address)", packet["account"], POOL))
                        if isinstance(raw, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", raw) and pinned.block()["hash"].lower() == receipt["blockHash"].lower():
                            observed_allowance = {"asset": packet["asset"], "units": str(int(raw, 16)),
                                                  "decimals": packet["decimals"], "spender": POOL, "block": receipt["blockNumber"]}
                            db.execute("UPDATE reviews SET allowance=? WHERE rid=?", (json.dumps(observed_allowance), rid))
                    except RPCError:
                        pass  # Keep the last successful observation and its block.
                if int(receipt["status"], 16) != 1:
                    outcome = "partial" if step else "reverted"
                    db.execute("UPDATE reviews SET status=?,last_hash=?,packet=NULL WHERE rid=?", (outcome, tx_hash, rid))
                else:
                    from .receipts import verify_event
                    verify_event(receipt, packet["decoded"][step])
                    hashes = json.loads(row["hashes"]) + [tx_hash]
                    last = step + 1 == len(packet["transactions"])
                    db.execute("""UPDATE reviews SET status=?,step=?,hashes=?,last_hash=?,
                                  packet=CASE WHEN ? THEN NULL ELSE packet END WHERE rid=?""",
                               ("confirmed" if last else "next", step + 1, json.dumps(hashes), tx_hash, last, rid))
            return self.view(self.row(db, rid))

    def abandon(self, rid, reason, rpc):
        # The UI can report a definitive wallet rejection. A transport timeout is not a rejection.
        with self.connection() as db:
            row = self.row(db, rid)
            require(row["status"] in ("next", "issued") or (row["status"] == "pending" and reason == "nonce_consumed"),
                    "STEP_CLOSED", "A submitted call must be reconciled.")
            packet = json.loads(row["packet"])
            expected = packet["transactions"][row["step"]]
            if row["status"] in ("issued", "pending"):
                if reason == "wallet_rejected":
                    pending_nonce = int(rpc.call("eth_getTransactionCount", packet["account"], "pending"), 16)
                    require(pending_nonce == expected["nonce"], "POSSIBLY_SUBMITTED", "A wallet transaction may already exist.")
                elif reason == "nonce_consumed":
                    require(rpc.chain_id() == packet["chain_id"] and rpc.nonce(packet["account"]) > expected["nonce"],
                            "NONCE_UNUSED", "The reviewed nonce has not been mined.")
                else:
                    raise DecisionError("OUTCOME_UNKNOWN", "Reconcile the transaction or obtain a definitive wallet rejection.")
            status = "unverified" if reason == "nonce_consumed" else ("partial" if row["step"] else "cancelled")
            db.execute("UPDATE reviews SET status=?,packet=NULL WHERE rid=?", (status, rid))
            return self.view(self.row(db, rid))
