"""Strict review: the crawler proves the payment against verified state before the key is used.

With ICEBERG_STRICT_REVIEW=1 the signer asks the crawler (`crawler_prepareOperation`) to execute the exact
transaction it built, against chain state the crawler verified itself, with no network access during the
final run. The reply must describe the same transaction (same signing hash). Immediately before signing it
asks again whether that review is still valid (`crawler_validateTransferReview`): same pinned block, still
canonical, still fresh, still covered. If either step fails nothing is signed.

The crawler is the last gate. It refuses `eth_sendRawTransaction` for any transaction without a live review.
"""
from __future__ import annotations

import os

from .rpc import Rpc, RpcError

ENV = "ICEBERG_STRICT_REVIEW"

# What the crawler's reason codes mean to the person approving.
_REASONS = {
    "unsupported_scope": "this action is outside what strict mode can verify yet",
    "no_fresh_verified_state": "the verified chain head is stale; wait a moment and try again",
    "missing_coverage": "the state this payment needs is not verified yet; try again shortly",
    "peer_data_unavailable": "network peers have not provided the state this payment needs; try again shortly",
    "review_expired": "the verification expired",
    "review_orphaned": "the verified block was replaced by a chain reorganisation",
    "execution_reverted": "the verified execution reverts",
    "execution_failed": "the verified execution fails",
    "nonce_occupied": "another transaction already uses this nonce",
    "delivery_unknown": "an earlier attempt may have been sent; check its hash before paying again",
}


def enabled() -> bool:
    return os.environ.get(ENV, "").strip().lower() in ("1", "true", "yes")


def explain(error: RpcError) -> str:
    text = str(error)
    for code, meaning in _REASONS.items():
        if text.startswith(code + ":") or f" {code}:" in text or text == code:
            return f"{meaning} ({code})"
    return text


def _quantity(value: int) -> str:
    return hex(int(value))


def draft(tx: dict) -> dict:
    """The wallet's transaction in the crawler's field names."""
    return {
        "chainId": _quantity(tx["chainId"]), "nonce": _quantity(tx["nonce"]), "gas": _quantity(tx["gas"]),
        "maxFeePerGas": _quantity(tx["maxFeePerGas"]), "maxPriorityFeePerGas": _quantity(tx["maxPriorityFeePerGas"]),
        "to": tx["to"], "value": _quantity(tx["value"]), "accessList": list(tx.get("accessList", [])),
        "input": tx["data"],
    }


class StrictReviewRefused(Exception):
    """The crawler would not (or could not) verify this transaction. Nothing may be signed."""


class StrictReview:
    def __init__(self, rpc: Rpc):
        self.rpc = rpc
        self._reviews: dict[str, dict] = {}   # unsigned signing hash -> the crawler's review

    def prepare(self, sender: str, tx: dict, signing_hash: str) -> dict:
        try:
            reply = self.rpc.call("crawler_prepareOperation", [sender, draft(tx)])
        except RpcError as e:
            raise StrictReviewRefused(f"not verified: {explain(e)}") from None
        if not isinstance(reply, dict) or str(reply.get("signingHash", "")).lower() != signing_hash.lower():
            raise StrictReviewRefused("not verified: the crawler reviewed a different transaction")
        if str(reply.get("sender", "")).lower() != sender.lower():
            raise StrictReviewRefused("not verified: the crawler reviewed a different sender")
        self._reviews[signing_hash.lower()] = reply
        return reply

    def check_before_signing(self, sender: str, signing_hash: str) -> str | None:
        """A refusal reason, or None when the review is still valid."""
        review = self._reviews.get(signing_hash.lower())
        if review is None:
            return "no verification exists for this payment; nothing was signed"
        try:
            ok = self.rpc.call("crawler_validateTransferReview", [sender, signing_hash, review["blockHash"]])
        except RpcError as e:
            return f"verification is no longer valid: {explain(e)}; nothing was signed"
        return None if ok is True else "verification is no longer valid; nothing was signed"

    def forget(self, signing_hash: str) -> None:
        self._reviews.pop(signing_hash.lower(), None)
