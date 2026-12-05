"""A slow or load-balanced RPC can report a just-broadcast nonce as still free: the signer keeps a local
floor so the next payment does not reuse it (and get refused at signing with "already used nonce")."""

# TUNABLE PARAMETERS
NOW = 1_000_000.0

from types import SimpleNamespace

from policy_wallet.signer import NONCE_MEMORY_S, _next_nonce


def _entry(nonce, status, expires_at=NOW):
    return SimpleNamespace(tx={"nonce": nonce}, expires_at=expires_at,
                           result=None if status is None else SimpleNamespace(status=status))


def test_lagging_rpc_nonce_is_raised_past_a_sent_one():
    assert _next_nonce(5, {"a": _entry(5, "sent")}, NOW) == 6


def test_rpc_ahead_wins():
    assert _next_nonce(9, {"a": _entry(5, "sent")}, NOW) == 9


def test_unsent_unknown_and_old_entries_do_not_reserve_a_nonce():
    pending = {"open": _entry(5, None), "lost": _entry(5, "unknown"), "refused": _entry(5, "rejected"),
               "old": _entry(5, "sent", expires_at=NOW - NONCE_MEMORY_S - 1)}
    assert _next_nonce(5, pending, NOW) == 5


def test_pending_and_failed_broadcasts_reserve_their_nonce_and_a_dropped_one_does_not():
    # pending: the RPC accepted it, it can still be mined; failed: mined and reverted, the nonce is used all the same
    assert _next_nonce(5, {"a": _entry(5, "pending")}, NOW) == 6
    assert _next_nonce(5, {"a": _entry(5, "failed")}, NOW) == 6
    assert _next_nonce(5, {"a": _entry(5, "dropped")}, NOW) == 5     # never reached the chain: reused, no gap
