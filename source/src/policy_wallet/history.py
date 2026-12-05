# TUNABLE PARAMETERS
MAX_AUDIT_BYTES = 4 * 1024 * 1024    # read at most the last 4 MiB of audit.jsonl
MAX_HISTORY = 500                    # most recent sends handed to the validator

"""Payments this wallet has sent, read from its own audit.jsonl (local file, no RPC).

The validator's history checks (R15 first-time recipient, R8 look-alike of a past payee, A10 duplicate in the last
minutes) need the payments already made. The signer writes a "prepared" line (to, valueWei) and, after the
password approval, a "sent" line with the same pendingId and the broadcast hash. A send counts here once it has
both lines.

"sent" means the signed transaction was accepted by the RPC, not that it was mined: a reverted transaction still
counts as a past payment to that address. Checking each receipt would send every past transaction hash to the RPC.
"""

import json

import at_rest
import logging
from decimal import Decimal
from pathlib import Path

log = logging.getLogger(__name__)


class HistoryUnavailable(ValueError):
    """The audit log exists but cannot be read: the history checks cannot run, so the payment is refused
    (an empty history would make every recipient look first-time-safe and hide duplicates)."""
    code = "HISTORY_UNAVAILABLE"


def _lines(path: Path, strict: bool = False) -> list[str]:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - MAX_AUDIT_BYTES))
            data = fh.read()
    except FileNotFoundError:
        return []                      # a new wallet: no payments yet
    except OSError as e:
        if strict:
            raise HistoryUnavailable("Nothing was sent: I couldn't read this wallet's payment history, which I need "
                                     "to check this payment. Try again in a moment.") from None
        return []
    lines = data.decode("utf-8", "replace").splitlines()
    if size > MAX_AUDIT_BYTES:
        log.warning("%s is %d bytes: only the last %d bytes were read, older payment history is not considered",
                    path.name, size, MAX_AUDIT_BYTES)
        lines = lines[1:]   # the first line may be cut
    out = []
    for line in lines:
        try:
            out.append(at_rest.unseal(line))
        except at_rest.Locked:
            if strict:   # history the checks cannot see would make recipients look new and hide duplicates
                raise HistoryUnavailable("Nothing was sent: this wallet's payment history is encrypted for a PC "
                                         "account that is not logged in. Log in to that account first.") from None
    return out


def _warn_skipped(path: Path, skipped: int) -> None:
    if skipped:
        log.warning("%s: skipped %d malformed audit line(s); payment history may be incomplete", path.name, skipped)


def _capped(path: Path, out: list[dict]) -> list[dict]:
    if len(out) > MAX_HISTORY:
        log.warning("%s: %d entries found, only the most recent %d are used; older payment history is not considered",
                    path.name, len(out), MAX_HISTORY)
    return out[-MAX_HISTORY:]


def sent_payments(audit_path: Path) -> list[dict]:
    """[{tx, to, asset, amount, confirmed_at, authorised}] oldest first, in the validator's history shape."""
    prepared, out, skipped = {}, [], 0
    for line in _lines(audit_path, strict=True):
        try:
            e = json.loads(line)
        except ValueError:
            skipped += 1
            continue
        if not isinstance(e, dict) or e.get("kind") != "send":
            continue
        pid = e.get("pendingId")
        if e.get("event") == "prepared" and isinstance(e.get("to"), str):
            prepared[pid] = e
        elif e.get("event") in ("sent", "unknown") and pid in prepared:   # unknown: maybe broadcast, counts
            p = prepared.pop(pid)
            try:
                amount = Decimal(int(p["valueWei"])).scaleb(-18)
            except (KeyError, ValueError, TypeError):
                continue
            out.append({"tx": str(e.get("sentTx") or e.get("txHash") or pid), "to": p["to"], "contact_id": None,
                        "asset": "ETH", "amount": format(amount.normalize(), "f"),
                        "confirmed_at": e.get("ts"), "authorised": True})
    _warn_skipped(audit_path, skipped)
    return _capped(audit_path, out)


def _show(units, decimals) -> str | None:
    try:
        return format(Decimal(int(units)).scaleb(-int(decimals)).normalize(), "f")
    except (ValueError, TypeError, ArithmeticError):
        return None


def activity(audit_path: Path) -> list[dict]:
    """Everything this wallet's session key broadcast (ETH payments, token payments, swaps, Aave, wraps), oldest first, for the
    payments list. [{tx, kind, to, amount, amount_eth, confirmed_at}]; `amount` is a display string with the asset,
    e.g. "5 USDC" or "0.01 ETH -> at least 24.9 USDC". sent_payments() stays ETH-only: the validator compares ETH."""
    prepared, out, skipped = {}, [], 0
    for line in _lines(audit_path):
        try:
            e = json.loads(line)
        except ValueError:
            skipped += 1
            continue
        if not isinstance(e, dict) or e.get("kind") not in ("send", "token", "swap", "lend", "wrap"):
            continue
        pid = e.get("pendingId")
        if e.get("event") == "prepared":
            prepared[pid] = e
        elif e.get("event") == "sent" and pid in prepared:
            p = prepared.pop(pid)
            if p["kind"] == "send":
                eth, to = _show(p.get("valueWei"), 18), p.get("to")
                amount = eth and f"{eth} ETH"
            elif p["kind"] == "token":
                eth, to = None, p.get("to")
                n = _show(p.get("amount"), p.get("decimals"))
                amount = n and f"{n} {p.get('asset')}"
            elif p["kind"] == "lend":       # Aave: "Aave supply 0.1 ETH", "Aave repay all USDC"
                n = "all" if p.get("amount") == "max" else _show(p.get("amount"), p.get("decimals"))
                eth = n if p.get("action") == "supply" and p.get("asset") == "ETH" and n != "all" else None
                to, amount = None, n and f"Aave {p.get('action')} {n} {p.get('asset')}"
            elif p["kind"] == "wrap":       # ETH <-> WETH inside the wallet: "0.1 ETH -> 0.1 WETH"
                eth, to, n = None, None, _show(p.get("amount"), 18)
                a, b = ("ETH", "WETH") if p.get("function") == "wrap" else ("WETH", "ETH")
                amount = n and f"{n} {a} -> {n} {b}"
            else:
                eth, to = None, None
                a, b = _show(p.get("amountIn"), p.get("decimalsIn")), _show(p.get("minOut"), p.get("decimalsOut"))
                amount = a and b and f"{a} {p.get('assetIn')} -> at least {b} {p.get('assetOut')}"
            if not amount:
                continue
            out.append({"tx": str(e.get("sentTx") or e.get("txHash") or pid), "kind": p["kind"], "to": to,
                        "amount": amount, "amount_eth": eth, "confirmed_at": e.get("ts")})
    _warn_skipped(audit_path, skipped)
    return _capped(audit_path, out)


def verify_audit_chain(audit_path: Path) -> tuple[bool, int]:
    """(ok, chained lines). Every chained line's prev_hash must be the previous line's entry_hash (or the SHA-256 of a legacy
    line's text) and its entry_hash must match its content. Legacy lines before the first chained one are accepted."""
    import hashlib
    import json
    prev, chained, ok = None, 0, True
    try:
        raw = audit_path.read_bytes().splitlines()
    except FileNotFoundError:
        return True, 0
    for text in raw:
        if not text.strip():
            continue
        try:
            line = json.loads(at_rest.unseal(text.decode("utf-8")))
        except (ValueError, OSError):   # not JSON, or sealed for an account that is not logged in
            ok = False
            prev = hashlib.sha256(text).hexdigest()
            continue
        eh = line.get("entry_hash") if isinstance(line, dict) else None
        if not isinstance(eh, str):
            prev = hashlib.sha256(text).hexdigest()     # legacy line
            continue
        body = {k: v for k, v in line.items() if k != "entry_hash"}
        want = hashlib.sha256(json.dumps(body, default=str, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        if eh != want or (prev is not None and line.get("prev_hash") != prev):
            ok = False
        prev, chained = eh, chained + 1
    return ok, chained
