"""Compares local execution with a reference node at the same block.

Recent Sepolia transactions are re-executed as calls on both the crawler's
local revm (`eth_call`, `eth_createAccessList`, `eth_estimateGas`) and the
reference RPC, pinned to the block the crawler is synced to. Exact `gasUsed`
equality from `eth_createAccessList` checks the gas schedule (Amsterdam rules);
estimates may differ within the 1.5% search tolerance both sides use.

Usage: python scripts/evm_conformance.py --local http://127.0.0.1:8000/rpc
Defaults: 3 transactions, Tenderly as the reference node (single address, so
no connection stalls); use --count and --reference for a larger comparison.
"""
import argparse
from pathlib import Path
import json
import sys
import time
import urllib.request


def call(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(url, body, {"content-type": "application/json", "user-agent": "evm-conformance"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def outcome(response):
    """Normalises a JSON-RPC response to (kind, value)."""
    if "error" in response:
        error = response["error"]
        return ("error", error.get("code"), error.get("data"))
    return ("ok", response["result"])


def tip(local, wait=30):
    """The served head identity, waiting up to `wait` seconds for a resync."""
    deadline = time.monotonic() + wait
    while True:
        status = call(local, "crawler_balStatus", [])["result"]
        if status["serving_local"]:
            # The block local answers are computed at (builds before
            # served_head report the store tip, which they serve).
            head = status.get("served_head") or status.get("tip") or {}
            if head.get("hash") and head.get("number") is not None:
                return head["number"], head["hash"].lower()
        if time.monotonic() >= deadline:
            return None
        time.sleep(2)


class ReferenceHeadMismatch(Exception):
    """The reference does not have the crawler's exact block at that height."""


def reference_at_head(reference, method, tx, head):
    number, block_hash = head
    tag = hex(number)

    def verify_header():
        response = call(reference, "eth_getBlockByNumber", [tag, False])
        block = response.get("result") or {}
        if block.get("hash", "").lower() != block_hash:
            raise ReferenceHeadMismatch

    verify_header()
    result = call(reference, method, [tx, tag])
    verify_header()
    return result


def fallbacks(local):
    return call(local, "crawler_balStatus", [])["result"]["local_execution"]["fallbacks"]


def transactions(reference, count):
    found = []
    number = int(call(reference, "eth_blockNumber", [])["result"], 16)
    while len(found) < count and number > 0:
        block = call(reference, "eth_getBlockByNumber", [hex(number), True])["result"]
        for tx in block["transactions"]:
            # Blob and EIP-7702 transactions are forwarded, not executed locally.
            if tx.get("type") in ("0x3", "0x4"):
                continue
            item = {"from": tx["from"], "value": tx["value"], "input": tx["input"], "gas": tx["gas"]}
            if tx.get("to"):
                item["to"] = tx["to"]
            found.append(item)
        number -= 1
    return found[:count]


METHODS = ("eth_call", "eth_createAccessList", "eth_estimateGas")


def kind(tx):
    if "to" not in tx:
        return "create"
    if tx["input"] in ("0x", ""):
        return "transfer"
    return tx["input"][:10]


def compare(method, mine, theirs):
    """Returns None when the local answer matches the reference, else a reason."""
    if method == "eth_call":
        a, b = outcome(mine), outcome(theirs)
        # Errors match by kind: messages and codes differ between clients.
        return None if a == b or a[0] == b[0] == "error" else f"{a} vs {b}"
    if method == "eth_createAccessList":
        a, b = mine.get("result"), theirs.get("result")
        if a is None or b is None:
            return None if a is None and b is None else f"{mine} vs {theirs}"
        key = lambda items: sorted((i["address"].lower(), tuple(sorted(k.lower() for k in i["storageKeys"]))) for i in items)
        if key(a["accessList"]) != key(b["accessList"]):
            return f"access list {a['accessList']} vs {b['accessList']}"
        if a["gasUsed"] != b["gasUsed"]:
            return f"gasUsed {int(a['gasUsed'], 16)} vs {int(b['gasUsed'], 16)}"
        return None
    a, b = mine.get("result"), theirs.get("result")
    if a is None or b is None:
        return None if a is None and b is None else f"{mine} vs {theirs}"
    a, b = int(a, 16), int(b, 16)
    # Both sides stop their search within 1.5% of the true minimum.
    return None if abs(a - b) <= max(a, b) * 0.016 else f"estimate {a} vs {b}"


def compare_reverted_access_list(reference, tx, head, mine, theirs, reason):
    if not reason.startswith("gasUsed "):
        return None
    local, remote = mine.get("result", {}), theirs.get("result", {})
    if not all(str(result.get("error", "")).lower().startswith("execution reverted")
               for result in (local, remote)):
        return None
    seeded = reference_at_head(reference, "eth_createAccessList", {**tx, "accessList": local["accessList"]}, head)
    if not str(seeded.get("result", {}).get("error", "")).lower().startswith("execution reverted"):
        return None
    return seeded if compare("eth_createAccessList", mine, seeded) is None else None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--local", default="http://127.0.0.1:8000/rpc")
    parser.add_argument("--reference", default="https://sepolia.gateway.tenderly.co")
    parser.add_argument("--count", type=int, default=3)
    parser.add_argument("--evidence", type=Path, help="write exact public calldata, block hashes and responses for mismatches")
    parser.add_argument("--methods", default=",".join(METHODS), help="comma-separated subset of " + ",".join(METHODS))
    args = parser.parse_args()
    methods = [m for m in args.methods.split(",") if m in METHODS]

    stats = {m: {"match": 0, "mismatch": 0, "forwarded": 0, "head_moved": 0, "not_synced": 0, "reference_failed": 0, "reference_head_mismatch": 0,
                 "local_budget": 0, "reference_revert_unseeded": 0} for m in methods}
    sync_waits = []
    reference_times = {m: [] for m in methods}
    run_started = time.monotonic()
    mismatches = []
    evidence = []
    latencies = {m: [] for m in methods}
    fetch_started = time.monotonic()
    txs = transactions(args.reference, args.count)
    print(f"fetched {len(txs)} transactions in {time.monotonic() - fetch_started:.1f}s", flush=True)
    for number, tx in enumerate(txs, 1):
        parts = []
        for method in methods:
            # Compared per method, right after its own local call, so a head
            # change only discards the one call that spanned it.
            waited = time.monotonic()
            before = tip(args.local)
            waited = time.monotonic() - waited
            sync_waits.append(waited)
            if before is None:
                stats[method]["not_synced"] += 1
                parts.append(f"{method}: not synced after {waited:.0f}s")
                continue
            if waited > 3:
                parts.append(f"(waited {waited:.0f}s for resync)")
            forwarded_before = fallbacks(args.local)
            started = time.monotonic()
            mine = call(args.local, method, [tx, {"blockHash": before[1]}])
            elapsed = time.monotonic() - started
            # Answers forwarded to the provider are not local results.
            if fallbacks(args.local) != forwarded_before:
                category = "head_moved" if tip(args.local, wait=0) != before else "forwarded"
                stats[method][category] += 1
                parts.append(f"{method}: {category.replace('_', ' ')} ({elapsed:.1f}s)")
                continue
            if "local execution exceeded its time budget" in str(mine.get("error", {}).get("message", "")):
                stats[method]["local_budget"] += 1
                parts.append(f"{method}: local proof budget ({elapsed:.1f}s)")
                continue
            latencies[method].append(elapsed)
            ref_started = time.monotonic()
            try:
                theirs = reference_at_head(args.reference, method, tx, before)
            except ReferenceHeadMismatch:
                stats[method]["reference_head_mismatch"] += 1
                parts.append(f"{method}: reference block differs")
                continue
            except Exception as error:  # Reference trouble is not a local result.
                reference_times[method].append(time.monotonic() - ref_started)
                stats[method]["reference_failed"] += 1
                parts.append(f"{method}: reference failed ({type(error).__name__})")
                continue
            ref_elapsed = time.monotonic() - ref_started
            reference_times[method].append(ref_elapsed)
            reason = compare(method, mine, theirs)
            timing = f"local {elapsed:.1f}s, ref {ref_elapsed:.1f}s"
            if reason and method == "eth_createAccessList":
                try:
                    seeded = compare_reverted_access_list(args.reference, tx, before, mine, theirs, reason)
                except (OSError, ValueError, ReferenceHeadMismatch):
                    seeded = None
                if seeded is not None:
                    stats[method]["reference_revert_unseeded"] += 1
                    parts.append(f"{method}: gas matches with explicit list on revert ({timing})")
                    evidence.append({"method": method, "block_number": before[0], "block_hash": before[1],
                                     "transaction": tx, "local": mine, "reference": theirs,
                                     "reference_seeded": seeded, "reason": reason})
                    continue
            if reason is None:
                stats[method]["match"] += 1
                parts.append(f"{method}: ok ({timing})")
            else:
                stats[method]["mismatch"] += 1
                mismatches.append((method, tx, reason))
                evidence.append({"method": method, "block_number": before[0], "block_hash": before[1],
                                 "transaction": tx, "local": mine, "reference": theirs, "reason": reason})
                parts.append(f"{method}: MISMATCH ({timing})")
        print(f"[{number}/{len(txs)}] {kind(tx)} | " + " | ".join(parts), flush=True)

    if args.evidence:
        args.evidence.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(stats), flush=True)
    total = time.monotonic() - run_started
    print(f"Waiting for the crawler to resync: {sum(sync_waits):.0f}s in total")
    print()
    print(f"Run took {total:.0f}s. Per method (seconds): local median/max/sum | reference median/max/sum")
    for method in methods:
        def summary(values):
            if not values:
                return "-"
            ordered = sorted(values)
            return f"{ordered[len(ordered) // 2]:.2f}/{ordered[-1]:.2f}/{sum(ordered):.1f}"
        print(f"  {method:<22} {summary(latencies[method]):>18} | {summary(reference_times[method])}")
    for method, tx, reason in mismatches[:12]:
        print(f"MISMATCH {method}: {reason[:400]}")
        print(f"   tx={json.dumps(tx)[:300]}")
    status = call(args.local, "crawler_balStatus", [])["result"]
    print("local execution:", json.dumps(status["local_execution"]))
    print("layered state:", json.dumps(status["layered_state"]))
    print("proof pool:", json.dumps({k: status["proof_rpc"][k] for k in ("verified_lookups", "rejected_proofs", "failed_lookups")}))
    timing = status["local_execution"].get("timing_ms")
    if timing:
        wall = max(timing["wall"], 1)
        print("\nTime spent in local execution:")
        proofs = status["proof_rpc"].get("timing", {})
        jitter = proofs.get("jitter_ms_total", 0)
        line = lambda label, ms: print(f"  {label:<30} {ms / 1000:8.1f}s  {100 * ms / wall:5.1f}%")
        line("waiting on proofs", timing["waiting_on_proofs"])
        line("  - jitter between lookups", jitter)
        line("  - provider round trips", max(timing["waiting_on_proofs"] - jitter, 0))
        line("layered state (layers + SQLite)", timing["local_state"])
        line("revm and overhead", timing["evm"])
        print("  by method:", {m: f"{ms / 1000:.1f}s" for m, ms in timing["by_method"].items()})
        print("\nProof endpoints:")
        for e in status["proof_rpc"]["endpoints"]:
            print(f"  {e['host']:<42} answered {e.get('answered', 0):3} avg {e.get('avg_answer_ms') or 0:5} ms"
                  f"  failures {e['failures']:2} wasted {e.get('failed_ms_total', 0) / 1000:5.1f}s"
                  f" cut {e.get('cut_by_budget_ms', 0) / 1000:5.1f}s"
                  f"  {(e['last_error'] or '')[:70]}")
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
