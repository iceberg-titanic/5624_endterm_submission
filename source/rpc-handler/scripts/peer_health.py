"""Samples a running crawler's peers and local serving over time.

Prints one line per sample and a summary: time to first peer, time with no
peers, share of samples served locally, the longest gap without local serving,
and the per-outcome counts of header and block access list requests.

Usage: python scripts/peer_health.py --local http://127.0.0.1:8000/rpc --duration 360
"""
import argparse
import json
import time
import urllib.request


def status(url):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "crawler_balStatus", "params": []}).encode()
    request = urllib.request.Request(url, body, {"content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.load(response)["result"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--local", default="http://127.0.0.1:8000/rpc")
    parser.add_argument("--duration", type=int, default=360, help="seconds")
    parser.add_argument("--interval", type=int, default=5, help="seconds between samples")
    args = parser.parse_args()

    started = time.monotonic()
    samples = []
    while time.monotonic() - started < args.duration:
        time.sleep(args.interval)
        elapsed = time.monotonic() - started
        try:
            s = status(args.local)
        except Exception as error:
            print(f"t={elapsed:5.0f}s status unavailable: {error}", flush=True)
            continue
        health = s["peer_health"]
        samples.append((elapsed, health["connected"], s["serving_local"]))
        print(f"t={elapsed:5.0f}s peers={health['connected']:>2} eth71={health['eth71']:>2} "
              f"saved={health['saved_good_peers']:>2} serving={str(s['serving_local']):<5} "
              f"lag={s['serving_lag_blocks']} tip={(s['tip'] or {}).get('number')} "
              f"{(s['last_error'] or '')[:60]}", flush=True)

    if not samples:
        return
    first_peer = next((t for t, peers, _ in samples if peers > 0), None)
    zero = sum(1 for _, peers, _ in samples if peers == 0) * args.interval
    serving = sum(1 for *_, local in samples if local)
    longest, current = 0, 0
    for *_, local in samples:
        current = 0 if local else current + args.interval
        longest = max(longest, current)
    final = status(args.local)
    print("\nSummary")
    print(f"  first peer after       {first_peer:.0f}s" if first_peer is not None else "  first peer after       never")
    print(f"  time with no peers     {zero}s of {len(samples) * args.interval}s")
    print(f"  served locally         {serving}/{len(samples)} samples ({100 * serving / len(samples):.0f}%)")
    print(f"  longest gap unserved   {longest}s")
    print(f"  peer requests          {json.dumps(final['peer_requests'])}")
    print(f"  saved good peers       {final['peer_health']['saved_good_peers']}")


if __name__ == "__main__":
    main()
