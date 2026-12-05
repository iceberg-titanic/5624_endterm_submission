"""Measure SNAP peer availability through a running crawler (snap_enabled = true).

No execution reference provider is contacted. The crawler authenticates every
probe header against its beacon head before requesting account/storage/code,
and every answer is proof-checked; this script only records what happened.

Observe (append JSONL samples; run --duration 86400 for a 24-hour test):
    python scripts/snap_probe.py --out snap.jsonl --duration 86400 \
        --address 0xfff9976782d46cc05630d1f6ebab18b2324d6b14 --address 0x000000000000000000000000000000000000dEaD

Each sample records the peer table, SNAP status (sessions, outages, recovery,
per-depth availability) and one hedged acquisition at a rotating depth. Every
--peer-probe-every samples, each connected SNAP peer is also asked directly
(no hedging) at HEAD, HEAD-1 ... HEAD-127.

Summarize a run:
    python scripts/snap_probe.py --summarize snap.jsonl

This tool never signs or submits anything.
"""
import argparse
import collections
import json
import sys
import time
import urllib.request

DEPTHS = (0, 1, 2, 4, 8, 16, 32, 64, 100, 127)


def call(url, method, params, timeout=120):
    request = urllib.request.Request(
        url, json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode(),
        {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = json.load(response)
    if "error" in body:
        raise RuntimeError(body["error"])
    return body["result"]


def percentile(values, p):
    if not values:
        return None
    ordered = sorted(values)
    return ordered[round((len(ordered) - 1) * p)]


def observe(args):
    addresses = args.address or ["0xfff9976782d46cc05630d1f6ebab18b2324d6b14",
                                 "0x0000000000000000000000000000000000000000"]
    started = time.monotonic()
    index = 0
    with open(args.out, "a", encoding="utf-8") as output:
        while time.monotonic() - started < args.duration:
            depth = DEPTHS[index % len(DEPTHS)]
            address = addresses[(index // len(DEPTHS)) % len(addresses)]
            sample = dict(at=time.time(), elapsed_s=time.monotonic() - started, depth=depth, address=address)
            try:
                peers = call(args.local, "crawler_peerStatus", [0])
                sample["peers"] = dict(connected=peers["connected"], capabilities=collections.Counter(
                    cap for peer in peers["peers"] for cap in peer["capabilities"] if cap.startswith(("snap/", "eth/"))))
                snap = call(args.local, "crawler_snapStatus", [])
                sample["snap"] = {key: snap.get(key) for key in (
                    "connected", "snap1_sessions", "snap2_sessions", "excluded_for_invalid_proofs", "requests",
                    "verified", "invalid", "unavailable", "timeouts", "first_usable_s", "latency_ms", "sessions",
                    "response_bytes", "hedges")}
                try:
                    sample["acquisition"] = call(args.local, "crawler_snapProbe", [address, args.slot, depth])
                    sample["ok"] = True
                except Exception as error:  # an unavailable root is an observation, not a script failure
                    sample.update(ok=False, error=str(error))
                if args.peer_probe_every and index % args.peer_probe_every == 0:
                    sample["peer_probe"] = call(args.local, "crawler_snapPeerProbe", [addresses, args.slot], timeout=150)
            except Exception as error:
                sample.update(ok=False, error=str(error))
            output.write(json.dumps(sample) + "\n")
            output.flush()
            print(json.dumps({k: sample.get(k) for k in ("elapsed_s", "depth", "address", "ok", "error")}), flush=True)
            index += 1
            time.sleep(min(args.interval, max(0, args.duration - (time.monotonic() - started))))


def summarize(path):
    samples = [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]
    if not samples:
        print("no samples")
        return
    hedged = collections.defaultdict(lambda: [0, 0, []])
    direct = collections.defaultdict(collections.Counter)
    direct_ms = collections.defaultdict(list)
    per_peer = collections.defaultdict(lambda: collections.defaultdict(collections.Counter))
    connected, zero_samples = [], 0
    for sample in samples:
        entry = hedged[sample.get("depth")]
        entry[1] += 1
        if sample.get("ok"):
            entry[0] += 1
            entry[2].append(sample["acquisition"]["elapsed_ms"])
        snap = sample.get("snap") or {}
        if snap:
            connected.append(snap.get("connected") or 0)
            zero_samples += (snap.get("connected") or 0) == 0
        for peer in (sample.get("peer_probe") or {}).get("result", {}).get("peers", []):
            for result in peer["results"]:
                for kind in ("account", "storage"):
                    outcome = result.get(kind)
                    if outcome:
                        direct[result["depth"]][outcome["outcome"]] += 1
                        per_peer[peer["peer"][:18]][result["depth"]][outcome["outcome"]] += 1
                        if outcome["outcome"] == "verified":
                            direct_ms[result["depth"]].append(outcome["ms"])
    last = next((s["snap"] for s in reversed(samples) if s.get("snap")), {})
    span = samples[-1].get("elapsed_s", 0) - samples[0].get("elapsed_s", 0)
    print(f"samples: {len(samples)} over {span / 3600:.2f} h")
    print(f"SNAP peers connected: median {percentile(connected, 0.5)}, min {min(connected, default=None)}, "
          f"max {max(connected, default=None)}; samples with none: {zero_samples}")
    sessions = last.get("sessions") or {}
    print(f"first usable SNAP answer after {last.get('first_usable_s')} s; first SNAP session after "
          f"{sessions.get('first_snap_peer_s')} s")
    print(f"sessions: snap/1 {sessions.get('established_snap1')}, snap/2 {sessions.get('established_snap2')}, "
          f"closed {sessions.get('closed')}, outages {sessions.get('outages')}, recovery {sessions.get('recovery_ms')}")
    print(f"session duration (s): {sessions.get('duration_s')}; disconnect reasons: {sessions.get('disconnect_reasons')}")
    print(f"answers: verified {last.get('verified')}, unavailable {last.get('unavailable')}, invalid {last.get('invalid')}, "
          f"timeouts {last.get('timeouts')}, excluded peers {last.get('excluded_for_invalid_proofs')}")
    print("\nhedged acquisition by depth (any peer):")
    print("  depth  ok/total  rate    p50 ms  p95 ms")
    for depth in sorted(d for d in hedged if d is not None):
        ok, total, latencies = hedged[depth]
        print(f"  {depth:>5}  {ok:>3}/{total:<5} {ok / total:6.1%}  {percentile(latencies, 0.5)!s:>6}  {percentile(latencies, 0.95)!s:>6}")
    if direct:
        print("\ndirect per-peer probes by depth (no hedging):")
        print("  depth  verified  unavailable  invalid  timeout  transport  p50 ms")
        for depth in sorted(direct):
            c = direct[depth]
            print(f"  {depth:>5}  {c['verified']:>8}  {c['unavailable']:>11}  {c['invalid']:>7}  {c['timeout']:>7}  "
                  f"{c['transport']:>9}  {percentile(direct_ms[depth], 0.5)}")
        print("\nper peer (verified/asked at depth 0, 32, 127):")
        for peer, depths in sorted(per_peer.items()):
            cells = []
            for depth in (0, 32, 127):
                c = depths.get(depth, collections.Counter())
                cells.append(f"{c['verified']}/{sum(c.values())}")
            print(f"  {peer}  " + "  ".join(cells))
    if last.get("invalid"):
        print("\nWARNING: invalid SNAP answers were received (and rejected); see the crawler log.", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--local", default="http://127.0.0.1:8000/rpc")
    parser.add_argument("--duration", type=float, default=600)
    parser.add_argument("--interval", type=float, default=5)
    parser.add_argument("--address", action="append", help="Repeat for existing and absent test accounts")
    parser.add_argument("--slot", default="0x0")
    parser.add_argument("--peer-probe-every", type=int, default=60,
                        help="Samples between direct per-peer depth probes (0 disables)")
    parser.add_argument("--out", help="JSONL observations; appended and flushed per sample")
    parser.add_argument("--summarize", metavar="JSONL", help="Summarize a previous run and exit")
    args = parser.parse_args()
    if args.summarize:
        summarize(args.summarize)
        return
    if not args.out:
        parser.error("--out is required unless --summarize is given")
    if args.duration <= 0 or args.interval <= 0 or args.peer_probe_every < 0:
        parser.error("duration and interval must be positive")
    observe(args)


if __name__ == "__main__":
    main()
