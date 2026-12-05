"""Polls the crawler's status every INTERVAL seconds into a JSONL file."""
import json, sys, time, urllib.request

URL = "http://127.0.0.1:8010/rpc"
OUT, DURATION, INTERVAL = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])


def call(method, params, timeout=30):
    body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
    req = urllib.request.Request(URL, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


start = time.monotonic()
with open(OUT, "a") as out:
    while time.monotonic() - start < DURATION:
        row = {"t": round(time.monotonic() - start, 1), "at": time.time()}
        try:
            bal = call("crawler_balStatus", [])["result"]
            snap = bal.get("snap", {})
            row.update(
                synced=bal.get("synced"), serving=bal.get("serving_local"), lag=bal.get("serving_lag_blocks"),
                tip=(bal.get("tip") or {}).get("number"), served=(bal.get("served_head") or {}).get("number"),
                verified=bal.get("verified_block"), connected=bal.get("connected_peers"), eth71=bal.get("eth71_peers"),
                last_error=bal.get("last_error"), resets=bal.get("resets"), reorgs=bal.get("reorgs"),
                blocks=bal.get("blocks_applied"), quarantined=bal.get("integrity_quarantined"),
                bal_fetch=bal.get("peer_requests", {}).get("block_access_lists"),
                head_fetch=bal.get("peer_requests", {}).get("headers"),
                audits=bal.get("audits"), healing=bal.get("healing"),
                coverage={k: v for k, v in bal.get("coverage", {}).items() if k != "recent"},
                coverage_recent=bal.get("coverage", {}).get("recent", [])[-3:],
                snap={k: snap.get(k) for k in ("connected", "snap1_sessions", "snap2_sessions", "requests", "verified",
                      "unavailable", "invalid", "timeouts", "transport_failures", "no_usable_peers", "hedges",
                      "shared_in_flight", "first_usable_s", "latency_ms", "sessions", "excluded_for_invalid_proofs")},
                provider_free=bal.get("provider_free"), head_to_served=bal.get("head_to_served"),
                verified_head=bal.get("verified_head"),
            )
        except Exception as e:
            row["error"] = repr(e)
        out.write(json.dumps(row) + "\n")
        out.flush()
        time.sleep(INTERVAL)
