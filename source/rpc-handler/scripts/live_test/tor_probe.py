"""Measures every outside HTTP endpoint of the Sepolia profile through Tor, and directly for comparison.

    python3 tor_probe.py OUT.jsonl [--samples N] [--socks 127.0.0.1:9150] [--no-direct]

EXTERNAL: sends public queries (block number, light-client update, DNS record) to the listed endpoints. No
wallet data. Without --no-direct, the endpoints also see this computer's IP address.

Per sample, on a fresh circuit: one cold request (circuit stream + TLS) and WARM requests on the same
connection. A status other than 200 usually means the endpoint blocks or rate-limits Tor exits. Needs curl.
"""

# TUNABLE PARAMETERS
SAMPLES = 10                  # cold connections per endpoint and route
WARM = 4                      # further requests on each cold connection
TIMEOUT_S = 40                # per request
SOCKS = "127.0.0.1:9150"
USER_AGENT = "Mozilla/5.0"    # what the crawler sends
RPC = '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}'
ENDPOINTS = {                 # name: (url, POST body or None)
    "publicnode": ("https://ethereum-sepolia-rpc.publicnode.com", RPC),
    "tenderly": ("https://sepolia.gateway.tenderly.co", RPC),
    "zan": ("https://api.zan.top/eth-sepolia", RPC),
    "ethpandaops": ("https://rpc.sepolia.ethpandaops.io", RPC),
    "beacon-chainsafe": ("https://lodestar-sepolia.chainsafe.io/eth/v1/beacon/light_client/optimistic_update", None),
    "peer-list": ("https://raw.githubusercontent.com/ethereum/discv4-dns-lists/master/all.sepolia.ethdisco.net/enrtree-info.json", None),
}

import argparse
import json
import os
import secrets
import statistics
import subprocess
import time

FORMAT = '{"code":"%{http_code}","total":%{time_total},"connections":%{num_connects},"http":"%{http_version}"}\n'


def request(name: str, proxy: str | None) -> list[dict]:
    """One curl run: a cold request and WARM more on the same connection."""
    url, body = ENDPOINTS[name]
    command = ["curl", "--silent", "--max-time", str(TIMEOUT_S), "--user-agent", USER_AGENT, "--http2",
               "--write-out", FORMAT]
    command += ["--proxy", proxy] if proxy else ["--noproxy", "*"]
    if body:
        command += ["--header", "content-type: application/json", "--data", body]
    for _ in range(1 + WARM):
        command += ["--output", os.devnull, url]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    replies = [json.loads(line) for line in done.stdout.splitlines() if line.startswith("{")]
    return [reply | {"code": int(reply["code"])} for reply in replies]   # curl writes 000 for no answer


def percentile(values: list[float], share: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(share * len(ordered)))], 2)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out")
    parser.add_argument("--samples", type=int, default=SAMPLES)
    parser.add_argument("--socks", default=SOCKS)
    parser.add_argument("--no-direct", action="store_true")
    args = parser.parse_args()
    routes = ["tor"] if args.no_direct else ["tor", "direct"]
    results = {}
    with open(args.out, "a", encoding="utf-8") as out:
        for sample in range(args.samples):
            for name in ENDPOINTS:
                for route in routes:
                    # New SOCKS credentials, so Tor builds or picks a separate circuit.
                    proxy = f"socks5h://probe:{secrets.token_hex(8)}@{args.socks}" if route == "tor" else None
                    replies = request(name, proxy)
                    out.write(json.dumps({"at": time.time(), "sample": sample, "endpoint": name, "route": route,
                                          "replies": replies}) + "\n")
                    out.flush()
                    results.setdefault((name, route), []).append(replies)
    print(f"{'endpoint':<18}{'route':<8}{'ok':>8}{'cold p50':>10}{'cold p95':>10}{'warm p50':>10}{'warm p95':>10}  "
          "http  statuses")
    for (name, route), runs in results.items():
        replies = [reply for run in runs for reply in run]
        ok = [reply for reply in replies if reply["code"] == 200]
        cold = [run[0]["total"] for run in runs if run and run[0]["code"] == 200]
        # Warm only if the connection really was reused.
        warm = [r["total"] for run in runs for r in run[1:] if r["code"] == 200 and r["connections"] == 0]
        versions = ",".join(sorted({r["http"] for r in ok})) or "-"
        statuses = dict(sorted((code, sum(r["code"] == code for r in replies)) for code in {r["code"] for r in replies}))
        total = len(runs) * (1 + WARM)
        print(f"{name:<18}{route:<8}{f'{len(ok)}/{total}':>8}{percentile(cold, 0.5)!s:>10}{percentile(cold, 0.95)!s:>10}"
              f"{percentile(warm, 0.5)!s:>10}{percentile(warm, 0.95)!s:>10}  {versions:<6}{statuses}")
        if cold:
            print(f"{'':<26}cold median {statistics.median(cold):.2f}s over {len(cold)} connections")


if __name__ == "__main__":
    main()
