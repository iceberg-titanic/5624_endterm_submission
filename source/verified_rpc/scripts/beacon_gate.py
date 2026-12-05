# TUNABLE PARAMETERS
UPSTREAM = "https://lodestar-sepolia.chainsafe.io"   # the declared consensus endpoint the gate forwards to
CACHE_S = {"/eth/v1/beacon/light_client/finality_update": 6, "/eth/v1/beacon/light_client/optimistic_update": 3,
           "/eth/v1/beacon/light_client/updates": 60, "/eth/v1/beacon/light_client/bootstrap": 3600}
UPSTREAM_TIMEOUT_S = 15

"""Validation tooling only (plan G-5/G-6 test layout, DC-14): a loopback gate in front of the consensus endpoint.

    python3 -I scripts/beacon_gate.py --control DIR PORT [PORT ...]

It is never part of a running Iceberg installation and no profile points at it. Several participants on one
machine share one public address, and the public endpoint rate-limits that address. The gate gives each
participant its own loopback port (`beacon_api_url = "http://127.0.0.1:PORT"`), answers identical requests from
a short cache, and can be closed per port to inject a consensus-endpoint outage:

    touch DIR/closed-PORT     # that port answers 503 until the file is removed

Every participant still verifies each object with its own light client (supermajority, finality, clock). The
gate adds no trust: a wrong byte from it fails verification like a wrong byte from the endpoint. The event
stream is not forwarded (404), so participants poll. Standard library only; contacts UPSTREAM and nothing else.
"""
import argparse
import http.server
import json
import os
import socketserver
import sys
import threading
import time
import urllib.error
import urllib.request

cache: dict = {}
lock = threading.Lock()
counts = {"served": 0, "cached": 0, "closed": 0, "upstream": 0, "upstream_errors": 0}


def cache_seconds(path: str) -> int:
    bare = path.split("?")[0]
    return next((seconds for prefix, seconds in CACHE_S.items() if bare.startswith(prefix)), 0)


def fetch(path: str):
    seconds = cache_seconds(path)
    with lock:
        hit = cache.get(path)
        if hit and time.time() - hit[0] < seconds:
            counts["cached"] += 1
            return hit[1], hit[2]
    request = urllib.request.Request(UPSTREAM + path, headers={"accept": "application/json", "user-agent": "light-client-test"})
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=UPSTREAM_TIMEOUT_S) as response:
            status, body = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, body = error.code, error.read()
    except Exception as error:  # noqa: BLE001 - reported to the caller as a gateway error
        with lock:
            counts["upstream_errors"] += 1
        return 502, json.dumps({"message": f"gate: {type(error).__name__}"}).encode()
    with lock:
        counts["upstream"] += 1
        if status == 200 and seconds:
            cache[path] = (time.time(), status, body)
        elif status != 200:
            counts["upstream_errors"] += 1
    return status, body


class Handler(http.server.BaseHTTPRequestHandler):
    control = "."

    def log_message(self, *_):
        pass

    def reply(self, status: int, body: bytes):
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 - http.server's name
        port = self.server.server_address[1]
        if self.path == "/gate/status":
            return self.reply(200, json.dumps(counts).encode())
        if os.path.exists(os.path.join(self.control, f"closed-{port}")):
            with lock:
                counts["closed"] += 1
            return self.reply(503, b'{"message":"gate closed"}')
        if self.path.startswith("/eth/v1/events"):
            return self.reply(404, b'{"message":"the gate does not forward the event stream"}')
        status, body = fetch(self.path)
        with lock:
            counts["served"] += 1
        self.reply(status, body)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    parser = argparse.ArgumentParser(description="Loopback gate in front of the consensus endpoint (validation tooling only).")
    parser.add_argument("--control", required=True, help="directory holding closed-PORT files")
    parser.add_argument("ports", nargs="+", type=int)
    args = parser.parse_args()
    os.makedirs(args.control, exist_ok=True)
    Handler.control = args.control
    servers = [Server(("127.0.0.1", port), Handler) for port in args.ports]
    for server in servers[1:]:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"gate on loopback ports {args.ports} -> {UPSTREAM}", flush=True)
    try:
        servers[0].serve_forever()
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
