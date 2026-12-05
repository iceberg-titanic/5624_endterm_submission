"""Every 10 s: TCP connect to a SNAP/BAL peer, the beacon API host and Google. JSONL."""
import json, socket, sys, time

TARGETS = {"peer_30303": ("145.239.149.137", 30303), "peer_15701": ("195.140.213.63", 15701),
           "beacon_443": ("lodestar-sepolia.chainsafe.io", 443), "google_443": ("142.250.183.100", 443)}
out, duration = sys.argv[1], float(sys.argv[2])
start = time.monotonic()
with open(out, "a") as f:
    while time.monotonic() - start < duration:
        row = {"t": round(time.monotonic() - start), "at": time.time()}
        for name, (host, port) in TARGETS.items():
            began = time.monotonic()
            try:
                socket.create_connection((host, port), timeout=5).close()
                row[name] = round(time.monotonic() - began, 2)
            except Exception:
                row[name] = None
        f.write(json.dumps(row) + "\n"); f.flush()
        time.sleep(max(0, 10 - (time.monotonic() - start) % 10))
