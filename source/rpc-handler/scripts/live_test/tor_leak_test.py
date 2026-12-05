"""Runs the crawler with a recording SOCKS proxy in an empty network namespace and watches what leaves.

    unshare -Urn python3 scripts/live_test/tor_leak_test.py [path/to/eth-p2p-crawler]

Nothing leaves this computer: the only route is a dummy interface, whose packets are captured and dropped.
Phase 1 (fake Tor up): outside HTTP must go to the proxy by name, one SOCKS identity per key, with no DNS query
and no connection to port 53, 80 or 443. Phase 2 (proxy stopped) is the positive control: the crawler falls back
to direct requests, so the capture must now see DNS queries. Linux only, standard library only.
"""

# TUNABLE PARAMETERS
PHASE_SECONDS = 60            # observation with the proxy up
FALLBACK_SECONDS = 30         # observation after it stops
RPC_PORT = 8719
SOCKS_PORT, CONTROL_PORT = 9150, 9151
WALLET = "leaktest"
PROVIDER_HOST = "ethereum-sepolia-rpc.publicnode.com"
WEB_PORTS = {53, 80, 443}     # no packet to these may leave while Tor is up

import json
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
connects: list[dict] = []
packets: list[tuple[str, str, int, str]] = []   # (protocol, destination, port, DNS name)


def read(stream: socket.socket, length: int) -> bytes:
    data = b""
    while len(data) < length:
        chunk = stream.recv(length - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


class Socks(socketserver.BaseRequestHandler):
    """Records each CONNECT, then refuses it."""

    def handle(self):
        stream = self.request
        try:
            _, methods = read(stream, 2)
            read(stream, methods)
            stream.sendall(b"\x05\x02")
            read(stream, 1)
            user = read(stream, read(stream, 1)[0]).decode()
            read(stream, read(stream, 1)[0])
            stream.sendall(b"\x01\x00")
            kind = read(stream, 4)[3]
            host = (read(stream, read(stream, 1)[0]).decode() if kind == 3
                    else socket.inet_ntop(socket.AF_INET6 if kind == 4 else socket.AF_INET, read(stream, 16 if kind == 4 else 4)))
            port = int.from_bytes(read(stream, 2), "big")
            connects.append({"kind": kind, "host": host, "port": port, "user": user})
            stream.sendall(b"\x05\x05\x00\x01" + bytes(6))
        except ConnectionError:
            pass   # the health check only opens the port


class Control(socketserver.StreamRequestHandler):
    """A control port that needs no authentication and reports a bootstrapped Tor."""

    def handle(self):
        for line in self.rfile:
            if line.startswith(b"PROTOCOLINFO"):
                reply = b"250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250 OK\r\n"
            elif line.startswith(b"GETINFO"):
                reply = b"250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done\r\n250 OK\r\n"
            else:
                reply = b"250 OK\r\n"
            self.wfile.write(reply)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve(port: int, handler) -> Server:
    server = Server(("127.0.0.1", port), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def dns_name(payload: bytes) -> str:
    labels, at = [], 12
    while at < len(payload) and payload[at]:
        labels.append(payload[at + 1:at + 1 + payload[at]].decode(errors="replace"))
        at += 1 + payload[at]
    return ".".join(labels)


def sniff(capture: socket.socket) -> None:
    while True:
        frame, (_, protocol, *_) = capture.recvfrom(65535)
        if protocol != 0x0800 or len(frame) < 34:   # IPv4 only: the namespace has no IPv6 route
            continue
        ip = frame[14:]
        header = (ip[0] & 15) * 4
        kind, destination = ip[9], socket.inet_ntoa(ip[16:20])
        if kind not in (6, 17) or len(ip) < header + 4:
            continue
        port = int.from_bytes(ip[header + 2:header + 4], "big")
        name = dns_name(ip[header + 8:]) if kind == 17 and port == 53 else ""
        packets.append(("tcp" if kind == 6 else "udp", destination, port, name))


def network() -> socket.socket:
    for command in ("link set lo up", "link add leak0 type dummy", "addr add 10.99.0.1/24 dev leak0",
                    "link set leak0 up", "route add default dev leak0"):
        subprocess.run(["ip", *command.split()], check=True)
    capture = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    capture.bind(("leak0", 0))
    return capture


def rpc(method: str, params: list) -> dict:
    request = urllib.request.Request(
        f"http://127.0.0.1:{RPC_PORT}/rpc",
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
        {"content-type": "application/json", "x-iceberg-wallet": WALLET})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=20) as reply:
        return json.load(reply)


# Peers for the broadcaster to dial (documentation addresses; nothing answers).
PEER_BOOK = [{"record": f"enode://{n:0128x}@192.0.2.{n}:30303", "kind": "basic", "fork_id": None,
              "reputation": 0, "backoff_until": None} for n in range(1, 9)]


def profile() -> str:
    text = (ROOT / "config.iceberg.sepolia.toml").read_text(encoding="utf-8")
    return text.replace('rpc_listen_addr = "127.0.0.1:8000"', f'rpc_listen_addr = "127.0.0.1:{RPC_PORT}"')


def main() -> None:
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "target/debug/eth-p2p-crawler").resolve()
    if not binary.is_file():
        sys.exit(f"no crawler binary at {binary}: build it first")
    interfaces = {name for _, name in socket.if_nameindex()}
    if interfaces - {"lo", "sit0", "tunl0"}:
        sys.exit("run inside an empty network namespace: unshare -Urn python3 " + sys.argv[0])
    capture = network()
    threading.Thread(target=sniff, args=(capture,), daemon=True).start()
    socks, control = serve(SOCKS_PORT, Socks), serve(CONTROL_PORT, Control)
    failures: list[str] = []

    def check(passed: bool, label: str, detail: object = "") -> None:
        print(("PASS " if passed else "FAIL ") + label + ("" if passed else f": {detail}"))
        if not passed:
            failures.append(label)

    with tempfile.TemporaryDirectory() as directory:
        config = Path(directory) / "leak.toml"
        config.write_text(profile(), encoding="utf-8")
        book = Path(directory) / ".state/iceberg-sepolia/known_peers.json"
        book.parent.mkdir(parents=True)
        book.write_text(json.dumps(PEER_BOOK), encoding="utf-8")
        log = open(Path(directory) / "crawler.out", "w", encoding="utf-8")
        crawler = subprocess.Popen([str(binary), "--config-path", str(config)], cwd=directory, stdout=log,
                                   stderr=subprocess.STDOUT)
        try:
            for _ in range(60):
                try:
                    rpc("eth_chainId", [])
                    break
                except OSError:
                    time.sleep(0.5)
            else:
                log.flush()
                sys.exit("the crawler did not start:\n" + Path(log.name).read_text(encoding="utf-8")[-3000:])
            time.sleep(2)
            rpc("crawler_rpcStatus", [True])                              # a wallet request to the provider
            rpc("eth_getBalance", ["0x" + "11" * 20, "0x1"])             # and an older-block read
            time.sleep(PHASE_SECONDS)
            status = rpc("crawler_walletStatus", [])["result"]["egress"]
            seen, up = list(connects), list(packets)

            socks.shutdown()
            socks.server_close()
            time.sleep(15)
            rpc("crawler_rpcStatus", [True])
            time.sleep(FALLBACK_SECONDS - 15)
            fallback = rpc("crawler_walletStatus", [])["result"]["egress"]
            after = packets[len(up):]
        finally:
            crawler.terminate()
            try:
                crawler.wait(timeout=10)
            except subprocess.TimeoutExpired:
                crawler.kill()
            log.close()
            control.shutdown()

    users = sorted({c["user"] for c in seen})
    print(f"proxy saw {len(seen)} connections; identities: {users}")
    print(f"packets while Tor was up: {len(up)}; destination ports: {sorted({(p[0], p[2]) for p in up})}")
    names = sorted({p[3] for p in up if p[3]})
    if names:
        print(f"DNS names queried while Tor was up: {names[:10]}")
    check(status["mode"] == "tor" and status["direct_requests"] == 0, "egress stayed on Tor", status)
    check(bool(seen), "outside requests reached the proxy")
    web = [c for c in seen if not c["user"].startswith("broadcast/")]
    check(all(c["kind"] == 3 for c in web), "every HTTP CONNECT carries a host name", web)
    broadcast = [c for c in seen if c["user"].startswith("broadcast/")]
    check(bool(broadcast) and len({c["user"] for c in broadcast}) == len(broadcast),
          "broadcast sessions go through the proxy, each on its own circuit", broadcast[:5])
    check(f"wallet:{WALLET}/{PROVIDER_HOST}" in users, "the wallet request has its own identity", users)
    check("beacon" in users and "dns" in users, "the Beacon API and discovery go through the proxy", users)
    leaked = sorted({p for p in up if p[2] in WEB_PORTS})
    check(not leaked, "no DNS or web packet left directly", leaked[:10])
    check(fallback["mode"] == "direct" and fallback["direct_requests"] > 0, "stopping Tor falls back to direct", fallback)
    check(any(p[2] == 53 for p in after), "positive control: the capture sees direct requests' DNS queries",
          sorted({(p[0], p[2]) for p in after}))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
