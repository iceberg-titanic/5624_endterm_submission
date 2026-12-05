# TUNABLE PARAMETERS
OUT_JSON = "tor_route.json"     # written to benchmarks/onchain/results/
OUT_MD = "tor_route.md"
PHASE_S = 25                    # observation with the fake Tor up
DOWN_S = 12                     # observation after its SOCKS port closes
POLL_S = 0.25                   # how often the handler's open TCP connections are listed
WALLETS = ("route-a", "route-b")
PROVIDER_HOST = "ethereum-sepolia-rpc.publicnode.com"   # state_rpc_url of the shipped profile
PROFILE = "config.iceberg.sepolia.toml"

"""Tor routing of the RPC Handler as the proxy sees it, on any OS, with nothing leaving the machine.

    python benchmarks/onchain/tor_route.py [--out-dir DIR]  -> results/tor_route.json, tor_route.md  (exit 1: a check failed)

The shipped Sepolia profile runs with a fake Tor on this computer: a SOCKS5 port that records every CONNECT (target,
whether it is a host name or an IP, the SOCKS user name = the circuit identity) and then refuses it, and a control port
that reports a bootstrapped Tor. Three settings differ from the shipped profile so that no packet can leave: peers are
off (max_peers 0, loopback listeners), `tor_fallback_direct = false`, and the ports are free ones. Two wallets each send
a read at an old block (a request only the provider can answer).

Checks:
  1. the handler reports egress mode `tor` and 0 requests outside it;
  2. every outside HTTP request reaches the proxy as a host name (so no DNS lookup was made here);
  3. each wallet has its own circuit identity for the provider, and no identity is used by two wallets;
  4. the Beacon API and peer discovery go through the proxy under their own identities;
  5. transaction-broadcast sessions each use their own identity;
  6. while the proxy is up, every TCP connection the handler process holds is to this computer (netstat / ss by pid,
     polled: a connection shorter than POLL_S can be missed);
  7. with the SOCKS port closed and no direct fallback, the wallets' requests fail and still nothing goes direct.

Not covered here: packets (UDP, DNS) on the wire and the shipped `tor_fallback_direct = true` path, which
`source/rpc-handler/scripts/live_test/tor_leak_test.py` checks with a capture in an empty Linux network namespace; a real Tor.
Standard library only.
"""
import json
import re
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(HERE)]
from chain import free_port  # noqa: E402
from handler_chain import binary  # noqa: E402

connects: list[dict] = []


def _read(stream: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = stream.recv(n - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


class Socks(socketserver.BaseRequestHandler):
    """Records each CONNECT, then refuses it (same exchange as tor_leak_test.py)."""

    def handle(self):
        s = self.request
        try:
            _, methods = _read(s, 2)
            _read(s, methods)
            s.sendall(b"\x05\x02")
            _read(s, 1)
            user = _read(s, _read(s, 1)[0]).decode()
            _read(s, _read(s, 1)[0])
            s.sendall(b"\x01\x00")
            kind = _read(s, 4)[3]
            host = (_read(s, _read(s, 1)[0]).decode() if kind == 3
                    else socket.inet_ntop(socket.AF_INET6 if kind == 4 else socket.AF_INET, _read(s, 16 if kind == 4 else 4)))
            port = int.from_bytes(_read(s, 2), "big")
            connects.append({"kind": kind, "host": host, "port": port, "user": user})
            s.sendall(b"\x05\x05\x00\x01" + bytes(6))
        except (ConnectionError, OSError):
            pass   # the health check only opens the port


class Control(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            for line in self.rfile:
                if line.startswith(b"PROTOCOLINFO"):
                    reply = b"250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250 OK\r\n"
                elif line.startswith(b"GETINFO"):
                    reply = b"250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done\r\n250 OK\r\n"
                else:
                    reply = b"250 OK\r\n"
                self.wfile.write(reply)
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, *a):
        pass


def serve(handler) -> Server:
    server = Server(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def profile(rpc_port: int, socks_port: int, control_port: int) -> str:
    text = (ROOT / "source" / "rpc-handler" / PROFILE).read_text(encoding="utf-8")

    def setting(key, value):
        nonlocal text
        text, n = re.subn(rf"(?m)^{key}\s*=.*$", f"{key} = {value}", text)
        assert n == 1, f"{key} is not in {PROFILE} exactly once"

    setting("rpc_listen_addr", f'"127.0.0.1:{rpc_port}"')
    setting("tor_socks_addr", f'"127.0.0.1:{socks_port}"')
    setting("tor_control_addr", f'"127.0.0.1:{control_port}"')
    setting("tor_fallback_direct", "false")
    setting("p2p_listen_addr", f'"127.0.0.1:{free_port()}"')
    setting("discv4_listen_addr", f'"127.0.0.1:{free_port()}"')
    setting("max_peers_outbound", "0")
    setting("max_peers_inbound", "0")
    return text


def remote_tcp(pid: int) -> set[tuple[str, int]] | None:
    """Remote ends of the TCP connections process `pid` holds now; None when this OS has no tool for it."""
    try:
        if sys.platform == "win32":
            out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, timeout=10).stdout
            rows = [line.split() for line in out.splitlines()]
            ends = [r[2] for r in rows if len(r) == 5 and r[0] == "TCP" and r[4] == str(pid) and r[3] != "LISTENING"]
        else:
            out = subprocess.run(["ss", "-Htnp"], capture_output=True, text=True, timeout=10).stdout
            ends = [line.split()[4] for line in out.splitlines() if f"pid={pid}," in line and len(line.split()) > 4]
    except (OSError, subprocess.SubprocessError):
        return None
    found = set()
    for end in ends:
        host, _, port = end.rpartition(":")
        found.add((host.strip("[]"), int(port) if port.isdigit() else 0))
    return found


def is_local(host: str) -> bool:
    return host.startswith("127.") or host in ("::1", "0.0.0.0", "::", "*")


def rpc(port: int, method: str, params: list, wallet: str | None = None, timeout: float = 30) -> dict:
    headers = {"content-type": "application/json"}
    if wallet:
        headers["x-iceberg-wallet"] = wallet
    req = urllib.request.Request(f"http://127.0.0.1:{port}/rpc",
                                 json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(), headers)
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout) as reply:
        return json.load(reply)


def old_read(port: int, wallet: str) -> dict:
    try:
        return rpc(port, "eth_getBalance", ["0x" + "11" * 20, "0x1"], wallet)
    except Exception as e:  # noqa: BLE001
        return {"error": {"message": f"{type(e).__name__}: {e}"}}


def main(out_dir: Path | None = None) -> int:
    exe = binary()
    if exe is None:
        sys.exit("no RPC Handler binary: build rpc-handler/ or set ICEBERG_TEST_CRAWLER")
    socks, control = serve(Socks), serve(Control)
    rpc_port = free_port()
    checks: list[dict] = []

    def check(ok: bool | None, label: str, detail=""):
        checks.append({"check": label, "passed": ok, "detail": "" if ok else str(detail)[:600]})
        print(("PASS " if ok else "SKIP " if ok is None else "FAIL ") + label + ("" if ok else f": {str(detail)[:300]}"))

    remote: set[tuple[str, int]] = set()
    tool = True
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as directory:
        d = Path(directory)
        (d / "tor.toml").write_text(profile(rpc_port, socks.server_address[1], control.server_address[1]), encoding="utf-8")
        log = open(d / "handler.out", "w", encoding="utf-8")
        handler = subprocess.Popen([str(exe), "--config-path", "tor.toml"], cwd=d, stdout=log, stderr=subprocess.STDOUT)
        try:
            for _ in range(120):
                try:
                    rpc(rpc_port, "eth_chainId", [], timeout=3)
                    break
                except OSError:
                    time.sleep(0.5)
            else:
                log.flush()
                sys.exit("the handler did not start:\n" + (d / "handler.out").read_text(encoding="utf-8")[-3000:])
            threads = [threading.Thread(target=old_read, args=(rpc_port, w), daemon=True) for w in WALLETS]
            for t in threads:
                t.start()
            end = time.monotonic() + PHASE_S
            while time.monotonic() < end:
                now = remote_tcp(handler.pid)
                if now is None:
                    tool = False
                    time.sleep(end - time.monotonic())
                    break
                remote |= now
                time.sleep(POLL_S)
            up_status = rpc(rpc_port, "crawler_walletStatus", [])["result"]["egress"]
            seen = list(connects)

            socks.shutdown()
            socks.server_close()
            time.sleep(DOWN_S / 2)
            answers = [old_read(rpc_port, w) for w in WALLETS]
            time.sleep(DOWN_S / 2)
            down_status = rpc(rpc_port, "crawler_walletStatus", [])["result"]["egress"]
        finally:
            handler.terminate()
            try:
                handler.wait(timeout=10)
            except subprocess.TimeoutExpired:
                handler.kill()
            log.close()
            control.shutdown()

    users = sorted({c["user"] for c in seen})
    web = [c for c in seen if not c["user"].startswith("broadcast/")]
    broadcast = [c for c in seen if c["user"].startswith("broadcast/")]
    check(up_status["mode"] == "tor" and up_status["direct_requests"] == 0 and not up_status.get("direct_provider_requests"),
          "the handler reports egress mode tor and no request outside it", up_status)
    check(bool(web) and all(c["kind"] == 3 for c in web), "every outside HTTP request reaches the proxy as a host name",
          [c for c in web if c["kind"] != 3][:5] or "the proxy saw no request")
    own = {w: sorted(u for u in users if u.startswith(f"wallet:{w}/")) for w in WALLETS}
    check(all(f"wallet:{w}/{PROVIDER_HOST}" in own[w] for w in WALLETS) and not set(own[WALLETS[0]]) & set(own[WALLETS[1]]),
          "each wallet has its own circuit identity for the provider", users)
    check("beacon" in users and "dns" in users, "the Beacon API and peer discovery go through the proxy", users)
    check(len({c["user"] for c in broadcast}) == len(broadcast) if broadcast else None,
          "broadcast sessions each use their own identity" + ("" if broadcast else " (none was opened: no peer known)"),
          broadcast[:5])
    outside = sorted(r for r in remote if not is_local(r[0]))
    check(None if not tool else not outside, "every TCP connection of the handler process is to this computer"
          + ("" if tool else " (no netstat / ss here)"), outside)
    check(all("error" in a for a in answers) and down_status["direct_requests"] == 0
          and not down_status.get("direct_provider_requests"),
          "with the proxy closed and no fallback, requests fail and nothing goes direct", {"answers": answers, "status": down_status})

    res = Path(out_dir) if out_dir else HERE / "results"
    res.mkdir(exist_ok=True)
    from c6_lying_rpc import git_meta
    commit, dirty = git_meta()
    targets = sorted({(c["user"], c["host"], c["port"]) for c in seen})
    data = {"commit": commit, "dirty": dirty, "platform": sys.platform, "checks": checks,
            "proxy_connections": len(seen), "identities": users,
            "targets": [{"identity": u, "host": h, "port": p} for u, h, p in targets],
            "status_up": up_status, "status_down": down_status}
    (res / OUT_JSON).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    md = ["# Tor routing of the RPC Handler (the proxy's view)", "",
          f"Commit {commit}{' (dirty)' if dirty else ''}, {sys.platform}. Regenerate: `python benchmarks/onchain/tor_route.py`. "
          "The shipped Sepolia profile with a recording fake Tor on this computer; peers off and no direct fallback, so "
          "nothing leaves the machine. What it does not show is listed in the script's docstring.", "",
          "| check | result |", "|---|---|"]
    md += [f"| {c['check']} | {'passed' if c['passed'] else 'not checked' if c['passed'] is None else 'FAILED: ' + c['detail']} |"
           for c in checks]
    md += ["", f"The proxy received {len(seen)} connections.", "", "| circuit identity (SOCKS user) | target | port |", "|---|---|---|"]
    md += [f"| `{u}` | {h} | {p} |" for u, h, p in targets]
    (res / OUT_MD).write_text("\n".join(md) + "\n", encoding="utf-8")
    return 1 if any(c["passed"] is False for c in checks) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[2] if len(sys.argv) > 2 and sys.argv[1] == "--out-dir" else None))
