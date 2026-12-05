# TUNABLE PARAMETERS
NETWORK_POLL_S = 2.0              # refresh pending QR codes even when the phone has not connected
PHONE_PORT = 47610                # fixed: the phone's browser keeps its data per origin (address + port)
TICKET_TTL_S = 5 * 60             # a pairing QR code not used within this time expires
MAX_OPEN_TICKETS = 4
MAX_BODY_BYTES = 4096             # one encrypted request is a few short fields
LOCK_NONCE_TTL_S = 60             # a "log out on PC" challenge is answered within this time
MAX_LOCK_NONCES = 32
NONCES_PER_WALLET = 4             # open "log out" challenges per wallet; a wrong answer never uses one up
SOCKET_TIMEOUT_S = 10             # a connection silent this long is dropped (else idle ones pile up threads)
PAGE_STALE_S = 30                 # an admin phone page silent this long is treated as closed (a hidden tab polls slowly)
MAX_SEEN_NONCES = 4096            # per ticket: request nonces remembered to refuse a replayed ciphertext (then the ticket refuses more)
STATIC_CONNECT_SRC = ("https://ethereum-sepolia-rpc.publicnode.com", "https://4byte.sourcify.dev")   # what phone_page.html fetches by default
EXTRA_CONNECT_ENV = "ICEBERG_PHONE_CONNECT_SRC"   # space-separated extra RPC origins (a custom RPC typed on the phone)
PAGE_FILE = "phone_page.html"     # built by wallet/scripts/build-phone.mjs (next to this module)

"""The PC end of a phone wallet: a small HTTP server on the LOCAL NETWORK address that the phone opens by QR code.

Why it exists: a phone wallet's keystore cannot be decrypted without a secret that only the phone stores
(policy_wallet/keystore.py), and the wallet's guardian key (freeze only) is created and kept on the phone.

    enroll ticket   (Admin, creating a wallet)  the phone creates its secret and guardian key and sends the secret
                                                 and the guardian ADDRESS; the engine encrypts the new keystore.
    unlock ticket   (Login)                      the phone sends the secret again; the engine keeps it in memory
                                                 for a limited time (policy_wallet/phone_unlock.py).
    admin ticket    (Login as admin, by phone)   the page runs in MetaMask's browser on the phone. It carries the
                                                 admin login (a signed message) and then every owner transaction:
                                                 the phone asks what is waiting ("poll", "action") and reports what
                                                 MetaMask did ("report"). It holds no secret, and lasts as long as
                                                 that login (ADMIN_HOOKS, set by auth.py), not TICKET_TTL_S.

A ticket is a random 32-byte token shown once as a QR code, inside the URL fragment (never sent in a request).
Both sides derive a key from it and every request and reply is XChaCha20-Poly1305 encrypted with that key, so
the phone's secret is not readable on the network. The request path carries only `kid`, a public hash of the token.

Limits, stated plainly:
  * The page itself is served over plain HTTP. Someone who can CHANGE traffic on the local network (not only read
    it) can replace the page and take what the phone stores. Use a network you control.
  * This is the only engine listener not bound to 127.0.0.1 (the RPC Handler's peer ports 30303/30304 are the other
    non-loopback listeners, see PROJECT_OVERVIEW.md). It starts with the first ticket and then
    serves the static page and ticket requests until the app exits. Nothing else is reachable through it.
  * The phone's own freeze goes from the phone straight to an RPC; it does not pass through here.

"Log out on PC" (POST /lock/<eid>, no ticket): the phone asks for a random number, then returns an HMAC of it.
The key is derived from the secret's verifier (check_of), which this computer stores and the network never
carries, so only the paired phone can answer. The only effect is LOCK_HOOKS[1]: drop the unlock and log out.
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import threading
import time
import http.server
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from Crypto.Cipher import ChaCha20_Poly1305

FINAL = frozenset({"done", "expired", "canceled"})
_HEX64 = re.compile(r"[0-9a-f]{64}")
_ADDR = re.compile(r"0x[0-9a-fA-F]{40}")
_KID = re.compile(r"/api/([0-9a-f]{16})")
_LOCK = re.compile(r"/lock/([0-9a-f]{16})")

# Set by phone.py: (check_for(eid) -> verifier hex or None, lock(eid) -> None). None: nothing can be locked.
LOCK_HOOKS = None
# Set by auth.py, for admin tickets: (alive(ticket) -> bool, waiting(ticket) -> dict, action(ticket, token) -> dict,
# report(ticket, token, body) -> (code, text)). They run with this bridge's lock held: they must not call back in.
ADMIN_HOOKS = None
# Set by auth.py, for account_create tickets: (ticket, req) -> dict
ACCOUNT_HOOK = None


def check_of(secret: bytes) -> str:
    """Public verifier of a phone secret (the secret is 32 random bytes, so its hash reveals nothing usable)."""
    return hashlib.sha256(b"iceberg-phone-check" + secret).hexdigest()


def lan_address() -> str | None:
    """This computer's address on the local network, or None. No packet is sent (UDP connect only picks a route)."""
    if os.environ.get("ICEBERG_PHONE_HOST"):
        return os.environ["ICEBERG_PHONE_HOST"]          # tests: 127.0.0.1
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()
    return None if ip.startswith("127.") or ip == "0.0.0.0" else ip


@dataclass
class Ticket:
    token: bytes                  # 32 random bytes; only in the QR code and in memory here
    purpose: str                  # enroll | unlock | admin
    info: dict                    # public facts sent to the phone: label, eid, chainId, wallet, hours
    check: str | None = None      # unlock: check_of(the wallet's secret), so a wrong phone is refused at once
    link: str | None = None       # admin: the login action's token in owner_bridge (engine side only)
    created: float = field(default_factory=time.monotonic)
    state: str = "waiting"        # waiting | opened | done | expired | canceled
    version: int = 0
    secret: bytes | None = None   # the phone's answer; taken once by the engine (take())
    _seen: set = field(default_factory=set, repr=False)   # nonces of requests already opened (a replayed ciphertext is refused)
    guardian: str | None = None   # enroll: the phone's guardian address
    account: str | None = None    # account_create: the verified MetaMask address
    seen: float | None = None     # monotonic time of the phone's last request (None: the page never connected)

    def alive(self) -> bool:
        """The phone page asked something recently. A closed page stops asking (the admin page polls every 2 s)."""
        return self.seen is not None and time.monotonic() - self.seen <= PAGE_STALE_S

    def __post_init__(self):
        self.kid = hashlib.sha256(self.token).digest()[:8].hex()
        self._key = hashlib.sha256(b"iceberg-phone-v1" + self.token).digest()

    def seal(self, obj: dict) -> str:
        nonce = secrets.token_bytes(24)
        c = ChaCha20_Poly1305.new(key=self._key, nonce=nonce)
        c.update((self.kid + "r").encode())
        ct, tag = c.encrypt_and_digest(json.dumps(obj).encode())
        return (nonce + ct + tag).hex()

    def open(self, text: str) -> dict:
        raw = bytes.fromhex(text.strip())
        nonce = raw[:24]
        c = ChaCha20_Poly1305.new(key=self._key, nonce=nonce)
        c.update((self.kid + "q").encode())
        out = json.loads(c.decrypt_and_verify(raw[24:-16], raw[-16:]))
        if not isinstance(out, dict):
            raise ValueError("not an object")
        if nonce in self._seen or len(self._seen) >= MAX_SEEN_NONCES:
            raise ValueError("replayed request")        # the same ciphertext must not run an action twice (KI-003)
        self._seen.add(nonce)
        return out

    def public(self) -> dict:
        return {"token": self.kid, "purpose": self.purpose, "state": self.state, "version": self.version,
                "guardian": self.guardian, "account": self.account}


class PhoneBridge:
    def __init__(self):
        self._tickets: dict[str, Ticket] = {}
        self._cond = threading.Condition()
        self._server: http.server.ThreadingHTTPServer | None = None
        self._listener_lock = threading.Lock()
        self._page: str | None = None
        self._lock_nonces: dict[str, list[tuple[bytes, float]]] = {}   # eid -> open (challenge, time issued)

    def connect_origins(self) -> list[str]:
        """CSP connect-src sources: this origin, the default RPC / Sourcify origins, the LAN host's anvil port, the configured
        RPC's origin and any ICEBERG_PHONE_CONNECT_SRC entries."""
        out = ["'self'", *STATIC_CONNECT_SRC]
        try:
            out.append(f"http://{urlsplit(self.origin).hostname}:8545")
        except ValueError:
            pass
        try:
            from policy_wallet import config
            u = urlsplit(config.rpc_url())
            if u.scheme in ("http", "https") and u.hostname:
                out.append(f"{u.scheme}://{u.netloc.rsplit('@', 1)[-1]}")
        except Exception:  # noqa: BLE001 - no configured RPC: the defaults stand
            pass
        out += [o for o in os.environ.get(EXTRA_CONNECT_ENV, "").split() if re.fullmatch(r"https?://[A-Za-z0-9.:\[\]-]+", o)]
        return list(dict.fromkeys(out))

    # ---- engine side ----
    @property
    def origin(self) -> str:
        with self._listener_lock:
            host = lan_address()
            if self._server is not None and self._server.server_address[0] != host:
                old, self._server = self._server, None
                old.shutdown()
                old.server_close()
            if host is None:
                raise ValueError("No local-network address. The QR code will return when Wi-Fi reconnects.")
            if self._server is None:
                self._listen(host)
            port = self._server.server_address[1]
            return f"http://{host}:{port}"

    def _listen(self, host: str) -> None:
        if self._page is None:
            self._page = Path(__file__).with_name(PAGE_FILE).read_text(encoding="utf-8")
        bridge = self

        class Handler(_Handler):
            owner = bridge

        port = int(os.environ.get("ICEBERG_PHONE_PORT", PHONE_PORT))
        try:
            self._server = http.server.ThreadingHTTPServer((host, port), Handler)
        except OSError as e:
            raise ValueError(f"Cannot listen on {host}:{port} for the phone ({e.strerror or e}).") from None
        self._server.daemon_threads = True
        threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.1},
                         name="phone-bridge", daemon=True).start()

    def qr(self, t: Ticket, field: str = "phone_url") -> dict:
        """Private stdio response only. Never return a stale endpoint or put the QR secret in diagnostics."""
        if t.state in FINAL:
            return {}
        try:
            origin = self.origin
        except (ValueError, OSError) as error:
            return {field: None, "phone_origin": None, "phone_network_error": str(error)}
        return {field: f"{origin}/p#{t.token.hex()}", "phone_origin": origin}

    def url(self, t: Ticket) -> str:
        return f"{self.origin}/p#{t.token.hex()}"

    def _expire(self) -> None:
        now = time.monotonic()
        for t in self._tickets.values():
            if t.state in FINAL:
                continue
            if t.purpose == "admin":             # lives as long as its login attempt, then as long as that login
                if not (ADMIN_HOOKS and ADMIN_HOOKS[0](t)):
                    t.state = "done"
                    t.version += 1
            elif now - t.created > TICKET_TTL_S:
                t.state, t.secret = "expired", None
                t.version += 1
        for k in [k for k, t in self._tickets.items() if t.state in FINAL and now - t.created > 2 * TICKET_TTL_S]:
            del self._tickets[k]

    def begin(self, purpose: str, info: dict, check: str | None = None, link: str | None = None) -> Ticket:
        self.origin  # confirm that a listener is available before issuing a ticket
        with self._cond:
            self._expire()
            if sum(t.state not in FINAL for t in self._tickets.values()) >= MAX_OPEN_TICKETS:
                raise ValueError("Too many phone pairings are waiting. Cancel one first.")
            t = Ticket(secrets.token_bytes(32), purpose, info, check, link)
            self._tickets[t.kid] = t
            return t

    def get(self, kid: str) -> Ticket | None:
        with self._cond:
            self._expire()
            return self._tickets.get(kid) if isinstance(kid, str) else None

    def wait(self, kid: str, seen: int, timeout: float) -> Ticket | None:
        end = time.monotonic() + timeout
        with self._cond:
            while True:
                self._expire()
                t = self._tickets.get(kid)
                if t is None or t.version != seen or t.state in FINAL:
                    return t
                left = end - time.monotonic()
                if left <= 0:
                    return t
                self._cond.wait(min(left, 5.0))

    def take(self, kid: str) -> tuple[bytes, str | None] | None:
        """The phone's answer of a finished ticket, once: (secret, guardian). The ticket then holds no secret."""
        with self._cond:
            t = self._tickets.get(kid)
            if t is None or t.state != "done" or t.secret is None:
                return None
            secret, t.secret = t.secret, None
            return secret, t.guardian

    def cancel(self, kid: str) -> None:
        with self._cond:
            t = self._tickets.get(kid)
            if t and t.state not in FINAL:
                t.state, t.secret = "canceled", None
                t.version += 1
                self._cond.notify_all()

    # ---- phone side ----
    def handle(self, kid: str, body: str) -> tuple[int, str]:
        with self._cond:
            self._expire()
            t = self._tickets.get(kid)
            if t is None:
                return 404, "unknown"
            if t.state in FINAL:
                return 410, "finished"
            try:
                req = t.open(body)
            except (ValueError, KeyError):
                return 403, "forbidden"          # not encrypted with this ticket's key
            t.seen = time.monotonic()            # only a request that decrypted: the page really holds the ticket
            out = self._answer(t, req)
            t.version += 1
            self._cond.notify_all()
            return 200, t.seal(out)

    def lock(self, eid: str, body: str) -> tuple[int, str]:
        """"new" -> a fresh challenge (hex). Anything else -> the HMAC answer to the last challenge for `eid`."""
        check = LOCK_HOOKS[0](eid) if LOCK_HOOKS else None
        if not isinstance(check, str):
            return 404, "unknown"
        now = time.monotonic()
        with self._cond:
            for k in list(self._lock_nonces):
                live = [(n, at) for n, at in self._lock_nonces[k] if now - at <= LOCK_NONCE_TTL_S]
                if live:
                    self._lock_nonces[k] = live
                else:
                    del self._lock_nonces[k]
            if body == "new":
                if len(self._lock_nonces) >= MAX_LOCK_NONCES and eid not in self._lock_nonces:
                    return 429, "busy"
                nonce = secrets.token_bytes(32)
                # Several may be open at once: someone who only knows the wallet's public id can ask for challenges
                # but cannot answer, and must not be able to cancel the real phone's by asking or by answering wrong.
                self._lock_nonces[eid] = [*self._lock_nonces.get(eid, []), (nonce, now)][-NONCES_PER_WALLET:]
                return 200, nonce.hex()
            open_ = list(self._lock_nonces.get(eid, []))
        if not open_:
            return 409, "no challenge"
        key = hashlib.sha256(b"iceberg-phone-lock" + bytes.fromhex(check)).digest()
        answer = body.strip().lower()
        hit = next((n for n, _ in open_ if hmac.compare_digest(hmac.new(key, n, hashlib.sha256).hexdigest(), answer)), None)
        if hit is None:
            return 403, "forbidden"
        with self._cond:                                         # one answer per challenge
            left = [(n, at) for n, at in self._lock_nonces.get(eid, []) if n != hit]
            if left:
                self._lock_nonces[eid] = left
            else:
                self._lock_nonces.pop(eid, None)
        LOCK_HOOKS[1](eid)
        return 200, "locked"

    @staticmethod
    def _answer(t: Ticket, req: dict) -> dict:
        op = req.get("op")
        if t.purpose == "admin":
            if ADMIN_HOOKS is None:
                return {"error": "The PC did not expect that."}
            if op in ("info", "poll"):
                t.state = "opened"
                return {"purpose": "admin", **ADMIN_HOOKS[1](t)}
            if op == "action":
                return ADMIN_HOOKS[2](t, req.get("action"))
            if op == "report":
                body = req.get("body")
                code, text = ADMIN_HOOKS[3](t, req.get("action"), body if isinstance(body, dict) else {})
                return {"code": code, "text": text}
            return {"error": "The PC did not expect that."}
        if t.purpose == "account_create":
            if op == "info":
                t.state = "opened"
                return {"purpose": "account_create", **t.info}
            if op == "create":
                if ACCOUNT_HOOK is None:
                    return {"error": "The PC did not expect that."}
                res = ACCOUNT_HOOK(t, req)
                if "error" in res:
                    return res
                t.account = res["address"]
                t.state = "done"
                return {"ok": True, "address": res["address"], "label": res["label"]}
            return {"error": "The PC did not expect that."}
        if op == "info":
            t.state = "opened"
            return {"purpose": t.purpose, **t.info}
        secret = req.get("secret")
        if op != t.purpose or not (isinstance(secret, str) and _HEX64.fullmatch(secret)):
            return {"error": "The PC did not expect that."}
        raw = bytes.fromhex(secret)
        if op == "enroll":
            guardian = req.get("guardian")
            if not (isinstance(guardian, str) and _ADDR.fullmatch(guardian)):
                return {"error": "The PC did not expect that."}
            t.guardian = guardian
        elif not secrets.compare_digest(check_of(raw), t.check or ""):
            return {"error": "This phone's secret does not open that wallet. Use the phone it was created with."}
        t.secret, t.state = raw, "done"
        return {"ok": True}


class _Handler(http.server.BaseHTTPRequestHandler):
    owner: PhoneBridge
    timeout = SOCKET_TIMEOUT_S           # StreamRequestHandler applies it to the socket: slow or idle peers are cut off
    server_version = "iceberg"
    sys_version = ""

    def log_message(self, *_):
        pass

    def _send(self, code: int, body: str, ctype: str, extra: dict | None = None) -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        for k, v in {"Content-Type": ctype, "Content-Length": str(len(data)), "Cache-Control": "no-store",
                     "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
                     "X-Frame-Options": "DENY", **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _host_ok(self) -> bool:
        """The Host header must be this listener's own address (DNS rebinding / foreign host), as owner_bridge does."""
        try:
            return self.headers.get("Host") == urlsplit(self.owner.origin).netloc
        except ValueError:
            return False

    def do_GET(self):
        if not self._host_ok():
            return self._send(421, "wrong host", "text/plain")
        if self.path != "/p":
            return self._send(404, "Not found.", "text/plain; charset=utf-8")
        nonce = secrets.token_urlsafe(16)
        # connect-src: this origin (tickets) and the RPC / signature-database origins the page uses (no wildcard schemes).
        csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self' {' '.join(self.owner.connect_origins()[1:])}; "
               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self._send(200, self.owner._page.replace("__NONCE__", nonce), "text/html; charset=utf-8",
                   {"Content-Security-Policy": csp})

    def do_POST(self):
        if not self._host_ok():
            return self._send(421, "wrong host", "text/plain")
        m, lock = _KID.fullmatch(self.path), _LOCK.fullmatch(self.path)
        if (m is None and lock is None) or self.headers.get("Origin") != self.owner.origin:
            return self._send(403, "forbidden", "text/plain")
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if not 0 < n <= MAX_BODY_BYTES:
            return self._send(413, "too large", "text/plain")
        try:
            body = self.rfile.read(n).decode("ascii")
        except UnicodeDecodeError:
            return self._send(400, "bad body", "text/plain")
        code, text = self.owner.lock(lock[1], body) if lock else self.owner.handle(m[1], body)
        self._send(code, text, "text/plain")


BRIDGE = PhoneBridge()
