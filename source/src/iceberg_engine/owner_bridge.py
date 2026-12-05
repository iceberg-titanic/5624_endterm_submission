# TUNABLE PARAMETERS
ACTION_TTL_S = 15 * 60            # an owner action not finished in MetaMask within this time expires
MAX_OPEN_ACTIONS = 4              # owner actions waiting at once
MAX_REPORT_BYTES = 2048           # a page report is a few short fields
RECEIPT_POLL_MS = 2000            # the page asks MetaMask for the receipt this often

"""One-page bridge between the native admin panel and MetaMask, for transactions the OWNER account signs.

The native UI cannot talk to a browser extension, and the owner key must not enter Iceberg. So for each owner
action the engine builds the exact transaction (admin.py), registers it here under a random token, and opens
http://127.0.0.1:<port>/a/<token> in the default browser. The page shows what will be signed, asks MetaMask to
send it from the connected account (refusing a wrong chain or, for owner calls, a wrong account), polls the
receipt through MetaMask, and reports back here: sent (hash), confirmed (contract address for a deploy),
failed, or rejected. The engine then verifies what matters through its own RPC (admin.py).

Bound to 127.0.0.1 on a random port; nothing listens on other interfaces. The page loads no external code
(inline script with a nonce, `connect-src 'self'`), and the only data it holds is the public transaction.
A report needs the 128-bit token in the path and the page's own Origin.

An action with meta["via"] == "phone" is signed by MetaMask on the admin's PHONE instead: it has no page here
(GET and POST answer 404/403), and its reports arrive through phone_bridge's encrypted ticket (auth.py). The
states, the checks in report() and everything the engine verifies afterwards are the same for both.
"""

import html
import http.server
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass, field

FINAL = frozenset({"confirmed", "failed", "rejected", "canceled", "expired", "signed"})
_HASH = re.compile(r"0x[0-9a-fA-F]{64}")
_SIGNATURE = re.compile(r"0x[0-9a-fA-F]{130}")
_ADDR = re.compile(r"0x[0-9a-fA-F]{40}")
_NEXT = {   # allowed state changes reported by the page
    "waiting": {"opened", "sent", "rejected", "failed"},
    "opened": {"opened", "sent", "rejected", "failed"},
    "sent": {"confirmed", "failed"},
}
_NEXT_SIGN = {   # a message-signing action (admin login): no transaction, only a signature
    "waiting": {"opened", "signed", "rejected"},
    "opened": {"opened", "signed", "rejected"},
}


@dataclass
class Action:
    token: str
    title: str
    lines: list[str]
    tx: dict                      # chainId, to (None for a deploy), data, value (hex), deploy, owner (or None);
                                  # or {"message": text} for a message the account signs (no transaction)
    meta: dict                    # engine-side context (profile id, action name); never sent to the page
    created: float = field(default_factory=time.monotonic)
    state: str = "waiting"
    hash: str | None = None
    contract: str | None = None
    account: str | None = None
    error: str | None = None
    signature: str | None = None  # a message-signing action's result
    version: int = 0              # bumped on every change; wait() wakes on it

    def public(self) -> dict:
        # via: where MetaMask signs it. "browser": this bridge's page on this computer. "phone": the admin's phone
        # page (auth.py serves it through phone_bridge's encrypted ticket; this bridge's page is not used).
        return {"token": self.token, "title": self.title, "state": self.state, "version": self.version, "hash": self.hash,
                "contract": self.contract, "account": self.account, "error": self.error,
                "via": self.meta.get("via", "browser")}


class Bridge:
    def __init__(self):
        self._actions: dict[str, Action] = {}
        self._cond = threading.Condition()
        self._server: http.server.ThreadingHTTPServer | None = None

    # ---- engine side ----
    @property
    def origin(self) -> str:
        self._start()
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def url(self, token: str) -> str:
        return f"{self.origin}/a/{token}"

    def _start(self) -> None:
        if self._server is not None:
            return
        bridge = self

        class Handler(_Handler):
            owner = bridge

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        threading.Thread(target=self._server.serve_forever, name="owner-bridge", daemon=True).start()

    def _expire(self) -> None:
        now = time.monotonic()
        for a in self._actions.values():
            # "sent" is never expired: the transaction may still be mined; admin.py settles it from the receipt
            if a.state not in FINAL and a.state != "sent" and now - a.created > ACTION_TTL_S:
                a.state, a.error = "expired", "Not finished in MetaMask in time."
                a.version += 1
        for t in [t for t, a in self._actions.items() if a.state in FINAL and now - a.created > 2 * ACTION_TTL_S]:
            del self._actions[t]

    def register(self, title: str, lines: list[str], tx: dict, meta: dict) -> Action:
        with self._cond:
            self._expire()
            if sum(a.state not in FINAL for a in self._actions.values()) >= MAX_OPEN_ACTIONS:
                raise ValueError("Too many owner actions are waiting for MetaMask. Finish or cancel one first.")
            a = Action(secrets.token_hex(16), title, lines, tx, meta)
            self._actions[a.token] = a
        self._start()
        return a

    def get(self, token: str) -> Action | None:
        with self._cond:
            self._expire()
            return self._actions.get(token) if isinstance(token, str) else None

    def open_logins(self) -> list[Action]:
        """Admin login (message-signing) actions still waiting."""
        with self._cond:
            self._expire()
            return [a for a in self._actions.values()
                    if a.state not in FINAL and a.meta.get("action") == "login"]

    def open_actions(self) -> list[Action]:
        """Owner TRANSACTIONS still waiting (message-signing actions, i.e. logins, are not listed)."""
        with self._cond:
            self._expire()
            return [a for a in self._actions.values() if a.state not in FINAL and "message" not in a.tx]

    def cancel(self, token: str) -> None:
        with self._cond:
            a = self._actions.get(token)
            if a and a.state not in FINAL:
                a.state, a.error = "canceled", ("Stopped watching in Iceberg. The transaction may still be mined."
                                                if a.state == "sent" else "Canceled in Iceberg.")
                a.version += 1
                self._cond.notify_all()

    def to_browser(self, token: str) -> None:
        """Move a phone action to this computer's page (the phone page is closed or unreachable)."""
        with self._cond:
            a = self._actions.get(token)
            if a and a.state not in FINAL and a.meta.get("via") == "phone":
                a.meta["via"] = "browser"
                a.version += 1
                self._cond.notify_all()

    def wait(self, token: str, seen: int, timeout: float) -> Action | None:
        """Block until the action changed since version `seen`, it is final, or `timeout` passes."""
        end = time.monotonic() + timeout
        with self._cond:
            while True:
                self._expire()
                a = self._actions.get(token)
                if a is None or a.version != seen or a.state in FINAL:
                    return a
                left = end - time.monotonic()
                if left <= 0:
                    return a
                self._cond.wait(min(left, 5.0))

    def settle(self, token: str, ok: bool, contract: str | None) -> None:
        """Result read by the ENGINE's RPC for a sent transaction (the page may be closed by then)."""
        with self._cond:
            a = self._actions.get(token)
            if a and a.state == "sent":
                a.state = "confirmed" if ok else "failed"
                a.contract = contract if ok and isinstance(contract, str) and _ADDR.fullmatch(contract) else a.contract
                a.error = None if ok else "The transaction reverted."
                a.version += 1
                self._cond.notify_all()

    # ---- page side ----
    def report(self, token: str, body: dict) -> tuple[int, str]:
        with self._cond:
            self._expire()
            a = self._actions.get(token)
            if a is None:
                return 404, "unknown action"
            state = body.get("state")
            if state not in (_NEXT_SIGN if "message" in a.tx else _NEXT).get(a.state, ()):
                return 409, f"cannot go from {a.state} to {state}"
            sig = body.get("signature")
            if state == "signed" and not (isinstance(sig, str) and _SIGNATURE.fullmatch(sig)):
                return 400, "signed needs a 65-byte signature"
            h, contract, account, error = body.get("hash"), body.get("contract"), body.get("account"), body.get("error")
            if h is not None and not (isinstance(h, str) and _HASH.fullmatch(h)):
                return 400, "bad hash"
            if state == "sent" and h is None:
                return 400, "sent needs a hash"
            if a.hash and h and h.lower() != a.hash.lower():
                return 409, "hash changed"
            for v in (contract, account):
                if v is not None and not (isinstance(v, str) and _ADDR.fullmatch(v)):
                    return 400, "bad address"
            a.state = state
            a.signature = sig if state == "signed" else a.signature
            a.hash = h or a.hash
            a.contract = contract or a.contract
            a.account = account or a.account
            a.error = "".join(c for c in error if c.isprintable())[:200] if isinstance(error, str) else None
            a.version += 1
            self._cond.notify_all()
            return 200, "ok"


class _Handler(http.server.BaseHTTPRequestHandler):
    owner: Bridge
    server_version = "iceberg"
    sys_version = ""

    def log_message(self, *_):   # the engine's stderr is the UI's log; keep it quiet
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
        """DNS rebinding: a page on another site whose name resolves to 127.0.0.1 sends its own Host header.
        Only requests addressed to this exact origin are served."""
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_address[1]}"

    def _token(self, suffix: str = "") -> str | None:
        m = re.fullmatch(r"/a/([0-9a-f]{32})" + re.escape(suffix), self.path)
        return m[1] if m else None

    def do_GET(self):
        if not self._host_ok():
            return self._send(421, "wrong host", "text/plain")
        token = self._token()
        a = self.owner.get(token) if token else None
        if a is None or a.meta.get("via") == "phone":   # a phone action has no page here
            return self._send(404, "Not found. Start the action again from Iceberg.", "text/plain; charset=utf-8")
        if a.state in FINAL:   # e.g. reloaded after closing: a page here could send a transaction nobody watches
            return self._send(410, f"This action is {a.state}. Start it again from Iceberg.", "text/plain; charset=utf-8")
        if a.state == "waiting":
            self.owner.report(token, {"state": "opened"})
        nonce = secrets.token_urlsafe(16)
        csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; "
               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self._send(200, _page(a, nonce), "text/html; charset=utf-8", {"Content-Security-Policy": csp})

    def do_POST(self):
        if not self._host_ok():
            return self._send(421, "wrong host", "text/plain")
        token = self._token("/report")
        origin = self.headers.get("Origin")
        if token is None or origin != self.owner.origin:
            return self._send(403, "forbidden", "text/plain")
        if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
            return self._send(415, "json only", "text/plain")
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if not 0 < n <= MAX_REPORT_BYTES:
            return self._send(413, "too large", "text/plain")
        try:
            body = json.loads(self.rfile.read(n))
        except ValueError:
            return self._send(400, "bad json", "text/plain")
        a = self.owner.get(token)
        if a is not None and a.meta.get("via") == "phone":   # only the phone's encrypted channel may report it
            return self._send(403, "forbidden", "text/plain")
        code, msg = self.owner.report(token, body if isinstance(body, dict) else {})
        self._send(code, msg, "text/plain")


def _page(a: Action, nonce: str) -> str:
    if "message" in a.tx:
        accounts = a.tx.get("accounts") or []
        data = json.dumps({"message": a.tx["message"], "accounts": accounts}).replace("<", "\\u003c")
        who = ("Sign with " + " or ".join(accounts) + "." if accounts
               else "The account you sign with logs in as admin.")
        return _SIGN_TEMPLATE.format(nonce=nonce, title=html.escape(a.title), message=html.escape(a.tx["message"]),
                                     who=html.escape(who), data=data, style=_STYLE.format(nonce=nonce))
    data = json.dumps({**a.tx, "title": a.title, "poll": RECEIPT_POLL_MS}).replace("<", "\\u003c")
    lines = "".join(f"<li>{html.escape(l)}</li>" for l in a.lines)
    raw = html.escape(a.tx["data"] if len(a.tx["data"]) <= 200 else a.tx["data"][:200] + f"… ({len(a.tx['data']) // 2 - 1} bytes)")
    return _TEMPLATE.format(nonce=nonce, title=html.escape(a.title), lines=lines, data=data, raw=raw,
                            to=html.escape(a.tx["to"] or "(new contract)"), style=_STYLE.format(nonce=nonce))


_STYLE = """<style nonce="{nonce}">
:root {{ color-scheme: light dark; --fg:#1f1d20; --muted:#6d6468; --bg:#f6f3f1; --card:#fff; --line:#ddd5d0; --acc:#2f6ea6; --bad:#b3261e; --ok:#2e7d4f; }}
@media (prefers-color-scheme: dark) {{ :root {{ --fg:#fecdb2; --muted:#ab8a79; --bg:#201e21; --card:#2b292d; --line:#4f474d; --acc:#7aaedc; --bad:#e06b74; --ok:#b1b695; }} }}
body {{ margin:0; padding:32px 16px; font:14px/1.5 ui-monospace, "IBM Plex Mono", monospace; color:var(--fg); background:var(--bg); }}
main {{ max-width:640px; margin:auto; }}
h1 {{ font-size:18px; margin:0 0 4px; }} .muted {{ color:var(--muted); }}
section {{ background:var(--card); border:1px solid var(--line); border-radius:4px; padding:14px 16px; margin:16px 0; }}
ul {{ margin:0; padding-left:18px; }} code {{ overflow-wrap:anywhere; font-size:12px; }} .pre {{ white-space:pre-wrap; }}
button {{ font:inherit; padding:8px 16px; border-radius:4px; border:1px solid var(--line); background:var(--card); color:var(--fg); cursor:pointer; margin-right:8px; }}
button.primary {{ background:var(--acc); border-color:var(--acc); color:var(--bg); }} button:disabled {{ opacity:.45; cursor:default; }}
#msg.bad {{ color:var(--bad); }} #msg.ok {{ color:var(--ok); }}
</style>"""


_TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Iceberg · {title}</title>
{style}</head><body><main>
<h1>◆ {title}</h1>
<p class="muted">Signed by your MetaMask owner account. Iceberg never sees that key. Compare what MetaMask shows with this page before you confirm.</p>
<section><ul>{lines}</ul></section>
<section class="muted"><div>to <code>{to}</code></div><div>data <code>{raw}</code></div></section>
<p><button id="go" class="primary">connect MetaMask and send</button><button id="no">cancel</button></p>
<p id="msg" role="status"></p>
</main>
<script nonce="{nonce}">
const A = {data};
const $ = (id) => document.getElementById(id);
const say = (t, cls) => {{ $("msg").textContent = t; $("msg").className = cls || ""; }};
const report = (body) => fetch(location.pathname + "/report", {{ method: "POST", headers: {{ "Content-Type": "application/json" }}, body: JSON.stringify(body) }}).catch(() => null);
const eth = () => {{ if (!window.ethereum) throw new Error("MetaMask was not found in this browser. Open this page in the browser where MetaMask is installed."); return window.ethereum; }};
const pad = (addr) => addr.toLowerCase().replace(/^0x/, "").padStart(64, "0");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let busy = false, sent = false;
async function go() {{
  if (busy) return; busy = true; $("go").disabled = true; $("no").disabled = true;
  try {{
    const [account] = await eth().request({{ method: "eth_requestAccounts" }});
    let chain = parseInt(await eth().request({{ method: "eth_chainId" }}), 16);
    if (chain !== A.chainId) {{
      say("Switching MetaMask to chain " + A.chainId + "…");
      await eth().request({{ method: "wallet_switchEthereumChain", params: [{{ chainId: "0x" + A.chainId.toString(16) }}] }});
      chain = parseInt(await eth().request({{ method: "eth_chainId" }}), 16);
      if (chain !== A.chainId) throw new Error("MetaMask is on chain " + chain + "; this wallet is on chain " + A.chainId + ".");
    }}
    if (A.owner && account.toLowerCase() !== A.owner.toLowerCase())
      throw new Error("Connected account " + account + " is not " + A.owner + (A.deploy ? ", the account logged in to Iceberg" : ", the wallet owner") + ". Switch accounts in MetaMask and try again.");
    const tx = {{ from: account, data: A.deploy ? A.data + pad(account) + (A.tail || "0x").slice(2) : A.data, value: A.value }};
    if (A.to) tx.to = A.to;
    say("Confirm in MetaMask…");
    const hash = await eth().request({{ method: "eth_sendTransaction", params: [tx] }});
    sent = true;
    await report({{ state: "sent", hash, account }});
    say("Sent " + hash + ". Waiting for it to be mined…");
    for (;;) {{
      await sleep(A.poll);
      let r = null;
      try {{ r = await eth().request({{ method: "eth_getTransactionReceipt", params: [hash] }}); }} catch (_) {{ continue; }}
      if (!r) continue;
      if (r.status === "0x1") {{
        await report({{ state: "confirmed", hash, account, contract: r.contractAddress || undefined }});
        say("Done. You can close this tab and go back to Iceberg.", "ok");
      }} else {{
        await report({{ state: "failed", hash, error: "The transaction reverted." }});
        say("The transaction reverted. Nothing changed. Go back to Iceberg.", "bad");
      }}
      return;
    }}
  }} catch (e) {{
    // Before a hash exists nothing was sent: report the problem and let the owner fix it and retry here.
    const text = e && e.code === 4001 ? "Rejected in MetaMask. Nothing was sent." : String(e && e.message || e).slice(0, 200);
    await report(sent ? {{ state: "failed", error: text }} : {{ state: "opened", error: text }});
    say(text, "bad");
    if (!sent) {{ $("go").disabled = false; $("no").disabled = false; busy = false; }}
  }}
}}
$("go").addEventListener("click", go);
$("no").addEventListener("click", async () => {{ await report({{ state: "rejected", error: "Canceled on the MetaMask page." }}); say("Canceled. You can close this tab.", "bad"); $("go").disabled = true; $("no").disabled = true; }});
// Closing or reloading the tab before a hash exists ends the action, so Iceberg frees its owner buttons at once
// instead of after ACTION_TTL_S. With a hash, Iceberg settles it from the receipt through its own RPC.
// keepalive lets the request outlive the page; the engine answers 409 if the action is already final.
window.addEventListener("pagehide", () => {{
  if (sent) return;
  const error = busy ? "The page was closed while MetaMask was open. If you confirmed there anyway, the transaction may still be mined."
                     : "The MetaMask page was closed. Nothing was sent.";
  fetch(location.pathname + "/report", {{ method: "POST", keepalive: true, headers: {{ "Content-Type": "application/json" }}, body: JSON.stringify({{ state: "rejected", error }}) }}).catch(() => null);
}});
</script></body></html>
"""

_SIGN_TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Iceberg · {title}</title>
{style}</head><body><main>
<h1>◆ {title}</h1>
<p class="muted">MetaMask asks you to sign the text below. A signature sends no transaction and costs nothing. Iceberg checks
that it comes from a wallet owner, then logs you in as admin. It never sees the key. The network MetaMask shows
does not matter: a signature is not sent to any chain.</p>
<p><code>{who}</code></p>
<section><code class="pre">{message}</code></section>
<p><button id="go" class="primary">connect MetaMask and sign</button><button id="no">cancel</button></p>
<p id="msg" role="status"></p>
</main>
<script nonce="{nonce}">
const A = {data};
const $ = (id) => document.getElementById(id);
const say = (t, cls) => {{ $("msg").textContent = t; $("msg").className = cls || ""; }};
const report = (body) => fetch(location.pathname + "/report", {{ method: "POST", headers: {{ "Content-Type": "application/json" }}, body: JSON.stringify(body) }}).catch(() => null);
const eth = () => {{ if (!window.ethereum) throw new Error("MetaMask was not found in this browser. Open this page in the browser where MetaMask is installed."); return window.ethereum; }};
const hex = (s) => "0x" + Array.from(new TextEncoder().encode(s), (b) => b.toString(16).padStart(2, "0")).join("");
let busy = false, done = false;
// MetaMask's account picker opens at every login, so the account is chosen now and not carried over from an
// earlier connection of this page. When A.accounts is set, an account outside it is refused before it signs.
const usable = (list) => (list || []).find((a) => !A.accounts.length || A.accounts.some((x) => x.toLowerCase() === a.toLowerCase()));
async function pick() {{
  say("Choose the account in MetaMask…");
  try {{
    await eth().request({{ method: "wallet_requestPermissions", params: [{{ eth_accounts: {{}} }}] }});
  }} catch (e) {{
    if (e && e.code === 4001) throw e;
  }}
  // MetaMask's own connect flow: the account it returns is the one it will sign for on this page.
  const list = await eth().request({{ method: "eth_requestAccounts" }});
  const account = usable(list);
  if (!account) throw new Error("MetaMask is connected with " + (list && list[0]) + ", which cannot log in. Switch to " + A.accounts.join(" or ") + " in MetaMask, then press the button again.");
  return account;
}}
async function go() {{
  if (busy) return; busy = true; $("go").disabled = true; $("no").disabled = true;
  try {{
    const account = await pick();
    say("Sign in MetaMask…");
    const signature = await eth().request({{ method: "personal_sign", params: [hex(A.message), account] }});
    done = true;
    await report({{ state: "signed", signature, account }});
    say("Signed. You can close this tab and go back to Iceberg.", "ok");
  }} catch (e) {{
    const text = e && e.code === 4001 ? "Rejected in MetaMask. You are not logged in." : String(e && e.message || e).slice(0, 400);
    await report({{ state: "opened", error: text.slice(0, 200) }});
    say(text, "bad");
    $("go").disabled = false; $("no").disabled = false; busy = false;
  }}
}}
$("go").addEventListener("click", go);
$("no").addEventListener("click", async () => {{ await report({{ state: "rejected", error: "Canceled on the MetaMask page." }}); say("Canceled. You can close this tab.", "bad"); $("go").disabled = true; $("no").disabled = true; }});
// Closing the tab before signing ends the login attempt, so Iceberg's login button is free again at once.
window.addEventListener("pagehide", () => {{
  if (done) return;
  fetch(location.pathname + "/report", {{ method: "POST", keepalive: true, headers: {{ "Content-Type": "application/json" }}, body: JSON.stringify({{ state: "rejected", error: "The MetaMask page was closed. You are not logged in." }}) }}).catch(() => null);
}});
</script></body></html>
"""


BRIDGE = Bridge()
