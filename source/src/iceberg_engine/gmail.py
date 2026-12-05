# TUNABLE PARAMETERS
OAUTH_TIMEOUT_S = 180            # gmail.connect waits this long for the browser sign-in, then gives up
CREDENTIALS_FILE = "credentials.json"            # OAuth client (Desktop type), relative to the repo root
TOKEN_FILE = ".tokens/gmail_token.json"         # legacy machine-wide token; per-account files sit next to it
OWNER_TAG_CHARS = 16                             # hex chars of the owner hash in a per-account token file name
LEGACY_PENDING_FILE = ".gmail_oauth_pending.json"   # login state of the removed web OAuth flow, next to the token files; nothing writes it now
MOCK_EMAIL_DIR = "fixtures/dummydata/emails"     # mock mode serves these .eml files
MOCK_PROFILE_EMAIL = "mock-user@wallet.example"
CREDENTIALS_MAX_BYTES = 64 * 1024                # gmail.import_credentials refuses bigger files (a client file is ~0.5 KB)

"""Gmail for the native app: read-only Gmail tools (search_emails, read_email) for the planner.

Three states, shown in the composer:
  live  a token from a past sign-in of the CURRENT owner exists; runs read that mailbox through Google's API.
  mock  the dummy .eml fixtures; nothing leaves the machine.
  off   neither; the Gmail tools report "not connected".

The owner is the logged-in PC account (iceberg_engine.auth), or, with no PC account, the logged-in session wallet.
Each owner has its own token file, gmail_token.<sha256(owner)[:OWNER_TAG_CHARS]>.json next to TOKEN_FILE, and for a
PC account its text is sealed with that account's at-rest key (at_rest.seal). A session wallet without a PC account
has no key to seal with, so its token is kept in memory only (gone at logout or restart; connect again). So after a logout or account switch the
next user neither finds the file under their name nor could open it: Gmail shows "off" until they connect their own.
The same account logging in again finds its token and is "live" again.

Legacy: a TOKEN_FILE written before this (one file for the whole machine) is never read: it cannot tell whose mailbox
it opens. Each user connects Gmail once more; gmail.disconnect also deletes the legacy file.

gmail.connect runs Google's installed-app OAuth flow: a one-shot HTTP server on 127.0.0.1 at a random
port catches the redirect, the system browser does the sign-in. That only works with a "Desktop app"
OAuth client; a "Web application" client is refused with an explanation.
The token never reaches the UI or the run record; only the account address is shown.
"""

import hashlib
import json
import os
import threading
from pathlib import Path

import app_paths

from . import EngineError

REPO_ROOT = app_paths.app_root()   # shipped mock mailbox
DATA_ROOT = app_paths.data_root()   # credentials.json and tokens


class _State:
    def __init__(self):
        self.lock = threading.Lock()
        self.connect_lock = threading.Lock()   # one browser sign-in at a time
        self.mock = False
        self.mock_client = None
        self.mock_count = 0
        self.email: str | None = None          # known after a sign-in in this session; not stored on disk
        self.mem_tokens: dict[str, dict[str, str]] = {}   # "wallet:<id>" owner -> its session-only token (never on disk)


_G = _State()


def _paths() -> tuple[Path, Path]:
    """Credentials file and the legacy machine-wide token file: GMAIL_CREDENTIALS_PATH / GMAIL_TOKEN_PATH, else the
    data-dir defaults (the repo root in a checkout). Per-owner token files are named after the legacy one (_token_path)."""
    creds = Path(os.environ.get("GMAIL_CREDENTIALS_PATH") or DATA_ROOT / CREDENTIALS_FILE)
    token = Path(os.environ.get("GMAIL_TOKEN_PATH") or DATA_ROOT / TOKEN_FILE)
    return creds, token


def _owner() -> str | None:
    """Whose Gmail connection applies now: the logged-in PC account's address (lower case), else "wallet:<id>" of the
    logged-in session wallet (no PC account), else None (nobody: no Gmail)."""
    from . import auth
    if auth._A.account:
        return auth._A.account.lower()
    sid = auth.session_id()
    return f"wallet:{sid}" if sid else None


def _token_path(owner: str) -> Path:
    _, legacy = _paths()
    tag = hashlib.sha256(b"iceberg-gmail|" + owner.encode("utf-8")).hexdigest()[:OWNER_TAG_CHARS]
    return legacy.with_name(f"{legacy.stem}.{tag}{legacy.suffix}")


def _sealing(owner: str):
    """(seal, unseal) for the owner's token text. A PC account: its at-rest key, and only while that account is the
    one unlocked (otherwise writing refuses and reading finds nothing). A session wallet without a PC account has no
    key to seal with: (None, None), and _manager keeps its token in memory instead of a plain file."""
    if owner.startswith("wallet:"):
        return None, None
    import at_rest

    def seal(text: str) -> str:
        if not at_rest.unlocked_for(owner):
            raise EngineError("login_required", "Log in to your PC account again to connect Gmail.")
        return at_rest.seal(text)

    def unseal(text: str) -> str:
        if not at_rest.unlocked_for(owner) or not at_rest.is_sealed(text):
            raise at_rest.Locked("not this account's Gmail token")   # a plain file here was not written by us
        return at_rest.unseal(text)

    return seal, unseal


def _manager(owner: str):
    from integrations.gmail.client import GmailOAuthManager
    creds, _ = _paths()
    seal, unseal = _sealing(owner)
    memory = _G.mem_tokens.setdefault(owner, {}) if owner.startswith("wallet:") else None
    return GmailOAuthManager(credentials_path=creds, token_path=_token_path(owner), seal=seal, unseal=unseal, memory=memory)


def _drop_legacy_pending() -> None:
    """Delete the login-state file of the old web OAuth flow (it held the pending OAuth state, 10 min lived, and was
    never removed). Called at every connect start / end and disconnect: whatever the outcome, no such file stays."""
    _, legacy = _paths()
    try:
        legacy.with_name(LEGACY_PENDING_FILE).unlink()
    except OSError:
        pass


def _connected(owner: str | None) -> bool:
    """The owner has a token this process can open and that can still work (a file sealed for another account reads
    as absent; one with no refresh token and an expired access token is as good as absent)."""
    return owner is not None and _manager(owner).has_usable_token()


def _client_type(path: Path) -> str | None:
    """"installed" (Desktop app), "web", "invalid", or None when the file is missing."""
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "invalid"
    if isinstance(data, dict):
        for kind in ("installed", "web"):
            if isinstance(data.get(kind), dict):
                return kind
    return "invalid"


def _shown(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(DATA_ROOT.resolve()))
    except ValueError:
        return str(path)


def _mode(owner: str | None) -> str:
    if _G.mock:
        return "mock"
    return "live" if _connected(owner) else "off"


def client():
    """What execute() passes to the graph: a Gmail client, or False for "no Gmail" (never the
    process-wide fallback in executor/node.py, which reads other files and GMAIL_MOCK_MODE)."""
    with _G.lock:
        if _G.mock:
            return _mock_client()
        owner = _owner()
        if not _connected(owner):
            return False
    return _Lazy(owner)


class _Lazy:
    """The real client, built on the first Gmail tool call. GmailClient() loads the token and may refresh it at
    Google, so a run that never reads email makes no Google request. Bound to the owner the run started under: if
    that account logs out mid-run, the sealed token no longer opens and the tool reports "not connected"."""

    def __init__(self, owner: str):
        self._owner = owner
        self._c = None

    def _client(self):
        if self._c is None:
            if _owner() != self._owner:
                raise PermissionError("Gmail is not connected for the account logged in now.")
            from integrations.gmail.client import GmailClient
            self._c = GmailClient(oauth_manager=_manager(self._owner))
        return self._c

    def search_emails(self, query: str, limit: int = 5):
        return self._client().search_emails(query, limit)

    def read_email(self, email_id: str):
        return self._client().read_email(email_id)

    def get_profile_email(self):
        return self._client().get_profile_email()


def _mock_client():
    if _G.mock_client is None:
        from integrations.gmail.client import MockGmailClient
        c = MockGmailClient(profile_email=MOCK_PROFILE_EMAIL)
        _G.mock_count = c.load_dummydata_directory(REPO_ROOT / MOCK_EMAIL_DIR)
        _G.mock_client = c
    return _G.mock_client


def on_logout() -> None:
    """A logout / account switch: the next user starts with Gmail mock mode off and no account shown. The token
    stays on disk under the previous owner's name, sealed with that account's key: the next user cannot use it, and
    the same account finds it again at its next login. gmail.disconnect deletes it."""
    with _G.lock:
        _G.mock, _G.mock_client, _G.mock_count, _G.email = False, None, 0, None
        _G.mem_tokens.clear()   # a session wallet's token ends with its session


# ---------------------------------------------------------------- ops

def op_status(params: dict, event) -> dict:
    creds, legacy = _paths()
    with _G.lock:
        owner = _owner()
        mode = _mode(owner)
        email = MOCK_PROFILE_EMAIL if mode == "mock" else (_G.email if mode == "live" else None)
        n_mock = _G.mock_count if mode == "mock" else None
    return {"mode": mode, "email": email, "mock_emails": n_mock,
            "has_credentials": creds.is_file(), "client_type": _client_type(creds),
            "credentials_path": _shown(creds),
            "token_path": _shown(_token_path(owner)) if owner and not owner.startswith("wallet:") else None,
            "legacy_token": legacy.is_file(),   # an old machine-wide token: ignored, removed by gmail.disconnect
            "connecting": _G.connect_lock.locked()}


def op_mock(params: dict, event) -> dict:
    on = params.get("on")
    if not isinstance(on, bool):
        raise EngineError("bad_request", "on must be true or false")
    with _G.lock:
        _G.mock = on
        if on:
            _mock_client()
    return op_status({}, event)


def op_connect(params: dict, event) -> dict:
    """Browser sign-in. Blocks this request (not the engine) until Google redirects back or OAUTH_TIMEOUT_S."""
    creds, _ = _paths()
    kind = _client_type(creds)
    if kind is None:
        raise EngineError("no_credentials", f"No OAuth client file at {_shown(creds)}. Choose one in the Gmail line"
                                             " (its steps say how to make it), or see SETUP.md, Gmail.")
    if kind == "web":
        raise EngineError("web_client", "credentials.json is a 'Web application' client. The app needs"
                                        " a 'Desktop app' OAuth client: create one and replace the file.")
    if kind != "installed":
        raise EngineError("bad_credentials", f"{_shown(creds)} is not a Google OAuth client file.")
    owner = _owner()
    if owner is None:
        raise EngineError("login_required", "Log in first: Gmail is connected for the account that is logged in.")
    if not _G.connect_lock.acquire(blocking=False):
        raise EngineError("busy", "a Gmail sign-in is already waiting in the browser")
    _drop_legacy_pending()
    try:
        from integrations.gmail.client import GmailClient, installed_app_flow

        mgr = _manager(owner)
        event({"stage": "gmail_browser"})
        flow = installed_app_flow(creds, mgr.scopes)   # its token exchange has a timeout (client.HTTP_TIMEOUT_S)
        try:
            token = flow.run_local_server(host="localhost", bind_addr="127.0.0.1", port=0,
                                          open_browser=True, timeout_seconds=OAUTH_TIMEOUT_S,
                                          prompt="consent")   # without it Google may omit the refresh token on a repeat sign-in
        except Exception as e:   # noqa: BLE001 - timeout surfaces as an AttributeError inside the library
            raise EngineError("gmail_failed", f"Gmail sign-in did not finish ({type(e).__name__}). "
                                              f"Try again and complete it within {OAUTH_TIMEOUT_S} s.") from None
        if _owner() != owner:   # logged out / switched while the browser sign-in was open: keep nothing
            raise EngineError("refused", "The account changed during the Gmail sign-in, so it was not saved.")
        mgr.save_credentials(token)
        try:
            os.chmod(mgr.token_path, 0o600)
        except OSError:
            pass   # Windows: the folder inherits the user profile ACL
        email = GmailClient(credentials=token, oauth_manager=mgr).get_profile_email()
        with _G.lock:
            _G.email = email
            _G.mock = False
    finally:
        _drop_legacy_pending()
        _G.connect_lock.release()
    return op_status({}, event)


def op_import_credentials(params: dict, event) -> dict:
    """Copy the OAuth client file the user picked in the app (the in-app Gmail guide) to the credentials path in the
    data dir. Only a Desktop-app client is accepted, so a wrong download is refused here, before any browser opens."""
    src = params.get("path")
    if not isinstance(src, str) or not src:
        raise EngineError("bad_request", "path must be the file to import")
    src_path = Path(src)
    try:
        if src_path.stat().st_size > CREDENTIALS_MAX_BYTES:
            raise EngineError("bad_credentials", f"{src_path.name} is too big to be a Google OAuth client file.")
        raw = src_path.read_bytes()
    except OSError as e:
        raise EngineError("bad_request", f"could not read {src_path.name}: {e.strerror or e}") from None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise EngineError("bad_credentials", f"{src_path.name} is not a Google OAuth client file.") from None
    client = data.get("installed") if isinstance(data, dict) else None
    if isinstance(data, dict) and isinstance(data.get("web"), dict):
        raise EngineError("web_client", f"{src_path.name} is a 'Web application' client. Create a 'Desktop app'"
                                        " OAuth client and choose its file.")
    if not (isinstance(client, dict) and client.get("client_id") and client.get("client_secret")):
        raise EngineError("bad_credentials", f"{src_path.name} is not a Google OAuth client file.")
    creds, _ = _paths()
    creds.parent.mkdir(parents=True, exist_ok=True)
    tmp = creds.with_name(creds.name + ".partial")
    tmp.write_bytes(raw)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass   # Windows: the folder inherits the user profile ACL
    os.replace(tmp, creds)
    return op_status({}, event)


def op_disconnect(params: dict, event) -> dict:
    """Delete the current owner's local token, and the legacy machine-wide one if it is still there. Access stays
    granted at Google until revoked at myaccount.google.com (revoking is a network call: not done here)."""
    from integrations.gmail.client import GmailOAuthManager
    owner = _owner()
    creds, legacy = _paths()
    with _G.lock:
        targets = [GmailOAuthManager(credentials_path=creds, token_path=legacy)]
        if owner is not None:
            targets.insert(0, _manager(owner))
        for mgr in targets:
            if not mgr.disconnect():
                raise EngineError("gmail_failed", f"could not delete {_shown(mgr.token_path)}")
        _G.email = None
    _drop_legacy_pending()
    return op_status({}, event)


OPS = {
    "gmail.status": op_status,
    "gmail.mock": op_mock,
    "gmail.connect": op_connect,
    "gmail.disconnect": op_disconnect,
    "gmail.import_credentials": op_import_credentials,
}
