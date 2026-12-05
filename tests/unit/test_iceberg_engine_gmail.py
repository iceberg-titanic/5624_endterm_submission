"""Native-engine Gmail (iceberg_engine.gmail): off / mock / live state, the client handed to runs, and the
connect refusals that need no browser. No network: the OAuth flow itself is not run here."""

# TUNABLE PARAMETERS
EXPECTED_MOCK_EMAILS = 8   # fixtures/dummydata/emails/*.eml
ALICE = "0x" + "a1" * 20   # PC account addresses (lower case, as gmail._owner returns them)
BOB = "0x" + "b2" * 20

import json

import pytest


@pytest.fixture
def gm(tmp_path, monkeypatch):
    from iceberg_engine import gmail
    monkeypatch.setenv("GMAIL_CREDENTIALS_PATH", str(tmp_path / "credentials.json"))
    monkeypatch.setenv("GMAIL_TOKEN_PATH", str(tmp_path / ".tokens" / "gmail_token.json"))
    monkeypatch.setattr(gmail, "_G", gmail._State())
    return gmail, tmp_path


def test_off_by_default_and_runs_get_no_gmail(gm):
    gmail, _ = gm
    st = gmail.op_status({}, None)
    assert st["mode"] == "off" and st["email"] is None and st["has_credentials"] is False
    assert gmail.client() is False   # not None: None would make executor/node.py look elsewhere


def test_mock_serves_the_fixture_emails(gm):
    gmail, _ = gm
    st = gmail.op_mock({"on": True}, None)
    assert st["mode"] == "mock" and st["mock_emails"] == EXPECTED_MOCK_EMAILS
    c = gmail.client()
    hits = c.search_emails("invoice")
    assert hits and c.read_email(hits[0]["email_id"])["body"]
    assert gmail.op_mock({"on": False}, None)["mode"] == "off"
    with pytest.raises(gmail.EngineError):
        gmail.op_mock({"on": "yes"}, None)


@pytest.fixture
def owner(gm, monkeypatch):
    """Who is logged in, for iceberg_engine.gmail: set who["owner"]; a PC account is unlocked in at_rest too."""
    import secrets

    import at_rest
    gmail, _ = gm
    who = {"owner": None}
    keys = {}

    def login(address):
        keys.setdefault(address, secrets.token_bytes(32))
        if address.startswith("wallet:"):
            at_rest.lock()
        else:
            at_rest.unlock(address, keys[address])
        gmail.on_logout()
        who["owner"] = address

    def logout():
        at_rest.lock()
        gmail.on_logout()
        who["owner"] = None

    monkeypatch.setattr(gmail, "_owner", lambda: who["owner"])
    yield login, logout
    at_rest.lock()


TOKEN = {"token": "SECRET-ACCESS", "refresh_token": "SECRET-REFRESH", "client_id": "c", "client_secret": "s"}


def test_saved_token_means_live_and_disconnect_deletes_it(gm, owner):
    gmail, tmp = gm
    login, _ = owner
    login(ALICE)
    gmail._manager(ALICE).save_credentials(TOKEN)   # what gmail.connect stores after the browser sign-in
    token = gmail._token_path(ALICE)
    assert token.parent == tmp / ".tokens" and token.name != "gmail_token.json"
    assert gmail.op_status({}, None)["mode"] == "live"
    assert gmail.client()._c is None   # nothing loaded (no Google refresh) until a Gmail tool runs
    assert gmail.op_mock({"on": True}, None)["mode"] == "mock"   # mock wins while on; the token stays
    assert token.is_file()
    gmail.op_mock({"on": False}, None)
    assert gmail.op_disconnect({}, None)["mode"] == "off"
    assert not token.exists()


def test_token_is_sealed_with_the_account_key(gm, owner):
    import at_rest
    gmail, _ = gm
    login, _ = owner
    login(ALICE)
    gmail._manager(ALICE).save_credentials(TOKEN)
    raw = gmail._token_path(ALICE).read_text(encoding="utf-8")
    assert at_rest.is_sealed(raw) and "SECRET" not in raw
    assert gmail._manager(ALICE).read_token()["refresh_token"] == "SECRET-REFRESH"


def test_next_account_cannot_use_the_previous_accounts_gmail(gm, owner):
    """The reported leak: A connects, logs out, B logs in, B's runs must not read A's mailbox."""
    import shutil
    gmail, _ = gm
    login, logout = owner
    login(ALICE)
    gmail._manager(ALICE).save_credentials(TOKEN)
    logout()
    assert gmail.op_status({}, None)["mode"] == "off" and gmail.client() is False
    login(BOB)
    st = gmail.op_status({}, None)
    assert st["mode"] == "off" and st["email"] is None and gmail.client() is False
    # even A's file copied to B's name does not open: it is sealed with A's key
    shutil.copy(gmail._token_path(ALICE), gmail._token_path(BOB))
    assert gmail.op_status({}, None)["mode"] == "off" and gmail.client() is False
    # B disconnecting removes only B's file; A finds its own Gmail again at its next login
    gmail.op_disconnect({}, None)
    assert gmail._token_path(ALICE).is_file()
    login(ALICE)
    assert gmail.op_status({}, None)["mode"] == "live"


def test_a_run_started_by_one_account_stops_reading_after_a_switch(gm, owner):
    gmail, _ = gm
    login, _ = owner
    login(ALICE)
    gmail._manager(ALICE).save_credentials(TOKEN)
    lazy = gmail.client()
    login(BOB)
    with pytest.raises(PermissionError):
        lazy.search_emails("invoice")


def test_plain_file_at_an_accounts_path_is_not_trusted(gm, owner):
    gmail, _ = gm
    login, _ = owner
    login(ALICE)
    path = gmail._token_path(ALICE)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(TOKEN), encoding="utf-8")   # not written by this app for this account
    assert gmail.op_status({}, None)["mode"] == "off"


def test_legacy_machine_wide_token_is_ignored_and_disconnect_removes_it(gm, owner):
    gmail, tmp = gm
    login, _ = owner
    legacy = tmp / ".tokens" / "gmail_token.json"
    legacy.parent.mkdir()
    legacy.write_text(json.dumps(TOKEN), encoding="utf-8")
    login(ALICE)
    st = gmail.op_status({}, None)
    assert st["mode"] == "off" and st["legacy_token"] is True and gmail.client() is False
    assert gmail.op_disconnect({}, None)["legacy_token"] is False
    assert not legacy.exists()


def test_session_wallet_without_a_pc_account_has_its_own_token(gm, owner):
    gmail, _ = gm
    login, _ = owner
    login("wallet:w1")
    gmail._manager("wallet:w1").save_credentials(TOKEN)
    assert gmail.op_status({}, None)["mode"] == "live"
    login("wallet:w2")
    assert gmail.op_status({}, None)["mode"] == "off" and gmail.client() is False


def test_nobody_logged_in_means_no_gmail(gm, owner):
    gmail, tmp = gm
    (tmp / "credentials.json").write_text(json.dumps({"installed": {"client_id": "x"}}), encoding="utf-8")
    st = gmail.op_status({}, None)
    assert st["mode"] == "off" and st["token_path"] is None and gmail.client() is False
    with pytest.raises(gmail.EngineError) as e:
        gmail.op_connect({}, lambda ev: None)
    assert e.value.code == "login_required" and not gmail._G.connect_lock.locked()


@pytest.mark.parametrize("content, code", [
    (None, "no_credentials"),
    ({"web": {"client_id": "x"}}, "web_client"),
    ({"something": 1}, "bad_credentials"),
])
def test_connect_refuses_without_a_desktop_client(gm, content, code):
    gmail, tmp = gm
    if content is not None:
        (tmp / "credentials.json").write_text(json.dumps(content), encoding="utf-8")
    with pytest.raises(gmail.EngineError) as e:
        gmail.op_connect({}, lambda ev: None)
    assert e.value.code == code
    assert not gmail._G.connect_lock.locked()


def test_status_never_contains_the_token(gm):
    gmail, tmp = gm
    token = tmp / ".tokens" / "gmail_token.json"
    token.parent.mkdir()
    token.write_text(json.dumps({"token": "SECRET-ACCESS", "refresh_token": "SECRET-REFRESH"}), encoding="utf-8")
    assert "SECRET" not in json.dumps(gmail.op_status({}, None))


def test_execute_passes_the_engine_choice_to_the_graph(gm, monkeypatch):
    import iceberg_engine
    from agent import graph
    gmail, _ = gm
    seen = []

    def fake_build(**kw):
        seen.append(kw.get("gmail_client"))
        raise RuntimeError("stop here")

    import bridge
    monkeypatch.setattr(graph, "build_graph", fake_build)
    monkeypatch.setattr(bridge, "CedarConnector", lambda *a, **k: None)
    monkeypatch.setattr(iceberg_engine._payments, "enabled", lambda: False)
    monkeypatch.setattr(iceberg_engine._S, "demo_wallet", True)     # no session login in this test
    monkeypatch.setattr(iceberg_engine, "_require_security_module", lambda: type("SM", (), {"approved_tickets": []})())
    for mock in (False, True):
        gmail.op_mock({"on": mock}, None)
        with pytest.raises(iceberg_engine.EngineError):
            iceberg_engine.execute([], lambda ev: None)
    assert seen[0] is False and seen[1] is gmail._G.mock_client


# ---- gmail.import_credentials (the in-app guide's file picker) ----

def _client_file(tmp_path, body, name="client_secret_x.json"):
    f = tmp_path / "downloads" / name
    f.parent.mkdir(exist_ok=True)
    f.write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")
    return f


def test_import_copies_a_desktop_client_to_the_credentials_path(gm):
    gmail, tmp = gm
    src = _client_file(tmp, {"installed": {"client_id": "x.apps.googleusercontent.com", "client_secret": "s"}})
    st = gmail.op_import_credentials({"path": str(src)}, None)
    assert st["has_credentials"] and st["client_type"] == "installed"
    assert (tmp / "credentials.json").read_bytes() == src.read_bytes()
    assert not (tmp / "credentials.json.partial").exists()


@pytest.mark.parametrize("body,code", [
    ({"web": {"client_id": "x", "client_secret": "s"}}, "web_client"),
    ({"installed": {"client_id": "x"}}, "bad_credentials"),
    ("not json", "bad_credentials"),
    ([1, 2], "bad_credentials"),
])
def test_import_refuses_a_wrong_file_and_keeps_the_old_one(gm, body, code):
    gmail, tmp = gm
    (tmp / "credentials.json").write_text("old", encoding="utf-8")
    with pytest.raises(gmail.EngineError) as e:
        gmail.op_import_credentials({"path": str(_client_file(tmp, body))}, None)
    assert e.value.code == code
    assert (tmp / "credentials.json").read_text(encoding="utf-8") == "old"


def test_import_refuses_a_missing_or_huge_file(gm):
    gmail, tmp = gm
    with pytest.raises(gmail.EngineError):
        gmail.op_import_credentials({"path": str(tmp / "nope.json")}, None)
    with pytest.raises(gmail.EngineError):
        gmail.op_import_credentials({}, None)
    big = _client_file(tmp, " " * (gmail.CREDENTIALS_MAX_BYTES + 1))
    with pytest.raises(gmail.EngineError, match="too big"):
        gmail.op_import_credentials({"path": str(big)}, None)
    assert not (tmp / "credentials.json").exists()


def test_session_wallet_token_is_never_written_to_disk(gm, owner):
    gmail, tmp = gm
    login, logout = owner
    login("wallet:w1")
    mgr = gmail._manager("wallet:w1")
    mgr.save_credentials(TOKEN)
    assert gmail.op_status({}, None)["mode"] == "live" and gmail.op_status({}, None)["token_path"] is None
    assert not (tmp / ".tokens").exists() and "SECRET" not in json.dumps(gmail.op_status({}, None))
    assert gmail._manager("wallet:w1").read_token()["refresh_token"] == "SECRET-REFRESH"   # same session: kept in memory
    logout()
    login("wallet:w1")
    assert gmail.op_status({}, None)["mode"] == "off"   # session over: the token is gone
    mgr.save_credentials(TOKEN)
    assert gmail.op_disconnect({}, None)["mode"] == "off"


def test_standalone_manager_seals_with_the_account_key_when_one_is_unlocked(tmp_path, owner, gm):
    import at_rest
    from integrations.gmail.client import GmailOAuthManager
    login, _ = owner
    path = tmp_path / "tok.json"
    login(ALICE)
    GmailOAuthManager(token_path=path).save_credentials(TOKEN)
    assert at_rest.is_sealed(path.read_text(encoding="utf-8")) and "SECRET" not in path.read_text(encoding="utf-8")
    assert GmailOAuthManager(token_path=path).read_token()["token"] == "SECRET-ACCESS"
    login(BOB)
    assert GmailOAuthManager(token_path=path).read_token() is None   # another account cannot open it


def _pending(tmp):
    f = tmp / ".tokens" / ".gmail_oauth_pending.json"
    f.parent.mkdir(exist_ok=True)
    f.write_text(json.dumps({"gmail_oauth:x": {"state": "s"}}), encoding="utf-8")
    return f


def test_leftover_oauth_pending_file_is_removed_after_a_failed_connect(gm, owner, monkeypatch):
    gmail, tmp = gm
    login, _ = owner
    login(ALICE)
    (tmp / "credentials.json").write_text(json.dumps({"installed": {"client_id": "x"}}), encoding="utf-8")
    pending = _pending(tmp)

    class Flow:
        def run_local_server(self, **kw):
            assert not pending.exists()   # also cleared when the sign-in starts
            raise TimeoutError

    from google_auth_oauthlib.flow import InstalledAppFlow
    monkeypatch.setattr(InstalledAppFlow, "from_client_secrets_file", classmethod(lambda cls, *a, **k: Flow()))
    pending.write_text("{}", encoding="utf-8")
    with pytest.raises(gmail.EngineError) as e:
        gmail.op_connect({}, lambda ev: None)
    assert e.value.code == "gmail_failed" and not pending.exists() and not gmail._G.connect_lock.locked()


def test_disconnect_removes_a_leftover_oauth_pending_file(gm, owner):
    gmail, tmp = gm
    login, _ = owner
    login(ALICE)
    pending = _pending(tmp)
    gmail.op_disconnect({}, None)
    assert not pending.exists()


def test_saved_sign_in_that_cannot_be_refreshed_reads_as_off(gm, owner):
    """After a restart the access token is gone and a token without a refresh token cannot be renewed: the tray must
    offer "connect", not show a connected state whose runs fail."""
    gmail, _ = gm
    login, _ = owner
    login(ALICE)
    mgr = gmail._manager(ALICE)
    dead = {"token": "SECRET-ACCESS", "expiry": "2020-01-01T00:00:00Z"}
    mgr.save_credentials(dead)
    assert gmail.op_status({}, None)["mode"] == "off" and gmail.client() is False
    mgr.save_credentials({**dead, "refresh_token": "SECRET-REFRESH"})
    assert gmail.op_status({}, None)["mode"] == "live"
    mgr.save_credentials({"token": "SECRET-ACCESS", "expiry": "2999-01-01T00:00:00Z"})
    assert gmail.op_status({}, None)["mode"] == "live"


def test_refused_refresh_removes_the_dead_token(gm, owner, monkeypatch):
    from google.auth.exceptions import RefreshError
    from google.oauth2.credentials import Credentials
    gmail, _ = gm
    login, _ = owner
    login(ALICE)
    mgr = gmail._manager(ALICE)
    mgr.save_credentials({**TOKEN, "expiry": "2020-01-01T00:00:00Z"})
    err = {"e": RefreshError("invalid_grant", retryable=True)}

    def refuse(self, request):
        raise err["e"]

    monkeypatch.setattr(Credentials, "refresh", refuse)
    assert mgr.load_credentials() is None and mgr.has_token_file()   # a transient error keeps the sign-in
    err["e"] = RefreshError("invalid_grant", retryable=False)
    assert mgr.load_credentials() is None and not mgr.has_token_file()
    assert gmail.op_status({}, None)["mode"] == "off"


def test_connect_asks_google_for_a_refresh_token(gm, owner, monkeypatch):
    gmail, tmp = gm
    login, _ = owner
    login(ALICE)
    (tmp / "credentials.json").write_text(json.dumps({"installed": {"client_id": "x"}}), encoding="utf-8")
    seen = {}

    class Flow:
        def run_local_server(self, **kw):
            seen.update(kw)
            raise TimeoutError

    from google_auth_oauthlib.flow import InstalledAppFlow
    monkeypatch.setattr(InstalledAppFlow, "from_client_secrets_file", classmethod(lambda cls, *a, **k: Flow()))
    with pytest.raises(gmail.EngineError):
        gmail.op_connect({}, lambda ev: None)
    assert seen["prompt"] == "consent"


@pytest.mark.parametrize("expiry", [None, 1893456000, ["2999-01-01T00:00:00Z"], {"x": 1}, "tomorrow", "", True])
def test_token_without_refresh_token_and_unreadable_expiry_is_not_usable(gm, owner, expiry):
    gmail, _ = gm
    login, _ = owner
    login(ALICE)
    token = {"token": "SECRET-ACCESS"} if expiry is None else {"token": "SECRET-ACCESS", "expiry": expiry}
    gmail._manager(ALICE).save_credentials(token)
    assert gmail._manager(ALICE).has_usable_token() is False
    assert gmail.op_status({}, None)["mode"] == "off"
    gmail._manager(ALICE).save_credentials({**token, "expiry": "2999-01-01T00:00:00Z"})
    assert gmail._manager(ALICE).has_usable_token() is True


def test_oauth_token_exchange_has_a_timeout(tmp_path, monkeypatch):
    from google_auth_oauthlib.flow import InstalledAppFlow
    from integrations.gmail import client
    creds = tmp_path / "credentials.json"
    creds.write_text(json.dumps({"installed": {"client_id": "x", "client_secret": "y", "auth_uri": "https://a.test/auth",
                                               "token_uri": "https://a.test/token", "redirect_uris": ["http://localhost"]}}), encoding="utf-8")
    flow = client.installed_app_flow(creds, ["https://www.googleapis.com/auth/gmail.readonly"])
    assert isinstance(flow, InstalledAppFlow)
    seen = {}
    monkeypatch.setattr(flow.oauth2session, "fetch_token", lambda url, **kw: seen.update(kw) or {"access_token": "t"})
    flow.fetch_token(code="abc")
    assert seen["timeout"] == client.HTTP_TIMEOUT_S == 30
    flow.fetch_token(code="abc", timeout=5)   # an explicit value is not overridden
    assert seen["timeout"] == 5
