# TUNABLE PARAMETERS
DEFAULT_CREDENTIALS_PATH = "credentials.json"
DEFAULT_TOKEN_PATH = ".tokens/gmail_token.json"
HTTP_TIMEOUT_S = 30   # every Google request (token refresh, Gmail API): a stalled connection fails after this, it never hangs a run
EXPIRY_MARGIN_S = 60   # an access token with no refresh token that expires within this long counts as already dead
GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
DEFAULT_MOCK_EMAIL = "user@wallet.example"
SUBJECT_MATCH_WEIGHT = 3
SENDER_MATCH_WEIGHT = 2
BODY_MATCH_WEIGHT = 1

"""Gmail client connector supporting the OAuth 2.0 desktop flow, token persistence, and mock testing."""

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from collections.abc import Callable
from typing import Any, Protocol

import app_paths

from .parser import EmailMessage, parse_email_message


def _private(path: Path) -> None:
    """Owner-only permissions on a credential / token file (POSIX; Windows files inherit the user-profile ACL)."""
    if os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _at_rest_seal(text: str) -> str:
    """Default for a manager given no seal: the logged-in PC account's at-rest key (plain only when none is logged in)."""
    import at_rest
    return at_rest.seal(text)


def _at_rest_unseal(text: str) -> str:
    import at_rest
    return at_rest.unseal(text)


def installed_app_flow(credentials_path: str | Path, scopes: list[str]):
    """google_auth_oauthlib's installed-app flow whose token exchange (the POST to Google after the browser sign-in) has
    a timeout: the library passes none, so a stalled connection there would hang the connect request."""
    from google_auth_oauthlib.flow import InstalledAppFlow

    class TimedFlow(InstalledAppFlow):
        def fetch_token(self, **kwargs):
            kwargs.setdefault("timeout", HTTP_TIMEOUT_S)
            return super().fetch_token(**kwargs)

    return TimedFlow.from_client_secrets_file(str(credentials_path), scopes)


class GmailClientProtocol(Protocol):
    def search_emails(self, query: str, limit: int = 5) -> list[dict[str, Any]]: ...
    def read_email(self, email_id: str) -> dict[str, Any]: ...
    def get_profile_email(self) -> str | None: ...


class GmailOAuthManager:
    """Manages Google OAuth 2.0 flow, token storage, and lifecycle."""

    def __init__(
        self,
        credentials_path: str | Path | None = None,
        token_path: str | Path | None = None,
        *,
        seal: Callable[[str], str] | None = None,
        unseal: Callable[[str], str] | None = None,
        memory: dict[str, str] | None = None,
    ) -> None:
        """seal / unseal: applied to the token file's text on write / read (the native app passes the logged-in PC
        account's at-rest encryption, so another account's key cannot open it). unseal raises (OSError) when the
        text is not readable by the current account; the token then counts as absent. Without seal / unseal the
        at-rest key of the logged-in PC account is used (plain text only while none is logged in: CLI, tests).
        memory: a dict that holds the token text instead of the file (session-only: nothing is written to disk)."""
        self.credentials_path = Path(
            credentials_path or os.environ.get("GMAIL_CREDENTIALS_PATH") or app_paths.data(DEFAULT_CREDENTIALS_PATH)
        )
        self.token_path = Path(token_path or os.environ.get("GMAIL_TOKEN_PATH") or app_paths.data(DEFAULT_TOKEN_PATH))
        self.scopes = [GMAIL_READONLY_SCOPE]
        self._seal = seal or _at_rest_seal
        self._unseal = unseal or _at_rest_unseal
        self._memory = memory

    def has_credentials_file(self) -> bool:
        return self.credentials_path.is_file()

    def has_token_file(self) -> bool:
        return "token" in self._memory if self._memory is not None else self.token_path.is_file()

    def read_token(self) -> dict[str, Any] | None:
        """The token file's JSON, or None when it is missing, unreadable or sealed for another account."""
        try:
            if self._memory is not None:
                data = json.loads(self._memory["token"])
            else:
                data = json.loads(self._unseal(self.token_path.read_text(encoding="utf-8")))
        except (OSError, ValueError, KeyError):
            return None
        return data if isinstance(data, dict) else None

    def has_usable_token(self) -> bool:
        """The saved sign-in can still work, judged offline: it has a refresh token, or its access token has not
        expired. A token with neither (Google gave no refresh token and the hour is up) cannot be used again:
        the user must sign in once more, and the app shows "connect" instead of a connected state that fails."""
        info = self.read_token()
        if info is None:
            return False
        if info.get("refresh_token"):
            return True
        # No refresh token: only a token with a readable, future expiry counts. Anything else fails closed.
        raw = info.get("expiry")
        if not isinstance(raw, str):
            return False
        try:
            expiry = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return False
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        return bool(info.get("token")) and expiry > datetime.now(timezone.utc) + timedelta(seconds=EXPIRY_MARGIN_S)

    def load_credentials(self) -> Any | None:
        """Loads and refreshes OAuth credentials from token_path if available."""
        info = self.read_token()
        if info is None:
            return None
        try:
            from google.auth.transport.requests import Request as _Request
            from google.oauth2.credentials import Credentials

            class Request(_Request):   # the library default is 120 s per call
                def __call__(self, url, method="GET", body=None, headers=None, timeout=None, **kw):
                    return super().__call__(url, method, body, headers, timeout=HTTP_TIMEOUT_S, **kw)

            creds = Credentials.from_authorized_user_info(info, self.scopes)
            if creds and creds.expired and creds.refresh_token:
                creds.refresh(Request())
                self.save_credentials(creds)
            return creds if creds and creds.valid else None
        except Exception as e:
            from google.auth.exceptions import RefreshError
            if isinstance(e, RefreshError) and not getattr(e, "retryable", False):
                self.disconnect()   # Google refused the saved sign-in (revoked / expired): it never works again
            return None

    def save_credentials(self, creds: Any) -> None:
        """Saves credentials to token_path, creating parent directories if needed."""
        if hasattr(creds, "to_json"):
            text = creds.to_json()
        elif isinstance(creds, dict):
            text = json.dumps(creds)
        else:
            return
        if self._memory is not None:
            self._memory["token"] = text
            return
        self.token_path.parent.mkdir(parents=True, exist_ok=True)
        self.token_path.write_text(self._seal(text), encoding="utf-8")
        _private(self.token_path)

    def disconnect(self) -> bool:
        """Deletes the persisted token file. True when it is gone (also when there was none)."""
        if self._memory is not None:
            self._memory.pop("token", None)
            return True
        try:
            self.token_path.unlink()
        except FileNotFoundError:
            return True
        except OSError:
            return False
        return True

    def run_desktop_flow(self) -> Any:
        """Launches Google OAuth Desktop flow using local webserver."""
        if not self.has_credentials_file():
            raise FileNotFoundError(f"OAuth credentials file not found at {self.credentials_path}")
        flow = installed_app_flow(self.credentials_path, self.scopes)
        creds = flow.run_local_server(port=0)
        self.save_credentials(creds)
        return creds


class GmailClient:
    """Real Gmail API Client implementing GmailClientProtocol."""

    def __init__(self, credentials: Any = None, oauth_manager: GmailOAuthManager | None = None) -> None:
        self.oauth_manager = oauth_manager or GmailOAuthManager()
        self.credentials = credentials or self.oauth_manager.load_credentials()
        self._service = None

    def _get_service(self):
        if self._service is None:
            if self.credentials is None:
                self.credentials = self.oauth_manager.load_credentials()
            if self.credentials is None:
                raise PermissionError("Gmail is not connected. Authenticate via OAuth first.")
            import google_auth_httplib2
            import httplib2
            from googleapiclient.discovery import build
            http = google_auth_httplib2.AuthorizedHttp(self.credentials, http=httplib2.Http(timeout=HTTP_TIMEOUT_S))
            self._service = build("gmail", "v1", http=http, cache_discovery=False)
        return self._service

    def get_profile_email(self) -> str | None:
        try:
            service = self._get_service()
            profile = service.users().getProfile(userId="me").execute()
            return profile.get("emailAddress")
        except Exception:
            return None

    def search_emails(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        service = self._get_service()
        limit = max(1, min(limit, 20))
        resp = service.users().messages().list(userId="me", q=query, maxResults=limit).execute()
        messages_meta = resp.get("messages", [])
        results: list[dict[str, Any]] = []
        for item in messages_meta:
            msg_id = item["id"]
            raw_msg = service.users().messages().get(userId="me", id=msg_id, format="metadata",
                                                     metadataHeaders=["From", "Subject", "Date"]).execute()
            parsed = parse_email_message(msg_id, raw_msg)
            results.append({
                "email_id": parsed.email_id,
                "sender": parsed.sender,
                "subject": parsed.subject,
                "date": parsed.date,
                "snippet": parsed.snippet,
            })
        return results

    def read_email(self, email_id: str) -> dict[str, Any]:
        service = self._get_service()
        raw_msg = service.users().messages().get(userId="me", id=email_id, format="full").execute()
        parsed = parse_email_message(email_id, raw_msg)
        return parsed.to_dict()


class MockGmailClient:
    """In-memory mock Gmail client for offline testing and deterministic evaluation."""

    def __init__(self, profile_email: str = DEFAULT_MOCK_EMAIL) -> None:
        self.profile_email = profile_email
        self._emails: dict[str, EmailMessage] = {}

    def add_email(self, msg: EmailMessage | dict[str, Any] | str | bytes, email_id: str | None = None) -> str:
        eid = email_id or (getattr(msg, "email_id", None) if not isinstance(msg, (str, bytes, dict)) else None) or f"msg_{len(self._emails) + 1:03d}"
        if isinstance(msg, EmailMessage):
            parsed = msg
        else:
            parsed = parse_email_message(eid, msg)
        self._emails[eid] = parsed
        return eid

    def load_dummydata_directory(self, dir_path: str | Path) -> int:
        p = Path(dir_path)
        if not p.is_dir():
            return 0
        count = 0
        for eml in sorted(p.glob("*.eml")):
            eid = eml.stem
            self.add_email(eml.read_bytes(), email_id=eid)
            count += 1
        return count

    def get_profile_email(self) -> str:
        return self.profile_email

    @staticmethod
    def _score_msg(msg: EmailMessage, tokens: list[str]) -> int:
        score = 0
        sender_lower = msg.sender.lower()
        subject_lower = msg.subject.lower()
        body_lower = msg.body.lower()
        for t in tokens:
            t_score = 0
            if t in subject_lower:
                t_score = max(t_score, SUBJECT_MATCH_WEIGHT)
            if t in sender_lower:
                t_score = max(t_score, SENDER_MATCH_WEIGHT)
            if t in body_lower:
                t_score = max(t_score, BODY_MATCH_WEIGHT)
            score += t_score
        return score

    def search_emails(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        import email.utils
        from datetime import datetime, timezone

        def _parse_msg_date(date_str: str) -> datetime | None:
            if not date_str:
                return None
            try:
                dt = email.utils.parsedate_to_datetime(date_str)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt
            except Exception:
                return None

        def _parse_query_date(date_str: str) -> datetime | None:
            normalized = date_str.strip().replace("-", "/")
            parts = normalized.split("/")
            if len(parts) == 3:
                try:
                    return datetime(int(parts[0]), int(parts[1]), int(parts[2]), tzinfo=timezone.utc)
                except Exception:
                    return None
            return None

        def _format_result(msg: EmailMessage) -> dict[str, Any]:
            return {
                "email_id": msg.email_id,
                "sender": msg.sender,
                "subject": msg.subject,
                "date": msg.date,
                "snippet": msg.snippet,
            }

        limit = max(1, min(limit, 20))
        raw_tokens = [q for q in query.strip().split() if q]
        from_filters: list[str] = []
        subject_filters: list[str] = []
        after_dates: list[datetime] = []
        before_dates: list[datetime] = []
        free_text_tokens: list[str] = []

        for token in raw_tokens:
            token_lower = token.lower()
            if token_lower.startswith("from:"):
                val = token[5:].strip().lower()
                if val:
                    from_filters.append(val)
            elif token_lower.startswith("subject:"):
                val = token[8:].strip().lower()
                if val:
                    subject_filters.append(val)
            elif token_lower.startswith("after:"):
                d = _parse_query_date(token[6:])
                if d is not None:
                    after_dates.append(d)
            elif token_lower.startswith("before:"):
                d = _parse_query_date(token[7:])
                if d is not None:
                    before_dates.append(d)
            else:
                free_text_tokens.append(token_lower)

        candidates: list[EmailMessage] = []
        for msg in self._emails.values():
            sender_lower = msg.sender.lower()
            subject_lower = msg.subject.lower()
            date_dt = _parse_msg_date(msg.date)

            if any(f not in sender_lower for f in from_filters):
                continue
            if any(s not in subject_lower for s in subject_filters):
                continue
            if any(date_dt is None or date_dt < ad for ad in after_dates):
                continue
            if any(date_dt is None or date_dt >= bd for bd in before_dates):
                continue
            candidates.append(msg)

        if not free_text_tokens:
            return [_format_result(msg) for msg in candidates[:limit]]

        # 1. First return emails matching all tokens (AND)
        and_matches: list[EmailMessage] = []
        for msg in candidates:
            haystack = f"{msg.sender} {msg.subject} {msg.date} {msg.body}".lower()
            if all(t in haystack for t in free_text_tokens):
                and_matches.append(msg)

        if and_matches:
            and_matches.sort(key=lambda m: self._score_msg(m, free_text_tokens), reverse=True)
            return [_format_result(msg) for msg in and_matches[:limit]]

        # 2. Fall back to scoring emails by token overlap
        scored: list[tuple[int, EmailMessage]] = []
        for msg in candidates:
            s = self._score_msg(msg, free_text_tokens)
            if s >= 1:
                scored.append((s, msg))

        scored.sort(key=lambda item: item[0], reverse=True)
        return [_format_result(msg) for _, msg in scored[:limit]]

    def read_email(self, email_id: str) -> dict[str, Any]:
        if email_id not in self._emails:
            raise KeyError(f"Email with id {email_id!r} not found in mock store")
        return self._emails[email_id].to_dict()


def get_gmail_client(
    mock: bool | None = None,
    credentials_path: str | Path | None = None,
    token_path: str | Path | None = None,
) -> GmailClientProtocol | None:
    """Factory that returns an active GmailClient or MockGmailClient based on config/env."""
    force_mock = (
        mock is True
        or os.environ.get("GMAIL_MOCK_MODE", "").lower() in ("1", "true", "yes")
    )
    if force_mock:
        client = MockGmailClient()
        root = app_paths.app_root()
        dummy_dir = root / "fixtures" / "dummydata" / "emails"
        if not dummy_dir.is_dir():
            dummy_dir = root / "dummydata" / "emails"
        if dummy_dir.is_dir():
            client.load_dummydata_directory(dummy_dir)
        return client

    mgr = GmailOAuthManager(credentials_path=credentials_path, token_path=token_path)
    creds = mgr.load_credentials()
    if creds is not None:
        return GmailClient(credentials=creds, oauth_manager=mgr)
    return None
