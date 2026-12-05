"""Add src/ to sys.path so tests can import packages."""

import sys
from pathlib import Path

SRC_ROOT = (Path(__file__).parent.parent.parent / "source") / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

# The code lives in <repo>/source; tests import `fixtures.*` (a package there) as they did from the old repo root.
CODE_ROOT = Path(__file__).parent.parent.parent / "source"
if str(CODE_ROOT) not in sys.path:
    sys.path.insert(0, str(CODE_ROOT))

FIXTURES = (Path(__file__).parent.parent.parent / "source") / "fixtures"
if str(FIXTURES) not in sys.path:
    sys.path.insert(0, str(FIXTURES))

# Tests never read or write the real signer data (signer_data/policy_wallet): the active wallet's address book,
# audit log and profiles would otherwise leak into results. A test that needs wallets sets its own folder.
import os
import tempfile

os.environ.setdefault("ICEBERG_SESSION_ROOT", tempfile.mkdtemp(prefix="iceberg-test-signer-"))
# A wallet login warms the local RPC Handler (iceberg_engine.warmup); tests never reach the developer's running one.
os.environ["ICEBERG_NO_HANDLER_WARMUP"] = "1"

import pytest


@pytest.fixture(autouse=True)
def _at_rest_locked():
    """No PC account's data key leaks from one test into the next (writes would be sealed with it)."""
    import at_rest
    at_rest.lock()
    yield
    at_rest.lock()

@pytest.fixture(autouse=True)
def _isolate_runs_dir(monkeypatch, tmp_path):
    """No test writes a run record into the real runs/ folder (a run that stops early still saves one). A test that
    needs its own folder sets runlog.RUNS_DIR itself, after this."""
    from agent import runlog
    monkeypatch.setattr(runlog, "RUNS_DIR", tmp_path / "runs")


@pytest.fixture(autouse=True)
def _isolate_gmail_defaults(monkeypatch, tmp_path):
    """No test reads or refreshes the real Gmail token or OAuth client: the default paths point at nothing."""
    monkeypatch.setenv("GMAIL_TOKEN_PATH", str(tmp_path / "nonexistent_gmail_token.json"))
    monkeypatch.setenv("GMAIL_CREDENTIALS_PATH", str(tmp_path / "nonexistent_credentials.json"))
