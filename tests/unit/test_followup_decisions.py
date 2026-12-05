"""Decisions after the audit: admin idle timeout (C-V04) and no email bodies in run records (G-01).
get_balance on untrusted addresses (A-G01) is covered in tests/test_executor/test_check.py."""

# TUNABLE PARAMETERS
ADMIN = "0x" + "ab" * 20

import pytest

from agent.runlog import _jsonable, _labeled
from core import Label, Labeled
from iceberg_engine import EngineError, auth


@pytest.fixture
def admin(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(auth.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(auth, "_end_admin", lambda: setattr(auth._A, "admin", None))
    auth._A.admin, auth._A.admin_seen = ADMIN, clock[0]
    yield clock
    auth._A.admin, auth._A.admin_seen = None, 0.0


def test_admin_is_logged_out_after_the_idle_timeout(admin):
    admin[0] += auth.ADMIN_IDLE_TIMEOUT_S + 1
    assert auth.role() is None
    with pytest.raises(EngineError):
        auth.check("admin.list")


def test_admin_activity_resets_the_idle_clock(admin):
    admin[0] += auth.ADMIN_IDLE_TIMEOUT_S - 10
    auth.check("admin.list")
    admin[0] += auth.ADMIN_IDLE_TIMEOUT_S - 10
    assert auth.role() == "admin"


def test_public_ops_do_not_keep_the_admin_logged_in(admin):
    admin[0] += auth.ADMIN_IDLE_TIMEOUT_S - 10
    auth.check("status")
    admin[0] += 20
    assert auth.role() is None


EMAIL = {"email_id": "m1", "sender": "billing@acme.test", "body": "Invoice: pay 0.5 ETH to 0x52908400098527886e0f7030069857d2e4169ee7"}


def test_run_records_keep_no_email_body():
    for stored in (_labeled(Labeled(EMAIL, frozenset({Label.TOOL})))["value"], str(_jsonable({"trace": [EMAIL]}))):
        assert "Invoice" not in stored and "sha256" in stored
