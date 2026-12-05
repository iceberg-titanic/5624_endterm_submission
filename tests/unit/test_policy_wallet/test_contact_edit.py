"""Address-book edits from a request (session wallet): who may supply each value, the approval card's ticks, the
verifier's one-change rule, and the write after approval."""

# TUNABLE PARAMETERS
ADDR = "0x52908400098527886e0f7030069857d2e4169ee7"
PID = "w1"

import pytest

from core import Label, Labeled, Segment, Source, parse_address
from core.segments import ExecResult, ExtractionRecord, ToolCall
from executor.check import Allowed, Denied, check
from executor.node import QLLM_ACK_CODE, qllm_source_flag
from policy_wallet import contact_edit, profiles


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(profiles, "folder", lambda pid: tmp_path)
    (tmp_path / "contacts.json").write_text('{"contacts": {}}', encoding="utf-8")
    return tmp_path


def _args(name_labels, addr_labels):
    return {"name": Labeled("acme", frozenset(name_labels)), "address": Labeled(parse_address(ADDR), frozenset(addr_labels))}


# ---- who may supply the values --------------------------------------------------------------------------------

def test_typed_name_and_address_are_allowed():
    assert isinstance(check("save_contact", _args({Label.USER}, {Label.USER}), frozenset(), approval=True), Allowed)


@pytest.mark.parametrize("src", [Label.DOCUMENT, Label.PASTED, Label.UNTRUSTED_EMAIL])
def test_raw_untrusted_address_is_denied(src):
    assert isinstance(check("save_contact", _args({Label.USER}, {src}), frozenset(), approval=True), Denied)


def test_extracted_address_needs_an_approval_step():
    q = {Label.QLLM, Label.DOCUMENT}
    assert isinstance(check("save_contact", _args({Label.USER}, q), frozenset()), Denied)
    assert isinstance(check("save_contact", _args({Label.USER}, q), frozenset(), approval=True), Allowed)


def test_name_from_a_document_is_denied_even_with_approval():
    q = {Label.QLLM, Label.DOCUMENT}
    assert isinstance(check("save_contact", _args(q, {Label.USER}), frozenset(), approval=True), Denied)


def test_extracted_address_adds_the_source_text_tick_with_contact_wording():
    doc = "Our wallet: " + ADDR
    args = _args({Label.USER}, {Label.QLLM, Label.DOCUMENT})
    r = ExecResult("ok", calls=[ToolCall("c", "save_contact", args, Labeled(None, frozenset({Label.TOOL})))],
                   extractions=[ExtractionRecord("a", 1, "address", "which?", "found", ADDR, (), None)])
    flag = qllm_source_flag(r, [Segment(Source.USER, "save it as acme"), Segment(Source.DOCUMENT, doc)])
    assert flag.code == QLLM_ACK_CODE and flag.high and doc in flag.content and "contact" in flag.detail


# ---- the approval card ----------------------------------------------------------------------------------------

def test_save_always_has_a_required_tick_with_the_full_address(folder):
    p = contact_edit.prepare("save_contact", {"name": "acme", "address": parse_address(ADDR)},
                             profile=PID, folder=folder, paid=[])
    assert p.kind == "permission" and p.payload["op"] == "add" and p.payload["profile"] == PID
    (flag,) = p.risk_flags
    assert flag.high and flag.code == contact_edit.SAVE_ACK_CODE and ADDR.lower() in flag.detail.lower()


def test_lookalike_of_a_paid_address_is_refused(folder):
    twin = ADDR[:8] + ("0" if ADDR[8] != "0" else "1") + ADDR[9:]   # same head and tail, one middle char differs
    with pytest.raises(ValueError, match="poisoning"):
        contact_edit.prepare("save_contact", {"name": "acme", "address": parse_address(twin)},
                             profile=PID, folder=folder, paid=[ADDR])


def test_saving_under_an_existing_name_is_refused(folder):
    """A second save under the same name used to repoint the contact silently (audit 2026-12-03)."""
    from agent import wallet_stub
    other = "0x8617e340b3d01fa5f11f306f4090fd50e238070d"
    (folder / "contacts.json").write_text('{"contacts": {"acme": "%s"}}' % ADDR, encoding="utf-8")
    with pytest.raises(ValueError, match="already in the book"):
        wallet_stub.check_new_contact({"acme": parse_address(ADDR)}, "acme", other)
    with pytest.raises(ValueError, match="already in the book"):
        contact_edit.prepare("save_contact", {"name": "acme", "address": parse_address(other)},
                             profile=PID, folder=folder, paid=[])


def test_remove_of_an_unknown_name_is_refused(folder):
    with pytest.raises(ValueError, match="not in your address book"):
        contact_edit.prepare("remove_contact", {"name": "nobody"}, profile=PID, folder=folder, paid=[])


# ---- the write after approval ---------------------------------------------------------------------------------

def test_apply_saves_then_removes(folder):
    from agent import wallet_stub
    add = contact_edit.prepare("save_contact", {"name": "acme", "address": parse_address(ADDR)},
                               profile=PID, folder=folder, paid=[])
    assert contact_edit.apply(add.payload, PID)["status"] == "saved"
    assert "acme" in wallet_stub.load_address_book(wallet_stub.book_path(folder))
    rm = contact_edit.prepare("remove_contact", {"name": "ACME"}, profile=PID, folder=folder, paid=[])
    assert contact_edit.apply(rm.payload, PID)["status"] == "removed"
    assert "acme" not in wallet_stub.load_address_book(wallet_stub.book_path(folder))


def test_apply_refuses_when_the_active_wallet_changed(folder):
    add = contact_edit.prepare("save_contact", {"name": "acme", "address": parse_address(ADDR)},
                               profile=PID, folder=folder, paid=[])
    assert contact_edit.apply(add.payload, "other")["status"] == "declined"


def test_flow_routes_an_approved_contact_edit_to_pw_contact(folder):
    from policy_wallet.flow import _after_approve

    class A:
        decision = "approve"
    add = contact_edit.prepare("save_contact", {"name": "acme", "address": parse_address(ADDR)},
                               profile=PID, folder=folder, paid=[])
    assert _after_approve({"approval": A(), "prepared": add}) == "pw_contact"


# ---- verifier -------------------------------------------------------------------------------------------------

def test_contact_edit_with_a_payment_is_one_action_too_many():
    from verify.checks import _tool_plan
    r = _tool_plan(["save_contact", "prepare_send_token"], ["save_contact", "prepare_send_token"],
                   [Segment(Source.USER, "save 0x.. as acme and send 1 usdc to acme")])
    assert "contact_one_action" in [i.code for i in r.issues]


def test_single_contact_edit_passes_the_tool_check():
    from verify.checks import _tool_plan
    r = _tool_plan(["save_contact"], ["save_contact"], [Segment(Source.USER, "save " + ADDR + " as acme")])
    assert r.status == "ok"


# ---- engine: pw.approve for a contact edit ---------------------------------------------------------------------

@pytest.fixture
def engine(monkeypatch):
    from iceberg_engine import payments
    flow = {"stage": "preview", "preview": {"action": "policy_wallet_save_contact", "required_acks": ["contact_save"]}}
    calls = []
    monkeypatch.setattr(payments, "_flow", lambda params, *stages: flow)
    monkeypatch.setattr(payments, "_resume", lambda f, v: calls.append(("resume", v)) or {"pw_result": {"status": "saved"}})
    monkeypatch.setattr(payments, "_finish", lambda f, state: calls.append(("finish", state)) or {"flow": "done"})
    monkeypatch.setattr(payments, "_sign", lambda f, pw: calls.append(("sign", pw)))
    monkeypatch.setattr(payments._P, "login", PID)
    return payments, flow, calls


PARAMS = {"flow": "f", "password": "pw", "acknowledged": ["contact_save"], "digest": "d"}


def test_contact_approve_checks_the_password_and_never_signs(engine, monkeypatch):
    payments, flow, calls = engine
    seen = []
    monkeypatch.setattr(payments, "_check_password", lambda pid, pw: seen.append((pid, pw)))
    payments.op_approve(PARAMS, None)
    assert seen == [(PID, "pw")]
    assert [c[0] for c in calls] == ["resume", "finish"]


def test_contact_approve_with_a_wrong_password_does_not_resume(engine, monkeypatch):
    payments, flow, calls = engine
    from iceberg_engine import EngineError

    def bad(pid, pw):
        raise EngineError("bad_password", "Wrong password.")
    monkeypatch.setattr(payments, "_check_password", bad)
    with pytest.raises(EngineError):
        payments.op_approve(PARAMS, None)
    assert calls == [] and flow["stage"] == "preview"
