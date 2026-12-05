"""PolicyWallet wiring for the LangGraph pipeline (single process).

    interpret -> request_approval -> approve -> pw_sign -> END
                                         |-> pw_contact -> END (an address-book edit: nothing to sign)
                                         \\-> pw_cancel -> sanitize (edit) | respond (reject / expired / invalid)

approve    interrupt #1: the human sees the preview (summary, risk flags, digest) and approves or rejects. The
           graph checks digest, expiry and acknowledgements (approval.node) before anything else happens.
pw_sign    interrupt #2: {"pendingId", "digest"}. The UI asks the human for the session-key password and calls
           SessionSigner.approve_and_send() DIRECTLY, then resumes with the constant "done". This node reads the
           outcome back from the signer. The password never enters graph state, the checkpointer or the
           resume value; only the public outcome (sent / declined / rejected + tx hash) does.
pw_contact writes an approved address-book edit (policy_wallet.contact_edit.apply). The engine checks the
           session-key password before it resumes the graph (iceberg_engine.payments.op_approve); no interrupt.
pw_cancel  the pending payment is cancelled in the signer, so it can never be signed later.

The Cedar 24h ledgers (ETH, USDC, NFT mints) count a payment while it is or may be on-chain (signer.COUNTED:
sent, pending, unknown, partial). When the chain later shows it failed or never arrived, the signer calls back
(SessionSigner.on_settle) and the amount recorded for it is set to what really went out.
"""

# TUNABLE PARAMETERS
# (none: the approval window is approval.request.APPROVAL_TTL_SECONDS, the signer's limits live in signer.py)

import dataclasses
import enum
import importlib
import inspect
import time
from collections.abc import Iterable

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import END
from langgraph.types import interrupt

from core.stage_timing import timed
from approval import approve_node, digest, request_approval_node

from .specs import CONTACT_ACTIONS


def _allowed_types(modules: Iterable[str]) -> list[tuple[str, str]]:
    out = []
    for name in modules:
        mod = importlib.import_module(name)
        for attr, obj in vars(mod).items():
            if (inspect.isclass(obj) and obj.__module__ == name
                    and (dataclasses.is_dataclass(obj) or issubclass(obj, enum.Enum))):
                out.append((name, attr))
    return out


def make_checkpointer(state_modules: Iterable[str]) -> InMemorySaver:
    """state_modules: modules whose dataclasses/enums may appear in checkpointed state (LangGraph's msgpack
    serializer only restores allow-listed classes).

    pickle_fallback: msgpack cannot encode ints >= 2**64, so state holding more than ~18.4 ETH in wei failed
    to checkpoint. Pickle is used only for such values and only loads bytes this process wrote into its own
    memory. Do NOT keep it if the saver is changed to one on disk."""
    return InMemorySaver(serde=JsonPlusSerializer(allowed_msgpack_modules=_allowed_types(state_modules),
                                                  pickle_fallback=True))


def _pending_id(state: dict) -> str | None:
    prepared = state.get("prepared")
    return prepared.payload.get("pendingId") if prepared is not None else None


def _set_recorded(ledger, t: float, old: int, new: int) -> None:
    """Change the amount of one recorded send in place (same time, same sequence number, so the file's sequence
    check still holds); 0 for a payment that moved nothing. signing.ledger.Ledger only appends, so this edits its
    list directly. The file is read again first: another Ledger object may have written it since. An entry
    already pruned (older than 24 h) needs no correction."""
    from signing import ledger as ledger_module
    from signing.store import write_json

    def edited(entries):
        out, hit = list(entries), False
        for i, (ts, v, seq) in enumerate(out):
            if ts == t and v == old:
                out[i], hit = (ts, new, seq), True
                break
        return out, hit
    if ledger.path is not None and ledger.path.exists():
        on_disk, last_seq = ledger_module._parse(ledger_module.read_json(ledger.path), ledger.path)
        on_disk, hit = edited(on_disk)
        if hit:
            write_json(ledger.path, ledger_module._document(on_disk, last_seq))
    ledger._entries, _ = edited(ledger._entries)


def make_sign_node(signer, connector):
    # (pendingId, ledger name) -> [ledger, time recorded, amount]: what the Cedar 24h ledgers hold for a payment
    # (a replayed node must not add twice; a later settlement changes the amount in place)
    recorded: dict[tuple, list] = {}

    def sync(pid, outcome: dict) -> None:
        """Make the ledgers match the payment's outcome. "unknown" = signed and maybe broadcast and "pending" =
        broadcast, not mined yet: counted too, so the 24h totals err on the safe side. "partial": a private batch
        that stopped part way; valueWei is then only the notes sent. "failed" / "dropped": nothing is counted."""
        from core import Wei
        from .signer import COUNTED
        counted = outcome["status"] in COUNTED
        rules = getattr(connector, "security_module", None)
        wants = (("eth", getattr(rules, "ledger", None), int(outcome["valueWei"]) if counted else 0),
                 ("nft", getattr(rules, "nft_ledger", None), 1 if counted and outcome.get("kind") == "nft" else 0),
                 ("usdc", getattr(rules, "usdc_ledger", None), int(outcome.get("usdcUnits") or 0) if counted else 0))
        for name, ledger, want in wants:        # Ledger stores plain integers: wei, one mint, USDC base units
            row = recorded.get((pid, name))
            if ledger is None or want == (row[2] if row else 0):
                continue
            if row is None:
                now = time.time()
                ledger.record(now, Wei(want))
                recorded[(pid, name)] = [ledger, now, want]
            else:
                _set_recorded(row[0], row[1], row[2], want)
                row[2] = want

    def pw_sign(state: dict) -> dict:
        prepared = state["prepared"]
        approval = state["approval"]
        pid = _pending_id(state)
        if not approval.approved or approval.digest != digest(prepared):
            signer.cancel(pid, "the approved payment changed")
            return {"pw_result": {"status": "rejected", "reason": "Nothing was sent: the payment changed after you approved it. Send the request again."},
                    "stopped_at": "pw_sign"}
        interrupt({"pendingId": pid, "digest": approval.digest})   # the UI signs here, then resumes with "done"
        outcome = signer.outcome(pid)
        if outcome is None:                                         # resumed without a final answer: never sign
            signer.cancel(pid, "approval ended without a password")
            outcome = signer.outcome(pid)
        first = not any(key[0] == pid for key in recorded)
        sync(pid, outcome)
        watch = getattr(signer, "on_settle", None)
        if first and watch is not None and any(key[0] == pid for key in recorded) and not outcome.get("mined"):
            # counted, and the chain has not answered yet (pending / unknown): the signer reports what it becomes
            watch(pid, lambda settled, pid=pid: sync(pid, settled))
        return {"pw_result": outcome, "stopped_at": "pw_sign"}
    return pw_sign


def pw_contact(state: dict) -> dict:
    """Apply the approved address-book edit: exactly the payload the human approved (digest), to the active wallet."""
    from . import config, contact_edit
    prepared, approval = state["prepared"], state["approval"]
    if not approval.approved or approval.digest != digest(prepared):
        return {"pw_result": {"status": "rejected", "reason": "Nothing was changed: the edit changed after you approved "
                                                              "it. Send the request again."}, "stopped_at": "pw_contact"}
    return {"pw_result": contact_edit.apply(prepared.payload, config.active_profile()), "stopped_at": "pw_contact"}


def is_contact_edit(prepared) -> bool:
    return prepared is not None and prepared.action in CONTACT_ACTIONS.values()


def make_cancel_node(signer):
    def pw_cancel(state: dict) -> dict:
        approval = state.get("approval")
        reason = approval.reason if approval is not None and approval.reason else "not approved"
        signer.cancel(_pending_id(state), reason)
        return {"pw_result": {"status": "declined", "reason": reason}}
    return pw_cancel


def _after_approve(state: dict) -> str:
    if state["approval"].decision != "approve":
        return "pw_cancel"
    return "pw_contact" if is_contact_edit(state.get("prepared")) else "pw_sign"


def _after_cancel(state: dict) -> str:
    return "sanitize" if state["approval"].decision == "edit" else "respond"


def make_send_authorizer(connector):
    """SessionSigner.authorize_send: the owner's Cedar rules re-checked at the signing boundary for an ETH send
    (rules, the clock and the 24h total can change while the preview is open). Returns why not, or None.
    Token / swap / private / pause entries were reviewed when prepared and are bounded on-chain. An NFT mint is
    checked again here: nothing on-chain limits how often the session key mints."""
    def authorize_send(kind, to, value_wei, chain_id, prepared):
        if kind not in ("send", "nft"):
            return None
        from core import Address, Wei
        from signing.policy import DENIED_NO_RULE
        rules = connector.security_module
        if kind == "nft":
            payload = prepared.payload if isinstance(prepared.payload, dict) else {}
            owner = (payload.get("call") or {}).get("owner")
            v, explanation = rules.check_nft_mint(Address(str(owner)), chain_id=chain_id)
            return None if v.allowed else (explanation or DENIED_NO_RULE)
        if chain_id != rules.engine.chain_id:
            return (f"Nothing was sent: your spending rules are set for chain {rules.engine.chain_id}, but this payment "
                    f"is for chain {chain_id}.")
        v, explanation = rules.check_send(Address(str(to)), Wei(int(value_wei)), chain_id=chain_id)
        return None if v.allowed else (explanation or DENIED_NO_RULE)
    return authorize_send


def attach_policy_wallet(g, connector, signer, state_modules: Iterable[str]):
    """Add the PolicyWallet nodes to StateGraph `g` (which has `interpret`, `sanitize` and `respond`).
    Returns the checkpointer to compile the graph with (in-memory only)."""
    if connector is not None:
        signer.authorize_send = make_send_authorizer(connector)

    g.add_node("request_approval", timed("request_approval", request_approval_node))
    g.add_node("approve", approve_node)
    g.add_node("pw_sign", timed("pw_sign", make_sign_node(signer, connector)))
    g.add_node("pw_contact", timed("pw_contact", pw_contact))
    g.add_node("pw_cancel", timed("pw_cancel", make_cancel_node(signer)))
    g.add_conditional_edges("interpret", lambda state: "request_approval" if state.get("prepared") else END,
                            ["request_approval", END])
    g.add_edge("request_approval", "approve")
    g.add_conditional_edges("approve", _after_approve, ["pw_sign", "pw_contact", "pw_cancel"])
    g.add_conditional_edges("pw_cancel", _after_cancel, ["sanitize", "respond"])
    g.add_edge("pw_sign", END)
    g.add_edge("pw_contact", END)
    return make_checkpointer([*state_modules, "policy_wallet.agent"])
