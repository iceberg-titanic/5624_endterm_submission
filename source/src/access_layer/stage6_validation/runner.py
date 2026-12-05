"""Stage 6 orchestrator for native and ERC-20 transfers."""
from __future__ import annotations

# TUNABLE PARAMETERS
NATIVE_SEND_FN = "send_transaction"        # plan step that sends the native asset
TOKEN_SEND_FN = "prepare_send_token"       # plan step that sends an ERC-20 (reviewed by the same TRANSFER_GRAPH)

from datetime import datetime, timezone
from decimal import Decimal

from access_layer.check_core import REASON
from access_layer.stage0_to_3_ingress.json_envelope import refused
from access_layer.stage4_intent.intent import turn_spans
from access_layer.world import default_state, iso
from core import Source
from integrations.iceberg.gate import AccessGate


def validate_transfer(segments, plan, sends, extractions, wallet, chain_id: int, step: str | None = None,
                      token: dict | None = None) -> dict:
    """Evaluate Iceberg's native transfer inline before signer/wallet release. step: the send step that runs (an
    if / otherwise plan has two, guarded by the same compare with "ref" and "not"; the executor runs one)."""
    send_fn = NATIVE_SEND_FN if token is None else TOKEN_SEND_FN
    if any(s.get("op") == "call" and s.get("fn") not in {"get_balance", send_fn} for s in plan["steps"]):
        return refused("MIXED_ACTIONS", "Nothing was sent. Ask for this payment on its own, separately from other wallet actions.")
    send_steps = [s for s in plan["steps"] if s.get("fn") == send_fn]
    if len(sends) != 1 or not (len(send_steps) == 1 or (_branch_pair(send_steps) and step in {s.get("id") for s in send_steps})):
        return refused("SINGLE_SEND_REQUIRED", "Nothing was sent. I can prepare one payment at a time; ask for each payment separately.")
    to, amount = sends[0]
    state = default_state()
    now = iso(datetime.now(timezone.utc))
    owner = str(wallet.own_address)
    history = wallet.payment_history() if hasattr(wallet, "payment_history") else []
    state.update(now=now, history=history, activity=[], draft=None, memory=[], in_process=True)
    state["policy"] = {**state["policy"], "per_tx_cap": {}, "daily_remaining": {}}
    state["wallet"].update(account=owner, own_accounts=[owner], chain_id=chain_id,
                           balances={"ETH": str(Decimal(wallet.get_balance(wallet.own_address).value).scaleb(-18))})
    dates = getattr(wallet, "contact_dates", None) or {}    # address -> when added/changed; missing = unknown
    state["book"] = [{"id": name.lower().replace(" ", "_"), "name": name, "aliases": [name.lower()],
                      "address": str(address), "email_domain": None, "changed_at": dates.get(str(address).lower())}
                     for name, address in wallet.contacts.items()]
    data = [{"source": seg.source.value, "text": seg.text} for seg in segments]
    # Multi-turn (agent.conversation.answer): every USER segment after the first answers a question about the first.
    # The adapter joins them with a newline into the one text the reader reads; these are the answers' positions in it.
    state["answer_spans"] = turn_spans([seg.text for seg in segments if seg.source is Source.USER])
    sent = {"to": str(to), "amount_wei": amount.value, "step": step}
    if token is not None:   # token: {"symbol", "units" (base units), "amount" (decimal string), "contract"}; amount.value = units
        sent.update(asset=token["symbol"], amount=token["amount"])
    decision = AccessGate(state).check(data, {"kind": "plan", "plan": plan}, sent, {e.step_id: e.value for e in extractions})
    review = None
    if decision.accepted and len(decision.transactions) == 1:
        tx = decision.transactions[0]
        if token is None:
            expected = (str(to), amount.value, "0x", chain_id)
        else:
            from access_layer.stage6_validation.checks.B._shared import erc20_calldata
            expected = (token["contract"].lower(), 0, erc20_calldata(str(to), token["units"]), chain_id)
        if (tx["to"].lower(), tx["value"], tx["data"], tx["chainId"]) == expected:
            # flags: one plain sentence per finding, for the approval card; raised: rule id, code and the raw
            # rule text, for debug views and logs
            raised = [{"id": r.get("id"), "code": r.get("code"), "msg": r["msg"], "say": r.get("say")} for r in decision.raised]
            review = {"to": str(to), "value_wei": str(amount.value if token is None else 0), "chain_id": chain_id,
                      "flags": [r["msg"] if r["say"] else REASON.get(r["code"], r["msg"]) for r in raised], "raised": raised}
    # an accepted decision without a matching review is refused; its own reply would read "Ready for your review"
    reply = decision.reply if review or decision.verdict not in ("ALLOW", "FLAG") else         "I didn't send anything. I couldn't prepare this payment correctly. Try again, or rephrase it."
    # a question stays a question (nothing is released without a review either way): the conversation keeps it open
    # for the user's answer instead of closing on a REJECT whose reply asks something
    verdict = decision.verdict if review or decision.verdict == "CLARIFY" else "REJECT"
    pending = decision.pending if verdict == "CLARIFY" and isinstance(decision.pending, dict) else None
    # what the question asks about (slot and its params, e.g. {"slot": "exact_amount", ...}): the conversation keeps
    # that value open for the answer instead of re-planning the whole request
    ask = {**(pending.get("params") or {}), "slot": pending.get("slot")} if pending else None
    return {"family": "transfer", "verdict": verdict, "ask": ask,
            "rules": decision.rules, "review": review, "reply": reply, "digest": decision.digest}


def _branch_pair(send_steps) -> bool:
    """Two sends that are the two branches of one compare: when {"ref": c} and when {"not": c}."""
    if len(send_steps) != 2:
        return False
    whens = [s.get("when") if isinstance(s.get("when"), dict) else {} for s in send_steps]
    kinds = sorted(next(iter(w), "") for w in whens)
    return kinds == ["not", "ref"] and len({next(iter(w.values()), None) for w in whens}) == 1 and all(len(w) == 1 for w in whens)
