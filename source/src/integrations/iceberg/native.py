"""Evaluate Iceberg's completed native transfer plan against its actual demo wallet."""
from datetime import datetime, timezone
from decimal import Decimal

from access_layer.world import default_state, iso
from .gate import AccessGate
from .protocol import refused


def review_transfer(segments, plan, sends, extractions, wallet, chain_id):
    if any(s.get("op") == "call" and s.get("fn") not in {"get_balance", "send_transaction"} for s in plan["steps"]):
        return refused("MIXED_ACTIONS", "Nothing was sent. Ask for this payment on its own, separately from other wallet actions.")
    if len(sends) != 1 or sum(s.get("fn") == "send_transaction" for s in plan["steps"]) != 1:
        return refused("SINGLE_SEND_REQUIRED", "Nothing was sent. I can prepare one payment at a time; ask for each payment separately.")
    to, amount = sends[0]
    state = default_state()
    now = iso(datetime.now(timezone.utc))
    owner = str(wallet.own_address)
    history = wallet.payment_history() if hasattr(wallet, "payment_history") else []
    state.update(now=now, history=history, activity=[], draft=None, memory=[])
    state["wallet"].update(account=owner, own_accounts=[owner], chain_id=chain_id,
                           balances={"ETH": str(Decimal(wallet.get_balance(wallet.own_address).value).scaleb(-18))})
    state["book"] = [{"id": name.lower().replace(" ", "_"), "name": name, "aliases": [name.lower()],
                      "address": str(address), "email_domain": None, "changed_at": None}
                     for name, address in wallet.contacts.items()]
    data = [{"source": seg.source.value, "text": seg.text} for seg in segments]
    state["in_process"] = True
    decision = AccessGate(state).check(data, {"kind": "plan", "plan": plan},
        {"to": str(to), "amount_wei": amount.value}, {e.step_id: e.value for e in extractions})
    review = None
    if decision.accepted and len(decision.transactions) == 1:
        tx = decision.transactions[0]
        if (tx["to"].lower(), tx["value"], tx["data"], tx["chainId"]) == (str(to), amount.value, "0x", chain_id):
            review = {"to": str(to), "value_wei": str(amount.value), "chain_id": chain_id,
                      "flags": [r["msg"] for r in decision.raised]}
    return {"family": "transfer", "verdict": decision.verdict if review else "REJECT",
            "rules": decision.rules, "review": review, "reply": decision.reply, "digest": decision.digest}
