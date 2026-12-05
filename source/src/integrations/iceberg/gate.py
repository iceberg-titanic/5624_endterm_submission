"""In-process access-layer gate for Iceberg's graph.

Iceberg calls `check()` from inside send_transaction, after its executor has resolved the plan and
before the signer. The gate converts the plan with adapter.convert, binds it to the user's turn
(MAC + snapshot, as the trusted intake would), runs every deterministic rule, and returns a decision.
Only ALLOW and FLAG are accepted for building; the user still approves the digest.

No network: the layer runs in the same process as Iceberg's UI. For a process boundary use the HTTP
API (api/server.py) with the LLM credential instead; the decision shape is the same.
"""
from __future__ import annotations

# TUNABLE PARAMETERS
ACCEPTED = frozenset({"ALLOW", "FLAG"})

import json
from dataclasses import dataclass, field
from typing import Any

from access_layer.evaluate import evaluate
from access_layer.check_core import SEV
from access_layer.helpers import snapshot_of
from access_layer.world import default_state

from .adapter import convert


@dataclass
class Decision:
    verdict: str
    accepted: bool
    reply: str
    questions: list[str]
    reason_codes: list[str]
    tier: str | None
    digest: str | None
    raised: list[dict]
    transactions: list[dict]
    llm_json: dict
    notes: list[str]
    request_id: str
    rules: list[dict] = field(default_factory=list)
    pending: dict | None = None   # a CLARIFY's question with what fills it: {"slot", "params", "question", ...}

    def explain(self) -> str:
        return f"access layer: {self.verdict}. {self.reply}"


class AccessRefused(RuntimeError):
    """Raised inside Iceberg's send_transaction; the executor turns it into a tool_failed PlanError."""

    def __init__(self, decision: Decision):
        super().__init__(decision.reply)   # the user-facing reply; decision.explain() adds the verdict for logs
        self.decision = decision


class AccessGate:
    def __init__(self, state: dict | None = None):
        self.state = state or default_state()
        self.turns = 0
        self.decisions: list[Decision] = []

    # what Iceberg's wallet must use, so both sides resolve names against the same sealed book
    def contacts(self) -> dict[str, str]:
        return {e["name"]: e["address"] for e in self.state["book"]}

    def own_address(self) -> str:
        return self.state["wallet"]["account"]

    def balance_wei(self) -> int:
        from decimal import Decimal
        return int(Decimal(self.state["wallet"].get("balances", {}).get("ETH", "0")) * 10 ** 18)

    def check(self, segments: list[dict], plan_result: dict, sent: dict | None = None,
              extracted: dict[str, Any] | None = None, content_ir: list[dict] | None = None) -> Decision:
        """segments: [{"source", "text"}] as sanitized by Iceberg. plan_result: {"kind", "plan"}.
        sent: {"to": "0x..", "amount_wei": int} from the executor's send_transaction call."""
        cv = convert(plan_result, segments, self.state, content_ir=content_ir, extracted=extracted, sent=sent)
        self.turns += 1
        turn = {"n": self.turns, "text": cv["user_text"], "pasted": []}
        snap = snapshot_of(turn["text"], cv["content"])
        raw = cv["llm_raw"].replace('"snapshot": "auto"', f'"snapshot": "{snap}"').replace('"turn": "auto"', f'"turn": {self.turns}')
        env = {"request_id": f"req-iceberg-{self.turns}", "turn": turn, "snapshot": snap, "content": cv["content"], "llm_raw": raw, "in_process": True}
        state = {**self.state, "in_process": True}
        r = evaluate(env, state)
        d = Decision(
            verdict=r["verdict"], accepted=r["verdict"] in ACCEPTED and bool(r["transactions"]), reply=r["reply"], questions=r["questions"],
            reason_codes=r["reason_codes"], tier=r["tier"], digest=r["digest"],
            raised=[{**{k: x[k] for k in ("id", "stage", "status", "msg", "code")}, "say": bool(x.get("say"))} for x in r["rules"] if SEV[x["status"]] > 0],
            transactions=[x["tx"] for x in r["transactions"] or []], llm_json=json.loads(raw), notes=cv["notes"], request_id=env["request_id"],
            rules=[{k: x[k] for k in ("id", "stage", "status", "msg")} for x in r["rules"]], pending=r.get("pending"))
        self.decisions.append(d)
        return d
