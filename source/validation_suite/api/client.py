"""Small client for the access-layer API. Standard library only, so it drops into
any graph node (LangGraph, a plain script, the planner service).

    s = UIClient("http://localhost:8787", token=UI_TOKEN).create_session()
    llm = LLMClient("http://localhost:8787", token=s["llm_token"])   # scoped to s["session_id"]
    ctx = llm.context(session_id)                       # what the planner may see
    bob = llm.tool(session_id, "resolve_contact", name="Bob")
    verdict = llm.evaluate(session_id, llm_json_text)   # raw text, as the models produced it
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request


class APIError(Exception):
    def __init__(self, status, body):
        super().__init__(f"{status}: {body}")
        self.status, self.body = status, body


class _Base:
    def __init__(self, base_url: str, token: str, timeout: float = 10.0):
        self.base, self.token, self.timeout = base_url.rstrip("/"), token, timeout

    def _call(self, method, path, body=None, raw: str | None = None):
        data = raw.encode() if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise APIError(e.code, e.read().decode(errors="replace")) from None


class UIClient(_Base):
    """The user's app. Holds the UI credential; the models never see it."""

    def create_session(self, state_overrides=None, *, aave_account=None):
        body = {"state_overrides": state_overrides} if state_overrides else {}
        if aave_account is not None:
            body.update(aave_account=aave_account, aave_chain_id=1)
        return self._call("POST", "/v1/sessions", body)

    def aave_review(self, rid):
        return self._call("GET", f"/v1/aave/{rid}")

    def aave_unsigned_step(self, rid, digest, acknowledged_flags=()):
        return self._call("POST", f"/v1/aave/{rid}/confirm", {"digest": digest, "acknowledged_flags": list(acknowledged_flags)})

    def aave_receipt(self, rid, tx_hash):
        return self._call("POST", f"/v1/aave/{rid}/receipt", {"tx_hash": tx_hash})

    def add_turn(self, sid, text, pasted=(), answers=None):
        """answers: the question_id this turn answers (from the evaluate response); False starts a new request."""
        body = {"text": text, "pasted": list(pasted)}
        if answers is not None:
            body["answers"] = answers
        return self._call("POST", f"/v1/sessions/{sid}/turns", body)

    def add_content(self, sid, turn, ir):
        return self._call("POST", f"/v1/sessions/{sid}/turns/{turn}/content", {"ir": ir})

    def request(self, rid):
        return self._call("GET", f"/v1/requests/{rid}")

    def confirm(self, rid, digest, acknowledged_flags=(), event="normal", atomic=True, outcome_reply=None):
        return self._call("POST", f"/v1/requests/{rid}/confirm", {"digest": digest, "acknowledged_flags": list(acknowledged_flags),
                                                                  "event": event, "atomic": atomic, "outcome_reply": outcome_reply})

    def audit(self, sid):
        return self._call("GET", f"/v1/sessions/{sid}/audit")


class LLMClient(_Base):
    """The LLM integration. Can read its view, call read-only tools, submit JSON."""

    def contract(self):
        return self._call("GET", "/v1/contract")

    def context(self, sid, view="planner"):
        return self._call("GET", f"/v1/sessions/{sid}/context?view={view}")

    def aave_context(self, sid):
        return self._call("GET", f"/v1/sessions/{sid}/aave/context")

    def evaluate_aave(self, sid, plan):
        raw = plan if isinstance(plan, str) else json.dumps(plan)
        return self._call("POST", f"/v1/sessions/{sid}/aave/evaluate", raw=raw)

    def tool(self, sid, tool_name, /, **args):
        return self._call("POST", f"/v1/tools/{tool_name}", {"session_id": sid, **args})

    def evaluate(self, sid, llm_json: str | dict):
        raw = llm_json if isinstance(llm_json, str) else json.dumps(llm_json)
        return self._call("POST", f"/v1/sessions/{sid}/evaluate", raw=raw)
