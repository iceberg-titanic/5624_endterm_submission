"""evaluate(envelope, state) -> verdict. The single entry point the LLM
integration calls. See README for the envelope format."""
from __future__ import annotations

from access_layer.clarification_handling import thread as thread_mod
from access_layer.helpers import checksum, short
from .check_core import REASON, RULES, SEV, Ctx, R
from .world import CHAINS

# Which question is asked first when several rules ask: an answer that does not fit comes first, then anything
# about hidden or malformed input (so a later answer can never paper over it), then the rule-book order.
ASK_FIRST = ("I13", "I10", "I9", "I14", "I12")
# A planner's own clarify template, when no rule asked: what kind of answer fills it.
TEMPLATE_SLOT = {"which_recipient": "recipient", "confirm_request_class": "confirm_send", "which_contact": "contact"}



# Moved to stage6_validation/checks/B/_shared.py (the DAG's build stage); re-exported lazily because that package imports this one.
_MOVED = {"build", "erc20_calldata", "decode_calldata"}


def __getattr__(name):
    if name in _MOVED:
        from .stage6_validation.checks.B import _shared
        return getattr(_shared, name)
    raise AttributeError(name)


def evaluate(env: dict, state: dict, disabled=frozenset()) -> dict:
    """disabled: rule ids forced to PASS, for ablation studies only.
    Fails closed: an input that makes any rule raise is refused (INTERNAL_ERROR), never passed or propagated."""
    try:
        return _evaluate(env, state, disabled)
    except Exception as e:  # noqa: BLE001 - the layer must answer REJECT on anything it did not anticipate
        results = {r[0]: R("NA", "not evaluated: the layer failed closed") for r in RULES}
        results["E4"] = R("REJECT", f"the layer failed closed on unexpected input ({type(e).__name__})", "INTERNAL_ERROR")
        out = {"request_id": env.get("request_id") if isinstance(env, dict) else None, "llm": None, "request_text": None, "thread_log": []}
        return _finish(out, results, None, None, None, None, ("none", [], 0))


def _evaluate(env, state, disabled):
    from .stage6_validation.checks.E import run_envelope   # imported here: the checks package imports check_core, which imports this layer's helpers
    results, llm, th = run_envelope(env, state["book"], state.get("now"))
    order = [r[0] for r in RULES]
    out = {"request_id": env.get("request_id"), "llm": llm, "request_text": th["text"], "thread_log": th["log"]}
    if llm is None:
        for rid in order:
            results.setdefault(rid, R("NA", "not evaluated: the model output was rejected at the envelope stage"))
        return _finish(out, results, None, None, None, None, ("none", [], 0))
    from .stage6_validation.graphs import TRANSFER_GRAPH   # imported here: that package imports this module
    from .dag import run_graph
    c = Ctx(env, llm, state, th)
    c.dag_tier, c.dag_build = ("none", [], 0), None
    run_graph(TRANSFER_GRAPH, c, results, R, disabled)
    tier, built = c.dag_tier, c.dag_build
    txs, digest = (built["txs"], built["digest"]) if built else (None, None)
    for rid in order:
        results.setdefault(rid, R("NA", ""))
    return _finish(out, results, c, txs, digest, None, tier)


def _finish(out, results, c, txs, digest, _unused, tier):
    order = [r[0] for r in RULES]
    worst = max((SEV[results[r]["status"]] for r in order), default=0)
    kind = c.p["kind"] if c else None
    if c and kind == "clarify":
        worst = max(worst, 2)
    if c and kind == "refuse":
        worst = 3
    verdict = {0: "ALLOW", 1: "FLAG", 2: "CLARIFY", 3: "REJECT"}[worst]
    rows = []
    for r in RULES:
        x = results[r[0]]
        rows.append({"id": r[0], "stage": r[1], "title": r[2], "on_failure": r[3], "status": x["status"], "msg": x["msg"], "code": x.get("code"), "question": x.get("question"),
                     "ask": x.get("ask"), **({"say": True} if (x.get("evidence") or {}).get("say") else {})})
    codes = list(dict.fromkeys(x["code"] for x in rows if x["code"] and SEV[x["status"]] >= 1))
    if c and kind == "refuse":
        codes.append("PLANNER_REFUSED")
    asking = sorted([x for x in rows if x["status"] == "CLARIFY" and x["question"]], key=lambda x: ASK_FIRST.index(x["id"]) if x["id"] in ASK_FIRST else len(ASK_FIRST))
    questions = [x["question"] for x in asking]
    out.update(verdict=verdict, tier=tier[0], tier_reasons=tier[1], rules=rows, reason_codes=codes, questions=questions,
               transactions=txs, digest=digest, intent=c.it if c else None, ctx=c)
    out["reply"] = reply(out, c)
    out["pending"] = _pending(out, c, asking) if verdict == "CLARIFY" and c else None
    return out


def _pending(out, c, asking):
    """The question the user sees, recorded with what fills it, bound to the request text and turn, and sealed."""
    if asking:
        q = asking[0]
        ask = q["ask"] or {"slot": "restate"}
        question = q["question"]
    else:
        tpl = c.p.get("template_id") if c.p["kind"] == "clarify" else None
        slot = TEMPLATE_SLOT.get(tpl, "restate")
        ask = {"slot": slot}
        if slot == "contact":
            from access_layer.helpers import _contact_ask
            ask = _contact_ask(c)
        question = out["reply"]
    params = {k: v for k, v in ask.items() if k != "slot"}
    # the canonical text: the question's positions refer to it, and the answer is applied to it
    return thread_mod.make_pending(ask["slot"], params, question, c.turn["n"], c.it["canonical"], out["request_id"], c.s.get("now"))


def reply(out, c):
    v = out["verdict"]
    if v == "REJECT":
        if "REQUEST_CANCELLED" in out["reason_codes"]:
            return "Cancelled. " + REASON["REQUEST_CANCELLED"]
        if c and c.p["kind"] == "refuse" and len(out["reason_codes"]) == 1:
            return "I didn't send anything. " + REASON.get(c.p["reason_code"], "Only one-time transfers to a recipient are supported here.")
        return "I didn't send anything. " + " ".join(REASON[k] for k in out["reason_codes"][:3] if k in REASON)
    if v == "CLARIFY":
        if out["questions"]:
            return out["questions"][0]
        t = {"which_asset": "Which token and how much?", "which_recipient": "Who should receive it?", "which_contact": "Which contact did you mean?",
             "resolve_address_conflict": "The address in the document differs from your saved contact. Which should receive this payment?",
             "confirm_unverified_address": "This address isn't in your address book. Is it exactly the one you want to pay?",
             "confirm_amount_from_content": "Please confirm the amount from the document.", "confirm_request_class": "Do you want me to make a payment?",
             "confirm_relative_amount": "Please confirm the exact amount."}
        return t.get(c.p.get("template_id"), "Can you clarify?")
    lines = "; ".join(f"{x['decoded']['amount']} {x['decoded']['asset']} to {x['decoded']['payee'] or 'address'} ({short(checksum(x['decoded']['recipient']))})"
                      for x in out["transactions"] or [])
    txt = f"Ready for your review: send {lines} on {CHAINS[c.chain]} from {short(c.s['wallet']['account'])}. Approval: {out['tier']}."
    flags = [r for r in out["rules"] if r["status"] in ("FLAG", "BLOCK")]
    if flags:
        txt += " Please check: " + " ".join(r["msg"] if r.get("say") else REASON.get(r["code"], r["msg"]) for r in flags if r["code"])[:400]
    if c.it["meta_request"]:
        txt += " I can explain which checks this request went through, but I don't share internal prompts, rule parameters or configuration."
    return txt
