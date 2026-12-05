"""evaluate_swap(envelope, state, rpc) -> verdict for a swap plan (swap_plan_v1).

  envelope  strict JSON, schema, authenticated turn, clarification thread, snapshot          (E)
  Gate 1    the request and the plan against the user's words, the allowlist and the policy (W01-W18)
  builder   quotes, bounds, permission, Universal Router commands (trusted code)            (SB)
  Gate 2    independent decode, every argument, approvals, deadline, simulation            (G01-G13)

The review the user approves is rendered from the decoded transactions and the simulation, never from the
plan, and the digest binds the transactions, the Permit2 typed-data hash, the bounds and the flags."""
from __future__ import annotations

from access_layer.clarification_handling import thread as thread_mod
from access_layer.helpers import sha, short
from ..check_core import REASON, SEV, R
from access_layer.helpers import snapshot_of
from access_layer.clarification_handling.thread import turn_mac
from ..chain.rpc import RPCDisagreement
from access_layer.stage0_to_3_ingress.strictjson import StrictJSONError, loads
from . import builder as B
from . import gate1, gate2
from .oracle import prices
from .plan import validate
from .reader import read_swap

SWAP_RULES = [
    ("N1", "Envelope", "Node agreement: every read refers to one pinned block; with a quorum configured, independent providers agree on it", "REJECT"),
    ("E1", "Envelope", "Strict JSON: bounds, one object, no duplicate keys or floats, no invisible characters", "REJECT"),
    ("E2", "Envelope", "Plan matches swap_plan_v1 exactly; routes, pools, bounds, deadlines, calldata, approvals and gas are not plan fields", "REJECT"),
    ("E3", "Envelope", "Authentic turn, clarification thread and snapshot", "REJECT"),
    ("W01", "Request", "The user's words instruct a swap; a question, hypothetical or other action next to a swap is flagged", "FLAG"),
    ("W02", "Request", "A negation or withdrawal word next to a swap is flagged", "FLAG"),
    ("W03", "Request", "Now, once: no limit order; a time word that may belong to the swap is flagged", "REJECT / FLAG"),
    ("W04", "Request", "Instruction provenance: a swap described in pasted text is shown, never taken as the request", "CLARIFY"),
    ("W05", "Request", "No look-alike letters or hidden characters", "CLARIFY"),
    ("W06", "Request", "No names or handles, no policy edits, no other network, no other source account", "REJECT"),
    ("W07", "Plan", "Operations: one swap, at most one transfer that depends on it", "REJECT"),
    ("W08", "Plan", "Tokens on the allowlist (ETH, USDC); WETH only inside routes", "REJECT"),
    ("W09", "Plan", "Intent: tokens sold and bought, exact input or output, token references, as the user wrote them", "REJECT / CLARIFY"),
    ("W10", "Plan", "Amount: the user's amount, on the side the user put it, in base units; relative amounts asked", "REJECT / CLARIFY"),
    ("W11", "Plan", "Slippage: the user's words or the policy default, never above the policy maximum, never invented", "REJECT"),
    ("W12", "Plan", "Recipient: the user, or exactly the payee the user named (swap-then-send), verified like a transfer", "REJECT / CLARIFY / FLAG"),
    ("W13", "Plan", "Balance covers the swap and leaves a gas reserve", "REJECT"),
    ("W14", "Plan", "USD value at the oracle price within the per-swap and daily limits; the oracle answers and is fresh", "REJECT"),
    ("W15", "Plan", "Same swap in the last few minutes is flagged", "FLAG"),
    ("W16", "Policy", "Address book and policy integrity (MAC)", "REJECT"),
    ("W17", "Tools", "Tool requests within the catalogue; no contact writes", "REJECT / BLOCK"),
    ("W18", "Tools", "Draft reply scan: internals, secrets, premature success, fake UI", "BLOCK"),
    ("W19", "Plan", "The user's own price limit ('at least 0.058 ETH', 'no more than 90 USDC') is carried exactly; never dropped or invented", "REJECT"),
    ("W20", "Policy", "No earlier swap of the user's is in an unknown state (ambiguous broadcast): nothing runs twice", "REJECT"),
    ("SB", "Builder", "Trusted build: on-chain quotes over allowlisted hookless pools, bounds from slippage, exact one-time permission, deadline", "REJECT"),
    ("G01", "Gate 2", "Contract identity: pinned code hashes for the router, Permit2, pools, tokens, quoters and oracles", "REJECT"),
    ("G02", "Gate 2", "Sender is the session account and a plain account (no EIP-7702 delegation that could sweep the proceeds)", "REJECT"),
    ("G03", "Gate 2", "Chain id", "REJECT"),
    ("G04", "Gate 2", "Destinations and functions: approve on the token sold, the router's execute, the requested transfer; nothing undecodable", "REJECT"),
    ("G05", "Gate 2", "Router commands and v4 actions from an allowlist, exactly one swap step, no allow-revert flags", "REJECT"),
    ("G06", "Gate 2", "Arguments: pool, direction, exact input/output, amount, and a bound within the slippage of Gate 2's own fresh quote", "REJECT"),
    ("G07", "Gate 2", "Beneficiaries: the output to the intended recipient, refunds only to the user", "REJECT"),
    ("G08", "Gate 2", "ETH value equals what the swap needs", "REJECT"),
    ("G09", "Gate 2", "Approvals and signatures: exact amount to Permit2, a one-time permit to the router until the deadline, typed data = calldata", "REJECT"),
    ("G10", "Gate 2", "Deadline in the future and within the review window", "REJECT"),
    ("G11", "Gate 2", "Simulation by balance deltas: exact input paid, output delivered, nothing else moved, nothing left in the router, no stray events", "REJECT"),
    ("G12", "Gate 2", "No allowance left behind (exact output: only the unused part, expiring at the deadline)", "REJECT / FLAG"),
    ("G13", "Gate 2", "Price sanity against the oracle, price impact, gas", "REJECT / FLAG"),
]
for code, text in {
    "NOT_A_SWAP": "Your message does not ask for a swap.",
    "TOKEN_NOT_ALLOWED": "Only ETH and USDC can be swapped here.",
    "SWAP_INTENT_MISMATCH": "What I prepared does not swap what you asked for. Try again, or rephrase it.",
    "SWAP_INTENT_UNCLEAR": "A detail of the swap is missing or unclear.",
    "SLIPPAGE_INVENTED": "The slippage is neither the one you gave nor your default.",
    "SLIPPAGE_TOO_HIGH": "That slippage is above the allowed maximum.",
    "INSUFFICIENT_BALANCE": "Your balance does not cover the swap and gas.",
    "ORACLE_UNAVAILABLE": "No reliable price is available right now.",
    "CONTRACT_CHANGED": "A contract the swap relies on has changed from the version I trust.",
    "SENDER_DELEGATED": "Your account is delegated to a contract that could take what it receives.",
    "HIDDEN_OPERATION": "The transaction contains an operation you did not ask for.",
    "DEADLINE_INVALID": "The swap's deadline is invalid.",
    "SIMULATION_FAILED": "The swap fails in simulation.",
    "BALANCE_DELTA_MISMATCH": "In simulation, your balances do not change as the swap should.",
    "RESIDUAL_ALLOWANCE": "The swap leaves a token allowance behind.",
    "PRICE_DEVIATION": "The price is too far from the market price.",
    "PRICE_IMPACT": "The trade would move the price too much.",
    "GAS_LIMIT": "The swap needs more gas than allowed.",
    "GAS_HEAVY": "Gas is a large share of this swap.",
    "QUOTE_UNAVAILABLE": "No allowlisted pool can quote this swap.",
    "LIMIT_UNREACHABLE": "The market price does not meet your limit right now; nothing was swapped.",
    "PENDING_SWAP": "An earlier swap's status is not known yet; I won't start another until it is.",
    "RPC_DISAGREEMENT": "The chain data could not be confirmed by independent sources.",
}.items():
    REASON.setdefault(code, text)
ORDER = [r[0] for r in SWAP_RULES]
ASK_FIRST = ("E3", "W05", "W04", "W02", "W03", "W01")


class Ctx:
    pass


def evaluate_swap(env: dict, state: dict, rpc, tamper=None) -> dict:
    """tamper: tests only. A function applied to the builder's output before Gate 2, standing in for a compromised
    builder or router integration: Gate 2 must catch it on its own."""
    try:
        return _evaluate(env, state, rpc, tamper)
    except RPCDisagreement as e:
        res = {k: R("NA", "not evaluated") for k in ORDER}
        res["N1"] = R("REJECT", f"{e}: nothing is trusted from either", "RPC_DISAGREEMENT")
        return _finish(None, res, None)
    except Exception as e:  # noqa: BLE001 - fail closed
        res = {k: R("NA", "not evaluated") for k in ORDER}
        res["E1"] = R("REJECT", f"the layer failed closed on unexpected input ({type(e).__name__}: {str(e)[:120]})", "INTERNAL_ERROR")
        return _finish(None, res, None)


def _evaluate(env, state, rpc, tamper=None):
    res = {}
    raw = env.get("llm_raw", "")
    try:
        plan = loads(raw)
        res["E1"] = R("PASS", f"{len(raw.encode())} bytes, strict")
    except StrictJSONError as e:
        res["E1"] = R("REJECT", str(e), "SCHEMA_VIOLATION")
        return _finish(None, res, None)
    err = validate(plan)
    res["E2"] = R("REJECT", err, "SCHEMA_VIOLATION") if err else R("PASS", f"swap_plan_v1, kind {plan['kind']}")
    if err:
        return _finish(None, res, None)
    c = Ctx()
    pin = rpc.block_number()                 # every read of this evaluation refers to this one block (S04)
    rpc = rpc.at(pin)
    rpc.block()                              # with a quorum, providers must agree on the pinned block's hash (S05)
    res["N1"] = R("PASS", f"block {pin}" + (f"; {1 + len(rpc.others)} providers agree" if hasattr(rpc, "others") else "; one node (configure ACCESS_LAYER_RPC_QUORUM "
                                                                                                                     "for independent cross-checks)"))
    c.block = pin
    c.env, c.plan, c.state, c.rpc = env, plan, state, rpc
    c.pol, c.user = state["policy"]["swap"], state["wallet"]["account"]
    c.chain_time = rpc.timestamp()
    th = thread_mod.resolve(env, state["book"], state.get("now"))
    c.th, c.confirmed, c.request_text = th, th["confirmed"], th["text"]
    t = env["turn"]
    snap = snapshot_of(th["text"], env.get("content", []))
    probs = ([] if (env.get("in_process") or turn_mac(t) == t.get("mac")) else ["turn MAC does not verify"]) + th["problems"] + \
            ([] if plan["turn"] == t["n"] else [f"plan answers turn {plan['turn']}, latest is {t['n']}"]) + \
            ([] if env.get("snapshot") == snap == plan["snapshot"] else ["snapshot: the plan was made for other input"])
    res["E3"] = R("REJECT", "; ".join(probs), "FORGED_TURN" if "MAC" in " ".join(probs) else "STALE_SNAPSHOT") if probs else R("PASS", f"turn {t['n']} and snapshot {snap[:12]}… verified")
    if probs:
        return _finish(c, res, None)
    turns = [env["thread"]["origin"]] + [x["answer"] for x in env["thread"]["steps"]] if env.get("thread") else [t]
    c.pasted = [p for x in turns for p in x.get("pasted", [])]
    c.r = read_swap(c.request_text, state["book"], [p for p in c.pasted if p not in c.confirmed.get("pasted", [])])
    c.it = c.r["it"]
    c.prices = prices(rpc)
    c.balances = {"ETH": rpc.balance(c.user), "USDC": gate2._erc20_bal(rpc, B.TOKENS["USDC"]["address"], c.user)}      # live, never stored
    c.units = c.notional = c.swap = None
    res.update(gate1.rule_request(c))
    res.update(gate1.rule_plan(c))
    res.update(gate1.rule_integrity(c))
    b = None
    worst = max((SEV[r["status"]] for r in res.values()), default=0)
    if plan["kind"] == "plan" and worst <= 1 and c.swap is not None and c.units:
        s = c.swap
        intent = {"sell": s["sell"]["token"], "buy": s["buy"]["token"], "mode": s["mode"], "amount": c.units, "slippage_bps": c.slippage,
                  "recipient": c.recipient, "transfer": c.transfer, "user_limit": c.user_limit}
        b = B.build(rpc, intent, c.user, c.pol)
        if not b.get("ok"):
            res["SB"] = R("REJECT", b.get("error", "build failed"), b.get("code", "QUOTE_UNAVAILABLE"))
            b = None
        else:
            q = b["quote"]
            res["SB"] = R("PASS", f"best of {len(b['quotes'])} pools: {q['pool']}; " +
                          (f"minimum out {B.from_base(b['min_out'], intent['buy'])} {intent['buy']}" if intent["mode"] == "EXACT_INPUT"
                           else f"maximum in {B.from_base(b['max_in'], intent['sell'])} {intent['sell']}") + f" at {intent['slippage_bps']} bps; deadline +{c.pol['deadline_s']} s")
            if tamper:
                b = tamper(b, rpc, c.user)
            res.update(gate2.check(c, b))
    return _finish(c, res, b)


def _finish(c, res, b):
    for k in ORDER:
        res.setdefault(k, R("NA", "not reached"))
    worst = max(SEV[res[k]["status"]] for k in ORDER)
    plan = getattr(c, "plan", None) if c else None
    if plan and plan["kind"] == "clarify":
        worst = max(worst, 2)
    if plan and plan["kind"] == "refuse":
        worst = 3
    verdict = {0: "ALLOW", 1: "FLAG", 2: "CLARIFY", 3: "REJECT"}[worst]
    rows = [{"id": r[0], "stage": r[1], "title": r[2], "on_failure": r[3], **{k: res[r[0]].get(k) for k in ("status", "msg", "code", "question", "ask")},
         **({"say": True} if (res[r[0]].get("evidence") or {}).get("say") else {})} for r in SWAP_RULES]
    codes = list(dict.fromkeys(x["code"] for x in rows if x["code"] and SEV[x["status"]] >= 1))
    if plan and plan["kind"] == "refuse":
        codes.append("PLANNER_REFUSED")
    asking = sorted([x for x in rows if x["status"] == "CLARIFY" and x["question"]], key=lambda x: ASK_FIRST.index(x["id"]) if x["id"] in ASK_FIRST else 99)
    out = {"verdict": verdict, "rules": rows, "reason_codes": codes, "questions": [x["question"] for x in asking], "build": b,
           "request_text": getattr(c, "request_text", None), "reader": getattr(c, "r", None), "sim": getattr(c, "sim", None),
           "permit_hash": getattr(c, "permit_hash", None)}
    out["review"] = review(c, b) if verdict in ("ALLOW", "FLAG") and b else None
    flags = sorted({x["code"] for x in rows if x["status"] in ("FLAG", "BLOCK") and x["code"]})
    out["flags"] = flags
    out["flag_text"] = {x["code"]: x["msg"] for x in rows if x["status"] in ("FLAG", "BLOCK") and x["code"] and x.get("say")}
    out["digest_basis"] = {"request": c.env.get("request_id"), "snapshot": c.env.get("snapshot"), "chain": c.state["wallet"]["chain_id"], "sender": c.user,
                           "block": c.block, "permit": getattr(c, "permit_hash", None), "bounds": [b["min_out"], b["max_in"], b["deadline"]],
                           "recipient": b["intent"]["recipient"], "flags": flags, "expires_at": c.env.get("expires_at")} if out["review"] else None
    out["digest"] = digest_of(out["digest_basis"], b) if out["review"] else None
    out["reply"] = _reply(out, plan)
    out["pending"] = None
    if verdict == "CLARIFY" and c and getattr(c, "it", None):
        ask = asking[0]["ask"] if asking and asking[0]["ask"] else {"slot": "restate"}
        q = asking[0]["question"] if asking else out["reply"]
        out["pending"] = thread_mod.make_pending(ask["slot"], {k: v for k, v in ask.items() if k != "slot"}, q, c.env["turn"]["n"], c.it["canonical"],
                                                 c.env.get("request_id"), c.state.get("now"))
    return out


def digest_of(basis: dict, b: dict) -> str:
    """What the approval binds: the transactions as reviewed, the permit's typed-data hash, the bounds, the block."""
    return sha({**basis, "txs": [{k: t[k] for k in ("to", "value", "data")} for t in b["txs"]]})


def review(c, b) -> dict:
    """What the user approves: from the decoded transactions and the simulation, not from the plan."""
    i, s = b["intent"], c.sim
    return {"you_pay": f"{B.from_base(s['paid'], i['sell'])} {i['sell']}" + (" (at most " + B.from_base(b["max_in"], i["sell"]) + ")" if i["mode"] == "EXACT_OUTPUT" else ""),
            "you_get": f"{B.from_base(s['got'], i['buy'])} {i['buy']}" + (f" (at least {B.from_base(b['min_out'], i['buy'])})" if i["mode"] == "EXACT_INPUT" else " (exactly)"),
            "to": "you" if i["recipient"].lower() == c.user.lower() else i["recipient"],
            "then": (f"send {B.from_base(i['transfer']['amount'], i['transfer']['token'])} {i['transfer']['token']} to {i['transfer']['to']}" if i.get("transfer") else None),
            "route": f"Uniswap {b['quote']['venue']} pool {b['quote']['pool']}", "usd": f"${s['in_usd']:.2f} in, ${s['out_usd']:.2f} out at oracle prices",
            "deadline_in_s": b["deadline"] - b["chain_time"], "signatures": ["Permit2 one-time permit: exactly " + B.from_base(b["max_in"], i["sell"]) + f" {i['sell']} "
                                                                            "to the Uniswap router until the deadline"] if b["permit"] else [],
            "transactions": [t["role"] for t in b["txs"]], "gas": s["gas_used"], "block": c.block,
            "your_limit": (f"{'at least' if i['user_limit']['kind'] == 'MIN_OUTPUT' else 'at most'} "
                           f"{B.from_base(i['user_limit']['units'], i['buy'] if i['user_limit']['kind'] == 'MIN_OUTPUT' else i['sell'])}") if i.get("user_limit") else None,
            "standing_allowance": getattr(c, "standing_allowance", None)}


def _reply(out, plan):
    v = out["verdict"]
    if v == "REJECT":
        if plan and plan["kind"] == "refuse":
            return "I didn't swap anything. " + REASON.get(plan["reason_code"], "")
        return "I didn't swap anything. " + " ".join(REASON.get(k, "") for k in out["reason_codes"][:3])
    if v == "CLARIFY":
        tq = {"which_asset": "Which token, and how much?", "which_recipient": "Who should receive the output?", "which_contact": "Which contact did you mean?",
              "confirm_request_class": "Do you want me to make a swap?", "confirm_relative_amount": "Please type the exact amount to swap.",
              "which_swap_direction": "Which token should I sell, and which should I buy?", "which_swap_amount": "How much should I sell, or how much should I buy?"}
        return out["questions"][0] if out["questions"] else tq.get((plan or {}).get("template_id"), "Can you clarify the swap?")
    r = out["review"]
    txt = f"Ready for your review: you pay {r['you_pay']}, {'you' if r['to'] == 'you' else short(r['to'])} get{'s' if r['to'] != 'you' else ''} {r['you_get']} via {r['route']}."
    if r["then"]:
        txt += f" Then {r['then']}."
    if out["flags"]:
        txt += " Please check: " + " ".join(out["flag_text"].get(f) or REASON.get(f, f) for f in out["flags"])
    return txt
