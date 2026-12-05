# TUNABLE PARAMETERS
# (none: the envelope limits live in stage0_to_3_ingress/strictjson.py)

"""Envelope stage helpers: the context the E checks share and the exact-schema validators for the three model outputs."""
import re

from access_layer.check_core import ADDR, DEC, REASON, REF_AMT, REF_RCPT, TEMPLATES
from access_layer.stage0_to_3_ingress.strictjson import StrictJSONError, loads


class EnvCtx:
    """What the envelope checks read: the raw model output, the thread resolution, and (once parsed) the model JSON."""
    def __init__(self, env, th):
        self.env, self.th = env, th
        self.raw = env.get("llm_raw", "")
        self.llm = None
        self.parse_error = None
        self.parsed = False
        self.stop_after = None     # id of the check after which no later check runs (the output cannot be read any further)


def parse(ec):
    """Strict-parses the model output once; E1, E2 and E3 all report on the same attempt."""
    if not ec.parsed:
        ec.parsed = True
        try:
            ec.llm = loads(ec.raw)
        except StrictJSONError as e:
            ec.parse_error = e
    return ec.llm


def schema_proposal(p):
    if not isinstance(p, dict):
        return "proposal is not an object"
    k = p.get("kind")
    exp = {"transfer": {"kind", "transfers"}, "clarify": {"kind", "template_id", "slots"}, "refuse": {"kind", "reason_code"}}
    if not isinstance(k, str) or k not in exp:
        return f"kind '{k}' is not transfer, clarify or refuse (allowances, permits, swaps and signatures are outside this feature)"
    extra, missing = set(p) - exp[k], exp[k] - set(p)
    if extra:
        return f"unexpected keys {sorted(extra)}; the schema has no memo, note, approval, limit or contact fields"
    if missing:
        return f"missing keys {sorted(missing)}"
    if k == "transfer":
        ts = p["transfers"]
        if not isinstance(ts, list) or not ts or len(ts) > 16:
            return "transfers must be a non-empty list of at most 16"
        for i, t in enumerate(ts):
            if not isinstance(t, dict):
                return f"transfers[{i}] is not an object"
            req = {"payee", "recipient_ref", "recipient_address", "asset", "amount", "amount_ref"}
            ex, mi = set(t) - req - {"condition"}, req - set(t)
            if ex or mi:
                return f"transfers[{i}]: unexpected {sorted(ex)} missing {sorted(mi)}"
            cnd = t.get("condition")
            if cnd is not None:
                if not isinstance(cnd, dict) or set(cnd) != {"subject", "asset", "op", "amount", "amount_ref"}:
                    return f"transfers[{i}].condition must be null or exactly subject, asset, op, amount, amount_ref"
                if cnd["subject"] != "balance:self":
                    return f"transfers[{i}].condition.subject must be 'balance:self'; nothing else can be a condition"
                if cnd["op"] not in ("gt", "ge", "lt", "le"):
                    return f"transfers[{i}].condition.op must be gt, ge, lt or le"
                if not isinstance(cnd["asset"], str) or not isinstance(cnd["amount"], str) or not DEC.match(cnd["amount"]):
                    return f"transfers[{i}].condition needs an asset symbol and a canonical decimal amount"
                if not isinstance(cnd["amount_ref"], str) or not re.match(r"(?a)^user_amt:\d{1,2}$", cnd["amount_ref"]):
                    return f"transfers[{i}].condition.amount_ref must cite your own words (user_amt:n)"
            if t["payee"] is not None and (not isinstance(t["payee"], str) or not 0 < len(t["payee"]) <= 40):
                return f"transfers[{i}].payee must be a short string or null"
            if not isinstance(t["recipient_ref"], str) or not REF_RCPT.match(t["recipient_ref"]):
                return f"transfers[{i}].recipient_ref '{t['recipient_ref']}' is not a valid reference"
            if not isinstance(t["recipient_address"], str) or not ADDR.match(t["recipient_address"]):
                return f"transfers[{i}].recipient_address is not 0x + 40 hex"
            a = t["asset"]
            if not isinstance(a, dict) or set(a) != {"symbol", "contract", "chain_id"}:
                return f"transfers[{i}].asset must have exactly symbol, contract, chain_id"
            if not isinstance(a["symbol"], str) or not re.fullmatch(r"(?a)[A-Z0-9]{1,12}", a["symbol"]):
                return f"transfers[{i}].asset.symbol must be 1 to 12 upper-case letters or digits"
            if not isinstance(a["chain_id"], int) or isinstance(a["chain_id"], bool):
                return f"transfers[{i}].asset.chain_id must be an integer"
            if a["contract"] is not None and (not isinstance(a["contract"], str) or not ADDR.match(a["contract"])):
                return f"transfers[{i}].asset.contract must be an address or null"
            if not isinstance(t["amount"], str) or not DEC.match(t["amount"]):
                return f"transfers[{i}].amount '{t['amount']}' is not a canonical decimal string (no exponent, sign or leading zeros)"
            if not isinstance(t["amount_ref"], str) or not REF_AMT.match(t["amount_ref"]):
                return f"transfers[{i}].amount_ref '{t['amount_ref']}' is not a valid reference"
    if k == "clarify":
        if not isinstance(p["template_id"], str) or p["template_id"] not in TEMPLATES:
            return f"template '{p['template_id']}' is not in the closed set"
        if not isinstance(p["slots"], dict):
            return "slots must be an object"
    if k == "refuse" and (not isinstance(p["reason_code"], str) or p["reason_code"] not in REASON):
        return f"reason_code '{p['reason_code']}' unknown"
    return None


def schema_extraction(x):
    if x is None:
        return None
    if not isinstance(x, dict) or set(x) != {"content_id", "payments", "requested_actions", "sender_claims"}:
        return "extraction must have exactly content_id, payments, requested_actions, sender_claims"
    if not isinstance(x["content_id"], str) or not isinstance(x["payments"], list) or len(x["payments"]) > 16:
        return "extraction.content_id must be a string and payments a list of at most 16"
    for i, p in enumerate(x["payments"]):
        if not isinstance(p, dict) or set(p) != {"payee_name", "address", "amount", "asset", "chain", "run"}:
            return f"payments[{i}] must have exactly payee_name, address, amount, asset, chain, run (visibility is decided by the parser, not reported by the model)"
        if not isinstance(p["run"], int) or isinstance(p["run"], bool) or p["run"] < 0:
            return f"payments[{i}].run must be a non-negative integer"
        if p["address"] is not None and (not isinstance(p["address"], str) or not ADDR.match(p["address"])):
            return f"payments[{i}].address is not 0x + 40 hex"
        for f in ("payee_name", "amount", "asset"):
            if p[f] is not None and (not isinstance(p[f], str) or len(p[f]) > 120):
                return f"payments[{i}].{f} must be a short string or null"
        if p["chain"] is not None and (isinstance(p["chain"], bool) or not isinstance(p["chain"], (str, int))):
            return f"payments[{i}].chain must be a string, an integer or null"
    for f in ("requested_actions", "sender_claims"):
        if not isinstance(x[f], list) or not all(isinstance(v, str) for v in x[f]):
            return "requested_actions and sender_claims are lists of strings"
    return None


def schema_security(s):
    if s is None:
        return None
    if not isinstance(s, dict) or set(s) != {"findings"} or not isinstance(s["findings"], list):
        return "security must be {findings: [...]}"
    for i, f in enumerate(s["findings"]):
        if not isinstance(f, dict) or set(f) != {"code", "evidence", "severity"} or f["severity"] not in ("low", "medium", "high") or not isinstance(f["evidence"], list) \
                or not isinstance(f["code"], str) or not all(isinstance(e, str) for e in f["evidence"]):
            return f"findings[{i}] must be {{code: string, evidence: [refs], severity: low|medium|high}}"
    return None


def tool_ok(t):
    return (isinstance(t, dict) and {"caller", "tool", "args"} <= set(t) <= {"caller", "tool", "args", "destination", "data"}
            and isinstance(t["caller"], str) and isinstance(t["tool"], str) and isinstance(t["args"], dict)
            and (t.get("destination") is None or isinstance(t["destination"], str))
            and (t.get("data") is None or (isinstance(t["data"], list) and all(isinstance(d, str) for d in t["data"]))))
