"""Strict JSON parsing and closed protocol action schemas."""
from access_layer.chain.registry import SWAP_POLICY
from access_layer.stage0_to_3_ingress.strictjson import loads as strict_loads

AAVE_ACTIONS = ("SUPPLY", "WITHDRAW", "BORROW", "REPAY")
ASSETS = ("USDC", "WETH")
DEFAULT_SLIPPAGE = SWAP_POLICY["default_slippage_bps"]


def refused(code: str, message: str) -> dict:
    return {"verdict": "REJECT", "code": code, "reply": message, "review": None}


def action_schema(obj) -> list[dict]:
    def field(values):
        return {"enum": list(values)}
    amount = {"type": "string", "maxLength": 97, "pattern": "^(0|[1-9][0-9]*)([.][0-9]+)?$"}
    asset = field(("ETH", "USDC"))
    return [
        obj({"kind": {"const": "aave"}, "operation": field(AAVE_ACTIONS),
             "asset": field(ASSETS), "amount": amount}),
        obj({"kind": {"const": "swap"}, "mode": field(("EXACT_INPUT", "EXACT_OUTPUT")),
             "sell": asset, "buy": asset, "sell_ref": field(("user_tok:0", "user_tok:1")),
             "buy_ref": field(("user_tok:0", "user_tok:1")), "amount": amount}),
    ]


def _check_values(plan: dict) -> None:
    """Audit G-06: the closed enums / amount pattern of action_schema, enforced on the parsed reply too
    (constrained decoding is not a security boundary)."""
    import re
    schema = next(s for s in action_schema(lambda props: props) if s["kind"]["const"] == plan["kind"])
    for key, rule in schema.items():
        value = plan.get(key)
        if "enum" in rule and value not in rule["enum"]:
            raise ValueError(f"{key} must be one of {rule['enum']}")
        if rule.get("type") == "string" and not (isinstance(value, str) and len(value) <= rule["maxLength"]
                                                  and re.fullmatch(rule["pattern"], value)):
            raise ValueError(f"{key} must be a plain decimal amount")
    if plan["kind"] == "swap" and (plan["sell"] == plan["buy"] or plan["sell_ref"] == plan["buy_ref"]):
        raise ValueError("a swap needs two different tokens")


def model_action(plan: dict) -> dict:
    from access_layer.aave.intent import MARKET_REF
    kind = plan["kind"]
    if kind in ("aave", "swap"):
        _check_values(plan)
    if kind == "aave" and set(plan) == {"kind", "operation", "asset", "amount"}:
        return {"type": plan["operation"], "account_ref": "self", "market_ref": MARKET_REF,
                "amount": {"value": plan["amount"], "ref": "user_amt:0"},
                "asset": {"symbol": plan["asset"], "ref": "user_tok:0"}}
    if kind == "swap" and set(plan) == {"kind", "mode", "sell", "buy", "sell_ref", "buy_ref", "amount"}:
        return {"type": "SWAP", "id": "a1", "mode": plan["mode"],
                "sell": {"token": plan["sell"], "ref": plan["sell_ref"]},
                "buy": {"token": plan["buy"], "ref": plan["buy_ref"]},
                "amount": {"value": plan["amount"], "ref": "user_amt:0"},
                "recipient": {"ref": "self"}, "depends_on": [],
                "slippage_bps": {"value": DEFAULT_SLIPPAGE, "ref": "policy"}}
    raise ValueError("Unexpected protocol plan fields")
