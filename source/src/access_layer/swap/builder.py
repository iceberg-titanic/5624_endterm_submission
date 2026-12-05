"""Trusted transaction builder for swaps. Its only input from the model side is the validated intent (which
tokens, how much, exact input or output, slippage the user chose, recipient). Everything else comes from here:

  quotes        on-chain, from Uniswap's v3 QuoterV2 and v4 Quoter, over the pinned pools only (no hooks)
  route         the best quote: most output for exact input, least input for exact output
  bounds        minimum output / maximum input from the quote and the slippage, never 0 or unbounded
  deadline      chain time + policy, never more than the review window
  permission    ERC-20 approve to Permit2 for exactly the amount (only if the current allowance is short), and a
                Permit2 one-time permit for exactly that amount, to the Universal Router only, expiring at the deadline
  commands      Universal Router commands for the chosen pool; every output goes to the intended recipient

Nothing here decides whether the result is acceptable: Gate 2 decodes it independently and simulates it."""
from __future__ import annotations

from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal

from ..chain import abi
from ..chain.registry import ADDRESS_THIS, CMD, CONTRACTS, MSG_SENDER, POOLS, TOKENS, USDC, V4, WETH, ZERO
from ..chain.rpc import RPCDisagreement, RPCError
from access_layer.helpers import keccak256

UR, PERMIT2 = CONTRACTS["universal_router"], CONTRACTS["permit2"]
POOL_KEY = "(address,address,uint24,int24,address)"
DUMMY_SIG = "0x" + "11" * 65          # length-correct placeholder; the wallet's signature replaces it after review


def to_base(value: str, sym: str) -> int | None:
    d = Decimal(str(value)) * (Decimal(10) ** TOKENS[sym]["decimals"])
    return int(d) if d == d.to_integral_value() and d > 0 else None


def from_base(units: int, sym: str) -> str:
    return format((Decimal(units) / (Decimal(10) ** TOKENS[sym]["decimals"])).normalize(), "f")


def erc20(sym: str) -> str:
    return WETH if sym == "ETH" else TOKENS[sym]["address"]


def v4_currency(sym: str) -> str:
    return ZERO if sym == "ETH" else TOKENS[sym]["address"]


def pool_key(pool) -> tuple:
    a, b = sorted([ZERO, USDC], key=lambda x: int(x, 16))
    return (a, b, pool["fee"], pool["tick_spacing"], pool["hooks"])


def pool_id(pool) -> str:
    return "0x" + keccak256(abi.encode([POOL_KEY], [pool_key(pool)])).hex()


# ------------------------------------------------------------------ quotes
def _q_v3(rpc, pool, sell, buy, mode, amount):
    t_in, t_out = erc20(sell), erc20(buy)
    if mode == "EXACT_INPUT":
        data = abi.call_data("quoteExactInputSingle((address,address,uint256,uint24,uint160))", (t_in, t_out, amount, pool["fee"], 0))
    else:
        data = abi.call_data("quoteExactOutputSingle((address,address,uint256,uint24,uint160))", (t_in, t_out, amount, pool["fee"], 0))
    w = abi.words(rpc.eth_call(CONTRACTS["v3_quoter_v2"], data))
    return (amount, w[0], w[3]) if mode == "EXACT_INPUT" else (w[0], amount, w[3])


def _q_v4(rpc, pool, sell, buy, mode, amount):
    zero_for_one = sell == "ETH"
    fn = "quoteExactInputSingle" if mode == "EXACT_INPUT" else "quoteExactOutputSingle"
    data = abi.call_data(f"{fn}(({POOL_KEY},bool,uint128,bytes))", (pool_key(pool), zero_for_one, amount, b""))
    w = abi.words(rpc.eth_call(CONTRACTS["v4_quoter"], data))
    return (amount, w[0], w[1]) if mode == "EXACT_INPUT" else (w[0], amount, w[1])


def quote(rpc, pool, sell, buy, mode, amount) -> dict | None:
    try:
        a_in, a_out, gas = (_q_v3 if pool["venue"] == "v3" else _q_v4)(rpc, pool, sell, buy, mode, amount)
    except RPCDisagreement:
        raise                     # providers disagree: the whole evaluation stops (N1), never a skipped pool
    except (RPCError, IndexError):
        return None
    return {"pool": pool["id"], "venue": pool["venue"], "fee": pool["fee"], "in": a_in, "out": a_out, "gas": gas}


def best_quote(rpc, sell, buy, mode, amount):
    qs = [q for q in (quote(rpc, p, sell, buy, mode, amount) for p in POOLS) if q and q["in"] > 0 and q["out"] > 0]
    if not qs:
        return None, []
    best = max(qs, key=lambda q: q["out"]) if mode == "EXACT_INPUT" else min(qs, key=lambda q: q["in"])
    return best, qs


def price_impact_bps(rpc, pool_id_, sell, buy, q) -> int | None:
    """How much worse this trade's price is than a tiny trade's on the same pool."""
    pool = next(p for p in POOLS if p["id"] == pool_id_)
    probe = max(1, q["in"] // 1000)
    small = quote(rpc, pool, sell, buy, "EXACT_INPUT", probe)
    if not small or not small["out"]:
        return None
    big = Decimal(q["out"]) / Decimal(q["in"])
    mid = Decimal(small["out"]) / Decimal(small["in"])
    return max(0, int((1 - big / mid) * 10_000))


# ------------------------------------------------------------------ permission
def erc20_allowance(rpc, token, owner, spender) -> int:
    return abi.words(rpc.eth_call(token, abi.call_data("allowance(address,address)", owner, spender)))[0]


def permit2_allowance(rpc, owner, token, spender):
    w = abi.words(rpc.eth_call(PERMIT2, abi.call_data("allowance(address,address,address)", owner, token, spender)))
    return {"amount": w[0], "expiration": w[1], "nonce": w[2]}


def permit_typed(token, amount, expiration, nonce, sig_deadline, chain_id=1) -> dict:
    return {"types": {"EIP712Domain": [{"name": "name", "type": "string"}, {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}],
                      "PermitDetails": [{"name": "token", "type": "address"}, {"name": "amount", "type": "uint160"}, {"name": "expiration", "type": "uint48"},
                                        {"name": "nonce", "type": "uint48"}],
                      "PermitSingle": [{"name": "details", "type": "PermitDetails"}, {"name": "spender", "type": "address"}, {"name": "sigDeadline", "type": "uint256"}]},
            "primaryType": "PermitSingle", "domain": {"name": "Permit2", "chainId": chain_id, "verifyingContract": PERMIT2},
            "message": {"details": {"token": token, "amount": str(amount), "expiration": str(expiration), "nonce": str(nonce)}, "spender": UR,
                        "sigDeadline": str(sig_deadline)}}


# ------------------------------------------------------------------ Universal Router commands
def _v3_path(a, fee, b):
    return bytes.fromhex(a[2:]) + fee.to_bytes(3, "big") + bytes.fromhex(b[2:])


def commands_for(intent, q, min_out, max_in, permit, signature):
    """[(command name, [abi types], [values])] for the chosen pool. Recipient MSG_SENDER means the user."""
    sell, buy, mode, rcpt = intent["sell"], intent["buy"], intent["mode"], intent["recipient_ur"]
    cmds = []
    if sell != "ETH":
        d = permit["message"]["details"]
        cmds.append(("PERMIT2_PERMIT", ["((address,uint160,uint48,uint48),address,uint256)", "bytes"],
                     [((d["token"], int(d["amount"]), int(d["expiration"]), int(d["nonce"])), UR, int(permit["message"]["sigDeadline"])), signature]))
    amount_in = intent["amount"] if mode == "EXACT_INPUT" else max_in
    amount_out = min_out if mode == "EXACT_INPUT" else intent["amount"]
    if q["venue"] == "v3":
        if sell == "ETH":
            cmds.append(("WRAP_ETH", ["address", "uint256"], [ADDRESS_THIS, amount_in]))
        swap_rcpt = ADDRESS_THIS if buy == "ETH" else rcpt
        payer_user = sell != "ETH"
        if mode == "EXACT_INPUT":
            cmds.append(("V3_SWAP_EXACT_IN", ["address", "uint256", "uint256", "bytes", "bool"],
                         [swap_rcpt, intent["amount"], min_out, _v3_path(erc20(sell), q["fee"], erc20(buy)), payer_user]))
        else:
            cmds.append(("V3_SWAP_EXACT_OUT", ["address", "uint256", "uint256", "bytes", "bool"],
                         [swap_rcpt, intent["amount"], max_in, _v3_path(erc20(buy), q["fee"], erc20(sell)), payer_user]))
        if buy == "ETH":
            cmds.append(("UNWRAP_WETH", ["address", "uint256"], [rcpt, amount_out]))
        if sell == "ETH" and mode == "EXACT_OUTPUT":
            cmds.append(("UNWRAP_WETH", ["address", "uint256"], [MSG_SENDER, 0]))          # unused input back to the user
    else:
        pool = next(p for p in POOLS if p["id"] == q["pool"])
        key, zfo = pool_key(pool), sell == "ETH"
        if mode == "EXACT_INPUT":
            swap = (V4["SWAP_EXACT_IN_SINGLE"], [f"({POOL_KEY},bool,uint128,uint128,bytes)"], [(key, zfo, intent["amount"], min_out, b"")])
        else:
            swap = (V4["SWAP_EXACT_OUT_SINGLE"], [f"({POOL_KEY},bool,uint128,uint128,bytes)"], [(key, zfo, intent["amount"], max_in, b"")])
        if sell == "ETH":
            settle = (V4["SETTLE"], ["address", "uint256", "bool"], [ZERO, 0, False])        # paid from the ETH sent with the call
        else:
            settle = (V4["SETTLE_ALL"], ["address", "uint256"], [v4_currency(sell), amount_in])
        take = (V4["TAKE"], ["address", "address", "uint256"], [v4_currency(buy), rcpt, 0])  # 0: the whole output
        actions = bytes([swap[0], settle[0], take[0]])
        params = [abi.encode(t, v) for _, t, v in (swap, settle, take)]
        cmds.append(("V4_SWAP", ["bytes", "bytes[]"], [actions, params]))
        if sell == "ETH" and mode == "EXACT_OUTPUT":
            cmds.append(("SWEEP", ["address", "address", "uint160"], [ZERO, MSG_SENDER, 0]))  # unused ETH back to the user
    return cmds


def execute_data(cmds, deadline) -> str:
    commands = bytes(CMD[name] for name, _, _ in cmds)
    inputs = [abi.encode(t, v) for _, t, v in cmds]
    return abi.call_data("execute(bytes,bytes[],uint256)", commands, inputs, deadline)


# ------------------------------------------------------------------ build
def build(rpc, intent: dict, user: str, policy: dict) -> dict:
    """intent: sell, buy, mode, amount (base units, the side the mode fixes), slippage_bps, recipient (address),
    transfer (None or {token, amount (base units), to}). Returns the transactions, the permit to sign and the bounds."""
    sell, buy, mode, amount = intent["sell"], intent["buy"], intent["mode"], intent["amount"]
    q, all_q = best_quote(rpc, sell, buy, mode, amount)
    if not q:
        return {"ok": False, "error": "no allowlisted pool returned a quote"}
    slip = int(intent["slippage_bps"])
    if mode == "EXACT_INPUT":
        min_out = int((Decimal(q["out"]) * (10_000 - slip) / 10_000).to_integral_value(rounding=ROUND_FLOOR))
        max_in = amount
    else:
        max_in = int((Decimal(q["in"]) * (10_000 + slip) / 10_000).to_integral_value(rounding=ROUND_CEILING))
        min_out = amount
    lim = intent.get("user_limit")
    if lim and lim["kind"] == "MIN_OUTPUT":
        if lim["units"] > q["out"]:
            return {"ok": False, "code": "LIMIT_UNREACHABLE", "error": f"the best price gives {from_base(q['out'], buy)} {buy}, below your minimum of {from_base(lim['units'], buy)}"}
        min_out = max(min_out, lim["units"])
    if lim and lim["kind"] == "MAX_INPUT":
        if lim["units"] < q["in"]:
            return {"ok": False, "code": "LIMIT_UNREACHABLE", "error": f"the best price needs {from_base(q['in'], sell)} {sell}, above your maximum of {from_base(lim['units'], sell)}"}
        max_in = min(max_in, lim["units"])
    now = rpc.timestamp()
    deadline = now + int(policy["deadline_s"])
    intent = dict(intent, recipient_ur=MSG_SENDER if intent["recipient"].lower() == user.lower() else intent["recipient"])
    txs, permit = [], None
    if sell != "ETH":
        token = TOKENS[sell]["address"]
        if erc20_allowance(rpc, token, user, PERMIT2) < max_in:
            txs.append({"role": "approve", "from": user, "to": token, "value": 0, "data": abi.call_data("approve(address,uint256)", PERMIT2, max_in)})
        nonce = permit2_allowance(rpc, user, token, UR)["nonce"]
        permit = permit_typed(token, max_in, deadline, nonce, deadline, rpc.chain_id())
    cmds = commands_for(intent, q, min_out, max_in, permit, DUMMY_SIG)
    value = (amount if mode == "EXACT_INPUT" else max_in) if sell == "ETH" else 0
    txs.append({"role": "swap", "from": user, "to": UR, "value": value, "data": execute_data(cmds, deadline)})
    tr = intent.get("transfer")
    if tr:
        if tr["token"] == "ETH":
            txs.append({"role": "transfer", "from": user, "to": tr["to"], "value": tr["amount"], "data": "0x"})
        else:
            txs.append({"role": "transfer", "from": user, "to": TOKENS[tr["token"]]["address"], "value": 0,
                        "data": abi.call_data("transfer(address,uint256)", tr["to"], tr["amount"])})
    return {"ok": True, "quote": q, "quotes": all_q, "min_out": min_out, "max_in": max_in, "deadline": deadline, "chain_time": now,
            "permit": permit, "commands": [(n, t, v) for n, t, v in cmds], "txs": txs, "intent": intent,
            "price_impact_bps": price_impact_bps(rpc, q["pool"], sell, buy, q)}


def with_signature(b: dict, signature: str) -> str:
    """The swap calldata with the wallet's real Permit2 signature in place of the placeholder."""
    cmds = [(n, t, ([v[0], signature] if n == "PERMIT2_PERMIT" else v)) for n, t, v in b["commands"]]
    return execute_data(cmds, b["deadline"])
