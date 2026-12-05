"""Gate 2 for swaps: the transactions themselves, decoded independently and simulated on the fork.

Two complementary views. The decode view checks every command and argument against the validated intent. The
simulation view runs the exact transactions on a snapshot and checks the outcome: which balances moved and by
how much, which allowances are left, which events fired. A hidden operation the decoder missed still shows up as
a balance that moved when it should not have."""
from __future__ import annotations

from decimal import Decimal

from ..chain import abi
from ..chain.registry import ADDRESS_THIS, CODE_HASHES, CONTRACTS, MSG_SENDER, POOLS, TOKENS, USDC, WETH, ZERO
from ..chain.rpc import RPCDisagreement, RPCError, clean
from access_layer.helpers import keccak256, same_addr, short
from ..check_core import R
from . import builder as B
from .decode import decode_tx
from .oracle import usd

UR, PERMIT2, PM = CONTRACTS["universal_router"].lower(), CONTRACTS["permit2"].lower(), CONTRACTS["pool_manager"].lower()
TRANSFER_TOPIC = "0x" + keccak256(b"Transfer(address,address,uint256)").hex()
APPROVAL_TOPIC = "0x" + keccak256(b"Approval(address,address,uint256)").hex()
ETH_PSEUDO = "0x" + "ee" * 20        # eth_simulateV1 traceTransfers: native ETH movements appear as Transfer events of this address
ALLOWED_CMDS = {"PERMIT2_PERMIT", "V3_SWAP_EXACT_IN", "V3_SWAP_EXACT_OUT", "WRAP_ETH", "UNWRAP_WETH", "V4_SWAP", "SWEEP"}
ALLOWED_V4 = {"SWAP_EXACT_IN_SINGLE", "SWAP_EXACT_OUT_SINGLE", "SETTLE", "SETTLE_ALL", "TAKE"}


def _kh(s: str) -> bytes:
    return keccak256(s.encode())


def _w(n: int) -> bytes:
    return n.to_bytes(32, "big")


def _a(x: str) -> bytes:
    return bytes(12) + bytes.fromhex(x[2:])


def permit_hash(typed: dict) -> str:
    """EIP-712 hash of a Permit2 PermitSingle, computed here (not taken from the wallet or the builder)."""
    d, m = typed["domain"], typed["message"]
    det = m["details"]
    dom = keccak256(_kh("EIP712Domain(string name,uint256 chainId,address verifyingContract)") + _kh(d["name"]) + _w(int(d["chainId"])) + _a(d["verifyingContract"]))
    det_t = "PermitDetails(address token,uint160 amount,uint48 expiration,uint48 nonce)"
    det_h = keccak256(_kh(det_t) + _a(det["token"]) + _w(int(det["amount"])) + _w(int(det["expiration"])) + _w(int(det["nonce"])))
    single = keccak256(_kh("PermitSingle(PermitDetails details,address spender,uint256 sigDeadline)" + det_t) + det_h + _a(m["spender"]) + _w(int(m["sigDeadline"])))
    return "0x" + keccak256(b"\x19\x01" + dom + single).hex(), "0x" + dom.hex()


def _erc20_bal(rpc, token, who) -> int:
    return abi.words(rpc.eth_call(token, abi.call_data("balanceOf(address)", who)))[0]


def _snapshot_balances(rpc, who) -> dict:
    return {"ETH": rpc.balance(who), "USDC": _erc20_bal(rpc, USDC, who), "WETH": _erc20_bal(rpc, WETH, who)}


def check(c, b) -> dict:
    """c: the evaluation context (validated intent on c), b: the builder output. Returns rule results G01-G14."""
    out, rpc, pol, user = {}, c.rpc, c.pol, c.user
    intent = b["intent"]
    sell, buy, mode = intent["sell"], intent["buy"], intent["mode"]
    # G01 contract identity
    bad = []
    for name, want in CODE_HASHES.items():
        code = rpc.code(CONTRACTS[name])
        if "0x" + keccak256(bytes.fromhex(code[2:])).hex() != want:
            bad.append(name)
    out["G01"] = R("REJECT", f"code at {', '.join(bad)} differs from the pinned version", "CONTRACT_CHANGED") if bad else R("PASS", f"{len(CODE_HASHES)} contracts match their pinned code hashes")
    # G02 sender: the session account, a plain account (an EIP-7702 delegation can sweep whatever arrives)
    code = rpc.code(user)
    txs = b["txs"]
    if any(not same_addr(t["from"], user) for t in txs):
        out["G02"] = R("REJECT", "a transaction is sent from another account", "SOURCE_ACCOUNT")
    elif code not in ("0x", "0x0", ""):
        deleg = "0x" + code[8:48] if code.startswith("0xef0100") else None
        out["G02"] = R("REJECT", f"your account carries {'an EIP-7702 delegation to ' + short(deleg) if deleg else 'contract code'}; a delegated account can have "
                                 "anything it receives swept, so nothing is routed through it", "SENDER_DELEGATED")
    else:
        out["G02"] = R("PASS", f"{short(user)} is a plain account")
    # G03 chain
    cid = rpc.chain_id()
    out["G03"] = R("PASS", f"chain {cid}") if cid == c.state["wallet"]["chain_id"] else R("REJECT", f"node is on chain {cid}", "CHAIN_MISMATCH")
    # G04 destinations and functions; decode everything
    dec = [decode_tx(t) for t in txs]
    roles = [t["role"] for t in txs]
    want_roles = (["approve"] if roles and roles[0] == "approve" else []) + ["swap"] + (["transfer"] if intent.get("transfer") else [])
    g4 = []
    if roles != want_roles:
        g4.append(f"transactions {roles}, expected {want_roles}")
    for t, d in zip(txs, dec):
        if t["role"] == "approve" and not (d["kind"] == "approve" and same_addr(t["to"], TOKENS[sell]["address"] or "")):
            g4.append("the approval is not an ERC-20 approve on the token sold")
        if t["role"] == "swap" and not (d["kind"] == "execute" and t["to"].lower() == UR):
            g4.append(f"the swap goes to {short(t['to'])} with {d['kind']}, not the pinned Universal Router's execute")
        if t["role"] == "transfer":
            tr = intent["transfer"]
            ok = (d["kind"] == "eth_transfer" and tr["token"] == "ETH" and same_addr(d["to"], tr["to"]) and d["value"] == tr["amount"]) or \
                 (d["kind"] == "erc20_transfer" and same_addr(d["token"], TOKENS[tr["token"]]["address"] or "") and same_addr(d["to"], tr["to"]) and d["amount"] == tr["amount"])
            if not ok:
                g4.append("the follow-up transfer is not exactly the one you asked for")
        if d["kind"] in ("unknown", "undecodable"):
            g4.append(f"undecodable transaction ({d.get('error') or d.get('selector')})")
    out["G04"] = R("REJECT", "; ".join(g4), "HIDDEN_OPERATION") if g4 else R("PASS", " + ".join(f"{r}" for r in roles) + ": destinations and functions as expected")
    if g4:
        return out
    ex = next(d for d in dec if d["kind"] == "execute")
    swap_tx = next(t for t in txs if t["role"] == "swap")
    cmds = [x["command"] for x in ex["commands"]]
    # G05 commands: allowlist, no allow-revert, the shape this route needs and nothing else
    g5 = [f"{x['command']} is not allowed" for x in ex["commands"] if x["command"] not in ALLOWED_CMDS]
    g5 += [f"{x['command']} may fail silently (allow-revert flag)" for x in ex["commands"] if x["allow_revert"]]
    v4 = [a for x in ex["commands"] if x["command"] == "V4_SWAP" for a in x["actions"]]
    g5 += [f"v4 action {a['action']} is not allowed" for a in v4 if a["action"] not in ALLOWED_V4]
    swaps = [x for x in ex["commands"] if x["command"].startswith("V3_SWAP")] + [a for a in v4 if a["action"].startswith("SWAP_")]
    if len(swaps) != 1:
        g5.append(f"{len(swaps)} swap steps; exactly one expected")
    if cmds.count("PERMIT2_PERMIT") != (1 if sell != "ETH" else 0):
        g5.append("permit count does not match the token sold")
    out["G05"] = R("REJECT", "; ".join(g5), "HIDDEN_OPERATION") if g5 else R("PASS", f"commands {cmds}" + (f", v4 {[a['action'] for a in v4]}" if v4 else ""))
    if g5:
        return out
    sw = swaps[0]
    # G06 arguments: tokens, pool, amounts, bounds
    g6 = []
    want_amount = intent["amount"]
    if "path" in sw:
        hop = sw["path"][0]
        pool = next((p for p in POOLS if p["venue"] == "v3" and p["fee"] == hop["fee"]), None)
        a_, b_ = (B.erc20(sell), B.erc20(buy)) if sw["command"] == "V3_SWAP_EXACT_IN" else (B.erc20(buy), B.erc20(sell))
        if len(sw["path"]) != 1 or not (same_addr(hop["token_a"], a_) and same_addr(hop["token_b"], b_)) or not pool:
            g6.append("the v3 path is not the single allowlisted ETH/USDC pool in the right direction")
        is_in = sw["command"] == "V3_SWAP_EXACT_IN"
        if sw["payer_is_user"] != (sell != "ETH"):
            g6.append("payer flag inconsistent with the token sold")
    else:
        k = sw["pool_key"]
        pool = next((p for p in POOLS if p["venue"] == "v4" and p["fee"] == k["fee"] and p["tick_spacing"] == k["tick_spacing"] and same_addr(p["hooks"], k["hooks"])), None)
        if not pool or not (same_addr(k["currency0"], ZERO) and same_addr(k["currency1"], USDC)) or sw["hook_data"]:
            g6.append("the v4 pool key is not an allowlisted hookless ETH/USDC pool")
        if sw["zero_for_one"] != (sell == "ETH"):
            g6.append("the v4 swap direction is reversed")
        is_in = sw["action"] == "SWAP_EXACT_IN_SINGLE"
    if is_in != (mode == "EXACT_INPUT"):
        g6.append(f"the swap is {'exact input' if is_in else 'exact output'}; you asked for {mode}")
    if sw["amount"] != want_amount:
        g6.append(f"amount {sw['amount']} ≠ your {want_amount} base units")
    # Gate 2's own quote on the same pool: the bound must be within the policy's slippage of it
    q = B.quote(rpc, pool, sell, buy, mode, want_amount) if pool else None
    maxs = pol["max_slippage_bps"]
    if not q:
        g6.append("no fresh quote on that pool")
    elif mode == "EXACT_INPUT":
        floor = q["out"] * (10_000 - maxs) // 10_000
        if sw["limit"] < floor or sw["limit"] == 0:
            g6.append(f"minimum output {sw['limit']} is below {floor} (quote {q['out']} less {maxs} bps)")
        if sw["limit"] > q["out"]:
            g6.append("minimum output above the quote: it would revert")
    else:
        ceil = -(-q["in"] * (10_000 + maxs) // 10_000)
        if sw["limit"] > ceil:
            g6.append(f"maximum input {sw['limit']} is above {ceil} (quote {q['in']} plus {maxs} bps)")
    lim = intent.get("user_limit")
    if lim and lim["kind"] == "MIN_OUTPUT" and sw["limit"] < lim["units"]:
        g6.append(f"minimum output {sw['limit']} is below your own minimum {lim['units']}")
    if lim and lim["kind"] == "MAX_INPUT" and sw["limit"] > lim["units"]:
        g6.append(f"maximum input {sw['limit']} is above your own maximum {lim['units']}")
    out["G06"] = R("REJECT", "; ".join(g6), "SWAP_INTENT_MISMATCH") if g6 else R("PASS", f"pool {pool['id']}, {mode}, amount {want_amount}, bound {sw['limit']} within {maxs} bps of a fresh quote")
    # G07 beneficiaries: every output and refund goes to the intended recipient or back to the user
    rcpt = intent["recipient"].lower()
    g7, final_to = [], []

    def ok_to(addr, allow_this=False):
        a = addr.lower()
        return a in (MSG_SENDER, user.lower()) or a == rcpt or (allow_this and a == ADDRESS_THIS)
    for x in ex["commands"]:
        if x["command"].startswith("V3_SWAP"):
            if not ok_to(x["recipient"], allow_this=buy == "ETH"):
                g7.append(f"v3 swap pays {short(x['recipient'])}")
            if x["recipient"].lower() != ADDRESS_THIS:
                final_to.append(x["recipient"])
        if x["command"] == "UNWRAP_WETH":
            if not ok_to(x["recipient"]):
                g7.append(f"unwrap pays {short(x['recipient'])}")
            if x["amount_min"]:
                final_to.append(x["recipient"])
        if x["command"] == "WRAP_ETH" and x["recipient"].lower() != ADDRESS_THIS:
            g7.append("wrapped ETH leaves the router")
        if x["command"] == "SWEEP" and x["recipient"].lower() not in (MSG_SENDER, user.lower()):
            g7.append(f"sweep pays {short(x['recipient'])}")
    for a in v4:
        if a["action"] == "TAKE":
            if not ok_to(a["recipient"]):
                g7.append(f"v4 take pays {short(a['recipient'])}")
            final_to.append(a["recipient"])
    final = {MSG_SENDER: user.lower()}.get(final_to[-1].lower(), final_to[-1].lower()) if final_to else None
    if final != rcpt:
        g7.append(f"the output goes to {short(final) if final else 'nobody'}, not {short(rcpt)}")
    out["G07"] = R("REJECT", "; ".join(g7), "RECIPIENT_MISMATCH") if g7 else R("PASS", f"the output goes to {short(rcpt)}; refunds only to you")
    # G08 value
    want_v = (want_amount if mode == "EXACT_INPUT" else b["max_in"]) if sell == "ETH" else 0
    out["G08"] = R("PASS", f"value {ex['value']} wei as expected") if ex["value"] == want_v else R("REJECT", f"sends {ex['value']} wei of ETH; expected {want_v}", "AMOUNT_MISMATCH")
    # G09 approvals and the Permit2 signature request
    g9 = []
    appr = [d for d in dec if d["kind"] == "approve"]
    for d in appr:
        if d["spender"].lower() != PERMIT2:
            g9.append(f"approve to {short(d['spender'])}, not Permit2")
        if d["amount"] != b["max_in"]:
            g9.append(f"approve amount {d['amount']} ≠ the {b['max_in']} this swap needs" + (" (unlimited)" if d["amount"] >= 2**255 else ""))
    pm = [x for x in ex["commands"] if x["command"] == "PERMIT2_PERMIT"]
    ph = None
    if sell != "ETH":
        x, t = pm[0], b["permit"]
        nonce = B.permit2_allowance(rpc, user, TOKENS[sell]["address"], CONTRACTS["universal_router"])["nonce"]
        det = t["message"]["details"]
        if not same_addr(x["token"], TOKENS[sell]["address"]) or x["amount"] != b["max_in"] or x["spender"].lower() != UR:
            g9.append("the permit is not for exactly this token and amount to the Universal Router")
        if x["expiration"] > ex["deadline"] or x["sig_deadline"] > ex["deadline"]:
            g9.append("the permit outlives the swap's deadline")
        if x["nonce"] != nonce:
            g9.append(f"permit nonce {x['nonce']} ≠ on-chain {nonce}")
        if (det["token"].lower(), int(det["amount"]), int(det["expiration"]), int(det["nonce"]), t["message"]["spender"].lower(), int(t["message"]["sigDeadline"])) != \
                (x["token"].lower(), x["amount"], x["expiration"], x["nonce"], x["spender"].lower(), x["sig_deadline"]):
            g9.append("the typed data the wallet would sign differs from the permit in the calldata")
        ph, dom = permit_hash(t)
        onchain = rpc.eth_call(CONTRACTS["permit2"], "0x3644e515")
        if int(t["domain"]["chainId"]) != c.state["wallet"]["chain_id"] or t["domain"]["verifyingContract"].lower() != PERMIT2 or onchain.lower() != dom.lower():
            g9.append("the signature domain is not Permit2 on this chain")
    out["G09"] = (R("REJECT", "; ".join(g9), "APPROVAL_INVALID") if g9
                  else R("PASS", (f"approve exactly {b['max_in']} to Permit2; " if appr else "") + (f"permit exactly {b['max_in']} to the router until the deadline, typed-data hash {ph[:14]}…" if ph else "no permission needed")))
    c.permit_hash = ph
    # G10 deadline
    now = rpc.timestamp()
    dl = ex["deadline"]
    out["G10"] = (R("PASS", f"deadline in {dl - now} s") if now < dl <= now + pol["deadline_s"] + 5
                  else R("REJECT", f"deadline {dl} is {'past' if dl <= now else 'too far'} (chain time {now}, limit {pol['deadline_s']} s)", "DEADLINE_INVALID"))
    if any(SEV_REJECT(r) for r in out.values()):
        return out
    # G11 to G13: simulation
    out.update(simulate(c, b, dec))
    return out


def SEV_REJECT(r):
    return r["status"] == "REJECT"


def permit2_slot(owner: str, token: str, spender: str) -> str:
    """Storage slot of Permit2's allowance[owner][token][spender] (AllowanceTransfer's mapping at slot 1)."""
    inner = keccak256(_a(owner) + _w(1))
    mid = keccak256(_a(token) + inner)
    return "0x" + keccak256(_a(spender) + mid).hex()


def simulate(c, b, dec) -> dict:
    """Runs the exact transactions as one eth_simulateV1 bundle at the evaluation's pinned block: no block is
    mined, no state is kept. Balance and allowance reads are appended to the same bundle, so they see the
    post-state. Native ETH movements are traced as Transfer events of the 0xeeee… pseudo-token.

    No signature is needed before the user reviews anything (S08, S10): the Permit2 permit's effect is applied
    as a state override (exactly the reviewed token, amount, spender, expiry and next nonce), the permit command is
    left out of the simulated call, and the first call of the bundle checks that the override took."""
    rpc, user, pol, intent = c.rpc, c.user, c.pol, b["intent"]
    sell, buy, mode = intent["sell"], intent["buy"], intent["mode"]
    rcpt = intent["recipient"]
    out = {}
    who = {"you": user, "router": UR}
    if rcpt.lower() != user.lower():
        who["recipient"] = rcpt
    reads = [(k, t, tok, abi.call_data("balanceOf(address)", a)) for k, a in who.items() for t, tok in (("USDC", USDC), ("WETH", WETH))]
    reads += [("allow", "erc20", USDC, abi.call_data("allowance(address,address)", user, CONTRACTS["permit2"])),
              ("allow", "permit2", CONTRACTS["permit2"], abi.call_data("allowance(address,address,address)", user, USDC, CONTRACTS["universal_router"]))]
    try:
        pre = {k: {"ETH": rpc.balance(a), "USDC": _erc20_bal(rpc, USDC, a), "WETH": _erc20_bal(rpc, WETH, a)} for k, a in who.items()}
        pre_erc20 = B.erc20_allowance(rpc, USDC, user, CONTRACTS["permit2"]) if sell == "USDC" else 0
        calls, overrides, probe = [], None, []
        if b["permit"]:
            d_ = b["permit"]["message"]["details"]
            packed = int(d_["amount"]) | (int(d_["expiration"]) << 160) | ((int(d_["nonce"]) + 1) << 208)
            overrides = {CONTRACTS["permit2"]: {"stateDiff": {permit2_slot(user, d_["token"], CONTRACTS["universal_router"]): "0x" + format(packed, "064x")}}}
            probe = [{"from": user, "to": CONTRACTS["permit2"], "data": abi.call_data("allowance(address,address,address)", user, d_["token"], CONTRACTS["universal_router"])}]
        for t in b["txs"]:
            data = t["data"]
            if t["role"] == "swap" and b["permit"]:
                data = B.execute_data([x for x in b["commands"] if x[0] != "PERMIT2_PERMIT"], b["deadline"])
            calls.append({"from": t["from"], "to": t["to"], "value": hex(t["value"]), "data": data, "gas": hex(pol["max_gas_per_tx"])})
        calls += [{"from": user, "to": to, "data": data} for _, _, to, data in reads]
        res = rpc.simulate(probe + calls, overrides)
    except RPCDisagreement:
        raise
    except RPCError as e:
        out["G11"] = R("REJECT", f"simulation failed: {clean(e)}", "SIMULATION_FAILED")
        return out
    if probe:
        w0 = abi.words(res[0]["returnData"])
        d_ = b["permit"]["message"]["details"]
        if (w0[0], w0[1]) != (int(d_["amount"]), int(d_["expiration"])):
            out["G11"] = R("REJECT", "the simulation could not apply the permit's allowance; nothing is assumed", "SIMULATION_FAILED")
            return out
        res = res[1:]
    n = len(b["txs"])
    txr, rd = res[:n], res[n:]
    if any(x["status"] != "0x1" for x in txr):
        bad = next(i for i, x in enumerate(txr) if x["status"] != "0x1")
        out["G11"] = R("REJECT", f"the {b['txs'][bad]['role']} transaction reverts in simulation ({clean((txr[bad].get('error') or {}).get('message', ''), 80)})", "SIMULATION_FAILED")
        return out
    gas_used = [int(x["gasUsed"], 16) for x in txr]
    fee = max(rpc.base_fee(), 10**9) + 10**9                     # base fee plus a 1 gwei tip: what the review shows
    gas_paid = sum(gas_used) * fee
    logs = [lg for x in txr for lg in x.get("logs", [])]
    post = {k: dict(pre[k]) for k in pre}
    for (k, t, _, _), x in zip(reads, rd):
        if k in post:
            post[k][t] = int(x["returnData"], 16)
    eth_net = {}
    for lg in logs:
        tp = [x.lower() for x in lg.get("topics", [])]
        if lg["address"].lower() == ETH_PSEUDO and tp and tp[0] == TRANSFER_TOPIC and len(tp) == 3:
            v = int(lg["data"], 16)
            frm, to = "0x" + tp[1][-40:], "0x" + tp[2][-40:]
            eth_net[frm] = eth_net.get(frm, 0) - v
            eth_net[to] = eth_net.get(to, 0) + v
    for k, a in who.items():
        post[k]["ETH"] = pre[k]["ETH"] + eth_net.get(a.lower(), 0)
    allow_erc20 = int(rd[-2]["returnData"], 16) if sell == "USDC" else 0
    w = abi.words(rd[-1]["returnData"])
    allow_p2 = {"amount": w[0], "expiration": w[1]} if sell == "USDC" else {"amount": 0, "expiration": 0}
    gas_paid_actual = 0                                         # validation is off: the simulation charges no gas
    d = {k: {t: post[k][t] - pre[k][t] for t in ("ETH", "USDC", "WETH")} for k in pre}
    same = rcpt.lower() == user.lower()
    tr = intent.get("transfer")
    # what the user pays and the recipient receives, gas and the follow-up transfer set aside
    you = dict(d["you"])
    you["ETH"] += gas_paid_actual
    if tr:
        you[tr["token"]] += tr["amount"]
    paid = -you[sell]
    got = (you[buy] if same else d["recipient"][buy])
    g11 = []
    if mode == "EXACT_INPUT":
        if paid != intent["amount"]:
            g11.append(f"you pay {paid} base units of {sell}, not {intent['amount']}")
        if got < b["min_out"]:
            g11.append(f"{'you get' if same else 'the recipient gets'} {got} base units of {buy}, below the minimum {b['min_out']}")
    else:
        if paid > b["max_in"] or paid <= 0:
            g11.append(f"you pay {paid}, outside (0, {b['max_in']}]")
        if got != intent["amount"]:
            g11.append(f"{got} base units of {buy} delivered, not exactly {intent['amount']}")
    others = {t: v for t, v in you.items() if t not in (sell, buy) and v != 0}
    if not same:
        others.update({f"your {buy}": you[buy]} if you[buy] else {})
    if others:
        g11.append(f"other balances of yours moved: {others}")
    if any(v != 0 for v in d["router"].values()):
        g11.append(f"funds left in the router: {d['router']}")
    if not same and any(v for t, v in d["recipient"].items() if t != buy):
        g11.append("the recipient received something else too")
    foreign = []
    for lg in logs:
        topics = [x.lower() for x in lg.get("topics", [])]
        if not topics:
            continue
        if topics[0] == TRANSFER_TOPIC and len(topics) == 3 and "0x" + topics[1][-40:] == user.lower():
            dst = "0x" + topics[2][-40:]
            eth_ok = lg["address"].lower() == ETH_PSEUDO and dst == UR                # the ETH sent with the swap call
            if not eth_ok and dst not in (PM, CONTRACTS["v3_pool_500"].lower(), CONTRACTS["v3_pool_3000"].lower()) and not (tr and same_addr(dst, tr["to"])):
                foreign.append(f"{short(lg['address'])} Transfer to {short(dst)}")
        if topics[0] == APPROVAL_TOPIC and len(topics) == 3 and "0x" + topics[1][-40:] == user.lower() and "0x" + topics[2][-40:] != PERMIT2:
            foreign.append(f"Approval to {short('0x' + topics[2][-40:])}")
    if foreign:
        g11.append("unexpected events: " + "; ".join(foreign))
    out["G11"] = (R("REJECT", "; ".join(g11), "BALANCE_DELTA_MISMATCH") if g11
                  else R("PASS", f"simulated: you pay {B.from_base(paid, sell)} {sell}, {'you get' if same else short(rcpt) + ' gets'} {B.from_base(got, buy)} {buy}; "
                                 "no other balance moved, nothing left in the router, no unexpected transfer or approval"))
    # G12 allowances: only what this swap creates counts against it (S9). A standing allowance from before is
    # reported, not blamed on the swap: an approve in this request overwrites it, otherwise the swap spends from it.
    approved_here = any(t["role"] == "approve" for t in b["txs"])
    standing = None
    if sell == "USDC" and not approved_here:
        unlimited = pre_erc20 >= 2**255
        expect = pre_erc20 - paid            # USDC decrements even a max allowance; other tokens keep max as infinite
        if allow_erc20 != expect and not (unlimited and allow_erc20 == pre_erc20):
            out["G12"] = R("REJECT", f"the swap changed your standing allowance to Permit2 ({pre_erc20} → {allow_erc20}, expected {expect})", "RESIDUAL_ALLOWANCE")
            allow_erc20 = None
        else:
            standing = "unlimited" if unlimited else B.from_base(allow_erc20, "USDC") + " USDC"
            allow_erc20 = 0
    resid = []
    if allow_erc20 is None:
        pass
    elif allow_erc20:
        resid.append(f"{B.from_base(allow_erc20, 'USDC')} USDC still approved to Permit2")
    if allow_p2["amount"]:
        resid.append(f"{B.from_base(allow_p2['amount'], 'USDC')} USDC Permit2 allowance to the router until {allow_p2['expiration']}")
    if "G12" in out:
        pass
    elif resid and mode == "EXACT_INPUT":
        out["G12"] = R("REJECT", "an exact-input swap left an allowance: " + "; ".join(resid), "RESIDUAL_ALLOWANCE")
    elif resid:
        bound = b["max_in"] - paid
        out["G12"] = (R("FLAG", "unused part of the exact-output permission: " + "; ".join(resid) + ". The Permit2 allowance expires at the deadline", "RESIDUAL_ALLOWANCE")
                      if allow_erc20 <= bound and allow_p2["amount"] <= bound and allow_p2["expiration"] <= b["deadline"]
                      else R("REJECT", "allowance left behind beyond what the swap reserved: " + "; ".join(resid), "RESIDUAL_ALLOWANCE"))
    else:
        out["G12"] = R("PASS", ("no allowance created by this swap is left" + (f"; you already had a standing allowance of {standing} to Permit2 from before, "
                                                                               "untouched (consider revoking unused allowances)" if standing else ""))
                       if sell == "USDC" else "no allowance involved")
    c.standing_allowance = standing
    # G13 price sanity against the oracle, price impact, gas
    p = c.prices
    in_usd, out_usd = usd(p, sell, paid), usd(p, buy, got)
    dev = int((in_usd - out_usd) / in_usd * 10_000) if in_usd else 10_000
    imp = b.get("price_impact_bps")
    gas_usd = Decimal(gas_paid) / Decimal(10**18) * p["ETH"]
    msgs, st, code = [], "PASS", None
    if dev > pol["max_oracle_deviation_bps"]:
        st, code = "REJECT", "PRICE_DEVIATION"
        msgs.append(f"you would get ${out_usd:.2f} for ${in_usd:.2f}: {dev} bps worse than the oracle price (limit {pol['max_oracle_deviation_bps']})")
    if imp is not None and imp > pol["max_price_impact_bps"]:
        st, code = "REJECT", "PRICE_IMPACT"
        msgs.append(f"price impact {imp} bps (limit {pol['max_price_impact_bps']})")
    # worst case the user agreed to: the bound itself, at the oracle price (S06: the quote's starting point is not trusted)
    worst_usd_out = usd(p, buy, b["min_out"]) if mode == "EXACT_INPUT" else out_usd
    worst_usd_in = in_usd if mode == "EXACT_INPUT" else usd(p, sell, b["max_in"])
    worst = int((worst_usd_in - worst_usd_out) / worst_usd_in * 10_000) if worst_usd_in else 10_000
    if worst > pol["max_worst_case_bps"]:
        st, code = "REJECT", "PRICE_DEVIATION"
        msgs.append(f"at the bound the swap could give ${worst_usd_out:.2f} for ${worst_usd_in:.2f}: {worst} bps worse than the oracle (limit {pol['max_worst_case_bps']})")
    if max(gas_used) > pol["max_gas_per_tx"] * 0.95:
        st, code = "REJECT", "GAS_LIMIT"
        msgs.append(f"{max(gas_used)} gas")
    if st == "PASS" and in_usd and gas_usd / in_usd * 10_000 > pol["gas_to_notional_flag_bps"]:
        st, code = "FLAG", "GAS_HEAVY"
        msgs.append(f"gas ≈ ${gas_usd:.2f} is {gas_usd / in_usd * 100:.1f}% of the ${in_usd:.2f} swap")
    out["G13"] = R(st, "; ".join(msgs) if msgs else f"${in_usd:.2f} in, ${out_usd:.2f} out at oracle prices ({dev} bps incl. fees; {worst} bps at the bound), impact {imp} bps, gas {gas_used}", code)
    c.sim = {"paid": paid, "got": got, "gas_used": gas_used, "gas_paid": gas_paid, "in_usd": in_usd, "out_usd": out_usd, "deviation_bps": dev, "deltas": d}
    return out
