"""After the user approves the review: re-check, sign, broadcast, verify.

  H1  the approval names the reviewed digest, once, before the deadline
  H2  re-quote on the same pool: the price still satisfies the reviewed bound, or the user reviews again
  H3  nonces unchanged (account nonce, Permit2 nonce): nothing else used them since review
  H4  the wallet signs exactly the reviewed typed data (its EIP-712 hash is in the digest)
  H5  broadcast in order; a failed approval stops before the swap
  O1  receipts succeeded; the recipient received at least the minimum (exactly the amount for exact output)
  O2  nothing left behind: no allowance beyond what the review showed
In this prototype the wallet is the fork's dev account and the node is the local fork; in production the
signature comes from the user's external wallet and the broadcast goes to a private RPC (no public mempool)."""
from __future__ import annotations

from ..chain import abi
from ..chain.registry import CONTRACTS, TOKENS, USDC
from ..chain.rpc import RPCError, clean
from access_layer.helpers import same_addr
from ..check_core import R
from ..world import seal
from . import builder as B
from .decode import decode_tx
from .gate2 import permit_hash

USED = set()          # approved digests: single use


def same_calls(a: str, b: str) -> bool:
    """Two router calls are the same except for the Permit2 signature bytes."""
    da, db = decode_tx({"to": "", "data": a}), decode_tx({"to": "", "data": b})
    strip = lambda d: [{k: v for k, v in c.items() if k != "signature"} for c in d.get("commands", [])] + [d.get("deadline"), d.get("kind")]
    return da.get("kind") == "execute" and strip(da) == strip(db)


def resolve_pending(state: dict, rpc) -> dict | None:
    """S11: a swap whose broadcast was ambiguous. Resolved when its receipt exists or the account's nonce moved past
    it; until then it blocks new swaps from this wallet. Returns the pending record if still unresolved."""
    p = state.get("swap_pending")
    if not p:
        return None
    done = (p.get("hash") and rpc.receipt(p["hash"])) or rpc.nonce(state["wallet"]["account"]) > p["nonce"]
    if done:
        state["swap_pending"] = None
        seal(state)
        return None
    return p


def execute_swap(ev: dict, state: dict, rpc, digest: str, acknowledged=()) -> dict:
    res, tl = {}, []
    log = lambda who, what, st="ok": tl.append({"actor": who, "event": what, "status": st})
    b = ev.get("build")

    def stop(rid, msg, code):
        res[rid] = R("REJECT", msg, code)
        log("access layer", msg, "fail")
        return {"outcome": "stopped", "rules": res, "timeline": tl, "reply": "Nothing was swapped. " + msg}
    if ev["verdict"] not in ("ALLOW", "FLAG") or not b:
        return stop("H1", f"the request was {ev['verdict']}", "APPROVAL_INVALID")
    if digest != ev["digest"] or digest in USED:
        return stop("H1", "the approval does not match the reviewed digest, or was already used", "APPROVAL_INVALID")
    from .evaluate import digest_of
    if digest_of(ev["digest_basis"], b) != ev["digest"]:          # S10: what is about to be sent is still what was reviewed
        return stop("H1", "the prepared transactions differ from the reviewed ones", "APPROVAL_INVALID")
    pend = resolve_pending(state, rpc)
    if pend:
        return stop("H1", "an earlier swap's status is still unknown; nothing new is sent until it is resolved", "PENDING_SWAP")
    if set(ev["flags"]) - set(acknowledged):
        return stop("H1", f"flags not acknowledged: {sorted(set(ev['flags']) - set(acknowledged))}", "APPROVAL_INVALID")
    now = rpc.timestamp()
    if now >= b["deadline"] - 5:
        return stop("H1", "the review expired (the swap's deadline has passed)", "APPROVAL_EXPIRED")
    from decimal import Decimal
    left = Decimal(state["policy"]["swap"]["daily_swap_remaining_usd"])
    if ev["sim"]["in_usd"] > left:           # another swap spent the budget since review (the caller holds the wallet's swap lock)
        return stop("H1", f"${ev['sim']['in_usd']:.2f} is more than the ${left:.2f} left today after other swaps; review again", "LIMIT_EXCEEDED")
    USED.add(digest)
    res["H1"] = R("PASS", f"digest {digest[:12]}… approved, used once, {b['deadline'] - now} s before the deadline, within today's budget")
    i, user = b["intent"], state["wallet"]["account"]
    pool = next(p for p in B.POOLS if p["id"] == b["quote"]["pool"])
    q = B.quote(rpc, pool, i["sell"], i["buy"], i["mode"], i["amount"])
    if not q or (i["mode"] == "EXACT_INPUT" and q["out"] < b["min_out"]) or (i["mode"] == "EXACT_OUTPUT" and q["in"] > b["max_in"]):
        return stop("H2", "the price moved beyond the reviewed bound since review; review again", "REVIEW_AGAIN")
    res["H2"] = R("PASS", f"fresh quote {q['out'] if i['mode'] == 'EXACT_INPUT' else q['in']} still within the reviewed bound")
    if b["permit"]:
        n = B.permit2_allowance(rpc, user, TOKENS[i["sell"]]["address"], CONTRACTS["universal_router"])["nonce"]
        if n != int(b["permit"]["message"]["details"]["nonce"]):
            return stop("H3", "the Permit2 nonce changed since review", "REVIEW_AGAIN")
    res["H3"] = R("PASS", "nonces unchanged since review")
    sig = None
    if b["permit"]:
        h, _ = permit_hash(b["permit"])
        if h != ev["permit_hash"]:
            return stop("H4", "the typed data to sign is not the reviewed one", "APPROVAL_INVALID")
        log("wallet", f"signs the Permit2 permit {h[:12]}… (exactly {B.from_base(b['max_in'], i['sell'])} {i['sell']} to the router)")
        sig = rpc.sign_typed(user, b["permit"])
    res["H4"] = R("PASS", "the wallet signed exactly the reviewed permit" if sig else "no signature needed")
    pre_rcpt = _bal(rpc, i["recipient"], i["buy"])
    receipts, approved = [], False
    for t in b["txs"]:
        data = B.with_signature(b, sig) if t["role"] == "swap" and sig else t["data"]
        if t["role"] == "swap" and sig and not same_calls(data, t["data"]):          # S10: only the signature may differ from the review
            return stop("H5", "the calldata to send differs from the reviewed calldata beyond the signature", "APPROVAL_INVALID")
        nonce = rpc.nonce(user)
        h = None
        try:
            h = rpc.send({"from": user, "to": t["to"], "value": t["value"], "data": data, "gas": state["policy"]["swap"]["max_gas_per_tx"]})
            rc = rpc.wait(h)
        except RPCError as e:
            # S11: submitted or not, we cannot tell. Record it; nothing else from this wallet runs until it is resolved.
            state["swap_pending"] = {"hash": h, "nonce": nonce, "role": t["role"], "digest": digest}
            seal(state)
            res["H5"] = R("REJECT", f"{t['role']}: status unknown ({clean(e, 80)}); recorded, and no new swap until it is resolved", "PENDING_SWAP")
            log("access layer", "status unknown: recorded as pending, nothing resent", "warn")
            return {"outcome": "unknown", "rules": res, "timeline": tl, "reply": "The swap's status is not known yet. I won't send it again or start another "
                                                                                  "until it is resolved."}
        sent = rpc.tx(h) or {}
        if not (same_addr(sent.get("from"), user) and same_addr(sent.get("to"), t["to"]) and (sent.get("input") or sent.get("data")) == data
                and int(sent.get("value", "0x0"), 16) == t["value"]):
            res["H5"] = R("REJECT", f"the {t['role']} transaction on chain is not the one that was sent (sender, destination, value or data)", "APPROVAL_INVALID")
            return {"outcome": "failed", "rules": res, "timeline": tl, "reply": "What reached the chain is not what you approved. Check your wallet."}
        receipts.append(rc)
        log("chain", f"{t['role']} {rc['transactionHash'][:12]}… status {int(rc['status'], 16)}", "ok" if rc["status"] == "0x1" else "fail")
        if rc["status"] != "0x1":
            note = ""
            if approved and i["sell"] == "USDC":                 # S11: an approval mined, then the swap failed: say what is left behind
                left_ = B.erc20_allowance(rpc, USDC, user, CONTRACTS["permit2"])
                note = f" The approval of {B.from_base(left_, 'USDC')} USDC to Permit2 remains; revoke it in your wallet if you do not retry." if left_ else ""
            res["H5"] = R("REJECT", f"the {t['role']} transaction reverted on chain; later transactions were not sent.{note}", "PAYMENT_FAILED")
            return {"outcome": "failed", "rules": res, "timeline": tl, "reply": "The swap failed on chain. Nothing else was sent." + note}
        approved = approved or t["role"] == "approve"
    res["H5"] = R("PASS", f"{len(receipts)} transaction(s) mined in order; each is exactly the one sent (sender, destination, value, data)")
    # what the swap delivered: the recipient's balance change, with the user's own spending put back
    got = _bal(rpc, i["recipient"], i["buy"]) - pre_rcpt
    tr = i.get("transfer")
    if same_addr(i["recipient"], user):
        if i["buy"] == "ETH":        # gas and every ETH the user sent (the swap's value, an ETH follow-up transfer)
            got += sum(int(r["gasUsed"], 16) * int(r.get("effectiveGasPrice", "0x0"), 16) for r in receipts) + sum(t["value"] for t in b["txs"])
        elif tr and tr["token"] == i["buy"]:
            got += tr["amount"]
    elif tr and same_addr(tr["to"], i["recipient"]) and tr["token"] == i["buy"]:
        got -= tr["amount"]
    ok = got >= b["min_out"] if i["mode"] == "EXACT_INPUT" else got >= i["amount"]
    res["O1"] = R("PASS", f"received {B.from_base(got, i['buy'])} {i['buy']} (bound {B.from_base(b['min_out'], i['buy'])})") if ok else \
        R("REJECT", f"received {B.from_base(got, i['buy'])} {i['buy']}, below the reviewed bound", "PAYMENT_FAILED")
    left = B.erc20_allowance(rpc, USDC, user, CONTRACTS["permit2"]) if i["sell"] == "USDC" else 0
    res["O2"] = R("PASS", "no allowance left behind") if left == 0 else R("FLAG", f"{B.from_base(left, 'USDC')} USDC still approved to Permit2 (unused part of an exact-output permit)", "RESIDUAL_ALLOWANCE")
    if ok:
        state.setdefault("swap_history", []).append({"sell": i["sell"], "buy": i["buy"], "mode": i["mode"], "units": i["amount"], "at": rpc.timestamp()})
        pol = state["policy"]["swap"]
        from decimal import Decimal
        pol["daily_swap_remaining_usd"] = str(Decimal(pol["daily_swap_remaining_usd"]) - ev["sim"]["in_usd"].quantize(Decimal("0.01")))
        seal(state)
    return {"outcome": "confirmed" if ok else "failed", "rules": res, "timeline": tl,
            "reply": f"Swapped: {B.from_base(got, i['buy'])} {i['buy']} received." if ok else "The swap did not deliver the reviewed amount."}


def _bal(rpc, who, sym):
    if sym == "ETH":
        return rpc.balance(who)
    return abi.words(rpc.eth_call(TOKENS[sym]["address"], abi.call_data("balanceOf(address)", who)))[0]
