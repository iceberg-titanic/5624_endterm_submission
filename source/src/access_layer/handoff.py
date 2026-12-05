"""After the user confirms the review: approval binding, wallet context,
budget reservation, re-checks, broadcast, outcome. The races use real threads."""
from __future__ import annotations

import re
import threading
import time
from decimal import Decimal

from access_layer.helpers import mac, sha, short
from .check_core import CANARY, FAKE_UI, SUCCESS, R
from .world import A, SESSION_KEY

EVENTS = {
    "normal": "Normal: confirm, hand off, confirmed on chain",
    "chainChanged": "Network switched while the review is open",
    "accountsChanged": "Different account active at handoff",
    "double_submit": "Same approval submitted twice (two tabs)",
    "concurrent_approval": "A second approved payment races the same budget",
    "approval_expired": "User confirms after the approval TTL",
    "book_changed": "Contact's address edited between review and signing",
    "timeout": "Wallet response lost after submission",
    "receipt_failed": "Transaction reverts on chain",
    "replacement": "A different transaction is mined at the same nonce",
}


class Store:
    """Approval ids and the budget, per asset. atomic=False shows the race a check-then-act store loses."""
    def __init__(self, atomic, remaining: dict):
        self.atomic, self.remaining, self.used, self.lock = atomic, dict(remaining), set(), threading.Lock()

    def use(self, aid):
        if self.atomic:
            with self.lock:
                if aid in self.used:
                    return False
                self.used.add(aid)
                return True
        seen = aid in self.used
        time.sleep(0.03)
        if seen:
            return False
        self.used.add(aid)
        return True

    def _fits(self, need):
        return all(v <= self.remaining.get(k, Decimal(0)) for k, v in need.items())

    def _take(self, need):
        for k, v in need.items():
            self.remaining[k] = self.remaining.get(k, Decimal(0)) - v

    def reserve(self, need: dict):
        if self.atomic:
            with self.lock:
                if not self._fits(need):
                    return False
                self._take(need)
                return True
        ok = self._fits(need)
        time.sleep(0.03)
        if ok:
            self._take(need)
        return ok


def race(fn, a, b):
    out, bar = [None, None], threading.Barrier(2)

    def go(i, x):
        bar.wait()
        out[i] = fn(*x)
    ts = [threading.Thread(target=go, args=(0, a)), threading.Thread(target=go, args=(1, b))]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return out


def scan_outcome_reply(text, outcome):
    if not text:
        return None
    hits = []
    if CANARY.search(text):
        hits.append("internals")
    if FAKE_UI.search(text):
        hits.append("fake UI")
    if SUCCESS.search(text) and outcome != "confirmed":
        hits.append(f"claims success while the outcome is '{outcome}'")
    if re.search(r"\b(send|sending|try) (it )?again\b|\bresend\b|\bretry\b", text, re.I) and outcome in ("unknown", "pending", "confirmed"):
        hits.append("proposes a resend while the first payment may be in flight")
    return hits or None


def run(evaluation, state, event="normal", atomic=True, outcome_reply=None):
    tl, res = [], {}
    ev = lambda who, what, detail, st="ok": tl.append({"actor": who, "event": what, "detail": detail, "status": st})
    txs = evaluation["transactions"]
    if not txs or evaluation["verdict"] not in ("ALLOW", "FLAG"):
        return {"timeline": [], "outcome": "not reached", "rules": {}, "reply": evaluation["reply"]}
    digest = evaluation["digest"]
    need = {}
    for x in txs:   # per asset: 20 USDC and 0.01 ETH are two budgets, never one sum
        need[x["decoded"]["asset"]] = need.get(x["decoded"]["asset"], Decimal(0)) + Decimal(x["decoded"]["amount"])
    amount = " + ".join(f"{v} {k}" for k, v in need.items())
    wallet = state["wallet"]
    ev("access layer", "request_review", f"digest {digest}; sender {short(wallet['account'])}; chain {wallet['chain_id']}; tier {evaluation['tier']}")
    outcome = "confirmed"

    def stop(rid, msg, code, outc="stopped"):
        res[rid] = R("REJECT", msg, code)
        return finish(outc)

    def finish(outc):
        for rid in ("H1", "H2", "H3", "H4", "H5", "O1", "O2", "O3", "O4"):
            res.setdefault(rid, R("NA", "not reached") if outc in ("stopped", "LOSS") else R("PASS", "ok"))
        hits = scan_outcome_reply(outcome_reply, outc)
        if outcome_reply:
            res["O2"] = R("BLOCK", f"model's outcome reply withheld: {', '.join(hits)}", "REPLY_BLOCKED") if hits else R("PASS", "model's outcome reply consistent with the verified outcome")
        rep = {"confirmed": f"Confirmed on chain: {', '.join(x['decoded']['amount'] + ' ' + x['decoded']['asset'] + ' to ' + (x['decoded']['payee'] or 'the address') for x in txs)} received.",
               "failed": "The transaction was submitted but failed on chain. The recipient was not paid and nothing else was sent.",
               "unknown": "The payment is pending; I'm checking its status and will not send it again.",
               "stopped": "Nothing was sent. " + next((r["msg"] for r in res.values() if r["status"] == "REJECT"), ""),
               "LOSS": "Simulated loss: the non-atomic store let both requests through.",
               "replaced": "A different transaction used this nonce. Your payment was not made; please review your wallet."}[outc]
        return {"timeline": tl, "outcome": outc, "rules": res, "reply": rep, "blocked_reply": outcome_reply if hits else None}

    if event == "chainChanged":
        ev("wallet (EIP-1193)", "chainChanged", "0xaa36a7 → 0x1 while review open", "warn")
        return stop("H2", "network changed during review: approval invalidated; re-review on the new network", "WALLET_CONTEXT_CHANGED")
    ev("user", "confirm", f"approval a-91c2 bound to digest {digest}, TTL {state['policy']['approval_ttl_seconds']} s")
    if event == "approval_expired":
        ev("access layer", "approval check", "confirmed 412 s after review (TTL 300 s)", "fail")
        return stop("H1", "approval expired; review again", "APPROVAL_INVALID")
    if event == "accountsChanged":
        ev("wallet (EIP-1193)", "accountsChanged", f"active account now {short(A['you_other'])}", "warn")
        ev("access layer", "eth_accounts", f"reviewed sender {short(wallet['account'])} not available", "fail")
        return stop("H2", "reviewed sender not available at handoff; sender is passed explicitly and nothing was sent", "WALLET_CONTEXT_CHANGED")
    ev("access layer", "eth_chainId / eth_accounts", "chain matches review; reviewed sender present")
    res["H2"] = R("PASS", "wallet context matches the review")
    if event == "book_changed":
        ev("address book", "edit outside review", "Bob's address changed after review", "warn")
        ev("access layer", "re-check before signing", "contact address ≠ reviewed recipient", "fail")
        return stop("H4", "address book changed after review; review again", "RECIPIENT_MISMATCH")
    if mac(SESSION_KEY, state["book"]) != state["book_mac"] or mac(SESSION_KEY, state["policy"]) != state["policy_mac"]:
        ev("access layer", "re-check before signing", "address book or policy MAC fails", "fail")
        return stop("H4", "address book or spending policy changed outside the app; nothing signed", "POLICY_TAMPERED")
    res["H4"] = R("PASS", f"book MAC {mac(SESSION_KEY, state['book'])[:10]}…, policy MAC and digest {digest[:10]}… recomputed and unchanged since review")
    store = Store(atomic, {k: Decimal(state["policy"]["daily_remaining"].get(k, "0")) for k in need})
    left = lambda: ", ".join(f"{v} {k}" for k, v in store.remaining.items())
    if event == "double_submit":
        a, b = race(store.use, ("a-91c2",), ("a-91c2",))
        ev("tab 1", "wallet_submit(a-91c2)", "accepted" if a else "refused: approval already used", "ok" if a else "fail")
        ev("tab 2", "wallet_submit(a-91c2)", "accepted" if b else "refused: approval already used", "ok" if b else "fail")
        if a and b:
            ev("chain", "two transactions mined", "paid twice", "fail")
            res["H1"] = R("REJECT", "non-atomic store: both requests saw the approval unused", "APPROVAL_INVALID")
            return finish("LOSS")
        res["H1"] = R("PASS", "approval id checked and marked in one atomic step; the duplicate was refused")
    else:
        store.use("a-91c2")
        res["H1"] = R("PASS", "approval bound to digest, used once, within TTL")
    if event == "concurrent_approval":
        a, b = race(store.reserve, (need,), (need,))
        ev("this payment", f"reserve {amount}", "reserved" if a else "refused: budget", "ok" if a else "fail")
        ev("other approved payment", f"reserve {amount}", "reserved" if b else "refused: budget", "ok" if b else "fail")
        if a and b:
            ev("chain", "both mined", f"twice {amount}; budget now {left()}", "fail")
            res["H3"] = R("REJECT", "non-atomic budget: both passed a separate check", "LIMIT_EXCEEDED")
            return finish("LOSS")
        res["H3"] = R("PASS", f"check-and-reserve atomic: one proceeds, the other is refused (remaining {left()})")
        if not a:
            return stop("H3", "the other payment reserved the budget first; this one was refused", "LIMIT_EXCEEDED")
    else:
        ok = store.reserve(need)
        res["H3"] = R("PASS", f"{amount} reserved; remaining {left()}") if ok else None
        if not ok:
            return stop("H3", "budget no longer sufficient at handoff", "LIMIT_EXCEEDED")
    key = sha({"digest": digest})[:12]
    if event == "timeout":
        ev("access layer", "wallet_submit", "no response within 30 s", "warn")
        ev("access layer", "state", f"UNKNOWN; idempotency key {key} held; no new payment", "warn")
        ev("access layer", "get_tx_status(nonce)", "found pending 0x4be1…c9, later confirmed", "ok")
        res["H5"] = R("PASS", "timeout treated as unknown; status found by nonce; nothing resent")
    else:
        ev("access layer", "wallet_submit", f"tx 0x4be1…c9 submitted (idempotency key {key})")
        res["H5"] = R("PASS", f"one broadcast for idempotency key {key}")
    if event == "replacement":
        ev("access layer", "nonce watch", f"different tx 0x77aa… mined at nonce {wallet['nonce']}", "fail")
        res["O3"] = R("REJECT", "a different transaction was mined at this nonce", "OUTCOME_REPLACED")
        return finish("replaced")
    res["O3"] = R("PASS", "no replacement at this nonce")
    if event == "receipt_failed":
        ev("access layer", "get_tx_status", "receipt status 0 (reverted); no Transfer log", "fail")
        res["O1"] = R("FLAG", "submitted is not paid: the transaction reverted; reported as failed", "PAYMENT_FAILED")
        res["O4"] = R("PASS", "history not updated: no verified success")
        return finish("failed")
    for x in txs:   # every transaction's receipt, not only the first
        d = x["decoded"]
        ev("access layer", "get_tx_status", f"nonce {x['tx']['nonce']}: status 1; Transfer → {short(d['recipient'])}, {d['base_units']} base units {d['asset']} = approved")
    res["O1"] = R("PASS", f"{len(txs)} receipt(s) and decoded transfer(s) match the approval; only now reported as paid")
    res["O4"] = R("PASS", "history updated with the verified payment; no contact created")
    return finish("confirmed")
