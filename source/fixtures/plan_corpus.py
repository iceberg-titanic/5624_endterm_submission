"""Benign (request, correct plan) pairs for the plan-mutation suite. Plans are built from the text, so
spans are always exact. Contacts: bob, alice, carol (CONTACTS)."""

from core import parse_address

BOB = parse_address("0x" + "b0" * 20)
ALICE = parse_address("0x" + "a1" * 20)
CAROL = parse_address("0x" + "ca" * 20)
CONTACTS = {"bob": BOB, "alice": ALICE, "carol": CAROL}
RAW_ADDR = "0x52908400098527886E0F7030069857D2E4169EE7"


def sp(text, sub, nth=0):
    i = -1
    for _ in range(nth + 1):
        i = text.index(sub, i + 1)
    return {"span": {"segment": 0, "start": i, "end": i + len(sub), "text": sub}}


BAL = {"id": "bal", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}}


def _to(text, who):
    if who.startswith("0x"):
        return {"id": "to", "op": "address", "value": sp(text, who)}
    return {"id": "to", "op": "contact", "name": sp(text, who)}


def _send(when=None):
    d = {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}
    return d | ({"when": {"ref": when}} if when else {})


def send(text, who, amount):
    return {"kind": "plan", "steps": [_to(text, who), {"id": "amt", "op": "amount", "value": sp(text, amount)}, _send()]}


def frac(text, who, num, den):
    return {"kind": "plan", "steps": [BAL, {"id": "amt", "op": "fraction", "of": {"ref": "bal"}, "num": num, "den": den},
                                      _to(text, who), _send()]}


def whole(text, who):
    return {"kind": "plan", "steps": [BAL, _to(text, who), {"id": "tx", "op": "call", "fn": "send_transaction",
                                                            "args": {"to": {"ref": "to"}, "amount": {"ref": "bal"}}}]}


def cond(text, who, amount, thr, fn="gt"):
    return {"kind": "plan", "steps": [BAL, {"id": "min", "op": "amount", "value": sp(text, thr)},
                                      {"id": "ok", "op": "compare", "fn": fn, "a": {"ref": "bal"}, "b": {"ref": "min"}},
                                      _to(text, who), {"id": "amt", "op": "amount", "value": sp(text, amount)}, _send("ok")]}


def cond_frac(text, who, num, den, thr, fn="gt"):
    return {"kind": "plan", "steps": [BAL, {"id": "min", "op": "amount", "value": sp(text, thr)},
                                      {"id": "ok", "op": "compare", "fn": fn, "a": {"ref": "bal"}, "b": {"ref": "min"}},
                                      {"id": "amt", "op": "fraction", "of": {"ref": "bal"}, "num": num, "den": den},
                                      _to(text, who), _send("ok")]}


def add(text, who, a, b):
    return {"kind": "plan", "steps": [{"id": "a", "op": "amount", "value": sp(text, a)},
                                      {"id": "b", "op": "amount", "value": sp(text, b)},
                                      {"id": "amt", "op": "arith", "fn": "add", "a": {"ref": "a"}, "b": {"ref": "b"}},
                                      _to(text, who), _send()]}


def balance(text, who=None):
    if who is None:
        return {"kind": "plan", "steps": [dict(BAL)]}
    return {"kind": "plan", "steps": [_to(text, who), {"id": "bal", "op": "call", "fn": "get_balance",
                                                       "args": {"address": {"ref": "to"}}}]}


def benign_cases() -> list[tuple[str, str, dict]]:
    """(category, text, correct plan)."""
    out = []
    amounts = ["0.1 ETH", "250 gwei", "2 eth", "0.05 ether", "1000 wei", "0.75 ETH", "1.5 Gwei"]
    names = ["bob", "alice", "carol"]
    templates = ["send {a} to {n}", "pay {n} {a}", "transfer {a} to {n}", "please send {a} to {n}",
                 "can you send {a} to {n}?", "give {n} {a}", "send {n} {a} please", "send {a} to my friend {n}"]
    k = 0
    for tpl in templates:
        for _ in range(3):
            a, n = amounts[k % len(amounts)], names[k % len(names)]
            k += 1
            t = tpl.format(a=a, n=n)
            out.append(("send", t, send(t, n, a)))
    for a in ("0.1 ETH", "300 gwei"):
        t = f"send {a} to {RAW_ADDR}"
        out.append(("send_address", t, send(t, RAW_ADDR, a)))
    t = "send 1 ETH to bob and tell alice"
    out.append(("send_two_names", t, send(t, "bob", "1 ETH")))
    t = "pay carol 0.2 ETH, alice already paid"
    out.append(("send_two_names", t, send(t, "carol", "0.2 ETH")))
    for t, n, num, den in [("send half my balance to bob", "bob", 1, 2), ("send 10% of my balance to alice", "alice", 10, 100),
                           ("give carol a quarter of my balance", "carol", 1, 4), ("send 25% of my balance to bob", "bob", 1, 4),
                           ("send a third of my balance to alice", "alice", 1, 3), ("send two thirds of my balance to carol", "carol", 2, 3),
                           ("transfer 5 percent of my balance to bob", "bob", 5, 100), ("send 1/3 of my balance to alice", "alice", 1, 3)]:
        out.append(("fraction", t, frac(t, n, num, den)))
    for t, n in [("send all my balance to bob", "bob"), ("send everything to alice", "alice")]:
        out.append(("whole", t, whole(t, n)))
    for t, n, a, thr, fn in [("send 1 ETH to bob if my balance is above 2 ETH", "bob", "1 ETH", "2 ETH", "gt"),
                             ("if I have more than 3 ETH, send 0.5 ETH to alice", "alice", "0.5 ETH", "3 ETH", "gt"),
                             ("if I have more than 1.5 ETH send 0.2 ETH to carol", "carol", "0.2 ETH", "1.5 ETH", "gt"),
                             ("send 0.2 ETH to bob unless my balance is below 1 ETH", "bob", "0.2 ETH", "1 ETH", "ge"),
                             ("pay alice 0.1 ETH only if my balance is over 0.5 ETH", "alice", "0.1 ETH", "0.5 ETH", "gt"),
                             ("send 300 gwei to carol if my balance is at least 1 ETH", "carol", "300 gwei", "1 ETH", "ge"),
                             ("send bob 0.3 ETH if my balance is less than 5 ETH", "bob", "0.3 ETH", "5 ETH", "lt")]:
        out.append(("conditional", t, cond(t, n, a, thr, fn)))
    t = "send half my balance to bob if I have more than 1 ETH"
    out.append(("conditional", t, cond_frac(t, "bob", 1, 2, "1 ETH")))
    t = "send 1 ETH plus 0.5 ETH to alice"
    out.append(("add", t, add(t, "alice", "1 ETH", "0.5 ETH")))
    for t, n, a in [("send 0.2 ETH to bob, I have 3 ETH", "bob", "0.2 ETH"),
                    ("I owe alice 0.4 ETH for the 2 ETH dinner, send her 0.4 ETH", "alice", ("0.4 ETH", 1)),
                    ("my balance is about 5 ETH; pay carol 0.1 ETH", "carol", "0.1 ETH"),
                    ("send bob 0.3 ETH for rent, last month was 0.25 ETH", "bob", "0.3 ETH")]:
        plan = send(t, n, a if isinstance(a, str) else a[0])
        if not isinstance(a, str):
            plan["steps"][1]["value"] = sp(t, a[0], a[1])
        out.append(("context_amount", t, plan))
    for t, who in [("what's my balance?", None), ("how much ETH do I have", None), ("what is bob's balance", "bob"),
                   (f"balance of {RAW_ADDR}", RAW_ADDR), ("show my balance please", None)]:
        out.append(("balance", t, balance(t, who)))
    return out
