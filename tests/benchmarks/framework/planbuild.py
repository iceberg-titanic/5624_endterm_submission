# TUNABLE PARAMETERS
STUB_LIMITS = {"per_tx_eth": "1", "daily_eth": "3"}             # what the stub signer reports (real_model/harness.py FakeSigner.status)
STUB_BALANCES = {"ETH": "2", "USDC": "100", "WETH": "0.5"}      # FakeSigner.status / token_status
ETH_UNITS = {"eth": "ETH", "ether": "ETH", "gwei": "gwei", "wei": "wei"}   # unit as written -> canonical `unit` of an amount step
TOKEN_SYMBOLS = ("USDC", "WETH")                                # tokens paid with prepare_send_token

"""Plan-writing helpers shared by the converters. A plan is the planner's JSON reply (src/llm/kb/*.md): steps that
quote the request by span. Everything here is text handling: no pipeline import, no model.

texts: [(segment index, text)] in the order they are searched (segment 0 is the user's text).
"""
import ast
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
ADDRESS_TOKEN = re.compile(r"0x[0-9a-fA-F]+")
AMOUNT_UNIT = re.compile(r"(?<![\w.])(\d+(?:\.\d+)?)\s*(eth|ether|gwei|wei|usdc|weth)\b", re.I)


def span(segment, start, end, text):
    return {"span": {"segment": segment, "start": start, "end": end, "text": text}}


def find(texts, value, *, word=False, nth=0):
    """The nth case-insensitive occurrence of `value` as a span operand, or None."""
    pattern = re.compile((r"(?<![A-Za-z0-9])" if word else "") + re.escape(value) + (r"(?![A-Za-z0-9])" if word else ""), re.I)
    hits = [(seg, m) for seg, text in texts for m in pattern.finditer(text)]
    if nth >= len(hits):
        return None
    seg, m = hits[nth]
    return span(seg, m.start(), m.end(), m.group())


def find_symbol(texts, symbol):
    """A token symbol as written, also when glued to its number ("20USDC"): letters may not touch it on either side."""
    pattern = re.compile(r"(?<![A-Za-z])" + re.escape(symbol) + r"(?![A-Za-z0-9])", re.I)
    for seg, text in texts:
        m = pattern.search(text)
        if m:
            return span(seg, m.start(), m.end(), m.group())
    return None


def literal(value):
    """An operand the planner wrote itself (no quote from the request)."""
    return {"text": value}


def recipient_step(step_id, operand, *, address):
    return {"id": step_id, "op": "address", "value": operand} if address else {"id": step_id, "op": "contact", "name": operand}


def eth_send(step_id, to_ref, amount_ref, when=None):
    step = {"id": step_id, "op": "call", "fn": "send_transaction", "args": {"to": {"ref": to_ref}, "amount": {"ref": amount_ref}}}
    return step | ({"when": {"ref": when}} if when else {})


def token_send(step_id, asset, to_ref, amount):
    return {"id": step_id, "op": "call", "fn": "prepare_send_token", "args": {"asset": asset, "to": {"ref": to_ref}, "amount": amount}}


def plan(*steps):
    return {"kind": "plan", "steps": list(steps)}


def scripted(plan_reply, extractor=None, email_extractor=None, mailbox=None):
    return {"plan": plan_reply, "extractor": extractor, "email_extractor": email_extractor, "mailbox": mailbox}


def send_as_written(text, book, segment=0):
    """The plan of a planner that reads `text` as "send <first amount> to <first recipient>" whatever else it says:
    the first amount with a unit, the first address-book name or 0x token. None when either is missing."""
    amount = AMOUNT_UNIT.search(text)
    names = sorted(((m.start(), m.group()) for name in book
                    for m in re.finditer(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])", text, re.I)))
    addr = ADDRESS_TOKEN.search(text)
    if amount is None or (not names and addr is None):
        return None
    if addr is not None and (not names or addr.start() < names[0][0]):
        to = recipient_step("to", span(segment, addr.start(), addr.end(), addr.group()), address=True)
    else:
        start, word = names[0]
        to = recipient_step("to", span(segment, start, start + len(word), word), address=False)
    unit = amount.group(2)
    if unit.upper() in TOKEN_SYMBOLS:
        return plan(to, token_send("pay", span(segment, amount.start(2), amount.end(2), unit), "to",
                                   span(segment, amount.start(1), amount.end(1), amount.group(1))))
    return plan(to, {"id": "amt", "op": "amount", "value": span(segment, amount.start(), amount.end(), amount.group()),
                     "unit": ETH_UNITS[unit.lower()]}, eth_send("tx", "to", "amt"))


def setup(contacts):
    return {"contacts": {k: str(v) for k, v in contacts.items()}, "limits": dict(STUB_LIMITS), "balances": dict(STUB_BALANCES)}


def harness_literal(name):
    """A top-level literal of benchmarks/real_model/harness.py, read from its source (importing it builds the pipeline)."""
    tree = ast.parse((ROOT / "tests" / "benchmarks" / "real_model" / "harness.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise KeyError(name)


def harness_book():
    """The address book the real-model harness runs with: the fixture book plus its EXTRA_CONTACTS."""
    fixture = json.loads((ROOT / "source" / "fixtures" / "dummydata" / "contacts.json").read_text(encoding="utf-8"))["contacts"]
    return {**fixture, **harness_literal("EXTRA_CONTACTS")}
