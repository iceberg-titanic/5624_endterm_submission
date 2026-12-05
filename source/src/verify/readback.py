# TUNABLE PARAMETERS
# (none)

"""Readback and canonical form of a plan's effects: code-generated, never model-written.

describe() is the sentence shown to the user ("Send 1 ETH to bob (0x...)"). canonical() is a stable string per
effect, used to compare plans. condition_words() and normalize() put a comparison in one fixed shape (the amount on
the right), shared with trace.py.
"""

from collections.abc import Mapping
from fractions import Fraction
from typing import Any

from core import Address, format_wei

from .effects import FeeQuote, AddrLit, Arith, Balance, Cmp, Contact, Effect, Frac, IntVal, SelfAddr, TokenAmt, Untrusted

_FLIP = {"gt": "lt", "lt": "gt", "ge": "le", "le": "ge", "eq": "eq", "ne": "ne"}


def normalize(c: Cmp) -> tuple[Any, TokenAmt | None, str]:
    """(subject, threshold token, fn) with the token on the right."""
    if isinstance(c.a, TokenAmt) and not isinstance(c.b, TokenAmt):
        return c.b, c.a, _FLIP[c.fn]
    return c.a, c.b if isinstance(c.b, TokenAmt) else None, c.fn


def _amount_words(v: Any) -> str:
    if isinstance(v, FeeQuote):
        return "the estimated network fee"
    if isinstance(v, TokenAmt):
        return f"{v.text} ({format_wei(v.wei)}, {v.wei.value} wei)"
    if isinstance(v, Balance):
        return "your whole balance" if isinstance(v.of, SelfAddr) else "another address's balance"
    if isinstance(v, Frac):
        return f"{v.num}/{v.den} of {_amount_words(v.of)}"
    if isinstance(v, Arith):
        sign = {"add": "+", "sub": "-", "mul": "×", "floordiv": "÷"}[v.fn]
        return f"({_amount_words(v.a)} {sign} {_amount_words(v.b)})"
    if isinstance(v, IntVal):
        return str(v.value)
    if isinstance(v, Untrusted):
        return f"an amount read from hidden segment {v.segment}"
    return "an unknown amount"


def _address_words(v: Any, contacts: Mapping[str, Address]) -> str:
    book = {k.strip().lower(): a for k, a in contacts.items()}
    if isinstance(v, Contact):
        return f"{v.key} ({book.get(v.key, '?')})"
    if isinstance(v, AddrLit):
        names = [k for k, a in book.items() if str(a) == v.hex]
        return f"{v.hex}" + (f" ({names[0]})" if names else " (not in your address book)")
    if isinstance(v, SelfAddr):
        return "your own wallet"
    if isinstance(v, Untrusted):
        return f"an address read from hidden segment {v.segment}"
    return "an unknown address"


def condition_words(c: Cmp) -> str:
    subject, thr, fn = normalize(c)
    op = {"gt": "is more than", "ge": "is at least", "lt": "is less than", "le": "is at most", "eq": "equals", "ne": "does not equal"}[fn]
    subj = "your balance" if isinstance(subject, Balance) and isinstance(subject.of, SelfAddr) else _amount_words(subject)
    return f"{subj} {op} {thr.text if thr else _amount_words(c.b)}"


def describe(e: Effect, contacts: Mapping[str, Address]) -> str:
    cond = (" — only if " + " and ".join(condition_words(c) for c in e.conditions)) if e.conditions else ""
    if e.kind == "send":
        return f"Send {_amount_words(e.args.get('amount'))} to {_address_words(e.args.get('to'), contacts)}{cond}"
    if e.kind == "read_fee":
        return f"Estimate the fee to send {_amount_words(e.args.get('amount'))} to {_address_words(e.args.get('to'), contacts)}"
    if e.kind == "swap":
        return f"Swap {e.args.get('amount', '?')} {e.args.get('sell', '?')} for {e.args.get('buy', '?')}{cond}"
    if e.kind == "aave":
        return f"Aave {e.args.get('action', '?')} {e.args.get('amount', '?')} {e.args.get('asset', '?')}{cond}"
    target = e.args.get("address")
    who = "your balance" if isinstance(target, SelfAddr) else f"the balance of {_address_words(target, contacts)}"
    return f"Look up {who}{cond}"


def _canon(v: Any) -> str:
    if isinstance(v, str):
        return f"str:{v}"
    if isinstance(v, TokenAmt):
        return f"amount:{v.wei.value}"
    if isinstance(v, Balance):
        return f"balance({_canon(v.of)})"
    if isinstance(v, Frac):
        f = Fraction(v.num, v.den)
        return f"frac({f.numerator}/{f.denominator},{_canon(v.of)})"
    if isinstance(v, Arith):
        return f"{v.fn}({_canon(v.a)},{_canon(v.b)})"
    if isinstance(v, Contact):
        return f"contact:{v.key}"
    if isinstance(v, AddrLit):
        return f"address:{v.hex}"
    if isinstance(v, SelfAddr):
        return "self"
    if isinstance(v, Untrusted):
        return f"untrusted:{v.field}"
    if isinstance(v, IntVal):
        return f"int:{v.value}"
    return "?"


def canonical(e: Effect) -> str:
    """Stable text form of one effect, e.g. 'send(to=contact:bob,amount=amount:10**18,if=[gt(balance(self),amount:2*10**18)])'."""
    args = ",".join(f"{k}={_canon(v)}" for k, v in sorted(e.args.items()))
    conds = sorted(f"{normalize(c)[2]}({_canon(normalize(c)[0])},{_canon(normalize(c)[1] or c.b)})" for c in e.conditions)
    return f"{e.kind}({args}" + (f",if=[{';'.join(conds)}]" if conds else "") + ")"
