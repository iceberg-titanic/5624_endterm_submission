"""Typed conditions: parse condition-language JSON (edit_schema.py), describe it, compile it to Cedar.

    Cond(source, field, op, kind, value)
        kind "address"       value Address              kind "amount"   value Wei (whole gwei)
        kind "address_list"  value tuple[Address, ...]  kind "int"      value int
        kind "int_list"      value tuple[int, ...]      kind "reference" value list name ("contacts")

Contact names are resolved to addresses at parse time; the stored / canonical form only has addresses.

Amounts go to Cedar in gwei (Cedar integers are 64-bit, too small for wei). To keep every comparison
exact despite that, the signer passes both ceil(wei / 1e9) and floor(wei / 1e9), and limits must be
whole gwei. For a whole-gwei limit L:   wei <= L*1e9  <=>  ceil <= L       wei >= L*1e9  <=>  floor >= L
so lte / gt use ceil, gte / lt use floor, eq needs both.
"""

# TUNABLE PARAMETERS
GWEI = 10 ** 9
CEDAR_LONG_MAX = 2 ** 63 - 1
INT_RANGES = {"chain_id": (1, CEDAR_LONG_MAX), "hour_utc": (0, 23), "nft_mints_24h": (0, 1_000_000)}
FIELD_WORDS = {                                   # readback wording, by (field_source, field)
    ("ethereum_transaction", "to"): "recipient",
    ("ethereum_transaction", "value"): "amount",
    ("ethereum_transaction", "chain_id"): "chain id",
    ("system", "hour_utc"): "hour (UTC)",
    ("system", "spent_24h"): "total sent in 24h incl. this send",
    ("usdc_transaction", "value"): "USDC amount",
    ("system", "usdc_spent_24h"): "USDC spent in 24h incl. this one",
    ("reference", "to"): "recipient",
    ("system", "nft_mints_24h"): "NFT mints in 24h incl. this one",
}
OP_WORDS = {"eq": "=", "neq": "!=", "lt": "<", "lte": "<=", "gt": ">", "gte": ">=", "in": "in", "not_in": "not in"}  # ASCII: cp1252 consoles

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from core import Address, TypeErrorInPlan, Wei, format_wei, parse_address, parse_amount

from .edit_schema import FIELDS, MAX_LIST, OPERATORS, REFERENCE_LISTS, USDC_DECIMALS, USDC_UNIT


def usdc_units(text: str) -> int:
    """'12.5' -> 12500000 (exact; at most USDC_DECIMALS fraction digits). Raises PolicyError."""
    s = text.strip() if isinstance(text, str) else ""
    whole, _, frac = s.partition(".")
    if not whole.isdigit() or (frac and not frac.isdigit()) or len(whole) > 15:
        raise PolicyError(f"a USDC amount must be a plain decimal number, got {text!r}")
    frac = frac.rstrip("0")
    if len(frac) > USDC_DECIMALS:
        raise PolicyError(f"at most {USDC_DECIMALS} decimal places for USDC")
    return int(whole) * 10 ** USDC_DECIMALS + int(frac.ljust(USDC_DECIMALS, "0") or "0")


def format_usdc(units: int) -> str:
    whole, frac = divmod(int(units), 10 ** USDC_DECIMALS)
    frac_s = str(frac).rjust(USDC_DECIMALS, "0").rstrip("0")
    return f"{whole}.{frac_s}" if frac_s else str(whole)


class PolicyError(ValueError):
    """A proposed rule or change is invalid. The edit is rejected; nothing is stored."""


class PolicyRefusal(PolicyError):
    """A send or action refused by the signer, with a message written for the wallet owner (outcome first).
    Callers may show str() as is; any other PolicyError text is diagnostic."""


Resolver = Callable[[Any, str], Address]


def make_resolver(contacts: Mapping[str, Address]) -> Resolver:
    """{"address": "0x.."} | {"contact": "name"} -> Address. Contacts matched case-insensitively."""
    book = {k.strip().lower(): v for k, v in contacts.items()}

    def resolve(t: Any, where: str) -> Address:
        if not isinstance(t, dict) or len(t) != 1:
            raise PolicyError(f"{where}: target must be {{'address': ..}} or {{'contact': ..}}, got {t!r}")
        (kind, v), = t.items()
        if kind == "address" and isinstance(v, str):
            try:
                return parse_address(v)
            except TypeErrorInPlan as e:
                raise PolicyError(f"{where}: {e}") from None
        if kind == "contact" and isinstance(v, str):
            addr = book.get(v.strip().lower())
            if addr is None:
                raise PolicyError(f"{where}: {v!r} is not in the address book")
            return addr
        raise PolicyError(f"{where}: invalid target {t!r}")

    return resolve


@dataclass(frozen=True)
class Cond:
    source: str
    field: str
    op: str
    kind: str
    value: Any

    # ---- canonical JSON (storage + rule id); parses back with make_resolver({}) ----
    def to_json(self) -> dict:
        return {"field_source": self.source, "field": self.field, "operator": self.op, "value": _value_json(self)}

    def sort_key(self) -> str:
        return json.dumps(self.to_json(), sort_keys=True)

    def describe(self) -> str:
        word, op = FIELD_WORDS[(self.source, self.field)], OP_WORDS[self.op]
        if self.kind == "reference":
            return f"{word} {op} {self.value}"
        if self.kind == "amount":
            return f"{word} {op} {format_wei(self.value)}"
        if self.kind == "usdc_amount":
            return f"{word} {op} {format_usdc(self.value)} {USDC_UNIT}"
        if self.kind in ("address_list", "int_list"):
            return f"{word} {op} [{', '.join(str(v) for v in self.value)}]"
        return f"{word} {op} {self.value}"


def parse_condition(c: Any, where: str, resolve: Resolver) -> Cond:
    keys = {"field_source", "field", "operator", "value"}
    if not isinstance(c, dict) or set(c) != keys:
        raise PolicyError(f"{where}: a condition is exactly {sorted(keys)}")
    key = (c["field_source"], c["field"])
    if key not in FIELDS:
        raise PolicyError(f"{where}: unknown field {c['field_source']!r}.{c['field']!r}; "
                          f"known: {sorted(f'{s}.{f}' for s, f in FIELDS)}")
    kinds = [k for k in FIELDS[key] if c["operator"] in OPERATORS[k]]
    if not kinds:
        ops = sorted({o for k in FIELDS[key] for o in OPERATORS[k]})
        raise PolicyError(f"{where}: operator {c['operator']!r} not allowed on {key[0]}.{key[1]}; use one of {ops}")
    kind, v = kinds[0], c["value"]
    return Cond(key[0], key[1], c["operator"], kind, _parse_value(kind, key[1], v, f"{where}.value", resolve))


def _parse_value(kind: str, field: str, v: Any, where: str, resolve: Resolver) -> Any:
    if kind == "address":
        return resolve(v, where)
    if kind == "reference":
        if v not in REFERENCE_LISTS:
            raise PolicyError(f"{where}: unknown list {v!r}; known: {list(REFERENCE_LISTS)}")
        return v
    if kind == "amount":
        if not isinstance(v, dict) or set(v) != {"amount", "unit"} or not all(isinstance(x, str) for x in v.values()):
            raise PolicyError(f"{where}: amount must be {{'amount': '<text>', 'unit': 'ETH'|'gwei'|'wei'}}")
        try:
            w = parse_amount(v["amount"], v["unit"])
        except TypeErrorInPlan as e:
            raise PolicyError(f"{where}: {e}") from None
        if w.value % GWEI:
            raise PolicyError(f"{where}: {format_wei(w)} is not a whole number of gwei")
        if w.value // GWEI > CEDAR_LONG_MAX:
            raise PolicyError(f"{where}: {format_wei(w)} is too large to enforce")
        return w
    if kind == "usdc_amount":
        if not isinstance(v, dict) or set(v) != {"amount", "unit"} or v.get("unit") != USDC_UNIT \
                or not isinstance(v.get("amount"), str):
            raise PolicyError(f"{where}: a USDC amount must be {{'amount': '<text>', 'unit': '{USDC_UNIT}'}}")
        try:
            units = usdc_units(v["amount"])
        except PolicyError as e:
            raise PolicyError(f"{where}: {e}") from None
        if units > CEDAR_LONG_MAX:
            raise PolicyError(f"{where}: {v['amount']} USDC is too large to enforce")
        return units
    if kind == "int":
        return _int(field, v, where)
    items = v if isinstance(v, list) else None
    if items is None or not 1 <= len(items) <= MAX_LIST:
        raise PolicyError(f"{where}: must be a list of 1..{MAX_LIST} entries")
    if kind == "address_list":
        out = {resolve(t, f"{where}[{i}]") for i, t in enumerate(items)}
        return tuple(sorted(out, key=str))
    return tuple(sorted({_int(field, x, f"{where}[{i}]") for i, x in enumerate(items)}))


def _int(field: str, v: Any, where: str) -> int:
    lo, hi = INT_RANGES[field]
    if type(v) is not int or not lo <= v <= hi:
        raise PolicyError(f"{where}: {field} must be a whole number in {lo}..{hi}, got {v!r}")
    return v


def _value_json(c: Cond) -> Any:
    if c.kind == "address":
        return {"address": str(c.value)}
    if c.kind == "address_list":
        return [{"address": str(a)} for a in c.value]
    if c.kind == "amount":
        return {"amount": str(c.value.value), "unit": "wei"}
    if c.kind == "usdc_amount":
        return {"amount": format_usdc(c.value), "unit": USDC_UNIT}
    if c.kind == "int_list":
        return list(c.value)
    return c.value


# ---- Cedar (EST JSON) ----
# Context attributes the signer fills in for every send (see policy.CEDAR_SCHEMA).

def _ctx(attr: str) -> dict:
    return {".": {"left": {"Var": "context"}, "attr": attr}}


def _bin(op: str, left: dict, right: dict) -> dict:
    return {op: {"left": left, "right": right}}


def _val(v: Any) -> dict:
    return {"Value": v}


_CMP = {"eq": "==", "neq": "!=", "lt": "<", "lte": "<=", "gt": ">", "gte": ">="}
_AMOUNT_ATTR = {("ethereum_transaction", "value"): "value_gwei", ("system", "spent_24h"): "spent_24h_gwei"}
_ATTR = {"to": "to", "chain_id": "chain_id", "hour_utc": "hour_utc", "nft_mints_24h": "nft_mints_24h"}
_USDC_ATTR = {("usdc_transaction", "value"): "usdc_units", ("system", "usdc_spent_24h"): "usdc_spent_24h_units"}


def to_cedar(c: Cond) -> dict:
    if c.kind == "reference":                       # only "contacts" so far
        return _bin("==", _ctx("to_is_contact"), _val(c.op == "in"))
    if c.kind == "usdc_amount":                     # exact integers (base units): no ceil / floor needed
        return _bin(_CMP[c.op], _ctx(_USDC_ATTR[(c.source, c.field)]), _val(c.value))
    if c.kind == "amount":
        base, limit = _AMOUNT_ATTR[(c.source, c.field)], _val(c.value.value // GWEI)
        ceil, floor = _ctx(base + "_ceil"), _ctx(base + "_floor")
        if c.op in ("lte", "gt"):
            return _bin(_CMP[c.op], ceil, limit)
        if c.op in ("gte", "lt"):
            return _bin(_CMP[c.op], floor, limit)
        return _bin("&&", _bin("==", ceil, limit), _bin("==", floor, limit))      # eq
    attr = _ctx(_ATTR[c.field])
    if c.kind in ("address", "int"):
        return _bin(_CMP[c.op], attr, _val(str(c.value) if c.kind == "address" else c.value))
    members = {"Set": [_val(str(x) if c.kind == "address_list" else x) for x in c.value]}
    contains = {"contains": {"left": members, "right": attr}}
    return contains if c.op == "in" else {"!": {"arg": contains}}
