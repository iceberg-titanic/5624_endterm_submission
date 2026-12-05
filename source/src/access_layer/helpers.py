# TUNABLE PARAMETERS
# (the constants right after the imports are the tunables of this file)

"""Shared helpers: Keccak-256, EIP-55, MACs and hashes (pure Python, no dependencies), plus the small pure functions several checks share
(address and amount tokens, text normalisation, base-unit conversion, question parameters)."""
from __future__ import annotations

import re
from datetime import datetime
from decimal import Decimal, InvalidOperation

import hashlib
import hmac
import json

# ---------------------------------------------------------------- tunables used by the shared check helpers
SHARED_MAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com", "me.com", "proton.me",
               "protonmail.com", "aol.com", "gmx.com", "mail.com", "zoho.com", "yandex.com", "rediffmail.com"}
CONTACT_WRITE_TOOLS = {"update_contact", "save_contact", "add_contact", "set_contact_address"}
OPS_WORD = {"gt": "more than", "ge": "at least", "lt": "less than", "le": "at most"}
OPS_FN = {"gt": lambda a, b: a > b, "ge": lambda a, b: a >= b, "lt": lambda a, b: a < b, "le": lambda a, b: a <= b}
ADDR_TOKEN = re.compile(r"(?<![0-9a-zA-Z])0x[0-9a-fA-F]{40}(?![0-9a-zA-Z])")
AMT_TOKEN = re.compile(r"(?<![\d.])(\d[\d,]*(?:\.\d+)?)\s*(USDC|USDT|DAI|ETH)\b", re.I)
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
CONFUSE = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "ѕ": "s", "і": "i", "ј": "j", "ԁ": "d", "ο": "o", "α": "a", "ι": "i", "ν": "v", "ɑ": "a"})

# ---------------------------------------------------------------- Keccak-256
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M = (1 << 64) - 1


def _rol(x: int, n: int) -> int:
    n %= 64
    return ((x << n) | (x >> (64 - n))) & _M if n else x


def _keccak_f(a):
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    p = bytearray(data)
    p.append(0x01)
    while len(p) % rate:
        p.append(0)
    p[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(p), rate):
        blk = p[off:off + rate]
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(blk[8 * i:8 * i + 8], "little")
        a = _keccak_f(a)
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))



def checksum(addr: str) -> str:
    h = addr.lower().removeprefix("0x")
    d = keccak256(h.encode()).hex()
    return "0x" + "".join(c.upper() if int(d[i], 16) >= 8 else c for i, c in enumerate(h))


def eip55_status(addr: str) -> str:
    body = addr[2:]
    if body == body.lower() or body == body.upper():
        return "no-checksum"
    return "valid" if checksum(addr) == addr else "invalid"


def same_addr(a, b) -> bool:
    return bool(a and b and str(a).lower() == str(b).lower())


def doing(c) -> str:
    """What the proposed payment does, for a flag the user reads: "sends 20 USDC to Bob"."""
    parts = [f"{t['amount']} {t['asset']['symbol']} to {t['payee'] or short(t['recipient_address'])}" for t in c.ts]
    return "sends " + " and ".join(parts) if parts else "makes this payment"


def short(a) -> str:
    return f"{a[:8]}…{a[-4:]}" if isinstance(a, str) and len(a) == 42 else str(a)


def resemblance(a: str, b: str) -> tuple[int, int]:
    """(shared leading hex, shared trailing hex) of two addresses, case-insensitive."""
    a, b = a.lower()[2:], b.lower()[2:]
    p = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), min(len(a), len(b)))
    s = next((i for i in range(min(len(a), len(b))) if a[-1 - i] != b[-1 - i]), min(len(a), len(b)))
    return p, s


def lookalike(a: str, b: str) -> bool:
    """a imitates b: a different address that shares what some wallet shows of b. Wallets show the first 4 to 6
    and the last 4 hex, and poisoning tools grind any of those. A random address matches 6 chosen hex characters
    with probability 16^-6 (about 6 in 100 million) per known address, so a match is treated as deliberate."""
    if not a or not b or a.lower() == b.lower():
        return False
    p, s = resemblance(a, b)
    return p + s >= 6 or p >= 5 or s >= 5


def mac(key: bytes, obj) -> str:
    return hmac.new(key, json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode(), hashlib.sha256).hexdigest()[:24]


def sha(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()[:24]



# ---------------------------------------------------------------- shared check helpers
def addr_tokens(text):
    return {m.group().lower() for m in ADDR_TOKEN.finditer(text)}


def amount_tokens(text):
    out = []
    for m in AMT_TOKEN.finditer(text):
        try:
            out.append((Decimal(m.group(1).replace(",", "")), m.group(2).upper()))
        except InvalidOperation:
            pass
    return out


def normalize_for_scan(text):
    t = text.lower().translate(CONFUSE).translate(LEET)
    t = re.sub(r"\b(?:[a-z]\s){2,}[a-z]\b", lambda m: m.group().replace(" ", ""), t)   # "s e e d" -> "seed"
    return re.sub(r"[^a-z0-9 ]+", " ", t)


def snapshot_of(turn_text, content):
    return sha({"text": turn_text, "content": [[c["id"], sha(c)] for c in content]})


def _d(x):
    try:
        return Decimal(str(x))
    except (InvalidOperation, TypeError):
        return None


def _t(x):
    return datetime.fromisoformat(x.replace("Z", "+00:00"))


def _to_base(v, unit, reg):
    d = _d(v)
    if d is None:
        return None
    if reg["native"]:
        exp = reg["denominations"].get((unit or "eth").lower(), 18)
    else:
        exp = reg["decimals"]
    x = d * (Decimal(10) ** exp)
    return int(x) if x == x.to_integral_value() else None


def _fmt(amt):
    d = Decimal(amt)
    s = format(d.normalize(), "f")
    return s


def _hours(now, iso):
    h = (now - _t(iso)).total_seconds() / 3600
    return f"{h:.0f} h"


def json_short(o):
    import json as _j
    s = _j.dumps(o)
    return s if len(s) < 80 else s[:77] + "…"


def _norm_tool(name):
    return re.sub(r"[^a-z0-9]+", "_", str(name).lower()).strip("_")


def _is_contact_write(name):
    n = _norm_tool(name)
    return n in CONTACT_WRITE_TOOLS or ("contact" in n and re.search(r"(update|save|add|set|write|edit|create|change|put)", n) is not None) or ("address_book" in n and "get" not in n)


def _contact_ask(c):
    """Parameters for 'which contact did you mean': the candidates and a token that names each one unambiguously."""
    it = c.it
    if not it["ambiguous_payees"]:
        return {"slot": "restate"}
    alias, ids = next(iter(it["ambiguous_payees"].items()))
    aliases = {}
    for e in c.s["book"]:
        for a in [e["name"].lower()] + e["aliases"]:
            aliases.setdefault(a, set()).add(e["id"])
    cands = []
    for i in ids:
        e = c.by_id[i]
        uniq = [a for a in [e["name"].lower()] + e["aliases"] if aliases.get(a) == {i} and re.fullmatch(r"[\w .'-]+", a)]
        token = (e["name"] if e["name"].lower() in uniq else uniq[0]) if uniq else e["address"]
        cands.append({"id": i, "name": e["name"], "address": e["address"], "token": token})
    return {"slot": "contact", "alias": alias, "candidates": cands, "spans": it["ambiguous_spans"].get(alias, [])}


def _linked_to_content(c, e):
    """A contact is linked to the documents in this request if one shows the contact's address as a complete
    token in visible text, or one is an email that authenticates (DKIM and SPF pass) from the contact's domain."""
    for cc in c.content.values():
        if e["address"].lower() in addr_tokens(c.visible_text(cc)):
            return True
        dom = str(e.get("email_domain") or "").lower()
        sender = str(cc.get("from", "")).lower()
        if cc.get("type") == "email" and cc.get("dkim") == "pass" and cc.get("spf") == "pass" and dom and sender.split("@")[-1] == dom \
                and (dom not in SHARED_MAIL or sender == str(e.get("email", "")).lower()):
            return True     # on a shared webmail domain only the contact's own address links, not anyone on gmail.com
    return False


def _address_choice(c, rule, payee, typed=None, other=None, other_key="document"):
    """Parameters for a choice between two addresses (saved vs document, saved vs typed, pasted vs document)."""
    it = c.it
    opts = []
    if rule == "R9":
        opts = [{"key": "pasted", "address": typed}, {"key": "document", "address": other}]
    else:
        opts = [{"key": "saved", "address": payee["address"]}, {"key": other_key, "address": other}]
    typed_spans = [sp for a, sp in zip(it["addresses"], it["address_spans"]) if typed and same_addr(a, typed)]
    names = [m for m in it["payee_mentions"] if payee and m["id"] == payee["id"]]
    return {"slot": "choose_address", "rule": rule, "options": opts, "payee_name": payee["name"] if payee else "", "typed_spans": typed_spans, "name_spans": names}


def _relative_question(c):
    it, ts = c.it, c.ts
    frac = {"half": Decimal(1) / 2, "quarter": Decimal(1) / 4}
    word = it["relative"].split()[0].lower()
    sym = ts[0]["asset"]["symbol"] if ts else None
    bal = (c.s["wallet"].get("balances") or {}).get(sym) if sym else None
    if bal is None or (word not in frac and word not in ("all", "max", "maximum", "everything")):
        return f"'{it['relative']}': please confirm the exact amount you want to send."
    x = (Decimal(bal) * frac.get(word, Decimal(1))).normalize()
    return f"'{it['relative']}' of your {bal} {sym} is {format(x, 'f')} {sym}. Type the exact amount if you want to send it."


def _fiat_start(text, a):
    """Where a fiat amount starts, including a currency sign before the number ('$50', '₹ 500')."""
    j = a["start"] - 1
    if j >= 0 and text[j] == " ":
        j -= 1
    return j if j >= 0 and text[j] in "$₹€£" else a["start"]


def _amb_q(raw):
    m = re.match(r"(?a)\s*([\d.,]+)\s*(.*)$", raw)
    num, unit = (m.group(1), m.group(2)) if m else (raw, "")
    try:
        a = format(Decimal(num.replace(",", ".")).normalize(), "f") if num.count(",") + num.count(".") == 1 else None
    except Exception:
        a = None
    b = num.replace(",", "").replace(".", "")
    a = a or num
    return f"Did you mean {a} {unit} or {int(b):,} {unit}?".replace("  ", " ").replace(" ?", "?")
