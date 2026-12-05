"""ABI encoding, used by the trusted builder only.

Gate 2 decodes with its own, separate decoder (swap/decode.py): a bug in one is not silently mirrored by the
other, which is what makes the decode check independent."""
from __future__ import annotations

from access_layer.helpers import keccak256


def selector(sig: str) -> str:
    return keccak256(sig.encode()).hex()[:8]


def _split(inner: str) -> list[str]:
    out, depth, cur = [], 0, ""
    for ch in inner:
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
            continue
        depth += ch == "("
        depth -= ch == ")"
        cur += ch
    if cur:
        out.append(cur)
    return out


def _is_dynamic(t: str) -> bool:
    if t.endswith("[]") or t in ("bytes", "string"):
        return True
    if t.startswith("("):
        return any(_is_dynamic(x) for x in _split(t[1:-1]))
    return False


def _word(n: int) -> bytes:
    return (n % (1 << 256)).to_bytes(32, "big")


def _enc(t: str, v) -> bytes:
    if t.endswith("[]"):
        inner = t[:-2]
        return _word(len(v)) + encode([inner] * len(v), list(v))
    if t.startswith("("):
        return encode(_split(t[1:-1]), list(v))
    if t == "address":
        return bytes(12) + bytes.fromhex(str(v)[2:].rjust(40, "0"))
    if t == "bool":
        return _word(1 if v else 0)
    if t.startswith("uint"):
        bits = int(t[4:] or 256)
        if not 0 <= int(v) < (1 << bits):
            raise ValueError(f"{v} does not fit {t}")
        return _word(int(v))
    if t.startswith("int"):
        return _word(int(v))
    if t == "bytes" or t == "string":
        b = v.encode() if isinstance(v, str) and t == "string" else (bytes.fromhex(v[2:]) if isinstance(v, str) else bytes(v))
        return _word(len(b)) + b + bytes((32 - len(b) % 32) % 32)
    if t.startswith("bytes"):
        b = bytes.fromhex(v[2:]) if isinstance(v, str) else bytes(v)
        return b.ljust(32, b"\0")
    raise ValueError(f"unsupported type {t}")


def encode(types: list[str], values: list) -> bytes:
    heads, tails = [], []
    head_len = sum(32 if _is_dynamic(t) else len(_enc(t, v)) for t, v in zip(types, values))
    for t, v in zip(types, values):
        if _is_dynamic(t):
            heads.append(_word(head_len + sum(len(x) for x in tails)))
            tails.append(_enc(t, v))
        else:
            heads.append(_enc(t, v))
    return b"".join(heads) + b"".join(tails)


def call_data(sig: str, *values) -> str:
    """'transfer(address,uint256)', to, amount -> 0x… calldata."""
    inner = sig[sig.index("(") + 1:-1]
    return "0x" + selector(sig) + encode(_split(inner), list(values)).hex()


def words(hexdata: str) -> list[int]:
    b = bytes.fromhex(hexdata[2:] if hexdata.startswith("0x") else hexdata)
    return [int.from_bytes(b[i:i + 32], "big") for i in range(0, len(b), 32)]
