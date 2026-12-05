"""Independent decoder for what the builder produced. Shares no code with chain/abi.py: it reads raw words by
hand, so an encoding bug in the builder cannot be mirrored by an identical decoding bug here.

decode_tx(tx) -> {"kind": "execute" | "approve" | "erc20_transfer" | "eth_transfer" | "unknown", ...}
For the Universal Router: every command (with its allow-revert flag), every v4 action, every argument."""
from __future__ import annotations

from ..chain.registry import CMD, V4

CMD_NAME = {v: k for k, v in CMD.items()}
V4_NAME = {v: k for k, v in V4.items()}
SEL = {"3593564c": "execute(bytes,bytes[],uint256)", "095ea7b3": "approve(address,uint256)", "a9059cbb": "transfer(address,uint256)"}


class DecodeError(Exception):
    pass


class Buf:
    def __init__(self, b: bytes):
        self.b = b

    def word(self, off: int) -> int:
        if off < 0 or off + 32 > len(self.b):
            raise DecodeError(f"read past the end at {off}")
        return int.from_bytes(self.b[off:off + 32], "big")

    def addr(self, off: int) -> str:
        w = self.word(off)
        if w >> 160:
            raise DecodeError(f"dirty high bits in an address at {off}")
        return "0x" + format(w, "040x")

    def bool_(self, off: int) -> bool:
        w = self.word(off)
        if w > 1:
            raise DecodeError(f"bool is {w} at {off}")
        return bool(w)

    def int24(self, off: int) -> int:
        w = self.word(off)
        v = w & ((1 << 24) - 1)
        return v - (1 << 24) if v >> 23 else v

    def bytes_at(self, base: int, rel_off_word: int) -> bytes:
        """Dynamic bytes whose offset (relative to base) is in the word at rel_off_word."""
        start = base + self.word(rel_off_word)
        n = self.word(start)
        if start + 32 + n > len(self.b):
            raise DecodeError("bytes run past the end")
        return self.b[start + 32:start + 32 + n]

    def bytes_array_at(self, base: int, rel_off_word: int) -> list[bytes]:
        start = base + self.word(rel_off_word)
        n = self.word(start)
        if n > 64:
            raise DecodeError(f"{n} elements is more than any swap needs")
        items, head = [], start + 32
        for i in range(n):
            s = head + self.word(head + 32 * i)
            m = self.word(s)
            if s + 32 + m > len(self.b):
                raise DecodeError("array element runs past the end")
            items.append(self.b[s + 32:s + 32 + m])
        return items


def _pool_key(b: Buf, off: int) -> dict:
    return {"currency0": b.addr(off), "currency1": b.addr(off + 32), "fee": b.word(off + 64), "tick_spacing": b.int24(off + 96), "hooks": b.addr(off + 128)}


def _v4_action(code: int, raw: bytes) -> dict:
    b = Buf(raw)
    name = V4_NAME.get(code, f"UNKNOWN_0x{code:02x}")
    if name in ("SWAP_EXACT_IN_SINGLE", "SWAP_EXACT_OUT_SINGLE"):
        o = b.word(0)                                    # the struct has a dynamic member: it sits behind an offset
        key = _pool_key(b, o)
        return {"action": name, "pool_key": key, "zero_for_one": b.bool_(o + 160), "amount": b.word(o + 192), "limit": b.word(o + 224),
                "hook_data": b.bytes_at(o, o + 256)}
    if name == "SETTLE":
        return {"action": name, "currency": b.addr(0), "amount": b.word(32), "payer_is_user": b.bool_(64)}
    if name == "SETTLE_ALL":
        return {"action": name, "currency": b.addr(0), "max_amount": b.word(32)}
    if name == "TAKE":
        return {"action": name, "currency": b.addr(0), "recipient": b.addr(32), "amount": b.word(64)}
    if name == "TAKE_ALL":
        return {"action": name, "currency": b.addr(0), "min_amount": b.word(32)}
    return {"action": name, "raw": raw.hex()}


def _command(code: int, raw: bytes) -> dict:
    flag = bool(code & 0x80)
    name = CMD_NAME.get(code & 0x3F, f"UNKNOWN_0x{code & 0x3F:02x}")
    b = Buf(raw)
    d = {"command": name, "allow_revert": flag}
    if name in ("V3_SWAP_EXACT_IN", "V3_SWAP_EXACT_OUT"):
        path = b.bytes_at(0, 96)
        hops = []
        if (len(path) - 20) % 23 or len(path) < 43:
            raise DecodeError(f"v3 path of {len(path)} bytes")
        toks = ["0x" + path[i:i + 20].hex() for i in range(0, len(path), 23)]
        fees = [int.from_bytes(path[i + 20:i + 23], "big") for i in range(0, len(path) - 20, 23)]
        hops = [{"token_a": toks[i], "fee": fees[i], "token_b": toks[i + 1]} for i in range(len(fees))]
        d.update(recipient=b.addr(0), amount=b.word(32), limit=b.word(64), path=hops, payer_is_user=b.bool_(128))
    elif name == "PERMIT2_PERMIT":
        d.update(token=b.addr(0), amount=b.word(32), expiration=b.word(64), nonce=b.word(96), spender=b.addr(128), sig_deadline=b.word(160),
                 signature=b.bytes_at(0, 192))
    elif name in ("WRAP_ETH", "UNWRAP_WETH"):
        d.update(recipient=b.addr(0), amount_min=b.word(32))
    elif name == "SWEEP":
        d.update(token=b.addr(0), recipient=b.addr(32), amount_min=b.word(64))
    elif name in ("TRANSFER", "PAY_PORTION"):
        d.update(token=b.addr(0), recipient=b.addr(32), value=b.word(64))
    elif name == "V4_SWAP":
        actions = b.bytes_at(0, 0)
        params = b.bytes_array_at(0, 32)
        if len(actions) != len(params):
            raise DecodeError(f"{len(actions)} v4 actions but {len(params)} parameter blocks")
        d["actions"] = [_v4_action(a, p) for a, p in zip(actions, params)]
    else:
        d["raw"] = raw.hex()
    return d


def decode_tx(tx: dict) -> dict:
    data = tx.get("data") or "0x"
    raw = bytes.fromhex(data[2:])
    if len(raw) == 0:
        return {"kind": "eth_transfer", "to": tx["to"], "value": tx.get("value", 0)}
    sel = raw[:4].hex()
    b = Buf(raw[4:])
    try:
        if sel == "3593564c":
            commands = b.bytes_at(0, 0)
            inputs = b.bytes_array_at(0, 32)
            if len(commands) != len(inputs):
                raise DecodeError(f"{len(commands)} commands but {len(inputs)} inputs")
            return {"kind": "execute", "to": tx["to"], "value": tx.get("value", 0), "deadline": b.word(64),
                    "commands": [_command(c, i) for c, i in zip(commands, inputs)]}
        if sel == "095ea7b3" and len(raw) == 68:
            return {"kind": "approve", "token": tx["to"], "spender": b.addr(0), "amount": b.word(32), "value": tx.get("value", 0)}
        if sel == "a9059cbb" and len(raw) == 68:
            return {"kind": "erc20_transfer", "token": tx["to"], "to": b.addr(0), "amount": b.word(32), "value": tx.get("value", 0)}
    except DecodeError as e:
        return {"kind": "undecodable", "error": str(e), "selector": sel}
    return {"kind": "unknown", "selector": sel, "to": tx["to"]}
