"""Independent reference model for Iceberg evidence (plan package I-11a).

TUNABLE PARAMETERS: none. The model has no limits to tune; it is a
specification in executable form.

It shares no code with the Rust crate: Keccak-256, RLP, the hex-prefix
encoding, the trie walk and the trie root are written here from their
definitions, using only the Python standard library. It makes no network
access.

Usage:
    python -I conformance/reference_model.py conformance/vectors/evidence-v1.json

Exit status 0 means every case reproduced its expected result.
"""

import json
import sys

# ---------------------------------------------------------------- Keccak-256

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
_MASK = (1 << 64) - 1


def _rol(value, shift):
    shift %= 64
    return ((value << shift) | (value >> (64 - shift))) & _MASK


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


def keccak256(data):
    rate = 136
    padded = bytearray(data) + b"\x01"
    padded += b"\x00" * ((-len(padded)) % rate)
    padded[-1] |= 0x80
    state = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            state[x][y] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        state = _keccak_f(state)
    out = b""
    for i in range(4):
        out += state[i % 5][i // 5].to_bytes(8, "little")
    return out


EMPTY_ROOT = keccak256(b"\x80")
EMPTY_CODE_HASH = keccak256(b"")

# ---------------------------------------------------------------- RLP


class Malformed(Exception):
    pass


class RList(list):
    """A decoded RLP list that remembers its own encoding."""
    raw = b""


def _rlp_item(data, pos):
    if pos >= len(data):
        raise Malformed("truncated")
    first = data[pos]
    if first < 0x80:
        return bytes([first]), pos + 1
    if first <= 0xB7:
        length, start = first - 0x80, pos + 1
        if length == 1 and start < len(data) and data[start] < 0x80:
            raise Malformed("single byte encoded as a string")
    elif first <= 0xBF:
        length, start = _long_length(data, pos, first - 0xB7)
    elif first <= 0xF7:
        length, start = first - 0xC0, pos + 1
    else:
        length, start = _long_length(data, pos, first - 0xF7)
    end = start + length
    if end > len(data):
        raise Malformed("truncated")
    if first <= 0xBF:
        return bytes(data[start:end]), end
    items = RList()
    cursor = start
    while cursor < end:
        item, cursor = _rlp_item(data, cursor)
        items.append(item)
    if cursor != end:
        raise Malformed("list overrun")
    items.raw = bytes(data[pos:end])
    return items, end


def _long_length(data, pos, size):
    start = pos + 1 + size
    if start > len(data):
        raise Malformed("truncated length")
    raw = data[pos + 1:start]
    if raw[0] == 0:
        raise Malformed("length with leading zero")
    length = int.from_bytes(raw, "big")
    if length <= 55:
        raise Malformed("long form for a short item")
    return length, start


def rlp_decode(data):
    item, end = _rlp_item(data, 0)
    if end != len(data):
        raise Malformed("trailing bytes")
    return item


def rlp_encode(item):
    if isinstance(item, tuple) and item[0] == "raw":
        return item[1]
    if isinstance(item, (bytes, bytearray)):
        if len(item) == 1 and item[0] < 0x80:
            return bytes(item)
        return _length_prefix(len(item), 0x80) + bytes(item)
    payload = b"".join(rlp_encode(x) for x in item)
    return _length_prefix(len(payload), 0xC0) + payload


def _length_prefix(length, offset):
    if length <= 55:
        return bytes([offset + length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(raw)]) + raw


def rlp_uint(data, max_bytes):
    if not isinstance(data, bytes) or len(data) > max_bytes:
        raise Malformed("integer too long")
    if data and data[0] == 0:
        raise Malformed("integer with leading zero")
    return int.from_bytes(data, "big")

# ---------------------------------------------------------------- trie


def nibbles(key):
    out = []
    for byte in key:
        out += [byte >> 4, byte & 0x0F]
    return out


def hp_decode(encoded):
    if not encoded:
        raise Malformed("empty path")
    flag = encoded[0] >> 4
    if flag > 3:
        raise Malformed("bad path flag")
    out = nibbles(encoded)
    path = out[1:] if flag & 1 else out[2:]
    if not flag & 1 and encoded[0] & 0x0F:
        raise Malformed("nonzero padding nibble")
    return path, flag >= 2


def hp_encode(path, leaf):
    flag = 2 if leaf else 0
    if len(path) % 2:
        head = bytes([((flag + 1) << 4) | path[0]])
        path = path[1:]
    else:
        head = bytes([flag << 4])
    return head + bytes((path[i] << 4) | path[i + 1] for i in range(0, len(path), 2))


class Missing(Exception):
    pass


def walk(root, key, proof):
    """Returns ('leaf', value, visited) or ('absent', None, visited)."""
    if root == EMPTY_ROOT:
        return "absent", None, []
    index = {keccak256(node): node for node in proof}
    if root not in index:
        raise Missing(root)
    visited = [index[root]]
    node = rlp_decode(index[root])
    path = nibbles(key)
    depth = 0
    for _ in range(2 * 64 + 2):
        if not isinstance(node, list):
            raise Malformed("node is not a list")
        if len(node) == 17:
            if depth >= len(path):
                raise Malformed("key ends inside a branch")
            child = node[path[depth]]
            depth += 1
            if child == b"":
                return "absent", None, visited
        elif len(node) == 2:
            if not isinstance(node[0], bytes):
                raise Malformed("path is not a string")
            segment, is_leaf = hp_decode(node[0])
            if is_leaf:
                if path[depth:] == segment:
                    if not isinstance(node[1], bytes):
                        raise Malformed("leaf value is not a string")
                    return "leaf", node[1], visited
                return "absent", None, visited
            if not segment:
                raise Malformed("extension with empty path")
            if path[depth:depth + len(segment)] != segment:
                return "absent", None, visited
            depth += len(segment)
            child = node[1]
        else:
            raise Malformed("node has %d items" % len(node))
        if isinstance(child, RList):
            node = child
        elif isinstance(child, bytes) and len(child) == 32:
            if child not in index:
                raise Missing(child)
            visited.append(index[child])
            node = rlp_decode(index[child])
        else:
            raise Malformed("bad child reference")
    raise Malformed("trie too deep")


def _node(items, depth):
    if len(items) == 1:
        key, value = items[0]
        return [hp_encode(key[depth:], True), value]
    shared = 0
    first = items[0][0]
    while depth + shared < 64 and all(k[depth + shared] == first[depth + shared] for k, _ in items):
        shared += 1
    if shared:
        return [hp_encode(first[depth:depth + shared], False), _ref(_node(items, depth + shared))]
    branch = [b""] * 17
    for nibble in range(16):
        group = [item for item in items if item[0][depth] == nibble]
        if group:
            branch[nibble] = _ref(_node(group, depth + 1))
    return branch


def _ref(node):
    encoded = rlp_encode(node)
    return ("raw", encoded) if len(encoded) < 32 else keccak256(encoded)


def trie_root(entries):
    """Root of a trie holding exactly (key, value) entries, keys strictly ascending."""
    if any(entries[i][0] >= entries[i + 1][0] for i in range(len(entries) - 1)):
        return None
    if not entries:
        return EMPTY_ROOT
    return keccak256(rlp_encode(_node([(nibbles(k), v) for k, v in entries], 0)))

# ---------------------------------------------------------------- evidence


def normalize_point(root, target, proof, entries):
    if root == EMPTY_ROOT:
        return {"class": "D"}
    if not proof:
        if not entries:
            return {"class": "E"}
        rebuilt = trie_root(entries)
        if rebuilt == root:
            return {"class": "C", "entries": len(entries)}
        return {"class": "E"}
    listed = next((value for key, value in entries if key == target), None)
    try:
        kind, value, visited = walk(root, target, proof)
    except Missing:
        return {"class": "E"}
    except Malformed:
        return {"class": "reject"}
    if kind == "leaf":
        if listed is None or listed != value:
            return {"class": "reject"}
        return {"class": "A", "value": value, "nodes": visited}
    if listed is not None:
        return {"class": "reject"}
    return {"class": "B", "nodes": visited}


class Reject(Exception):
    pass


class Unverifiable(Exception):
    pass


def verify_point(root, key, nodes):
    try:
        kind, value, visited = walk(root, key, nodes)
    except Missing:
        raise Unverifiable("missing node")
    except Malformed as error:
        raise Reject(str(error))
    if visited != nodes:
        raise Reject("not exactly the path")
    return value if kind == "leaf" else None


def decode_account(value):
    try:
        fields = rlp_decode(value)
        if not isinstance(fields, list) or len(fields) != 4 or not all(isinstance(f, bytes) for f in fields):
            raise Malformed("account is not four strings")
        nonce = rlp_uint(fields[0], 8)
        balance = rlp_uint(fields[1], 32)
        if len(fields[2]) != 32 or len(fields[3]) != 32:
            raise Malformed("root or code hash is not 32 bytes")
        return {"nonce": nonce, "balance": balance, "storageRoot": fields[2], "codeHash": fields[3]}
    except Malformed as error:
        raise Reject(str(error))


def decode_slot(value):
    try:
        slot = rlp_decode(value)
        number = rlp_uint(slot, 32)
    except Malformed as error:
        raise Reject(str(error))
    if number == 0:
        raise Reject("zero storage leaf")
    return number


def verify_group(group, authenticated):
    if group["version"] != 1:
        raise Unverifiable("schema version")
    anchor = group["anchor"]
    block, state_root = h(anchor["blockHash"]), h(anchor["stateRoot"])
    trusted = authenticated.get(block)
    if trusted is None:
        raise Unverifiable("anchor not authenticated")
    if trusted != state_root:
        raise Reject("anchor root differs")
    leaf = verify_point(state_root, h(group["account"]["key"]), [h(n) for n in group["account"]["nodes"]])
    account = None if leaf is None else decode_account(leaf)
    storage_root = EMPTY_ROOT if account is None else account["storageRoot"]
    storage = group["storage"]
    slots = {}
    if storage["kind"] == "none":
        complete = storage_root == EMPTY_ROOT
    elif storage["kind"] == "points":
        for point in storage["data"]:
            key = h(point["key"])
            value = verify_point(storage_root, key, [h(n) for n in point["nodes"]])
            number = 0 if value is None else decode_slot(value)
            if key in slots:
                raise Reject("slot proven twice")
            slots[key] = number
        complete = storage_root == EMPTY_ROOT
    elif storage["kind"] == "whole":
        listed = [(h(k), int(v, 16)) for k, v in storage["data"]]
        if account is None and listed:
            raise Reject("storage for absent account")
        if any(v == 0 for _, v in listed):
            raise Reject("zero slot")
        rebuilt = trie_root([(k, rlp_encode(v.to_bytes((v.bit_length() + 7) // 8, "big"))) for k, v in listed])
        if rebuilt is None or rebuilt != storage_root:
            raise Reject("whole storage does not rebuild the root")
        slots = dict(listed)
        complete = True
    else:
        raise Unverifiable("unknown storage kind")
    if group["code"] is not None:
        code = h(group["code"])
        if account is None and code:
            raise Reject("code for absent account")
        expected = EMPTY_CODE_HASH if account is None else account["codeHash"]
        if keccak256(code) != expected:
            raise Reject("code hash mismatch")
    return account, slots, complete

# ---------------------------------------------------------------- runner


def h(text):
    text = text[2:] if text.startswith("0x") else text
    return bytes.fromhex(text)


def hx(data):
    return "0x" + data.hex()


def check(case):
    kind = case["kind"]
    if kind == "hashedKey":
        source = case["address"] or case["rawSlot"]
        return hx(keccak256(h(source))) == case["expect"].lower(), "hash"
    if kind == "point":
        got = normalize_point(h(case["root"]), h(case["target"]), [h(n) for n in case["proof"]],
                              [(h(k), h(v)) for k, v in case["entries"]])
        expect = case["expect"]
        want = {"class": expect["class"]}
        if expect.get("value") is not None:
            want["value"] = h(expect["value"])
        if expect.get("nodes") is not None:
            want["nodes"] = [h(n) for n in expect["nodes"]]
        if expect.get("entries") is not None:
            want["entries"] = expect["entries"]
        return got == want, "got %s" % {k: (v if k == "class" else "...") for k, v in got.items()}
    if kind == "group":
        authenticated = {h(block): h(root) for block, root in case["authenticated"]}
        expect = case["expect"]
        try:
            account, slots, complete = verify_group(case["group"], authenticated)
        except Reject as error:
            return expect["verdict"] == "reject", "reject: %s" % error
        except Unverifiable as error:
            return expect["verdict"] == "unverifiable", "unverifiable: %s" % error
        if expect["verdict"] != "accept":
            return False, "accepted"
        ok = expect["present"] == (account is not None) and expect["complete"] == complete
        if account is not None:
            ok = ok and expect["nonce"] == account["nonce"] and int(expect["balance"], 16) == account["balance"]
            ok = ok and h(expect["storageRoot"]) == account["storageRoot"] and h(expect["codeHash"]) == account["codeHash"]
        want_slots = {h(k): int(v, 16) for k, v in expect["slots"]}
        return ok and want_slots == slots, "accepted with different facts"
    return False, "unknown case kind"


def main(paths):
    assert hx(keccak256(b"")) == "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert hx(EMPTY_ROOT) == "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
    failed = 0
    total = 0
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            vectors = json.load(handle)
        for case in vectors["cases"]:
            total += 1
            ok, detail = check(case)
            if not ok:
                failed += 1
                print("FAIL %s: %s" % (case["name"], detail))
    print("%d of %d cases passed" % (total - failed, total))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or ["conformance/vectors/evidence-v1.json"]))
