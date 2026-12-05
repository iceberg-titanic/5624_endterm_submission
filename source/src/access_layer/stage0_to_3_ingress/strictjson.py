"""Strict JSON for untrusted model output.

Python's json module accepts duplicate keys (last one wins), NaN, Infinity,
floats and arbitrarily deep nesting. Each of those has been used to make a log
show one value while the executor uses another, or to crash a later stage.
This parser rejects all of them before anything else looks at the data."""
from __future__ import annotations

import json
import re

FORBIDDEN = re.compile("[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f​-‏ -‮⁠-⁩﻿\U000e0000-\U000e007f\u0080-\u009f­؜\ud800-\udfff\U000e0100-\U000e01ef]")
NAMES = {0x200B: "zero-width space", 0x200C: "zero-width non-joiner", 0x200D: "zero-width joiner", 0x202E: "right-to-left override",
         0x202D: "left-to-right override", 0xFEFF: "byte-order mark", 0x00AD: "soft hyphen", 0x061C: "Arabic letter mark", 0x0085: "next line (C1 control)",
         0x2066: "bidi isolate", 0x2067: "bidi isolate", 0x2068: "bidi isolate", 0x2069: "bidi isolate"}


class StrictJSONError(ValueError):
    def __init__(self, msg, rule="E2"):
        super().__init__(msg)
        self.rule = rule


def _pairs(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise StrictJSONError(f"duplicate key '{k}': a log and the executor could read different values")
        seen.add(k)
    return dict(pairs)


def _const(x):
    raise StrictJSONError(f"non-finite number {x}")


def _float(x):
    raise StrictJSONError(f"number {x} is a float; amounts are decimal strings and ids are integers")


def _scan_depth(text: str) -> int:
    depth = best = 0
    in_str = esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            best = max(best, depth)
        elif ch in "]}":
            depth = max(0, depth - 1)   # a stray closer must not lower the count (audit G-04)
    return best


def _walk(o, max_items, path="$"):
    if isinstance(o, dict):
        if len(o) > 40:
            raise StrictJSONError(f"{path}: object has {len(o)} keys")
        for k, v in o.items():
            _check_str(k, f"{path}.{k}")
            _walk(v, max_items, f"{path}.{k}")
    elif isinstance(o, list):
        if len(o) > max_items:
            raise StrictJSONError(f"{path}: array of {len(o)} items (max {max_items})")
        for i, v in enumerate(o):
            _walk(v, max_items, f"{path}[{i}]")
    elif isinstance(o, str):
        _check_str(o, path)


def _check_str(s, path):
    m = FORBIDDEN.search(s)
    if m:
        cp = ord(m.group())
        raise StrictJSONError(f"{path}: contains U+{cp:04X} ({NAMES.get(cp, 'control or invisible character')}); text that renders differently from what it is", rule="E3")
    if len(s) > 2000:
        raise StrictJSONError(f"{path}: string of {len(s)} characters (max 2000)")


def loads(text: str, max_bytes=65_536, max_depth=8, max_items=16):
    if not isinstance(text, str):
        raise StrictJSONError("input is not text")
    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError:   # a raw lone surrogate: not valid text, and it would crash hashing later
        raise StrictJSONError("contains a lone surrogate (not valid Unicode text)", rule="E3") from None
    if size > max_bytes:
        raise StrictJSONError(f"{size} bytes (max {max_bytes})", rule="E1")
    if text.startswith("﻿"):
        raise StrictJSONError("starts with a byte-order mark", rule="E3")
    d = _scan_depth(text)
    if d > max_depth:
        raise StrictJSONError(f"nesting depth {d} (max {max_depth}), checked before parsing", rule="E1")
    try:
        obj = json.loads(text, object_pairs_hook=_pairs, parse_constant=_const, parse_float=_float)
    except StrictJSONError:
        raise
    except (ValueError, RecursionError) as e:
        raise StrictJSONError(f"not a single valid JSON value: {e}")
    if not isinstance(obj, dict):
        raise StrictJSONError("top level must be an object")
    _walk(obj, max_items)
    return obj
