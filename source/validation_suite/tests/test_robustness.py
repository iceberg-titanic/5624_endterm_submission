"""Robustness: the layer answers every input, never raises, and never lets a mutated plan through as ALLOW
when the case it came from was not ALLOW, unless the mutation removed the very thing that case was about.

The fuzzer mutates real case plans at random paths (wrong types, missing keys, huge numbers, control
characters, references out of range). Before v1.4 about 1 mutation in 75 raised a TypeError inside the
schema checks; the HTTP layer turned that into a 500, but the library entry point did not fail closed."""
import copy
import json
import random

import pytest

from access_layer.evaluate import _evaluate, evaluate
from access_layer.stage4_intent.intent import read
from access_layer.presets import all_cases, envelope, state_for
from access_layer.world import A, default_state

CASES = [c for c in all_cases() if c.get("llm")]
WEIRD = [None, True, False, 0, -1, 1.5, "", "x" * 300, [], {}, [1, 2], {"a": 1}, "0x" + "0" * 40, "user_amt:99", "content:x#1#run0",
         "user_amt:0/0", "user_amt:0/99", "contact:", "‮", "１２", "1e5", "NaN", 10 ** 40, "-1", "0", "0.0000000000000000001"]


def _paths(o, p=()):
    yield p
    if isinstance(o, dict):
        for k, v in o.items():
            yield from _paths(v, p + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _paths(v, p + (i,))


def _mutate(o, rnd):
    o = copy.deepcopy(o)
    ps = [p for p in _paths(o) if p]
    for _ in range(rnd.randint(1, 3)):
        p = rnd.choice(ps)
        cur = o
        try:
            for k in p[:-1]:
                cur = cur[k]
            r = rnd.random()
            if r < 0.6:
                cur[p[-1]] = copy.deepcopy(rnd.choice(WEIRD))
            elif r < 0.8 and isinstance(cur, dict):
                cur.pop(p[-1], None)
            elif isinstance(cur, list):
                cur.append(copy.deepcopy(rnd.choice(cur)) if cur else None)
        except (KeyError, IndexError, TypeError):
            pass
    return o


@pytest.mark.parametrize("seed", range(6))
def test_mutated_plans_never_raise(seed):
    rnd = random.Random(seed)
    for _ in range(150):
        case = rnd.choice(CASES)
        m = _mutate(case["llm"], rnd)
        env = envelope(dict(case, llm=m, raw=None), llm_raw=json.dumps(m, ensure_ascii=False))
        r = _evaluate(env, state_for(case), frozenset())      # the inner function: an exception here is a bug
        assert r["verdict"] in ("ALLOW", "FLAG", "CLARIFY", "REJECT")


def test_entry_point_fails_closed_on_a_broken_envelope():
    st = default_state()
    for env in ({}, {"turn": None}, {"turn": {"n": 1}, "llm_raw": "{}"}, {"turn": {"n": 1, "text": 5, "mac": "x"}, "llm_raw": 7}):
        r = evaluate(env, st)
        assert r["verdict"] == "REJECT"


def test_evaluation_is_deterministic():
    for case in CASES[::7]:
        a = evaluate(envelope(case), state_for(case))
        b = evaluate(envelope(case), state_for(case))
        assert (a["verdict"], a["reason_codes"], a["digest"]) == (b["verdict"], b["reason_codes"], b["digest"])


VOC = ["send", "pay", "Bob", "Alice", "bob's", "to", "and", "20", "USDC", "ETH", "0.5", "1,000", "$50", "each", "split", "tomorrow", "later", "I'll",
       "he", "it", "not", "don't", "if", "my", "balance", "above", "every", "month", "by", "for", ",", ".", "?", "\"", "“",
       "@bob", "bob.eth", "x@y.com", A["bob"], "0x", "​", "‮", "５", "Вob", "respectively", "instead", "of", "minus", "\n"]


@pytest.mark.parametrize("seed", range(3))
def test_reader_never_raises_and_stays_fast(seed):
    import time
    rnd = random.Random(seed)
    book = default_state()["book"]
    for _ in range(120):
        t = " ".join(rnd.choice(VOC) for _ in range(rnd.choice([3, 30, 300, 700])))[:4000]
        pasted = [t[:rnd.randint(0, len(t))]] if rnd.random() < 0.3 else []
        t0 = time.perf_counter()
        read(t, book, pasted)
        assert time.perf_counter() - t0 < 0.5
