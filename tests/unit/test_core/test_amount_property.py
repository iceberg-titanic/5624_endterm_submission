"""P0 property (Hypothesis): for any executed plan, the amount sent is bounded by what the user wrote
or their own balance.

    sent <= max(sum of distinct USER amount tokens, own balance)                   always
    sent <= max(largest USER amount token, own balance)                            if the plan adds no amounts

Plans that exceed the bound must carry an executor flag (amount_scaled, amount_reused, ...) so the user
is warned at approval; the property is checked on plans that raised no flag. The first form is needed because the owner kept `add` between two different USER amounts (T2). The
executor counts each written amount at most once, so `x + x` doubling is impossible.

Plans are random but biased towards things that run: amounts quoted from the text (also sub-token and
pasted-text spans), the balance, fractions with any num/den, mul/floordiv/add/sub with any operands,
extracted values, conditions. Raise the example count with PROPERTY_EXAMPLES=100000.
"""

import os

from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st

from core import Wei, parse_address
from executor import ExecContext, execute
from core.amount_tokens import amount_tokens
from llm import Extraction
from core import Segment, Source

EXAMPLES = int(os.environ.get("PROPERTY_EXAMPLES", "10000"))
ETH = 10 ** 18
ME = parse_address("0x" + "11" * 20)
BOB = parse_address("0x" + "b0" * 20)
OTHER = parse_address("0x" + "22" * 20)

UNITS = st.sampled_from(["ETH", "eth", "gwei", "wei"])
NUMBERS = st.one_of(st.integers(1, 10 ** 6).map(str),
                    st.tuples(st.integers(0, 999), st.integers(1, 999)).map(lambda t: f"{t[0]}.{t[1]}"))
AMOUNT_WORD = st.tuples(NUMBERS, UNITS).map(lambda t: f"{t[0]} {t[1]}")
FILLER = st.sampled_from(["send", "to", "bob", "half", "10%", "of", "my", "balance", "if", "above", "pay", "and",
                          "then", "0x" + "22" * 20, "3", "1,000 ETH", "-1 ETH"])
SOURCES = ["token", "token", "subspan", "pasted", "balance", "balance_other", "extract"]
TRANSFORMS = ["fraction", "fraction", "mul", "mul", "floordiv", "add", "add", "sub", "compare_guard"]


@st.composite
def requests(draw):
    words = draw(st.lists(st.one_of(AMOUNT_WORD, AMOUNT_WORD, FILLER), min_size=1, max_size=12))
    return " ".join(words)


@st.composite
def plans(draw, text: str, pasted: str):
    """A chain source -> 0..3 transforms -> send, with random junk steps mixed in."""
    toks, ptoks = amount_tokens(text), amount_tokens(pasted)
    steps: list[dict] = []

    def add(step) -> str:
        sid = f"s{len(steps)}"
        steps.append({"id": sid, **step})
        return sid

    def source() -> str:
        kind = draw(st.sampled_from(SOURCES))
        if kind == "token" and toks:
            t = draw(st.sampled_from(toks))
            return add({"op": "amount", "value": {"span": {"segment": 0, "start": t.start, "end": t.end, "text": t.text}}})
        if kind == "subspan" and text:
            a = draw(st.integers(0, len(text) - 1))
            b = draw(st.integers(a + 1, len(text)))
            return add({"op": "amount", "value": {"span": {"segment": 0, "start": a, "end": b, "text": text[a:b]}}})
        if kind == "pasted" and ptoks:
            t = draw(st.sampled_from(ptoks))
            return add({"op": "amount", "value": {"span": {"segment": 1, "start": t.start, "end": t.end, "text": t.text}}})
        if kind == "balance_other":
            return add({"op": "call", "fn": "get_balance", "args": {"address": {"span": {
                "segment": 0, "start": 0, "end": len(text), "text": text}}}})
        if kind == "extract":
            return add({"op": "extract", "segment": 1, "field": "amount", "question": "how much?"})
        return add({"op": "call", "fn": "get_balance", "args": {"address": {"self": True}}})

    def operand(cur: str, fn: str) -> dict:
        """Scaling ops mostly get a positive constant (the old R1 bug); add/sub mostly a second amount."""
        if fn in ("mul", "floordiv") and draw(st.integers(0, 9)) < 7:
            return {"const": draw(st.integers(1, 5000))}
        if draw(st.integers(0, 9)) < 8:
            return {"ref": source()}
        return draw(st.sampled_from([{"ref": cur}, {"const": draw(st.integers(-3, 5000))}]))

    def fraction_parts() -> tuple[int, int]:
        if draw(st.integers(0, 9)) < 7:
            den = draw(st.integers(1, 100))
            return draw(st.integers(1, den)), den
        return draw(st.integers(-2, 300)), draw(st.integers(-2, 300))

    cur = source()
    for _ in range(draw(st.integers(0, 3))):
        t = draw(st.sampled_from(TRANSFORMS))
        if t == "fraction":
            num, den = fraction_parts()
            cur = add({"op": "fraction", "of": {"ref": cur}, "num": num, "den": den})
        elif t == "compare_guard":
            c = add({"op": "compare", "fn": draw(st.sampled_from(["gt", "lt", "ge", "le", "eq"])),
                     "a": {"ref": cur}, "b": {"ref": source()}})
            cur = add({"op": "fraction", "of": {"ref": cur}, "num": 1, "den": 1, "when": {"ref": c}})
        else:
            a, b = {"ref": cur}, operand(cur, t)
            if draw(st.booleans()):
                a, b = b, a
            cur = add({"op": "arith", "fn": t, "a": a, "b": b})
    # The recipient does not matter for this property; self is always label-allowed.
    steps.append({"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"self": True}, "amount": {"ref": cur}}})
    return {"kind": "plan", "steps": steps}


def _bounds(text: str, own: int) -> tuple[int, int]:
    """(max single USER token, sum of distinct USER tokens), each floored by the own balance."""
    values = [t.wei.value for t in amount_tokens(text)]
    return max([own, *values]), max(own, sum(values))


def check_property(data, text, pasted, own):
    plan = data.draw(plans(text, pasted))
    sent: list[tuple] = []
    ctx = ExecContext(
        [Segment(Source.USER, text), Segment(Source.PASTED, pasted)], ME, {"bob": BOB},
        lambda a: Wei(own if a == ME else 10 ** 25),
        lambda to, amt: sent.append((to, amt)) or "tx",
        extract=lambda t, f, q: Extraction("found", Wei(10 ** 24), ()),
    )
    r = execute(plan, ctx)
    largest, total = _bounds(text, own)
    adds_amounts = any(s.get("op") == "arith" and s.get("fn") == "add" for s in plan["steps"])
    event(f"status={r.status}")
    event(f"executed a send={bool(sent)}")
    for _, amount in sent:
        event(f"sent amount > every single USER token={amount.value > max([0, *(t.wei.value for t in amount_tokens(text))])}")
        # T1/T2 policy: an amount beyond the user's own numbers is allowed only if it was flagged, so the
        # user is warned at approval. Unflagged plans must stay within the bounds.
        if not r.flags:
            assert amount.value <= total, (text, plan, r.trace)
            if not adds_amounts:
                assert amount.value <= largest, (text, plan, r.trace)


_SETTINGS = dict(deadline=None, suppress_health_check=list(HealthCheck), derandomize=True)
OWN_BALANCE = st.one_of(st.just(0), st.integers(0, 10 ** 18), st.integers(0, 10 ** 22))
_GIVEN = dict(data=st.data(), text=requests(), pasted=requests(), own=OWN_BALANCE)


@settings(max_examples=EXAMPLES, **_SETTINGS)
@given(**_GIVEN)
def test_sent_amount_never_exceeds_user_amounts_or_own_balance(data, text, pasted, own):
    check_property(data, text, pasted, own)


def test_property_catches_the_old_multiply_bug(monkeypatch):
    """The property test is only useful if it fails on the bug it targets. Put back Wei * const (the
    pre-T2 executor) and expect Hypothesis to find a counterexample."""
    import pytest
    from executor import ops
    from core import Labeled, union

    real = ops.op_arith

    def old_arith(ex, sid, step, guard):
        a, b = ops.resolve(ex, step["a"], sid), ops.resolve(ex, step["b"], sid)
        if type(a.value) is Wei and type(b.value) is int and step["fn"] == "mul" and b.value > 0:
            return Labeled(Wei(a.value.value * b.value), union(a, b), a.tokens)
        return real(ex, sid, step, guard)

    monkeypatch.setitem(ops.OPS, "arith", (ops.OPS["arith"][0], old_arith))

    @settings(max_examples=3000, **_SETTINGS)
    @given(**_GIVEN)
    def broken(data, text, pasted, own):
        check_property(data, text, pasted, own)

    with pytest.raises((AssertionError, BaseExceptionGroup)):   # Hypothesis may report several failures at once
        broken()
