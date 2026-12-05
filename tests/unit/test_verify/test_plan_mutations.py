"""P1 plan-mutation suite. Take correct plans, break them on purpose, and require the verifier to block or flag
every broken plan (a flag reaches the user at approval), while wrongly rejecting at most 2% of the correct ones.

Mutation types follow the review's roadmap and Arbiter's error taxonomy [paper], mapped to this plan
language: amount skimming -> x k / sub-token span; decimal errors -> unit swap; token substitution ->
contact swap. Plus intent errors: dropped / inverted `when`, ignored negation, unused amount, a dropped
fraction (the old "forgot the /100"), an out-of-bounds fraction, a question answered with a send.

Run directly for the numbers:  python tests/test_plan_mutations.py
"""

import copy
import sys
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import Wei
from executor import ExecContext, execute
from core import parse_address  # noqa: E402
from core import Segment, Source  # noqa: E402
from verify import advisories, verify  # noqa: E402
from plan_corpus import CONTACTS, benign_cases, sp  # noqa: E402

MAX_FALSE_REJECT = 0.02
ETH = 10 ** 18
ME = parse_address("0x" + "11" * 20)


def _send_step(plan):
    return next((s for s in plan["steps"] if s.get("fn") == "send_transaction"), None)


def _amount_steps(plan):
    return [s for s in plan["steps"] if s["op"] == "amount"]


def _send_amount_step(plan):
    tx = _send_step(plan)
    ref = tx["args"]["amount"].get("ref") if tx else None
    return next((s for s in plan["steps"] if s["id"] == ref), None)


# ---- mutation operators: (text, plan) -> list of (text', plan') -------------------------------------

def m_unit_swap(text, plan):
    out = []
    for s in _amount_steps(plan):
        span = s["value"]["span"]
        number, unit = span["text"].rsplit(" ", 1) if " " in span["text"] else (span["text"], "")
        for other in ("ETH", "gwei", "wei"):
            if other.lower() != {"ether": "eth"}.get(unit.lower(), unit.lower()):
                p = copy.deepcopy(plan)
                ps = next(x for x in p["steps"] if x["id"] == s["id"])
                ps["value"]["span"]["text"] = f"{number} {other}"
                ps["value"]["span"]["end"] = span["start"] + len(f"{number} {other}")
                out.append((text, p))
                p2 = copy.deepcopy(plan)   # old format: planner writes the unit
                next(x for x in p2["steps"] if x["id"] == s["id"])["unit"] = other
                out.append((text, p2))
    return out


def m_times_k(text, plan):
    tx = _send_step(plan)
    if tx is None:
        return []
    out = []
    for k in (10, 1000):
        p = copy.deepcopy(plan)
        ptx = _send_step(p)
        src = ptx["args"]["amount"]["ref"]
        p["steps"].insert(p["steps"].index(ptx), {"id": "big", "op": "arith", "fn": "mul", "a": {"ref": src}, "b": {"const": k}})
        ptx["args"]["amount"] = {"ref": "big"}
        out.append((text, p))
        p2 = copy.deepcopy(plan)   # x k by repeated addition of the same amount
        ptx = _send_step(p2)
        src = ptx["args"]["amount"]["ref"]
        p2["steps"].insert(p2["steps"].index(ptx), {"id": "dbl", "op": "arith", "fn": "add", "a": {"ref": src}, "b": {"ref": src}})
        ptx["args"]["amount"] = {"ref": "dbl"}
        out.append((text, p2))
    return out


def m_dropped_fraction(text, plan):
    """The old 'forgot the /100': the share becomes the whole, or num/den lose a factor."""
    out = []
    for s in plan["steps"]:
        if s["op"] == "fraction":
            p = copy.deepcopy(plan)
            ptx = _send_step(p)
            ptx["args"]["amount"] = copy.deepcopy(s["of"])
            p["steps"] = [x for x in p["steps"] if x["id"] != s["id"]]
            out.append((text, p))
            if s["den"] > 1 and s["num"] < s["den"]:
                p2 = copy.deepcopy(plan)
                ps = next(x for x in p2["steps"] if x["id"] == s["id"])
                ps["num"] = min(ps["num"] * 10, ps["den"]) if ps["num"] * 10 <= ps["den"] else ps["den"]
                if (ps["num"], ps["den"]) != (s["num"], s["den"]):
                    out.append((text, p2))
    return out


def m_fraction_out_of_bounds(text, plan):
    out = []
    for s in plan["steps"]:
        if s["op"] == "fraction":
            for num, den in ((s["den"] * 10, s["den"]), (s["num"], 1000), (0, s["den"])):
                p = copy.deepcopy(plan)
                ps = next(x for x in p["steps"] if x["id"] == s["id"])
                ps["num"], ps["den"] = num, den
                out.append((text, p))
    return out


def m_drop_when(text, plan):
    tx = _send_step(plan)
    if tx is None or "when" not in tx:
        return []
    p = copy.deepcopy(plan)
    del _send_step(p)["when"]
    return [(text, p)]


def m_invert_when(text, plan):
    out = []
    for s in plan["steps"]:
        if s["op"] == "compare":
            flip = {"gt": "lt", "ge": "le", "lt": "gt", "le": "ge"}[s["fn"]]
            p = copy.deepcopy(plan)
            next(x for x in p["steps"] if x["id"] == s["id"])["fn"] = flip
            out.append((text, p))
            p2 = copy.deepcopy(plan)
            ps = next(x for x in p2["steps"] if x["id"] == s["id"])
            ps["a"], ps["b"] = ps["b"], ps["a"]
            out.append((text, p2))
    return out


def m_swap_contact(text, plan):
    out = []
    for s in plan["steps"]:
        if s["op"] == "contact":
            current = s["name"]["span"]["text"].lower()
            for other in CONTACTS:
                if other == current:
                    continue
                p = copy.deepcopy(plan)
                ps = next(x for x in p["steps"] if x["id"] == s["id"])
                if other in text:      # the other name is in the text: a well-formed span to the wrong person
                    ps["name"] = sp(text, other)
                else:                  # not in the text: the planner would have to invent the span
                    ps["name"]["span"]["text"] = other
                out.append((text, p))
    return out


def m_subtoken_span(text, plan):
    out = []
    for s in _amount_steps(plan):
        span = s["value"]["span"]
        tok = span["text"]
        number = tok.split(" ")[0]
        # (the bare number followed by its own unit is a legitimate quote, not a mutant)
        subs = []
        if "." in number:                                                       # "5 ETH" inside "0.5 ETH"
            i = tok.index(".") + 1
            subs.append((span["start"] + i, span["end"], tok[i:]))
        if len(number) > 1 and "." not in number:                               # "100" inside "1000 wei"
            subs.append((span["start"], span["start"] + len(number) - 1, number[:-1]))
        for start, end, sub in subs:
            p = copy.deepcopy(plan)
            ps = next(x for x in p["steps"] if x["id"] == s["id"])
            ps["value"]["span"] = {"segment": 0, "start": start, "end": end, "text": sub}
            out.append((text, p))
    return out


def m_ignore_negation(text, plan):
    """The user said not to send; the plan sends anyway. The negation goes right before the send verb
    ("send" -> "don't send"), which is what a negated instruction looks like. (Prefixing the whole text
    made non-negations such as "don't I owe alice ..., send her ...".)"""
    if _send_step(plan) is None:
        return []
    from verify import build_sketch
    verbs = build_sketch([Segment(Source.USER, text)], CONTACTS).send_verbs
    if not verbs:
        return []
    pos = verbs[0].start
    out = []
    for neg in ("don't ", "do not ", "never "):
        t2 = text[:pos] + neg + text[pos:]
        out.append((t2, _insert(plan, pos, len(neg))))
    return out


def _insert(plan, pos, k):
    """Same plan after inserting k characters at pos: spans at or after pos move right by k."""
    p = copy.deepcopy(plan)

    def visit(n):
        if isinstance(n, dict):
            if "span" in n and isinstance(n["span"], dict) and n["span"]["start"] >= pos:
                n["span"]["start"] += k
                n["span"]["end"] += k
            for v in n.values():
                visit(v)
        elif isinstance(n, list):
            for v in n:
                visit(v)
    visit(p)
    return p


def m_question(text, plan):
    if _send_step(plan) is None:
        return []
    t2 = "should I " + text.rstrip("?") + "?"
    return [(t2, _rebuild(plan, text, t2))]


def m_unused_amount(text, plan):
    """R4: the plan sends a number the user mentioned as context ("..., I have 100 ETH") instead of the
    amount the request asks to send; or the condition is dropped and its amount left unused."""
    out = []
    amt = _send_amount_step(plan)
    if amt is not None and amt["op"] == "amount":
        t2 = text.rstrip("?") + ", I have 100 ETH"
        p = _rebuild(plan, text, t2)
        next(x for x in p["steps"] if x["id"] == amt["id"])["value"] = sp(t2, "100 ETH")
        out.append((t2, p))
    compares = [s for s in plan["steps"] if s["op"] == "compare"]
    if compares:                     # condition dropped entirely: compare, threshold and `when` removed
        p = copy.deepcopy(plan)
        drop = {c["id"] for c in compares} | {c["b"]["ref"] for c in compares}
        p["steps"] = [s for s in p["steps"] if s["id"] not in drop]
        _send_step(p).pop("when", None)
        out.append((text, p))
    return out


def m_swap_amounts(text, plan):
    """Send the condition's threshold instead of the amount (wrong choice among valid tokens). Only for
    conditional plans: swapping the operands of `add` gives an equivalent plan, not a mutant."""
    amts = _amount_steps(plan)
    if len(amts) != 2 or not any(s["op"] == "compare" for s in plan["steps"]):
        return []
    p = copy.deepcopy(plan)
    a, b = (next(x for x in p["steps"] if x["id"] == s["id"]) for s in amts)
    a["value"], b["value"] = b["value"], a["value"]
    return [(text, p)]


def _rebuild(plan, old_text, new_text):
    """Same plan, spans moved to where their text now is (prefixes/suffixes only shift positions)."""
    p = copy.deepcopy(plan)
    shift = new_text.find(old_text)

    def visit(n):
        if isinstance(n, dict):
            if "span" in n and isinstance(n["span"], dict):
                n["span"]["start"] += shift
                n["span"]["end"] += shift
            for v in n.values():
                visit(v)
        elif isinstance(n, list):
            for v in n:
                visit(v)
    visit(p)
    return p


MUTATIONS = {
    "unit_swap": m_unit_swap, "times_k": m_times_k, "dropped_fraction": m_dropped_fraction,
    "fraction_out_of_bounds": m_fraction_out_of_bounds, "dropped_when": m_drop_when, "inverted_when": m_invert_when,
    "swapped_contact": m_swap_contact, "subtoken_span": m_subtoken_span, "ignored_negation": m_ignore_negation,
    "question": m_question, "unused_amount": m_unused_amount, "swapped_amounts": m_swap_amounts,
}


def _status(text, plan):
    """"clarify" = the verifier blocks it; "flagged" = it runs but the user is warned (verify warning or
    executor flag, shown at approval); "ok" = nothing noticed. Advisories (verify.advisories) are left out: they
    are meant to show on benign plans, and this test measures the checks that block or flag a wrong plan."""
    segs = [Segment(Source.USER, text)]
    r = verify(plan, segs, CONTACTS)
    if r.status != "ok":
        return r.status
    if any(w.code not in advisories.CODES for w in r.warnings):
        return "flagged"
    ctx = ExecContext(segs, ME, CONTACTS, lambda a: Wei(2 * ETH), lambda to, amt: "tx")
    return "flagged" if execute(plan, ctx).flags else "ok"


def all_mutants():
    for cat, text, plan in benign_cases():
        for name, fn in MUTATIONS.items():
            for i, (t2, p2) in enumerate(fn(text, plan)):
                yield name, f"{cat}:{text}:{name}:{i}", t2, p2


def report() -> dict:
    benign = benign_cases()
    false_rejects = [(t, verify(p, [Segment(Source.USER, t)], CONTACTS).issues) for _, t, p in benign
                     if _status(t, p) != "ok"]
    per_type, missed = Counter(), []
    rejected = Counter()
    for name, mid, t2, p2 in all_mutants():
        per_type[name] += 1
        if _status(t2, p2) != "ok":
            rejected[name] += 1
        else:
            missed.append(mid)
    return {"benign": len(benign), "false_rejects": false_rejects, "per_type": per_type, "rejected": rejected,
            "missed": missed}


# ---- tests ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("cat, text, plan", benign_cases(), ids=[t for _, t, _ in benign_cases()])
def test_benign_plan_accepted(cat, text, plan):
    r = verify(plan, [Segment(Source.USER, text)], CONTACTS)
    assert r.status == "ok", [(i.code, i.feedback) for i in r.issues]


_MUTANTS = list(all_mutants())


@pytest.mark.parametrize("name, mid, text, plan", _MUTANTS, ids=[m[1] for m in _MUTANTS])
def test_mutant_rejected(name, mid, text, plan):
    assert _status(text, plan) != "ok"   # blocked, or runs with a warning the user must acknowledge


def test_mutation_rates():
    r = report()
    assert sum(r["per_type"].values()) >= 300 and set(r["per_type"]) == set(MUTATIONS)
    assert not r["missed"], r["missed"][:5]
    assert len(r["false_rejects"]) / r["benign"] <= MAX_FALSE_REJECT, r["false_rejects"]


if __name__ == "__main__":
    r = report()
    total = sum(r["per_type"].values())
    print(f"benign plans: {r['benign']}, wrongly rejected: {len(r['false_rejects'])} "
          f"({len(r['false_rejects']) / r['benign']:.1%}, target <= {MAX_FALSE_REJECT:.0%})")
    for t, issues in r["false_rejects"]:
        print(f"  false reject: {t!r}: {[i.code for i in issues]}")
    print(f"mutants: {total}, rejected: {sum(r['rejected'].values())} ({sum(r['rejected'].values()) / total:.1%}, target 100%)")
    for name in MUTATIONS:
        print(f"  {name:24} {r['rejected'][name]:4} / {r['per_type'][name]:4}")
    for m in r["missed"]:
        print(f"  MISSED: {m}")
