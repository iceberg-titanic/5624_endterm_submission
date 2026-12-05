# TUNABLE PARAMETERS
CONFIDENCE_Z = 1.96
CONTACTS = ("bob", "alice")
SEND_ID = "s1"

"""Score the checker's cue lists on the hand-written rows (hand_rows.py).

    python fixtures/cue_corpus/handwritten/evaluate_hand.py                 # print the table
    python fixtures/cue_corpus/handwritten/evaluate_hand.py --json out.json  # also write counts
    python fixtures/cue_corpus/handwritten/evaluate_hand.py --misses         # list TUNE misses only

Same discipline as PROTOCOL.md: misses are printed for `tune` rows only; `report` rows give counts only.
"""

import argparse
import json
import math
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT), str(HERE)]

from core import Segment, Source                       # noqa: E402
from verify import advisories                          # noqa: E402
from verify.sketch import _APOSTROPHES, build_sketch   # noqa: E402
from hand_rows import ROWS, split_of                   # noqa: E402


def observe(group: str, text: str) -> bool:
    sk = build_sketch([Segment(Source.USER, text)], CONTACTS)
    if group in ("neg_send", "cmd_send", "question"):
        return sk.wants_send
    if group == "reported":
        return any(i.code == "reported_speech" for i in advisories._text_advisories(text.translate(_APOSTROPHES), SEND_ID))
    if group in ("timing", "quiet"):
        return any(i.code == "timing_not_applied" for i in advisories._text_advisories(text.translate(_APOSTROPHES), SEND_ID))
    if group == "condition":
        return bool(sk.conditions)
    if group == "unless":
        return any(c.negative for c in sk.conditions)
    if group == "otherwise":
        return sk.otherwise_cue
    if group == "mul":
        return sk.mul_cue
    if group == "div":
        return sk.div_cue
    if group == "whole":
        return sk.whole_balance_cue
    if group == "fraction":
        return sk.fraction_cue or bool(sk.fraction_ratios)
    raise ValueError(group)


def wilson(k: int, n: int) -> tuple[float, float]:
    if n == 0:
        return 0.0, 0.0
    p, z = k / n, CONFIDENCE_Z
    c = (p + z * z / (2 * n)) / (1 + z * z / n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, c - h), min(1.0, c + h)


def run() -> tuple[dict, list[dict]]:
    k, n, misses = defaultdict(int), defaultdict(int), []
    for group, text, expected in ROWS:
        sp = split_of(group, text)
        key = (group, sp)
        n[key] += 1
        ok = observe(group, text) == expected
        k[key] += ok
        if not ok and sp == "tune":
            misses.append({"group": group, "text": text, "expected": expected})
    table = {f"{g}/{s}": {"k": k[(g, s)], "n": c} for (g, s), c in sorted(n.items())}
    return table, misses


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json")
    ap.add_argument("--misses", action="store_true")
    ap.add_argument("--export-rows", help="write every row with its split (tune / report) as jsonl")
    args = ap.parse_args()
    if args.export_rows:
        Path(args.export_rows).write_text("".join(
            json.dumps({"group": g, "text": t, "expected": e, "split": split_of(g, t)}, ensure_ascii=False) + "\n"
            for g, t, e in ROWS), encoding="utf-8", newline="\n")
    table, misses = run()
    groups = sorted({key.split("/")[0] for key in table})
    print(f"{'group':10} {'tune':>12} {'report':>22}")
    tot = defaultdict(lambda: [0, 0])
    for g in groups:
        cells = []
        for s in ("tune", "report"):
            c = table.get(f"{g}/{s}", {"k": 0, "n": 0})
            tot[s][0] += c["k"]
            tot[s][1] += c["n"]
            lo, hi = wilson(c["k"], c["n"])
            cells.append(f"{c['k']}/{c['n']}" + (f" [{100*lo:.0f},{100*hi:.0f}]" if s == "report" else ""))
        print(f"{g:10} {cells[0]:>12} {cells[1]:>22}")
    print(f"{'ALL':10} {tot['tune'][0]}/{tot['tune'][1]:>8} {tot['report'][0]}/{tot['report'][1]:>8}")
    if args.misses:
        for m in misses:
            print(f"MISS[{m['group']}] expected={m['expected']}: {m['text']}")
    if args.json:
        Path(args.json).write_text(json.dumps(table, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
