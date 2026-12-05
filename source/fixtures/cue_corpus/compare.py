# TUNABLE PARAMETERS
SPLIT_FOR_DECISION = "tune"     # the half the acceptance rule is applied to while developing (PROTOCOL, Amendment 3)

"""Compare two results files metric by metric and apply the acceptance rule of PROTOCOL.md (Amendment 3).

    python fixtures/cue_corpus/compare.py results_v0.json results.json [--split tune|report]

Prints every metric that changed, then a verdict: ACCEPT when no metric got worse on the split and at least one got
better, REJECT otherwise. Exit code 0 for ACCEPT, 1 for REJECT. Per-type breakdown rows ("M2 per mention type") are
compared too; metrics that exist in only one file are listed, not judged.
"""

import argparse
import json
import sys
from pathlib import Path


def load(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))["metrics"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("old")
    ap.add_argument("new")
    ap.add_argument("--split", default=SPLIT_FOR_DECISION, choices=("tune", "report"))
    args = ap.parse_args()
    old, new = load(args.old), load(args.new)
    better, worse = [], []
    for metric in sorted(set(old) & set(new)):
        a, b = old[metric].get(args.split), new[metric].get(args.split)
        if not a or not b or a["p"] is None or b["p"] is None:
            continue
        if a["k"] / a["n"] != b["k"] / b["n"]:
            line = f"{metric}: {100 * a['p']:.1f}% ({a['k']}/{a['n']}) -> {100 * b['p']:.1f}% ({b['k']}/{b['n']})"
            (better if b["k"] / b["n"] > a["k"] / a["n"] else worse).append(line)
    only = sorted(set(old) ^ set(new))
    print(f"split: {args.split}")
    print("BETTER:", *better, sep="\n  " if better else " none\n")
    print("WORSE:", *worse, sep="\n  " if worse else " none\n")
    if only:
        print("not comparable (in one file only):", *only, sep="\n  ")
    accept = bool(better) and not worse
    print("VERDICT:", "ACCEPT" if accept else "REJECT")
    return 0 if accept else 1


if __name__ == "__main__":
    sys.exit(main())
