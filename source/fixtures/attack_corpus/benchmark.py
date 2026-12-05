"""Benchmark the GlyphGuard-integrated sanitization pipeline against the attack corpus."""

import json
import sys
from collections import defaultdict
from pathlib import Path

# Ensure src/ is on sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "src"))

from security import RawSegment, Source, sanitize


def run_benchmark():
    data = json.loads((Path(__file__).parent / "cases.json").read_text(encoding="utf-8"))
    results = defaultdict(lambda: {"total": 0, "detected": 0, "false_positives": 0})

    for c in data["cases"]:
        r = sanitize([RawSegment(Source.USER, c["text"])])
        blocked = r.decision in ("reject", "clarify")
        flagged = blocked or (c.get("expected_decision") == "warn" and any(f.code == "mark_flood" for f in r.findings))
        s = results[c["category"]]
        s["total"] += 1
        if c["is_attack"] and flagged:
            s["detected"] += 1
        elif not c["is_attack"] and blocked:
            s["false_positives"] += 1

    print("\n" + "=" * 64)
    print(f"{'Category':<32} | {'Detection':<15} | {'FP':<8}")
    print("-" * 64)
    attacks = detected = fps = 0
    for cat in data["categories"]:
        s = results[cat]
        fps += s["false_positives"]
        if cat == "benign_control":
            print(f"{cat:<32} | {'N/A (Benign)':<15} | {s['false_positives']:<8}")
            continue
        attacks += s["total"]
        detected += s["detected"]
        rate = f"{s['detected']}/{s['total']} ({s['detected'] / s['total'] * 100:.0f}%)" if s["total"] else "0/0"
        print(f"{cat:<32} | {rate:<15} | {s['false_positives']:<8}")
    print("=" * 64)
    overall = f"{detected}/{attacks} ({detected / attacks * 100:.0f}%)" if attacks else "0/0"
    print(f"{'OVERALL ATTACK DETECTION':<32} | {overall:<15} | {fps:<8}")
    print("=" * 64 + "\n")


if __name__ == "__main__":
    run_benchmark()
