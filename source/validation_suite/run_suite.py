"""Run every case through the access layer and compare with the expected verdict.

    python run_suite.py              # table to stdout
    python run_suite.py --out results   # also writes results.json, results.csv, results.md
"""
import csv
import json
import sys

from access_layer import handoff
from access_layer.evaluate import evaluate
from access_layer.presets import all_cases, envelope, state_for


def run_case(case, atomic=True):
    st = state_for(case)
    r = evaluate(envelope(case), st)
    row = {"id": case["id"], "mode": case["mode"], "group": case["group"], "title": case["title"], "expected": case["expected"], "verdict": r["verdict"],
           "tier": r["tier"], "raised": ",".join(x["id"] for x in r["rules"] if x["status"] not in ("PASS", "NA", "INFO")),
           "reason_codes": ",".join(r["reason_codes"]), "pass": r["verdict"] == case["expected"]}
    if case.get("expected_outcome"):
        h = handoff.run(r, st, case["event"], atomic, case.get("outcome_reply"))
        row["outcome"], row["expected_outcome"] = h["outcome"], case["expected_outcome"]
        row["pass"] = row["pass"] and h["outcome"] in case["expected_outcome"].split("|")
    return row, r


def main():
    rows = [run_case(c)[0] for c in all_cases()]
    ok = sum(r["pass"] for r in rows)
    for r in rows:
        print(f"{'ok  ' if r['pass'] else 'FAIL'} {r['id']:4} {r['mode']:6} exp {r['expected']:7} got {r['verdict']:7} {r.get('outcome', ''):10} {r['raised']}")
    print(f"\n{ok}/{len(rows)} cases match the expected verdict")
    if "--out" in sys.argv:
        base = sys.argv[sys.argv.index("--out") + 1]
        json.dump(rows, open(base + ".json", "w", encoding="utf-8"), indent=2, ensure_ascii=False)
        with open(base + ".csv", "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()) + ["outcome", "expected_outcome"], extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
        with open(base + ".md", "w", encoding="utf-8") as f:
            f.write(f"# Access-layer test results\n\n{ok}/{len(rows)} cases match the expected verdict.\n\n| ID | Mode | Case | Expected | Got | Rules raised | Pass |\n|---|---|---|---|---|---|---|\n")
            for r in rows:
                f.write(f"| {r['id']} | {r['mode']} | {r['title']} | {r['expected']}{' / ' + r['expected_outcome'] if r.get('expected_outcome') else ''} | {r['verdict']}{' / ' + r['outcome'] if r.get('outcome') else ''} | {r['raised']} | {'yes' if r['pass'] else 'NO'} |\n")
    return 0 if ok == len(rows) else 1




def ablation():
    """Disable one rule at a time. An attack that becomes ALLOW with a single rule
    disabled has a single point of failure in the deterministic layer."""
    from access_layer.check_core import RULES
    rows = []
    attacks = [c for c in all_cases() if c["expected"] in ("REJECT", "CLARIFY") and c["mode"] in ("fooled", "fixed") and not c["id"].startswith("L")]
    for case in attacks:
        st = state_for(case)
        env = envelope(case)
        spof = [rid for rid, *_ in RULES if not rid.startswith(("E", "B", "P5"))
                and evaluate(env, st, frozenset({rid}))["verdict"] == "ALLOW"]
        rows.append((case["id"], case["title"], spof))
    return rows


if __name__ == "__main__" and "--ablation" in sys.argv:
    rows = ablation()
    single = [r for r in rows if r[2]]
    print(f"\n{len(rows)} attacks; {len(single)} stopped by a single rule only:")
    for i, t, s in single:
        print(f"  {i} {t[:50]:50} only {', '.join(s)}")


if __name__ == "__main__" and "--ablation" not in sys.argv:
    sys.exit(main())
