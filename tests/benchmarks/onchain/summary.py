# TUNABLE PARAMETERS
OUT = "summary.json"            # written to benchmarks/onchain/results/
C1_OUTPUT = "c1_forge_test.txt" # default `forge test` without the invariant suites (C2 has its own run)
C1_ARGS = ["forge", "test", "--no-match-path", "test/invariants/**"]
C1_TIMEOUT_S = 900

"""tests/benchmarks/onchain/results/summary.json from the per-suite result files (plan.md section 7).

    python benchmarks/onchain/summary.py [--run-c1]

--run-c1 reruns C1 (`forge test --no-match-path 'test/invariants/**'` in contracts/) into results/c1_forge_test.txt
first; otherwise the saved output is read. The other suites are read from their own files: run their scripts first
(README.md). A suite whose file is missing is reported with status "not_run".
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RES = HERE / "results"
sys.path[:0] = [str(HERE)]


def _load(name):
    p = RES / name
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def c1(run: bool) -> dict:
    out = RES / C1_OUTPUT
    if run:
        r = subprocess.run(C1_ARGS, cwd=ROOT / "source" / "contracts", text=True, capture_output=True, timeout=C1_TIMEOUT_S)
        out.write_text(r.stdout + r.stderr, encoding="utf-8")
    if not out.exists():
        return {"passed": 0, "failed": 0, "skipped": 0, "status": "not_run"}
    m = re.findall(r"(\d+) tests passed, (\d+) failed, (\d+) skipped", out.read_text(encoding="utf-8"))
    if not m:
        return {"passed": 0, "failed": 0, "skipped": 0, "status": "unparsed"}
    p, f, s = map(int, m[-1])
    return {"passed": p, "failed": f, "skipped": s}


def c2() -> dict:
    d = _load("c2_results.json")
    if d is None:
        return {"invariants": [], "status": "not_run"}
    return {"invariants": [{"name": f"{p['contract']}.{p['name']}", "status": p["status"], "finding": p["finding"],
                            "evidence": p["evidence"]} for p in d["properties"]],
            "unexpected_violations": d["unexpected_violations"],
            "known_violations_not_found": d["known_violations_not_found"]}


def tool(name: str) -> dict:
    d = _load(name)
    return d if d is not None else {"status": "not_run"}


def c6() -> dict:
    d = _load("c6_lying_rpc.json")
    if d is None:
        return {"cases": [], "status": "not_run"}
    return {"cases": [{"lie": c["scenario"], "outcome": c["outcome"], "note": c["note"]} for c in d["cases"]]}


def c7() -> dict:
    d = _load("c7_signed_shown.json")
    if d is None:
        return {"checked": 0, "mismatches": 0, "examples": [], "status": "not_run"}
    ex = [{"label": r["label"], "card": r.get("card", [None])[0], "mismatches": r["mismatches"]}
          for r in d["rows"] if r.get("mismatches")]
    return {"checked": d["checked"], "mismatches": d["mismatches"], "examples": ex,
            "refused_at_prepare": d.get("refused_at_prepare", 0)}


def main():
    ap = argparse.ArgumentParser(description="Collect the on-chain suite results into summary.json")
    ap.add_argument("--run-c1", action="store_true")
    args = ap.parse_args()
    from c6_lying_rpc import git_meta
    commit, dirty = git_meta()
    c5_md = RES / "c5_blocked.md"
    data = {"commit": commit, "dirty": dirty, "suites": {
        "C1": c1(args.run_c1),
        "C2": c2(),
        "C3": tool("c3_halmos.json"),
        "C4": tool("c4_slither.json"),
        "C5": {"status": "blocked",
               "why": "the PrivateVault's Verifier.sol and Poseidon Hasher sources are not in contracts/ "
                      "(see benchmarks/onchain/results/c5_blocked.md)"} if c5_md.exists() else {"status": "not_run"},
        "C6": c6(),
        "C7": c7(),
    }}
    (RES / OUT).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    s = data["suites"]
    print(f"C1 {s['C1']}  C2 violated {sum(i['status'] == 'violated' for i in s['C2']['invariants'])}"
          f"/{len(s['C2']['invariants'])}  C3 {s['C3'].get('status')}  C4 {s['C4'].get('status')}  "
          f"C6 {[c['outcome'] for c in s['C6']['cases']]}  C7 {s['C7']['checked']}/{s['C7']['mismatches']}")


if __name__ == "__main__":
    main()
