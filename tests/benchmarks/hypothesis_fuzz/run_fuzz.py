# TUNABLE PARAMETERS
DEFAULT_PROFILE = "ci"
PROFILE_NAMES = {"ci": "iceberg_ci", "deep": "iceberg_deep"}
MAX_COUNTEREXAMPLE_CHARS = 700
RESULTS_NAME = "results_hypothesis_fuzz.json"

"""CLI runner for the Hypothesis fuzzing suite: python benchmarks/hypothesis_fuzz/run_fuzz.py --profile {ci,deep}.

Runs every property in properties.py (derandomize=True), classifies the outcome against the bug ledger and writes
benchmarks/hypothesis_fuzz/results_hypothesis_fuzz.json. Never imports-for-edit or writes anything under src/.
Also regenerates the Numbers block of hypothesis_fuzzing_report.md from the json (benchmarks/report_numbers.py) and
prints a 3-line summary. --out-dir DIR writes both files there; --out PATH (kept) names the json only.
"""

import argparse
import json
import re
import subprocess
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import _repro  # noqa: E402
import report_numbers  # noqa: E402
import hypothesis  # noqa: E402
from hypothesis import settings  # noqa: E402

import properties as P  # noqa: E402

OUT = HERE / RESULTS_NAME


def _git(*args: str) -> str:
    try:
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=30).stdout.strip()
    except Exception:  # noqa: BLE001
        return ""


def _counterexample(e: BaseException) -> str | None:
    """The shrunk example Hypothesis printed (first note), whitespace-collapsed; the 'Explanation' lines are not part of it."""
    notes = getattr(e, "__notes__", []) or []
    shrunk = next((n for n in notes if n.startswith(("Failing test case", "Falsifying"))), notes[0] if notes else "")
    shrunk = " ".join(shrunk.replace("# or any other generated value", "").split())
    return shrunk[:MAX_COUNTEREXAMPLE_CHARS] or None


def _location(e: BaseException) -> str | None:
    """Deepest src/ frame of the traceback; falls back to the src line Hypothesis' explain phase blames."""
    frames = [f for f in traceback.extract_tb(e.__traceback__) if "src" in Path(f.filename).parts]
    if frames:
        f = frames[-1]
        return f"{Path(f.filename).relative_to(ROOT).as_posix()}:{f.lineno}"
    for n in getattr(e, "__notes__", []) or []:
        m = re.search(r"[\\/]src[\\/]([^\s:]+\.py):(\d+)", n)
        if m:
            return f"source/src/{m.group(1).replace(chr(92), '/')}:{m.group(2)}"
    return None


def run_prop(p: "P.Prop", base: settings) -> dict:
    P.STATE["n"], P.STATE["notes"] = 0, {}
    t0 = time.perf_counter()
    rec = {"id": p.id, "title": p.title, "kind": p.kind, "examples_run": 0, "status": "passed", "elapsed_ms": 0.0,
           "shrunk_counterexample": None, "exception": None, "src_location": None, "notes": {}}
    try:
        p.fn(base)
        if p.id in P.EXPECTED_BUGS:
            rec["status"] = "unexpected_pass"
        elif p.id in P.KNOWN_ISSUES:
            rec["status"] = "known_issue_not_reproduced"
        elif p.kind == "probe":
            rec["status"] = "probe_not_reproduced"
    except BaseException as e:  # noqa: BLE001 - every outcome is classified, none is hidden
        if isinstance(e, KeyboardInterrupt):
            raise
        rec["shrunk_counterexample"] = _counterexample(e)
        rec["exception"] = f"{type(e).__name__}: {str(e)[:300]}"
        rec["src_location"] = _location(e)
        if p.id in P.EXPECTED_BUGS:
            rec["status"] = "bug_confirmed"
        elif p.id in P.KNOWN_ISSUES:
            rec["status"] = "known_issue_reproduced"
            rec["known_issue"] = P.KNOWN_ISSUES[p.id]
        else:
            rec["status"] = "unexpected_failure"
    rec["examples_run"] = P.STATE["n"]
    rec["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    rec["notes"] = dict(P.STATE["notes"])
    return rec


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Hypothesis fuzzing suite runner (writes results_hypothesis_fuzz.json)")
    ap.add_argument("--profile", choices=sorted(PROFILE_NAMES), default=DEFAULT_PROFILE)
    ap.add_argument("--out", default=None, help="path of the results json (default: <out-dir>/" + RESULTS_NAME + ")")
    _repro.add_args(ap, limit=False)
    ap.add_argument("--only", default="", help="substring filter on property ids (development aid)")
    args = ap.parse_args(argv)
    folder = _repro.out_dir(args, HERE)
    path = Path(args.out) if args.out else folder / RESULTS_NAME

    t_start = time.perf_counter()
    P.register_profiles()
    name = PROFILE_NAMES[args.profile]
    base = settings.get_profile(name)
    errors: list[str] = []
    surfaces: dict[str, dict] = {s: {"properties": []} for s in ("S1", "S2", "S3", "S4", "S5")}
    redos_info = {}
    try:
        t = time.perf_counter()
        P.sweep_raw()
        P.sweep_e2e()
        redos_info["sweep_elapsed_s"] = round(time.perf_counter() - t, 2)
    except Exception as e:  # noqa: BLE001
        errors.append(f"redos sweep: {type(e).__name__}: {e}")
    records = []
    for p in P.REGISTRY:
        if args.only and args.only not in p.id:
            continue
        rec = run_prop(p, base)
        records.append(rec)
        if p.surface in surfaces:
            surfaces[p.surface]["properties"].append(rec)
        print(f"  [{rec['status']:<24}] {p.id:<44} {rec['examples_run']:>5} ex {rec['elapsed_ms']:>9.1f} ms", flush=True)
    for s in surfaces.values():
        s["properties_run"] = len(s["properties"])
        s["passed"] = sum(1 for r in s["properties"] if r["status"] in ("passed", "probe_not_reproduced"))
        s["examples_run"] = sum(r["examples_run"] for r in s["properties"])
        s["elapsed_ms"] = round(sum(r["elapsed_ms"] for r in s["properties"]), 1)

    bugs = []
    for r in records:
        if r["status"] == "bug_confirmed":
            meta = P.EXPECTED_BUGS[r["id"]]
            bugs.append({"id": r["id"], "title": meta["title"], "file_line": meta["file_line"], "observed_src_location": r["src_location"],
                         "severity": meta["severity"], "exception_or_wrong_verdict": r["exception"], "shrunk_counterexample": r["shrunk_counterexample"],
                         "minimal_reproducer": meta["reproducer"], "surface": r["id"].split(".")[0], "reachable_note": meta.get("reachable_note")})
    known = [{"id": r["id"], "known_issue": r.get("known_issue"), "status": r["status"], "shrunk_counterexample": r["shrunk_counterexample"]}
             for r in records if r["id"] in P.KNOWN_ISSUES]
    red = P.redos_summary()
    red.update(redos_info)
    redos_records = [r for r in records if r["id"].startswith("R.")]
    red["hypothesis_properties"] = redos_records
    unexpected = [r for r in records if r["status"] in ("unexpected_failure", "unexpected_pass", "known_issue_not_reproduced")]
    for r in records:
        if r["kind"] == "redos" and r["status"] == "unexpected_failure":
            errors.append(f"{r['id']}: {r['exception']}")
    dirty = _git("status", "--porcelain", "--", "src")
    result = {
        "meta": {**_repro.git_meta(), "only": args.only or None, "partial": bool(args.only),
                 "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                 "hypothesis_version": hypothesis.__version__, "python_version": sys.version.split()[0], "profile": name,
                 "max_examples": P.PROFILES[name], "elapsed_s": round(time.perf_counter() - t_start, 2), "src_modified": bool(dirty)},
        "summary": {"properties_run": len(records), "passed": sum(1 for r in records if r["status"] in ("passed", "probe_not_reproduced")),
                    "bug_candidates_confirmed": len(bugs), "known_issues_reproduced": sum(1 for r in records if r["status"] == "known_issue_reproduced"),
                    "new_unexpected_failures": len(unexpected), "total_examples": sum(r["examples_run"] for r in records),
                    "redos_over_50ms_e2e": sum(1 for c in red["candidates"] if c["over_50ms_e2e"])},
        "surfaces": surfaces,
        "bug_candidates": bugs,
        "known_issues": known,
        "redos_benchmarks": red,
        "errors": errors,
    }
    _repro.write_json(path, result)
    report = report_numbers.write_report("hypothesis_fuzz", path, path.parent)
    print(_repro.summary_lines("hypothesis_fuzz", [path, report],
                               f"profile={name} properties={len(records)} passed={result['summary']['passed']} bugs={len(bugs)} "
                               f"unexpected={len(unexpected)} examples={result['summary']['total_examples']}",
                               len(errors), elapsed=result["meta"]["elapsed_s"]))
    return 1 if (errors or unexpected) else 0


if __name__ == "__main__":
    sys.exit(main())
