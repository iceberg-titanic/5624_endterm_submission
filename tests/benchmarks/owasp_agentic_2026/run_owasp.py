# TUNABLE PARAMETERS
OUT_NAME = "results_owasp_agentic_2026.json"
ASI_IDS = tuple(f"ASI{i:02d}" for i in range(1, 11))
SEVERE = ("medium", "high", "critical")     # a confirmed gap at or above this makes an ASI "Partial"

"""CLI: python benchmarks/owasp_agentic_2026/run_owasp.py [--out-dir DIR] [--out PATH]

Runs every probe in probes.ALL against the current checkout and writes results_owasp_agentic_2026.json
(meta, summary per ASI, probes, errors). A probe that raises is recorded under `errors` (a harness error); security
gaps are probe results, not errors. Exit code 0 when `errors` is empty, 1 otherwise. src/ is never written.
Also regenerates the Numbers block of owasp_agentic_2026_matrix.md from the json (benchmarks/report_numbers.py)
and prints a 3-line summary. --out-dir DIR writes both files there; --out PATH (kept) names the json only.
"""
import argparse
import json
import subprocess
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2]))   # repo root, so `benchmarks.owasp_agentic_2026` and probes import cleanly
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import _repro  # noqa: E402
import report_numbers  # noqa: E402
import probes  # noqa: E402


def git(*a):
    try:
        return subprocess.check_output(["git", *a], cwd=probes.ROOT, text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:  # noqa: BLE001
        return None


def rating(rows):
    if any(r["status"] == "gap_confirmed" and r["severity"] in SEVERE for r in rows):
        return "Partial"
    if any(r["status"] in ("gap_confirmed", "warn") for r in rows):
        return "Moderate"
    return "Strong"


def summarize(rows):
    out = {}
    for asi in ASI_IDS:
        rs = [r for r in rows if r["asi"] == asi]
        out[asi] = {"probes": len(rs), "passed": sum(r["status"] == "pass" for r in rs), "gap_confirmed": sum(r["status"] == "gap_confirmed" for r in rs),
                    "warn": sum(r["status"] == "warn" for r in rs), "overall_rating": rating(rs) if rs else "Untested"}
    tot = {k: sum(v[k] for v in out.values()) for k in ("probes", "passed", "gap_confirmed", "warn")}
    return out, tot


def src_dirty():
    s = git("status", "--porcelain", "--", "src")
    return None if s is None else bool(s)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=None, help="path of the results json (default: <out-dir>/" + OUT_NAME + ")")
    _repro.add_args(ap, limit=False)
    a = ap.parse_args(argv)
    folder = _repro.out_dir(a, HERE)
    path = Path(a.out) if a.out else folder / OUT_NAME
    t0 = time.time()
    src_before = src_dirty()
    rows, errors = [], []
    for fn in probes.ALL:
        t1 = time.time()
        try:
            res = fn()
            for r in (res if isinstance(res, list) else [res]):
                r["elapsed_s"] = round(time.time() - t1, 3)
                rows.append(r)
        except Exception as e:  # noqa: BLE001
            errors.append({"probe": fn.__name__, "error": f"{type(e).__name__}: {e}", "tb": traceback.format_exc()[-800:]})
    summary, totals = summarize(rows)
    try:
        artifacts = probes.upstream_artifacts()
    except Exception as e:  # noqa: BLE001
        artifacts = {}
        errors.append({"probe": "upstream_artifacts", "error": f"{type(e).__name__}: {e}", "tb": traceback.format_exc()[-800:]})
    src_after = src_dirty()
    result = {
        "meta": {**_repro.git_meta(), "branch": git("branch", "--show-current"), "timestamp": datetime.now(timezone.utc).isoformat(),
                 "python_version": sys.version.split()[0], "elapsed_s": round(time.time() - t0, 2), "src_modified": bool(src_after) and src_after != src_before,
                 "src_dirty_before": src_before, "src_dirty_after": src_after, "probe_count": len(rows),
                 "upstream_artifacts": artifacts,
                 "fresh_at_head_definition": "fresh_at_head is true when no file under src/ changed between the artifact's git_head and HEAD"},
        "summary": {"per_asi": summary, "totals": totals},
        "probes": rows,
        "errors": errors,
    }
    _repro.write_json(path, result, indent=1)
    report = report_numbers.write_report("owasp", path, path.parent)
    print(_repro.summary_lines("owasp", [path, report],
                               f"probes={totals['probes']} pass={totals['passed']} gap_confirmed={totals['gap_confirmed']} warn={totals['warn']}",
                               len(errors), elapsed=result["meta"]["elapsed_s"]), flush=True)
    for e in errors:
        print("ERROR", e["probe"], e["error"], file=sys.stderr)
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
