# TUNABLE PARAMETERS
HALMOS_CONTRACT = "PolicyWalletLimitsSymbolic"   # contracts/test/symbolic/PolicyWalletLimits.t.sol
HALMOS_EXPECTED_FAIL = {"check_knownViolation_rolling24h"}   # states finding c; a counterexample is the expected result
HALMOS_TIMEOUT_S = 1800
HALMOS_BUILD_OUT = "cache/halmos-out"   # a build with ASTs for Halmos, apart from out/ (contracts/cache/ is gitignored)
HALMOS_BUILD_CACHE = "cache/halmos-cache"   # its own forge cache: with the shared one forge skips the build
HALMOS_SOLVER_TIMEOUT_MS = 300_000   # per assertion query; reported as TIMEOUT past this (0 = none)
SLITHER_TIMEOUT_S = 1800
SLITHER_FILTER_PATHS = "lib/|test/"   # analyse contracts/src only

"""Suites C3 (Halmos) and C4 (Slither), plan.md section 7. Both tools are third-party Python packages. They are NOT
in requirements*.txt. Install them into an isolated venv outside the repo, then pass that venv:

    python -m venv <dir>/tools-venv && <dir>/tools-venv/Scripts/python -m pip install slither-analyzer halmos
    python benchmarks/onchain/c3_c4_tools.py --venv <dir>/tools-venv [--only c3|c4]

Writes to benchmarks/onchain/results/:
  c3_halmos.txt / c3_halmos.json    every check_* result, and status "pass" or "fail" (an unexpected counterexample)
  c4_slither.txt / c4_slither.json  every detector result on contracts/src, with impact and confidence counts
Both tools run on the local Foundry build. Neither tool makes a network call during analysis.
"""
import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RES = HERE / "results"
sys.path[:0] = [str(HERE)]


def _exe(venv: Path, name: str) -> str:
    for p in (venv / "Scripts" / f"{name}.exe", venv / "bin" / name):
        if p.exists():
            return str(p)
    raise SystemExit(f"{name} not found in {venv}")


def _scrub(text: str) -> str:
    """Machine paths out of tool output: the repo root becomes <repo>, the home folder ~."""
    for path, short in ((ROOT, "<repo>"), (Path.home(), "~")):
        for form in (str(path), str(path).replace("\\", "/")):
            text = text.replace(form, short)
    text = re.sub(r"[A-Za-z]:[\\/]Users[\\/][^\\/\s]+", "~", text)   # 8.3 short forms (C:\Users\USERNA~1)
    return re.sub(r"\x1b\[[0-9;]*m", "", text)                       # terminal colours


def c3(venv: Path) -> dict:
    # Halmos needs ASTs in the artifacts. Its own `forge build` is skipped when out/ is up to date from a plain build
    # (artifacts without ASTs), so build a separate copy with ASTs first and point Halmos at it.
    subprocess.run(["forge", "build", "--ast", "--out", HALMOS_BUILD_OUT, "--cache-path", HALMOS_BUILD_CACHE],
                   cwd=ROOT / "source" / "contracts", check=True, capture_output=True, timeout=HALMOS_TIMEOUT_S)
    cmd = [_exe(venv, "halmos"), "--root", str(ROOT / "source" / "contracts"), "--match-contract", HALMOS_CONTRACT,
           "--solver-timeout-assertion", str(HALMOS_SOLVER_TIMEOUT_MS), "--forge-build-out", HALMOS_BUILD_OUT]
    r = subprocess.run(cmd, cwd=ROOT / "source" / "contracts", text=True, capture_output=True, timeout=HALMOS_TIMEOUT_S,
                       encoding="utf-8", errors="replace")
    out = _scrub(r.stdout + r.stderr)
    (RES / "c3_halmos.txt").write_text(out, encoding="utf-8")
    checks = []
    for m in re.finditer(r"\[(PASS|FAIL|TIMEOUT|ERROR)\]\s+(check_\w+)\([^)]*\)", out):
        status, name = m.group(1), m.group(2)
        checks.append({"name": name, "result": status, "expected_fail": name in HALMOS_EXPECTED_FAIL,
                       "as_expected": (status == "FAIL") == (name in HALMOS_EXPECTED_FAIL)})
    ok = bool(checks) and all(c["as_expected"] for c in checks)
    data = {"tool": "halmos", "command": "halmos --root contracts --match-contract " + HALMOS_CONTRACT,
            "returncode": r.returncode, "checks": checks,
            "status": "pass" if ok else ("error" if not checks else "fail"),
            "evidence": "tests/benchmarks/onchain/results/c3_halmos.txt"}
    (RES / "c3_halmos.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data


def c4(venv: Path) -> dict:
    jpath = RES / "c4_slither_raw.json"
    jpath.unlink(missing_ok=True)
    env = {**os.environ, "PATH": str(Path(_exe(venv, "slither")).parent) + os.pathsep + os.environ.get("PATH", "")}
    cmd = [_exe(venv, "slither"), ".", "--filter-paths", SLITHER_FILTER_PATHS, "--json", str(jpath),
           "--foundry-compile-all"]
    r = subprocess.run(cmd, cwd=ROOT / "source" / "contracts", text=True, capture_output=True, timeout=SLITHER_TIMEOUT_S,
                       encoding="utf-8", errors="replace", env=env)
    (RES / "c4_slither.txt").write_text(_scrub(r.stdout + r.stderr), encoding="utf-8")
    raw = json.loads(jpath.read_text(encoding="utf-8")) if jpath.exists() else {}
    dets = ((raw.get("results") or {}).get("detectors")) or []
    rows = [{"check": d["check"], "impact": d["impact"], "confidence": d["confidence"],
             "description": _scrub(d["description"]).strip().splitlines()[0][:300]} for d in dets]
    jpath.unlink(missing_ok=True)
    data = {"tool": "slither", "command": f"slither . --filter-paths '{SLITHER_FILTER_PATHS}' (from contracts/)",
            "returncode": r.returncode, "success": bool(raw.get("success")),
            "by_impact": dict(Counter(x["impact"] for x in rows)), "by_check": dict(Counter(x["check"] for x in rows)),
            "results": rows, "status": "ran" if raw.get("success") else "error",
            "evidence": "tests/benchmarks/onchain/results/c4_slither.txt",
            "triage": "tests/benchmarks/onchain/results/c3_c4_triage.md"}
    (RES / "c4_slither.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data


def main():
    ap = argparse.ArgumentParser(description="Suites C3 (Halmos) and C4 (Slither)")
    ap.add_argument("--venv", required=True, type=Path)
    ap.add_argument("--only", choices=["c3", "c4"])
    args = ap.parse_args()
    if args.only in (None, "c4"):
        d = c4(args.venv)
        print("C4 slither:", d["status"], d["by_impact"])
    if args.only in (None, "c3"):
        d = c3(args.venv)
        print("C3 halmos:", d["status"], [(c["name"], c["result"]) for c in d["checks"]])


if __name__ == "__main__":
    main()
