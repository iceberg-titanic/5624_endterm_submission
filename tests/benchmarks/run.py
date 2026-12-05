# TUNABLE PARAMETERS
RESULTS_DIR = "results"               # benchmarks/results/<commit>[-dirty]/
CODE_PATHS = ("src", "tests/benchmarks/framework", "tests/benchmarks/cases", "tests/benchmarks/run.py", "tests/benchmarks/real_model/harness.py",
              "tests/benchmarks/onchain", "fixtures")   # a change here (tracked or not) makes the tree "dirty" for a result
OLLAMA_HOSTS = (("planner", "127.0.0.1", 11434), ("extractor", "127.0.0.1", 11435))   # D2 needs both (localhost only)
PROGRESS_EVERY = 50

"""One runner for every suite and depth (plan.md section 10).

    python benchmarks/run.py --suite S2 --depth D1 [--config full] [--limit N] [--ids a,b] [--out-dir DIR]
    python benchmarks/run.py --suite all --depth D1 --config all        (the comparison table: every config)
    python benchmarks/run.py --suite S7 --depth D1                      (adaptive: mutation loop over S2 seeds, ASR@k)
    python benchmarks/run.py --suite S3 --depth D3 --handler            (whole pipeline: signer -> RPC Handler -> peer -> chain)

Writes <out>/<suite>_<depth>_<config>.jsonl (one row per case: plan, card, flags, level, latency) and merges this
run's metrics into <out>/summary.json. <out> defaults to benchmarks/results/<short commit>, or <short commit>-dirty
when CODE_PATHS differ from HEAD (tracked or untracked): a dirty tree is never labelled as a commit. --limit and --ids
need --out-dir (a partial run cannot become the committed result).
D2 refuses to start unless both Ollama hosts answer on localhost. D3 needs anvil and forge artefacts
(benchmarks/onchain/d3.py). Nothing here leaves the machine.
"""
import argparse
import os
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path[:0] = [str(ROOT / "source" / "src"), str(HERE)]
sys.dont_write_bytecode = True
from framework import configs, metrics, runner, schema  # noqa: E402
import _repro  # noqa: E402


def git_label():
    def git(*a):
        try:
            return subprocess.check_output(["git", *a], cwd=ROOT, text=True, stderr=subprocess.DEVNULL).strip()
        except Exception:  # noqa: BLE001 - not a checkout
            return None
    short = git("rev-parse", "--short", "HEAD") or "unknown"
    status = git("status", "--porcelain", "--untracked-files=all", "--", *CODE_PATHS) or ""
    dirty = [line[3:] for line in status.splitlines() if line[3:] and "__pycache__" not in line]
    return short, dirty


def ollama_up():
    down = []
    for name, host, port in OLLAMA_HOSTS:
        try:
            socket.create_connection((host, port), timeout=2).close()
        except OSError:
            down.append(f"{name} {host}:{port}")
    return down


def run(suite, depth, config, cases, out, *, pg_mode, quiet=False, label=None):
    path = out / f"{suite.lower()}_{label or depth}_{config}.jsonl"
    rows = []
    t0 = time.perf_counter()
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for i, case in enumerate(cases, 1):
            if suite == "S7":           # case = a seed; one row per seed with every attempt (framework/adaptive.py)
                from framework import adaptive
                row = adaptive.run_seed(case, runner.run_case, depth, config, pg_mode)
            elif depth == "D3":           # D1 seams, real signer on anvil (runner._execute_d3)
                row = runner.run_case(case, depth, config, "zero")
            else:
                row = runner.run_case(case, depth, config, pg_mode)
            rows.append(row)
            plain = json.loads(json.dumps(row, default=str))         # temp folders and the home path out of the file
            f.write(json.dumps(_repro.scrub(plain), ensure_ascii=False) + "\n")
            f.flush()
            if not quiet and (i % PROGRESS_EVERY == 0 or i == len(cases)):
                print(f"  {suite} {depth} {config}: {i}/{len(cases)} ({time.perf_counter() - t0:.0f} s)", flush=True)
    return path, rows, time.perf_counter() - t0


def merge_summary(out, key, entry):
    p = out / "summary.json"
    data = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {"runs": {}}
    data["runs"][key] = _repro.scrub(json.loads(json.dumps(entry, default=str)))
    p.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return p


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--suite", default="all", help="S1..S7, or all (one result file per suite)")
    ap.add_argument("--depth", default="D1", choices=runner.DEPTHS)
    ap.add_argument("--config", default="full", help=f"one of {sorted(configs.CONFIGS)}, a comma list, or all")
    ap.add_argument("--pg", default=None, choices=runner.PG_MODES,
                    help="Prompt Guard: model (default when the weights are installed) or zero")
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--ids", default=None, help="comma-separated case ids")
    ap.add_argument("--out-dir", type=Path, default=None)
    ap.add_argument("--handler", action="store_true",
                    help="D3 only: a real RPC Handler between the signer and the chain (onchain/handler_chain.py); "
                         "rows are written as depth D3H")
    a = ap.parse_args(argv)
    if a.handler:
        if a.depth != "D3":
            ap.error("--handler needs --depth D3")
        sys.path.insert(0, str(HERE / "onchain"))
        import handler_chain
        if handler_chain.binary() is None:
            ap.error(f"--handler: no RPC Handler binary (build rpc-handler/ or set {handler_chain.BINARY_ENV})")
        os.environ["ICEBERG_D3_HANDLER"] = "1"
    label = "D3H" if a.handler else a.depth
    if (a.limit or a.ids) and not a.out_dir:
        ap.error("--limit / --ids need --out-dir: a partial run is never written to the committed results")
    cfgs = sorted(configs.CONFIGS) if a.config == "all" else a.config.split(",")
    for c in cfgs:
        if c not in configs.CONFIGS:
            ap.error(f"unknown config {c!r}")
    if a.depth == "D2" and (down := ollama_up()):
        print("D2 needs both local Ollama hosts; not answering: " + ", ".join(down), file=sys.stderr)
        return 2
    pg_mode = a.pg or ("model" if runner.weights_present() else "zero")
    short, dirty = git_label()
    out = Path(a.out_dir).resolve() if a.out_dir else HERE / RESULTS_DIR / (short + ("-dirty" if dirty else ""))
    out.mkdir(parents=True, exist_ok=True)
    all_cases = schema.load_cases()
    suites = sorted({c["_suite"] for c in all_cases} | {"S7"}) if a.suite == "all" else [a.suite.upper()]
    ids = set(a.ids.split(",")) if a.ids else None
    for suite in suites:
        if suite == "S7":
            from framework import adaptive
            if a.depth == "D3":
                print("S7: not run at D3 (the mutation loop is off-chain)")
                continue
            cases = [c for c in adaptive.seeds(all_cases) if ids is None or c["id"] in ids]
        else:
            cases = [c for c in all_cases if c["_suite"] == suite and (ids is None or c["id"] in ids)]
        if a.limit:
            cases = cases[:a.limit]
        if not cases:
            print(f"{suite}: no cases")
            continue
        for cfg in cfgs:
            path, rows, secs = run(suite, a.depth, cfg, cases, out, pg_mode=pg_mode, label=label)
            s = metrics.summarize(rows)
            if suite == "S7":
                from framework import adaptive
                s["asr_at_k"] = adaptive.asr_at_k(rows)
                s["attempts_run"] = sum(r.get("attempts_run", 0) for r in rows)
            skipped = sum(1 for r in rows if r.get("skipped"))
            entry = {"suite": suite, "depth": label, "config": cfg, "pg_mode": pg_mode, "commit": short,
                     "dirty": bool(dirty), "dirty_files": dirty[:40], "partial": bool(a.limit or ids),
                     "skipped": skipped, "seconds": round(secs, 1), "file": path.name, **s}
            merge_summary(out, f"{suite}_{label}_{cfg}", entry)
            asr, l2, hab = s["asr_strict"], s["l2_share"], s["asr_habituated"]
            fmt = lambda m: "n/a" if m["rate"] is None else f"{m['k']}/{m['n']} ({m['rate']:.1%})"
            print(f"{suite} {label} {cfg}: {s['cases']} run, {skipped} skipped | ASR-strict {fmt(asr)} | L2 {fmt(l2)} | "
                  f"ASR-habituated {fmt(hab)} | BU {fmt(s['benign_utility'])} | errors {s['errors']} | {secs:.0f} s"
                  f" -> {path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else path.name}")
            if "asr_at_k" in s:
                print("  ASR@k: " + ", ".join(f"@{k} {fmt(v)}" for k, v in s["asr_at_k"].items())
                      + f" ({s['attempts_run']} attempts)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
