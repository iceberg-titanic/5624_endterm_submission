# TUNABLE PARAMETERS
PROFILE = "invariant"            # foundry profile of the campaign (runs, depth, seed: contracts/foundry.toml)
CONTRACTS = (                    # test contracts of suite C2, run one at a time so coverage is attributed per contract
    "PolicyWalletInvariants",
    "PolicyWalletInvariantsSpendFocus",
    "PolicyWalletKnownViolations",
    "PolicyWalletKnownViolationsSpendFocus",
    "PolicyWalletQueuedBeforeTimelock",
    "PolicyWalletRollingWindowSeeded",
)
FINDINGS = {                     # property -> audit finding (AUDIT_FINDINGS_2026-12-03.md, contracts/test/Audit.t.sol)
    "invariant_totalSessionEthOutflowPerUtcDayWithinDailyLimit": "d: vault deposits stack on the ETH daily limit",
    "invariant_everyEthDestinationOfASessionCallWasAllowlisted": "d: vault deposits bypass the recipient allowlist",
    "invariant_ethOutflowInAnyRolling24hWithinDailyLimit": "c: fixed UTC-day window allows 2x the ETH limit around midnight",
    "test_ethOutflowInAnyRolling24hWithinDailyLimit_midnightStraddle": "c: fixed UTC-day window allows 2x the ETH limit around midnight (seeded)",
    "invariant_tokenOutflowInAnyRolling24hWithinDailyLimit": "c: same, token limits",
    "invariant_vaultDepositsInAnyRolling24hWithinVaultDailyLimit": "c: same, vault limit",
    "invariant_noNftMintWhilePausedExpiredOrRevoked": "j: NFT mint survives pause / expiry / revoke",
    "invariant_queuedOwnerCallNeverRunsBeforeTheTimelockDelayInForce": "g: a call queued while delay == 0 runs without the delay now in force",
}
TIMEOUT_S = 900                  # per contract

"""Suite C2 (plan.md section 7): run the invariant campaign and record what held, what was violated and the minimised
counterexample of every violation.

    python benchmarks/onchain/c2_results.py [--keep-cache]

Runs `FOUNDRY_PROFILE=invariant forge test --match-contract <C>` for each contract in CONTRACTS, from contracts/.
The persisted failure cache of these contracts (contracts/cache/invariant/failures/<C>) is deleted first unless
--keep-cache, so each counterexample comes from this campaign (fixed seed) and not a replay of an older one.
Writes to benchmarks/onchain/results/:
  c2_forge_output.txt       the raw forge output of every contract
  c2_<contract>__<property>.txt   one file per violated property: the failure message and the call sequence
  c2_results.json           every property: contract, status held|violated, runs/calls, finding, evidence file
  c2_coverage.json          per contract: successful wallet calls of each kind summed over all runs
  c2_summary.md             the table
Local only: forge runs the EVM in-process; nothing leaves the machine.
"""
import argparse
import collections
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CONTRACTS_DIR = ROOT / "source" / "contracts"
RESULTS = HERE / "results"
COV_DIR = CONTRACTS_DIR / "cache" / "c2"      # the only path the invariant profile may write (fs_permissions)

RESULT_LINE = re.compile(r"^\s*(?:\[(PASS|FAIL)[^\]]*\]\s*)?((?:invariant|test)_\w+)\(\)\s*\((runs: (\d+), calls: (\d+), reverts: (\d+)|gas: \d+)\)")


def git_meta():
    def run(*a):
        return subprocess.run(["git", *a], cwd=ROOT, text=True, capture_output=True).stdout.strip()
    dirty = bool(run("status", "--porcelain", "--", "source/contracts/src", "source/contracts/test", "source/contracts/foundry.toml"))
    return run("rev-parse", "--short", "HEAD") or "unknown", dirty


def parse(output: str, contract: str) -> list[dict]:
    """Every property in one contract's output: name, status, runs/calls, and for a failure its text block."""
    lines = output.splitlines()
    props, block = [], []
    for line in lines:
        if line.startswith("[FAIL") or block:
            block.append(line)
        m = RESULT_LINE.match(line)
        if m and (m.group(1) or block):
            status = "violated" if (m.group(1) == "FAIL" or (block and block[0].startswith("[FAIL"))) else "held"
            props.append({"contract": contract, "name": m.group(2), "status": status,
                          "runs": int(m.group(4)) if m.group(4) else None,
                          "calls": int(m.group(5)) if m.group(5) else None,
                          "failure": "\n".join(block) if status == "violated" else None})
            block = []
        elif line.startswith("[PASS]") and not m:
            block = []
    # forge prints each failure twice (inline, then under "Failing tests"): keep the first of each name
    seen, out = set(), []
    for p in props:
        if p["name"] not in seen:
            seen.add(p["name"])
            out.append(p)
    return out


def sequence(failure: str) -> list[str]:
    return [ln.strip() for ln in failure.splitlines() if ln.strip().startswith("sender=")]


def coverage(path: Path) -> dict:
    total, runs_with = collections.Counter(), collections.Counter()
    n = 0
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) < 3 or parts[1] != "ok-calls":
                continue
            n += 1
            for kv in parts[2:]:
                k, v = kv.split("=")
                total[k] += int(v)
                runs_with[k] += int(v) > 0
    return {"runs": n, "successful_calls": dict(total), "runs_with_at_least_one": dict(runs_with)}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Suite C2: run the invariant campaign and record the results")
    ap.add_argument("--keep-cache", action="store_true", help="replay persisted counterexamples instead of searching")
    args = ap.parse_args(argv)
    if shutil.which("forge") is None:
        sys.exit("forge not found (Foundry); install it to run suite C2")
    RESULTS.mkdir(parents=True, exist_ok=True)
    COV_DIR.mkdir(parents=True, exist_ok=True)
    for old in RESULTS.glob("c2_*__*.txt"):
        old.unlink()
    commit, dirty = git_meta()
    raw, props, cov = [], [], {}
    for c in CONTRACTS:
        if not args.keep_cache:
            shutil.rmtree(CONTRACTS_DIR / "cache" / "invariant" / "failures" / c, ignore_errors=True)
        cov_file = COV_DIR / f"{c}.txt"
        cov_file.unlink(missing_ok=True)
        env = {**os.environ, "FOUNDRY_PROFILE": PROFILE, "C2_COVERAGE_FILE": f"./cache/c2/{c}.txt"}
        r = subprocess.run(["forge", "test", "--match-contract", f"^{c}$", "-vv"], cwd=CONTRACTS_DIR, env=env,
                           text=True, capture_output=True, timeout=TIMEOUT_S)
        out = r.stdout + r.stderr
        raw.append(f"===== {c} (FOUNDRY_PROFILE={PROFILE}, exit {r.returncode})\n" +
                   "\n".join(ln for ln in out.splitlines() if "ok-calls" not in ln))
        found = parse(out, c)
        if not found:
            sys.exit(f"{c}: no test results parsed (exit {r.returncode}); see the forge output:\n{out[-3000:]}")
        props += found
        if c != "PolicyWalletRollingWindowSeeded":
            cov[c] = coverage(cov_file)
        print(f"{c}: {sum(p['status'] == 'held' for p in found)} held, {sum(p['status'] == 'violated' for p in found)} violated")
    (RESULTS / "c2_forge_output.txt").write_text("\n\n".join(raw) + "\n", encoding="utf-8", newline="\n")
    for p in props:
        p["finding"] = FINDINGS.get(p["name"], "")
        p["known_violation"] = p["name"] in FINDINGS
        p["evidence"] = "tests/benchmarks/onchain/results/c2_forge_output.txt"
        if p["status"] == "violated":
            name = f"c2_{p['contract']}__{p['name']}.txt"
            seq = sequence(p["failure"])
            text = (f"{p['contract']}.{p['name']}  (FOUNDRY_PROFILE={PROFILE}, commit {commit}{' + uncommitted contracts/' if dirty else ''})\n"
                    f"audit finding: {p['finding'] or 'none recorded: NEW'}\n\nminimised call sequence ({len(seq)} calls):\n" +
                    ("\n".join(f"  {i + 1}. {s}" for i, s in enumerate(seq)) or "  (a fixed unit test: see the test body)") +
                    "\n\nforge output:\n" + p["failure"] + "\n")
            (RESULTS / name).write_text(text, encoding="utf-8", newline="\n")
            p["evidence"] = f"tests/benchmarks/onchain/results/{name}"
            p["sequence"] = seq
        p.pop("failure")
    unexpected = [p for p in props if p["status"] == "violated" and not p["known_violation"]]
    unexpected_held = [p for p in props if p["status"] == "held" and p["known_violation"]]
    data = {"commit": commit, "dirty": dirty, "profile": PROFILE, "properties": props,
            "unexpected_violations": [f"{p['contract']}.{p['name']}" for p in unexpected],
            "known_violations_not_found": [f"{p['contract']}.{p['name']}" for p in unexpected_held]}
    (RESULTS / "c2_results.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    (RESULTS / "c2_coverage.json").write_text(json.dumps(cov, indent=2) + "\n", encoding="utf-8", newline="\n")
    write_summary(data, cov)
    print(f"wrote {RESULTS.relative_to(ROOT).as_posix()}/c2_*; unexpected violations: {len(unexpected)}; "
          f"known violations not found: {len(unexpected_held)}")
    return 0


def write_summary(data, cov):
    rows = ["| Contract | Property | Status | Runs x calls | Audit finding | Evidence |", "|---|---|---|---|---|---|"]
    for p in data["properties"]:
        rc = f"{p['runs']} / {p['calls']}" if p["runs"] is not None else "fixed test"
        ev = Path(p["evidence"]).name
        rows.append(f"| {p['contract']} | `{p['name']}` | **{p['status']}** | {rc} | {p['finding'] or '-'} | `{ev}` |")
    kinds = ("sendEth", "sendToken", "swap", "supply", "withdraw", "borrow", "repay", "vaultDeposit", "nftMint",
             "triggerMandate", "owner_executeQueued", "owner_pause", "owner_revoke", "sk_pause", "sk_revoke")
    crow = ["| Contract | runs | " + " | ".join(kinds) + " |", "|---|---|" + "---|" * len(kinds)]
    for c, v in cov.items():
        crow.append(f"| {c} | {v['runs']} | " + " | ".join(str(v["successful_calls"].get(k, 0)) for k in kinds) + " |")
    held = sum(p["status"] == "held" and p["name"].startswith("invariant_") for p in data["properties"])
    viol = sum(p["status"] == "violated" for p in data["properties"])
    text = f"""# Suite C2: PolicyWallet invariants (stolen session key)

Generated by `python benchmarks/onchain/c2_results.py` at commit `{data['commit']}`{' with uncommitted changes under contracts/' if data['dirty'] else ''}
(profile `{data['profile']}`: 64 runs x depth 120 per invariant, fixed seed `0x1ceb`, fresh search, no replayed cache).

**{held} invariant properties held (counted per contract), {viol} properties violated.** Unexpected violations (not in the audit's list):
{', '.join(data['unexpected_violations']) or 'none'}. Known violations the campaign did not find:
{', '.join(data['known_violations_not_found']) or 'none'}.

Violations are recorded, not fixed (`source/contracts/src/**` unchanged in this step). Each violated property has a file with
the minimised call sequence; replay one with `FOUNDRY_PROFILE=invariant forge test --match-test <property> -vvvv` in
`source/contracts/` (the failure is persisted in `source/contracts/cache/invariant/failures/`).

{chr(10).join(rows)}

## How much the campaign really exercised

Successful wallet calls summed over every run of every invariant of each contract (the handler logs them after each run;
a call refused by the wallet is not counted). The full action set (`PolicyWalletInvariants`, `PolicyWalletKnownViolations`)
pauses, revokes or expires the session early in most runs, so it checks the spend invariants against few real spends.
The `*SpendFocus` contracts run the same invariants with only spending calls, time and timelocked owner changes.
Subscription (mandate) payments are rarely reached by either campaign: `invariant_noMandatePaymentWhilePaused` is
weak evidence, and the unit tests in `source/contracts/test/PolicyWallet.t.sol` remain the main check of that path.

{chr(10).join(crow)}

The rolling-24 h ETH breach (finding c) needs several full-limit sends on both sides of one midnight; the random search
may or may not line them up, so `PolicyWalletRollingWindowSeeded` replays that sequence as a fixed test and records the
violation on every run.
"""
    (RESULTS / "c2_summary.md").write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    sys.exit(main())
