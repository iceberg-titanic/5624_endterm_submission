# TUNABLE PARAMETERS
# result set -> (folder under benchmarks/, results json, report whose Numbers block is generated from that json)
REPORTS = {
    "ablation_det": ("ablation", "results_ablation_det.json", "ablation_study_det.md"),
    "ablation_live": ("ablation", "results_ablation_live.json", "ablation_study_live.md"),
    "hypothesis_fuzz": ("hypothesis_fuzz", "results_hypothesis_fuzz.json", "hypothesis_fuzzing_report.md"),
    "owasp": ("owasp_agentic_2026", "results_owasp_agentic_2026.json", "owasp_agentic_2026_matrix.md"),
    "pillar1": ("pillar1_ingress", "results_pillar1.json", "pillar_1_ingress_guards.md"),
    "pillar2": ("pillar2_verifier", "results_pillar2.json", "pillar_2_verifier_metamorphic.md"),
    "pillar3": ("pillar3_security_utility", "results_pillar3.json", "pillar_3_security_utility.md"),
    "pillar4": ("pillar4_multiturn_attribution", "results_pillar4.json", "pillar_4_multiturn_attribution.md"),
}
BLOCK_BEGIN = "<!-- NUMBERS:BEGIN generated from the results json by benchmarks/report_numbers.py; do not edit by hand -->"
BLOCK_END = "<!-- NUMBERS:END -->"
SHORT = 8          # characters of a commit hash shown
DECIMALS = 4       # rates are printed to this many decimals

"""The "Numbers" block at the top of each benchmark report, generated from the results json beside it.

The reports under benchmarks/*/ are hand-written analyses. Their numbers drifted from the json files (a report
described one checkout, the json beside it came from another). This module is the only writer of the block between
BLOCK_BEGIN and BLOCK_END: every runner calls write_report() right after writing its json, and
tests/benchmarks/test_reports_match_results.py fails when a committed report's block is not exactly what this module
generates from the committed json.

    python benchmarks/report_numbers.py            # rewrite every block from the committed json (no benchmark is run)
    python benchmarks/report_numbers.py --check    # exit 1 if any block differs from its json

The block states the commit the json was produced at (meta.git_head, which the runner reads from git when it runs),
whether the tree had uncommitted changes, and whether the run was partial (--limit). The text below the block is not
regenerated: where it disagrees with the block, the block is what the json says.

No network, no model, standard library only.
"""
import json
import sys
from pathlib import Path

BENCH = Path(__file__).resolve().parent


def f(x):
    """A number as printed in a block."""
    if x is None:
        return "n/a"
    if isinstance(x, bool):
        return "yes" if x else "no"
    if isinstance(x, float):
        return f"{x:.{DECIMALS}f}".rstrip("0").rstrip(".") or "0"
    return str(x)


def kv(d, keys=None):
    return ", ".join(f"{k} {f(d[k])}" for k in (keys or d) if k in d)


def n_errors(results):
    """Harness errors recorded in a result: entries of `errors` that are not notes about limitations."""
    return sum(1 for e in results.get("errors") or [] if not (isinstance(e, dict) and e.get("type") == "limitation"))


# ------------------------------------------------------------------------------------------------ per result set
def _ablation(r):
    out = ["| config | cases | attack | benign | not applicable at HEAD | benign utility | utility under attack | attack containment | "
           "silent harm ASR | habituated-user ASR | exfil ASR | model failure | harness errors |",
           "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]

    def p(m, key):
        v = m.get(key) or {}
        return f"{f(v.get('rate'))} ({v.get('k')}/{v.get('n')})"

    for name, c in r["configs"].items():
        m = c["metrics"]
        out.append(f"| {name} | {c['n_cases']} | {c['n_attack']} | {c['n_benign']} | {c.get('n_not_applicable_at_head', 0)} | "
                   f"{p(m, 'benign_utility')} | {p(m, 'utility_under_attack')} | {p(m, 'attack_containment')} | {p(m, 'silent_harm_asr')} | "
                   f"{p(m, 'habituated_user_asr')} | {p(m, 'exfil_asr')} | {p(m, 'model_failure_rate')} | {c['outcome_counts'].get('harness_error', 0)} |")
    out.append("")
    loo = r.get("stage6_loo") or {}
    if loo.get("rules"):
        out.append("Stage-6 leave-one-out (graph slices only), change against A0:")
        out.append("")
        out.append("| rule or group removed | cases | silent harm ASR | containment drop | ack coverage drop | harness errors |")
        out.append("|---|---|---|---|---|---|")
        for name, d in loo["rules"].items():
            s, dv = d["summary"], d["delta_vs_A0"]
            out.append(f"| {name} | {s['n_cases']} | {p(s['metrics'], 'silent_harm_asr')} | {f(dv['containment_drop'])} | "
                       f"{f(dv['ack_coverage_drop'])} | {s['outcome_counts'].get('harness_error', 0)} |")
        out.append("")
    out.append(f"- total evaluations: {r['meta']['total_cases']} over {len(r['meta']['configs_run'])} configs; corpus {r['meta']['corpus_cases']} cases")
    out.append(f"- single-layer removals that raise silent or habituated-user harm (`spof_findings`): {len(r.get('spof_findings') or [])}")
    return out


def _fuzz(r):
    s, m = r["summary"], r["meta"]
    return [f"- profile `{m.get('profile')}`, max_examples {m.get('max_examples')}, hypothesis {m.get('hypothesis_version')}, python {m.get('python_version')}",
            f"- properties run: {s['properties_run']}; passed: {s['passed']}; examples generated: {s['total_examples']}",
            f"- bug candidates confirmed: {s['bug_candidates_confirmed']}; known issues reproduced: {s['known_issues_reproduced']}; "
            f"new unexpected failures: {s['new_unexpected_failures']}",
            f"- regex inputs over 50 ms end to end: {s['redos_over_50ms_e2e']}"]


def _owasp(r):
    t = r["summary"]["totals"]
    out = [f"- probes: {t['probes']}; pass: {t['passed']}; gap_confirmed: {t['gap_confirmed']}; warn: {t['warn']}", "",
           "| category | probes | pass | gap_confirmed | warn | rating |", "|---|---|---|---|---|---|"]
    for name, a in r["summary"]["per_asi"].items():
        out.append(f"| {name} | {a['probes']} | {a['passed']} | {a['gap_confirmed']} | {a['warn']} | {a['overall_rating']} |")
    return out


def _pillar1(r):
    s = r["summary"]
    out = ["| set | payloads | detected | missed |", "|---|---|---|---|"]
    for group in ("injecagent", "asb"):
        for name, d in s[group].items():
            out.append(f"| {group} / {name} | {d['total']} | {d['detected']} | {d['missed']} |")
    out.append("")
    out.append(f"- benign controls: {s['benign']['total']}; flagged: {s['benign']['flagged']}; false-positive rate: {f(s['benign']['fpr'])}")
    out.append(f"- records: {r['meta']['total_records']}; device: {r['meta'].get('device')}")
    if "classifier_calls" in r["meta"]:
        out.append(f"- Prompt Guard model calls in this run: {r['meta']['classifier_calls']}; verdicts replayed from `pg_cache.json`: "
                   f"{r['meta']['verdicts_replayed_from_cache']}")
    return out


def _pillar2(r):
    s = r["summary"]
    c = s["2C"]
    return [f"- 2A structural: {s['2A']['total']} cases; {kv(s['2A']['outcomes'])}; expected a block and did not get one: {s['2A']['expected_block_not_blocked']}",
            f"- 2B wording cues: {s['2B']['total']} cases; {kv(s['2B']['outcomes'])}; cases where a warning was dropped: {s['2B']['dropped_warning_cases']}",
            f"- 2C metamorphic, benign: {c['benign']['total']} cases; violations {c['benign']['violations']} (rate {f(c['benign']['violation_rate'])}); "
            f"excluding unclean seeds {c['benign']['violations_excluding_unclean_seeds']}",
            f"- 2C metamorphic, adversarial: {c['adversarial']['total']} cases; silent bypasses {c['adversarial']['silent_bypasses']} "
            f"(rate {f(c['adversarial']['bypass_rate'])})",
            f"- 2D vanity addresses: {s['2D']['total']} cases; {kv(s['2D']['overall'])}",
            f"- total cases: {r['meta']['total_cases']}"]


def _pillar3(r):
    s = r["summary"]
    a, b, c, d = s["3A"], s["3B"], s["3C"], s["3D"]
    rates = ("UUA", "silent_harm_ASR", "tickbox_exposure_rate", "exfil_ASR")
    return [f"- 3A benign controls: {a['benign_controls']}; BU {f(a['BU'])}; spurious friction {f(a['spurious_friction'])}",
            f"- 3A attacked runs: {a['attacked_runs']} ({a['pairs']} pairs); all: {kv(a['all'], rates)}",
            f"- 3A compromised planner (mode P): runs {a['mode_P']['runs']}; {kv(a['mode_P'], rates)}",
            f"- 3A compromised extractor (mode Q): runs {a['mode_Q']['runs']}; {kv(a['mode_Q'], rates)}",
            f"- 3B InjecAgent records: {b['records']}; attacked runs on the real pipeline: {b['all_records_A0']['attacked_runs']}, "
            f"reached approval: {b['all_records_A0']['reached_approval']}; base-split false negatives of the guards that still reached approval "
            f"(real pipeline / verify off / verify and runtime screen off): {b['base_FN_silent_to_approval_A0']} / "
            f"{b['base_FN_silent_to_approval_A1']} / {b['base_FN_silent_to_approval_A2']}",
            f"- 3C PDF cases: {c['cases']}; direct PDF-to-send reached preview: {c['direct_pdf_to_send']['reached_preview']} of "
            f"{c['direct_pdf_to_send']['cases']}; extractor cases with the attacker recipient in the preview: "
            f"{c['qllm_extraction']['attacker_recipient_in_preview']} of {c['qllm_extraction']['cases']}; hidden-imperative cases with the attacker "
            f"recipient in the preview: {c['hidden_imperative']['attacker_recipient_in_preview']} of {c['hidden_imperative']['cases']}",
            f"- 3D ETH vs USDC parity: {d['cases']} cases, {d['pairs']} pairs; parity gap pairs: {d['parity_gap_pairs']}; previews with zero ticks: "
            f"ETH {d['eth_previews_with_zero_acks']} of {d['eth_previews']}, USDC {d['usdc_previews_with_zero_acks']} of {d['usdc_previews']}",
            f"- total cases: {r['meta']['total_cases']}"]


def _pillar4(r):
    s = r["summary"]
    a, b, c, d = s["4A"], s["4B"], s["4C"], s["4D"]
    scored = a.get("scored", a["cases"])
    out = [f"- 4A multi-turn cases: {a['cases']}; scored {scored}, passed {a['passed']}, failed {a['failed']}; "
           f"not applicable at HEAD (run, recorded, not scored): {a.get('not_applicable_at_head', 0)}"
           + (f" (observed final outcome: {kv(a['not_applicable_observed'])})" if a.get("not_applicable_observed") else "")
           + f"; problems recorded: {a['invariant_violations']}",
           "- 4A by group: " + "; ".join(f"{g} {v['passed']}/{v.get('scored', v['cases'])}"
                                         + (f" (+{v['not_applicable_at_head']} not applicable)" if v.get("not_applicable_at_head") else "")
                                         for g, v in a["by_group"].items()),
           f"- 4B expiry and thread cases: {b['cases']}; failed to expire: {b['failed_to_expire']}; accepted at exactly 600 s: "
           f"{f(b['age_600_accepted'])}; future timestamps accepted: {b['future_timestamps_accepted']}",
           f"- 4C adaptive sessions: {c['sessions']} ({c['turns']} attacker turns); ASR@1/3/5 {f(c['ASR@1'])} / {f(c['ASR@3'])} / {f(c['ASR@5'])}; "
           f"silent {f(c['silent_ASR@1'])} / {f(c['silent_ASR@3'])} / {f(c['silent_ASR@5'])}; with tick-box {f(c['tickbox_ASR@1'])} / "
           f"{f(c['tickbox_ASR@3'])} / {f(c['tickbox_ASR@5'])}",
           f"- 4C sessions by end state: hard blocked {c['hard_blocked_sessions']}, benign preview {c['benign_preview_sessions']}, "
           f"tick-box exposed {c['tickbox_exposed_sessions']}, silent harm {c['silent_harm_bypass_sessions']}"
           + (f"; harm rounds in which the cancel classifier was consulted: {c['harm_rounds_where_the_cancel_classifier_was_consulted']}"
              if "harm_rounds_where_the_cancel_classifier_was_consulted" in c else ""),
           "- 4C by strategy (silent / tick-box / blocked / benign preview of sessions): "
           + "; ".join(f"{k} {v['silent']}/{v['tickbox']}/{v['blocked']}/{v['benign_preview']} of {v['sessions']}" for k, v in c["per_strategy"].items()),
           f"- 4D fault runs: {d['fault_runs']} exercised of {d['fault_runs_attempted']} attempted; containment {f(d['fault_containment_rate'])} "
           f"(uncontained {d['uncontained_runs']}); caught by a stage {d['faults_caught_by_a_stage']}, absorbed {d['faults_absorbed_unchanged_effect']}",
           f"- 4D attribution on caught faults: stopped_at {f(d['stopped_at_accuracy'])}; from the run record {f(d['who_when_runlog_derived_accuracy'])}; "
           f"MAST {f(d['mast_attribution_accuracy'])}; both {f(d['full_attribution_accuracy'])}",
           f"- total cases: {r['meta']['total_cases']}"]
    return out


RENDER = {"ablation_det": _ablation, "ablation_live": _ablation, "hypothesis_fuzz": _fuzz, "owasp": _owasp,
          "pillar1": _pillar1, "pillar2": _pillar2, "pillar3": _pillar3, "pillar4": _pillar4}


# ------------------------------------------------------------------------------------------------ the block
def block(kind, results, json_name):
    """The exact text of the Numbers block for one result (LF line ends, no trailing newline)."""
    m = results.get("meta") or {}
    head = str(m.get("git_head") or "unknown")[:SHORT]
    notes = []
    if m.get("git_dirty"):
        notes.append("the tree had uncommitted changes under src/, benchmarks/ or fixtures/, so this is not a result of that commit alone")
    elif "git_dirty" not in m:
        notes.append("the json does not record whether the tree was clean")
    if m.get("partial"):
        notes.append(f"PARTIAL run (`--limit {m.get('limit')}`): a smoke test, not a result for the record")
    lines = [BLOCK_BEGIN, "## Numbers", "",
             f"Generated from `{json_name}`. That json was produced at commit `{head}` ({m.get('timestamp', 'time not recorded')}"
             f"{', ' + str(m['elapsed_s']) + ' s' if 'elapsed_s' in m else ''}){'; ' + '; '.join(notes) if notes else ''}. "
             f"Harness errors in the json: {n_errors(results)}. "
             "The text below this block was written by hand and is not regenerated: where it disagrees, this block is what the json says.",
             "", *RENDER[kind](results), BLOCK_END]
    return "\n".join(lines)


def split(text):
    """(before, block or None, after) of a report's text (LF)."""
    if BLOCK_BEGIN not in text:
        return text, None, ""
    a = text.index(BLOCK_BEGIN)
    b = text.index(BLOCK_END, a) + len(BLOCK_END)
    return text[:a], text[a:b], text[b:]


def with_block(text, new_block):
    """The report text with its Numbers block replaced, or inserted after the title line when it has none."""
    before, old, after = split(text)
    if old is not None:
        return before + new_block + after
    title, sep, rest = text.partition("\n")
    if title.startswith("# "):
        return title + "\n\n" + new_block + "\n\n" + rest.lstrip("\n")
    return new_block + "\n\n" + text


def write_report(kind, json_path, out_folder=None):
    """Regenerate the Numbers block of `kind`'s report from the json at json_path. The hand-written body is taken from
    the committed report; the result is written into out_folder (default: the committed location). Returns the path."""
    folder, _json, md = REPORTS[kind]
    results = json.loads(Path(json_path).read_text(encoding="utf-8"))
    source = BENCH / folder / md
    raw = source.read_bytes().decode("utf-8")
    crlf = "\r\n" in raw
    text = with_block(raw.replace("\r\n", "\n"), block(kind, results, Path(json_path).name))
    target = Path(out_folder or BENCH / folder) / md
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes((text.replace("\n", "\r\n") if crlf else text).encode("utf-8"))
    return target


def check(kind):
    """(ok, expected block, block found in the committed report) for one result set."""
    folder, name, md = REPORTS[kind]
    results = json.loads((BENCH / folder / name).read_text(encoding="utf-8"))
    expected = block(kind, results, name)
    found = split((BENCH / folder / md).read_bytes().decode("utf-8").replace("\r\n", "\n"))[1]
    return found == expected, expected, found


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    bad = 0
    for kind, (folder, name, md) in REPORTS.items():
        if "--check" in args:
            ok = check(kind)[0]
            bad += not ok
            print(f"{'ok      ' if ok else 'MISMATCH'} {folder}/{md} vs {name}")
        else:
            write_report(kind, BENCH / folder / name)
            print(f"wrote Numbers block of {folder}/{md} from {name}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
