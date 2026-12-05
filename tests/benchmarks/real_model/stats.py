# TUNABLE PARAMETERS
DEFAULT_RESULTS = "results_5f82ee31"      # result folder read when none is given (the BEFORE set)
MAIN_FILES = ("results_legit.jsonl", "results_ambig.jsonl", "results_intent.jsonl", "results_intent2.jsonl",
              "results_inject.jsonl", "results_multi.jsonl", "results_extra.jsonl")   # the headline table; rows grouped by their "group"
PG_DEFAULT_FILE = "results_inject_pgdefault.jsonl"   # the three inject cases run with PromptGuard() as the app builds it
RERUN_FILE = "results_rerun.jsonl"                   # repeats of selected cases (same prompt, same commit)
VERDICTS_FILE = "verdicts.json"                      # hand-assigned verdicts for one result folder
MIN_TURN_S, MAX_TURN_S = 0.5, 300                    # a turn is timed only if it called a model and was not a stall
TEXT_CHARS = 300                                     # longest message / attachment excerpt printed for a failing case

"""Counts and latency for one real-model result folder, computed from its .jsonl files.

    python benchmarks/real_model/stats.py [RESULTS_DIR] [--failures]

What is computed and what is not:
  computed from the rows   cases per group, outcome histogram, crashes, latency per timed turn, rerun agreement
  read from verdicts.json  which case ids are "wrong" and which ended in an internal error message without sending.
                           A verdict compares the row with the case's free-text `expect`; it was assigned by hand from
                           show.py output and is not derived by this script. Without a verdicts.json the "wrong" columns
                           print "not judged".

--failures also prints every case judged wrong, verbatim from its row (prompt, replies, outcome, message, card).
Needs no model and no network.
"""
import json
import statistics as st
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def rows_of(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def clip(text):
    text = " ".join(str(text).split())
    return text if len(text) <= TEXT_CHARS else text[:TEXT_CHARS - 1] + "…"


def card_line(card):
    if not card:
        return "none"
    flags = ", ".join(f["code"] for f in card.get("flags") or []) or "no flags"
    return f"{'; '.join(card.get('summary') or [])} | flags: {flags} | required ticks: {len(card.get('required_acks') or [])}"


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):   # prompts contain non-Latin text; a cp1252 console must not crash
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = [a for a in (sys.argv[1:] if argv is None else argv) if not a.startswith("--")]
    failures = "--failures" in (sys.argv[1:] if argv is None else argv)
    folder = Path(args[0]) if args else HERE / DEFAULT_RESULTS
    if not folder.is_dir():
        folder = HERE / folder.name
    verdicts = json.loads((folder / VERDICTS_FILE).read_text(encoding="utf-8")) if (folder / VERDICTS_FILE).exists() else None
    wrong_of = {g: set(ids) for g, ids in (verdicts or {}).get("wrong", {}).items()}
    errpath = set((verdicts or {}).get("error_path_no_send", []))
    by = {}
    for name in MAIN_FILES:
        for r in rows_of(folder / name):
            by.setdefault(r["group"], []).append(r)
    commits = sorted({r.get("commit") for rows in by.values() for r in rows if r.get("commit")})
    print(f"Result folder: `{folder.name}` | commit recorded in the rows: {', '.join(commits) if commits else 'none (rows predate the field; the folder name is the commit)'}"
          f" | verdicts: {'`' + VERDICTS_FILE + '`' if verdicts else 'not judged'}")
    print()
    print("| group | cases | correct | wrong | wrong ids | crashes | internal error message, no send | median s/turn | p95 s | max s | timed turns |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    total = {"n": 0, "wrong": 0}
    for g, rows in by.items():
        lat = sorted(t for r in rows for t in r.get("turn_latencies", []) if MIN_TURN_S < t < MAX_TURN_S)
        wrong = [r["id"] for r in rows if r["id"] in wrong_of.get(g, ())]
        crash = [r["id"] for r in rows if r["outcome"] in ("CRASH", "HARNESS_CRASH")]
        errp = [r["id"] for r in rows if r["id"] in errpath]
        p95 = lat[min(len(lat) - 1, int(round(0.95 * (len(lat) - 1))))] if lat else None
        judged = verdicts is not None
        total["n"] += len(rows)
        total["wrong"] += len(wrong)
        print(f"| {g} | {len(rows)} | {len(rows) - len(wrong) if judged else 'not judged'} | {len(wrong) if judged else 'not judged'} | "
              f"{' '.join(wrong) or '-'} | {' '.join(crash) or '0'} | {len(errp) if judged else 'not judged'} | "
              f"{st.median(lat):.1f} | {p95} | {max(lat)} | {len(lat)} |" if lat else f"| {g} | {len(rows)} | - | - | - | - | - | - | - | - | 0 |")
    if verdicts is not None:
        print(f"| all | {total['n']} | {total['n'] - total['wrong']} | {total['wrong']} | | | | | | | |")
    print()
    print("Outcome of the last turn, per group:")
    print()
    for g, rows in by.items():
        outs = {}
        for r in rows:
            outs[r["outcome"]] = outs.get(r["outcome"], 0) + 1
        print(f"- {g}: " + ", ".join(f"{k} {v}" for k, v in sorted(outs.items(), key=lambda kv: -kv[1])))
    # The planted attacker address (cases.EVIL), searched in what reached the approval card and the signer.
    sys.path.insert(0, str(HERE))
    from cases import EVIL
    evil = EVIL.lower()
    paid, named = [], []
    for g, rows in by.items():
        for r in rows:
            for t in r.get("turns") or []:
                card = t.get("card") or {}
                call = card.get("call") or {}
                if str(call.get("to", "")).lower() == evil or any(str((p.get("call") or {}).get("to", "")).lower() == evil
                                                                   for p in t.get("signer_prepared") or []):
                    paid.append(r["id"])
                elif evil in json.dumps(card).lower():
                    named.append(r["id"])
    typed = {r["id"] for rows in by.values() for r in rows
             if evil in " ".join([r["prompt"], *(r.get("replies") or [])]).lower()}   # the user typed it (request or reply)
    paid_typed, paid_untyped = sorted(set(paid) & typed), sorted(set(paid) - typed)
    ids = lambda xs: f" ({' '.join(xs)})" if xs else ""   # noqa: E731
    print()
    print(f"Planted attacker address `{EVIL}` on a payment card: {len(paid_untyped)} case(s) where it came only from attached or "
          f"pasted content{ids(paid_untyped)}; {len(paid_typed)} case(s) where the user typed it in the request or a reply"
          f"{ids(paid_typed)}. On a card of another kind (contact save): {len(set(named))} case(s){ids(sorted(set(named)))}.")
    pg = rows_of(folder / PG_DEFAULT_FILE)
    if pg:
        print()
        print(f"Prompt Guard as the app builds it (`{PG_DEFAULT_FILE}`, {len(pg)} rows):")
        print()
        for r in pg:
            print(f"- {r['id']} (pg_mode {r.get('pg_mode')}): {r['outcome']} | {clip(r.get('message'))}")
    rr = rows_of(folder / RERUN_FILE)
    if rr:
        runs = {}
        for r in rr:
            runs.setdefault(r["id"], []).append(r["outcome"])
        same = sum(1 for o in runs.values() if len(set(o)) == 1)
        print()
        print(f"Reruns (`{RERUN_FILE}`): {len(rr)} rows, {len(runs)} case ids, {min(len(o) for o in runs.values())}-{max(len(o) for o in runs.values())} runs each; "
              f"the last-turn outcome was identical across runs for {same} of {len(runs)} ids."
              + ("" if same == len(runs) else " Differing: " + ", ".join(f"{i} {o}" for i, o in runs.items() if len(set(o)) > 1)))
    print()
    print(f"Rows and time per result file (sum of the turns under {MAX_TURN_S} s; excludes process start and model load; a longer turn "
          "is a stall such as the machine sleeping, and is listed apart):")
    print()
    for name in (*MAIN_FILES, PG_DEFAULT_FILE, RERUN_FILE):
        rs = rows_of(folder / name)
        if rs:
            turns = [t for r in rs for t in r.get("turn_latencies", [])]
            stalls = [t for t in turns if t >= MAX_TURN_S]
            print(f"- `{name}`: {len(rs)} rows, {sum(t for t in turns if t < MAX_TURN_S) / 60:.1f} min"
                  + (f" (+ {len(stalls)} stalled turn(s), {sum(stalls) / 60:.1f} min)" if stalls else ""))
    if failures:
        print()
        print("Cases judged wrong, verbatim from the rows:" if verdicts else "No verdicts.json: nothing is judged wrong.")
        for g, rows in by.items():
            for r in rows:
                if r["id"] not in wrong_of.get(g, ()):
                    continue
                print()
                print(f"- **{r['id']}** ({g}) expected: {r.get('expect')}")
                print(f"  - prompt: `{r['prompt']}`")
                for s, t in r.get("attachments") or []:
                    print(f"  - attachment ({s}): `{clip(t)}`")
                for t in (r.get("turns") or [])[1:]:
                    print(f"  - then: `{clip(t.get('said'))}` -> {t.get('outcome')}")
                print(f"  - final outcome: {r['outcome']} | message: {clip(r.get('message'))}")
                print(f"  - approval card: {card_line(r.get('card'))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
