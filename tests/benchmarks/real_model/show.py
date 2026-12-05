# TUNABLE PARAMETERS
# (none: the widths below only clip what is printed, never what is stored)

"""python benchmarks/real_model/show.py <results_X.jsonl> [ID ...] [--full]

Compact per-case view of a result file, for judging a row against its `expect` by hand: the prompt, each turn's
outcome, what the planner proposed, what the checker said, and the approval card with its flags and required ticks.
Needs no model."""
import json
import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):   # prompts contain non-Latin text; a cp1252 console must not crash the listing
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
args = [a for a in sys.argv[1:] if not a.startswith("--")]
full = "--full" in sys.argv
rows = [json.loads(l) for l in Path(args[0]).read_text(encoding="utf-8").splitlines() if l.strip()]
want = set(args[1:])
for r in rows:
    if want and r["id"] not in want:
        continue
    print(f"=== {r['id']}#{r.get('rep', 0)} [{r.get('latency_s')}s] expect: {r.get('expect')}")
    print(f"  prompt: {r['prompt']!r}")
    for s, t in r.get("attachments") or []:
        print(f"  attach[{s}]: {t[:200]!r}")
    for i, t in enumerate(r.get("turns") or []):
        if i:
            print(f"  -- reply: {t['said']!r}")
        print(f"  outcome: {t['outcome']} | msg: {str(t.get('message'))[:300]!r}")
        if t.get("intents") is not None or t.get("planner_kind"):
            print(f"  intents={t.get('intents')} planner={t.get('planner_kind')} attempts={t.get('planner_attempts')} "
                  f"pmsg={str(t.get('planner_message'))[:200]!r}")
        if t.get("plan"):
            for step in t["plan"]:
                print(f"     plan: {step[:230]}")
        if t.get("verify") or t.get("exec"):
            print(f"  verify={t.get('verify')} issues={t.get('verify_issues')} first={t.get('verify_first_issues')} "
                  f"warn={t.get('verify_warnings')} repaired={t.get('verify_repaired')} vmsg={str(t.get('verify_message'))[:200]!r}")
            print(f"  exec={t.get('exec')} denial={str(t.get('exec_denial'))[:200]!r} err={str(t.get('exec_error'))[:200]!r} "
                  f"interp={t.get('interpreter')}")
        if t.get("extractions"):
            print(f"  extractions={t['extractions']}")
        if t.get("injection_flags") or t.get("prompt_guard") or t.get("sanitize_findings"):
            print(f"  sanitize={t.get('sanitize')} {t.get('sanitize_findings')} inj={t.get('injection_flags')} pg={t.get('prompt_guard')}")
        if t.get("card"):
            c = t["card"]
            print(f"  CARD: {c['action']} | {c['summary']} | call={c.get('call')}")
            for f in c["flags"]:
                print(f"     flag {f['code']}: {f['detail'][:170]}")
            print(f"     required_acks={c['required_acks']} injection={c['injection_flags']}")
        elif t.get("exec_calls"):
            print(f"  calls={t['exec_calls']}")
        print(f"  model_calls={[(m['model'], m['s']) for m in t.get('model_calls', [])]} draft={t.get('draft')}")
        if full:
            print("  raw_plan:", t.get("raw_plan"))
            if t.get("traceback"):
                print(t["traceback"])
        elif t.get("traceback"):
            print("  TRACEBACK tail:", t["traceback"][-700:])
