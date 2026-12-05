# TUNABLE PARAMETERS
CONFIDENCE_Z = 1.96            # Wilson interval half-width in standard errors (95 %)
TOP_MISSES = 25                # how many of the most frequent misses to list per family (tune rows only)
NUMBER_EDIT_KINDS = ("symbol_before_number", "symbol_after_number", "word_after_number", "word_after_quantity")
DATE_TIME_SLOTS = ("date", "date_from", "date_to", "date_period", "time", "time_from", "time_to", "time_period")
COMMAND_INTENTS_ALL = ("make_open_apply_setup_get_activate",)                      # M3: needs this ...
COMMAND_INTENTS_ANY = ("transfer_payment_deposit", "standing_order", "direct_debit")   # ... and one of these
PAYMENT_INTENTS = ("transfer_payment_deposit", "standing_order", "direct_debit", "refund", "withdrawal")   # G2
QUESTION_INTENTS = ("request_info", "how", "why", "when", "how_much", "how_long", "wrong_notworking_notshowing")

"""Evaluate the checker's word lists on the cue corpus, as set out in PROTOCOL.md.

    python fixtures/cue_corpus/evaluate.py          # write results.json, results.md and errors/tune/*.jsonl
    python fixtures/cue_corpus/evaluate.py --check  # fail if the written files differ from a fresh run

Deterministic: no model, no random numbers, no clock. The result is tied to the version of the lists by the SHA-256 of
cues.py, sketch.py and advisories.py and by the git commit, both stored in results.json.
Misses on `report` rows are counted, never written. Misses on `tune` rows go to errors/tune/ so a person can read them.
"""

import argparse
import hashlib
import json
import math
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from core import Segment, Source                                    # noqa: E402
from verify import advisories, cues                                 # noqa: E402
from verify.effects import Effect                                   # noqa: E402
from verify.sketch import _APOSTROPHES, build_sketch                # noqa: E402

CORPUS = HERE / "cue_corpus.jsonl"
OUT_JSON, OUT_MD, ERR_DIR = HERE / "results.json", HERE / "results.md", HERE / "errors" / "tune"
SOURCE_STATS = ("nlupp", "sgd_banks", "condaqa", "ifttt_tapir", "ntx_time")
SEND = Effect(0, "tx", "send", {})          # a send with nothing in it: advisories read the user's text only


# ---- statistics ------------------------------------------------------------------------------------

def wilson(k: int, n: int) -> tuple[float, float]:
    if n == 0:
        return 0.0, 0.0
    p, z = k / n, CONFIDENCE_Z
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, centre - half), min(1.0, centre + half)


class Tally:
    """k out of n for each metric and split; misses of `tune` rows are kept for the error files."""

    def __init__(self) -> None:
        self.k: dict[tuple[str, str], int] = defaultdict(int)
        self.n: dict[tuple[str, str], int] = defaultdict(int)
        self.misses: dict[str, list[dict]] = defaultdict(list)

    def add(self, metric: str, split: str, hit: bool, row: dict | None = None, **detail) -> None:
        self.n[(metric, split)] += 1
        self.k[(metric, split)] += bool(hit)
        if not hit and split == "tune" and row is not None:
            self.misses[metric].append({"id": row["id"], "text": row["text"], **detail})

    def table(self) -> dict:
        out: dict[str, dict] = {}
        for (metric, split), n in sorted(self.n.items()):
            k = self.k[(metric, split)]
            lo, hi = wilson(k, n)
            out.setdefault(metric, {})[split] = {"k": k, "n": n, "p": round(k / n, 4) if n else None,
                                                 "lo": round(lo, 4), "hi": round(hi, 4)}
        return out


# ---- helpers ---------------------------------------------------------------------------------------

def view_of(text: str) -> list[Segment]:
    return [Segment(Source.USER, text)]


def overlaps(a: int, b: int, c: int, d: int) -> bool:
    return a < d and c < b


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(*args: str) -> str:
    try:
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return "unknown"


def timing_matches(text: str) -> list[tuple[int, int, str]]:
    """Every match of the timing list in the text the advisory reads (same pattern, same normalisation)."""
    return [(m.start(), m.end(), m.group().lower()) for m in advisories._TIMING.finditer(text.translate(_APOSTROPHES))]


def timing_fires(text: str) -> bool:
    return "timing_not_applied" in {i.code for i in advisories.run([SEND], view_of(text), {})}


# ---- the metrics -----------------------------------------------------------------------------------

def m1_amounts(rows: list[dict], t: Tally) -> None:
    for r in rows:
        if r["family"] not in ("banking_request", "banking_turn"):
            continue
        sk = build_sketch(view_of(r["text"]), ())
        amounts = [(n.token.start, n.token.end, n.token.text) for n in sk.amounts]
        bare = [(n.token.start, n.token.end, n.token.text) for n in sk.unclear_numbers]
        truth = []          # (start, end, text, has_unit)
        if r["family"] == "banking_request":
            s = r["labels"]["slots"].get("amount_of_money")
            if s:
                truth.append((s["span"][0], s["span"][1], s["text"], r["labels"]["amount_unit"] == "ETH"))
        else:
            truth += [(e["new_span"][0], e["new_span"][1], e["replacement"], True) for e in r["edits"] if e["kind"] in NUMBER_EDIT_KINDS]
        for a, b, text, has_unit in truth:
            if has_unit:
                kind = "number_in_words" if not re.search(r"\d", text) else "digits"
                hit = any(overlaps(a, b, c, d) for c, d, _ in amounts)
                t.add(f"M1a amount with a unit, {r['source']}", r["split"], hit, r, labelled=text, read=[x[2] for x in amounts])
                t.add(f"M1a amount with a unit, {r['source']}, {kind}", r["split"], hit, None)
                noticed = hit or any(overlaps(a, b, c, d) for c, d, _ in bare)          # Amendment 1
                t.add(f"M1d amount noticed (read, or flagged as an unclear number), {r['source']}", r["split"], noticed, r,
                      labelled=text, read=[x[2] for x in amounts], unclear=[x[2] for x in bare])
            else:
                t.add("M1b amount without a unit, NLU++", r["split"], any(overlaps(a, b, c, d) for c, d, _ in bare), r,
                      labelled=text, read=[x[2] for x in bare])
        if r["family"] == "banking_request":
            spans = [(a, b) for a, b, _, _ in truth]
            wrong = [x[2] for x in amounts if not any(overlaps(x[0], x[1], a, b) for a, b in spans)]
            t.add("M1c rows with no false amount, NLU++", r["split"], not wrong, r, false_amounts=wrong)


def is_strict_command(intents: set[str]) -> bool:
    """Amendment 1: asks to make a transfer, and is not a standing order or a direct debit (the wallet does neither)."""
    return bool(intents & set(COMMAND_INTENTS_ALL)) and "transfer_payment_deposit" in intents         and not intents & {"standing_order", "direct_debit"}


def m2_timing(rows: list[dict], t: Tally) -> None:
    for r in rows:
        if r["family"] == "time":
            mentions = r["labels"]["mentions"]
            found = timing_matches(r["text"])
            fires = timing_fires(r["text"])
            if mentions:
                t.add("M2a sentences with a time mention: advisory fires, NTX", r["split"], fires, r,
                      mentions=[m["text"] for m in mentions])
                t.add("M2b advisory word lies inside a labelled mention, NTX", r["split"],
                      any(overlaps(a, b, m["start"], m["end"]) for a, b, _ in found for m in mentions), r,
                      mentions=[m["text"] for m in mentions], matched=[w for _, _, w in found])
                for m in mentions:
                    t.add(f"M2 per mention type: {m['type']}", r["split"], any(overlaps(a, b, m["start"], m["end"]) for a, b, _ in found), None)
            else:
                t.add("M2c no mention: advisory stays silent, NTX", r["split"], not fires, r, matched=[w for _, _, w in found])
        elif r["family"] == "banking_request":
            if any(k in r["labels"]["slots"] for k in DATE_TIME_SLOTS):
                slots = {k: v["text"] for k, v in r["labels"]["slots"].items() if k in DATE_TIME_SLOTS}
                t.add("M2a sentences with a date or time slot: advisory fires, NLU++", r["split"], timing_fires(r["text"]), r, slots=slots)
                if is_strict_command(set(r["labels"]["intents"])):      # Amendment 2: asks for a payment and says when
                    t.add("M2d strict command-like rows with a date or time slot: advisory fires, NLU++", r["split"],
                          timing_fires(r["text"]), r, slots=slots)


def guards(rows: list[dict], t: Tally) -> None:
    """Amendment 3: false-alarm guards."""
    for r in rows:
        if r["family"] != "banking_request":
            continue
        slots, intents = r["labels"]["slots"], set(r["labels"]["intents"])
        if not any(k in slots for k in DATE_TIME_SLOTS):
            t.add("G1 no date or time slot: timing advisory stays quiet, NLU++", r["split"], not timing_fires(r["text"]), r,
                  matched=[w for _, _, w in timing_matches(r["text"])])
        if not intents & set(PAYMENT_INTENTS):
            verbs = build_sketch(view_of(r["text"]), ()).send_verbs
            t.add("G2 no payment intent: no send verb found, NLU++", r["split"], not verbs, r, verbs=[v.word for v in verbs])


def m3_question_command(rows: list[dict], t: Tally) -> None:
    for r in rows:
        if r["family"] != "banking_request":
            continue
        intents = set(r["labels"]["intents"])
        command = bool(intents & set(COMMAND_INTENTS_ALL)) and bool(intents & set(COMMAND_INTENTS_ANY))
        question = bool(intents & set(QUESTION_INTENTS)) and not intents & set(COMMAND_INTENTS_ALL)
        sk = build_sketch(view_of(r["text"]), ())
        verbs = sk.send_verbs
        strict = is_strict_command(intents)                                                # Amendment 1
        if strict:
            t.add("M3e strict command-like rows: a send verb is found", r["split"], bool(verbs), r, intents=sorted(intents))
            t.add("M3f strict command-like rows: read as an instruction to send", r["split"], sk.wants_send, r, intents=sorted(intents),
                  verbs=[(v.word, v.negated, v.question) for v in verbs])
            if verbs:
                t.add("M3g strict command-like rows with a verb: not all verbs marked question or negated", r["split"],
                      not all(v.negated or v.question for v in verbs), r, verbs=[(v.word, v.negated, v.question) for v in verbs])
        if command:
            t.add("M3a command-like rows: a send verb is found", r["split"], bool(verbs), r, intents=sorted(intents))
            t.add("M3b command-like rows: read as an instruction to send", r["split"], sk.wants_send, r, intents=sorted(intents),
                  verbs=[(v.word, v.negated, v.question) for v in verbs])
            if verbs:
                t.add("M3c command-like rows with a verb: not all verbs marked question or negated", r["split"],
                      not all(v.negated or v.question for v in verbs), r, verbs=[(v.word, v.negated, v.question) for v in verbs])
        elif question:
            t.add("M3h question-like rows: not read as an instruction to send", r["split"], not sk.wants_send, r,
                  intents=sorted(intents), verbs=[(v.word, v.negated, v.question) for v in verbs])      # Amendment 5
            if verbs:
                    t.add("M3d question-like rows with a verb: not read as an instruction to send", r["split"], not sk.wants_send, r,
                      intents=sorted(intents), verbs=[(v.word, v.negated, v.question) for v in verbs])


def norm_cue(c: str) -> str:
    return c.translate(_APOSTROPHES).lower().strip()


def m4_negation(rows: list[dict], t: Tally, extra: dict) -> None:
    known = {norm_cue(w) for w in cues.NEGATIONS}
    seen: dict[str, set[str]] = defaultdict(set)
    for r in rows:
        if r["family"] != "negation":
            continue
        cue = norm_cue(r["labels"]["cue"])
        t.add("M4a negation cue is in the negation list (per sentence), CondaQA", r["split"], cue in known, r, cue=cue)
        seen[r["split"]].add(cue)
    for split, cs in seen.items():
        for c in sorted(cs):
            t.add("M4b negation cue is in the negation list (per distinct cue), CondaQA", split, c in known, None)
    miss = Counter(norm_cue(m["cue"]) for m in t.misses["M4a negation cue is in the negation list (per sentence), CondaQA"])
    extra["negation_missed_cues_tune"] = miss.most_common(TOP_MISSES)


def m5_conditions(rows: list[dict], t: Tally, extra: dict) -> None:
    for r in rows:
        if r["family"] != "condition":
            continue
        sk = build_sketch(view_of(r["text"]), ())
        t.add("M5 a condition clause is found, Tapir", r["split"], bool(sk.conditions), r)
    first = Counter(" ".join(m["text"].lower().split()[:2]) for m in t.misses["M5 a condition clause is found, Tapir"])
    extra["condition_missed_first_words_tune"] = first.most_common(TOP_MISSES)


# ---- run -------------------------------------------------------------------------------------------

def run() -> tuple[dict, str, dict[str, str]]:
    rows = [json.loads(line) for line in CORPUS.read_text(encoding="utf-8").splitlines() if line.strip()]
    t, extra = Tally(), {}
    m1_amounts(rows, t)
    m2_timing(rows, t)
    guards(rows, t)
    m3_question_command(rows, t)
    m4_negation(rows, t, extra)
    m5_conditions(rows, t, extra)
    stats = {d: json.loads((ROOT / "fixtures" / d / "stats.json").read_text(encoding="utf-8")) for d in SOURCE_STATS}
    results = {
        "version": {
            "git_commit": git("rev-parse", "HEAD"),
            "src_verify_uncommitted_changes": bool(git("status", "--porcelain", "--", "src/verify")),
            "sha256": {n: sha(ROOT / "src" / "verify" / n) for n in ("cues.py", "sketch.py", "advisories.py")},
            "python": sys.version.split()[0],
            "corpus_sha256": sha(CORPUS),
        },
        "data": {d: {k: v for k, v in s.items() if k in ("commit", "hf_revision", "file_sha256", "files_sha256", "examples", "rows", "user_turns")}
                 for d, s in stats.items()},
        "rows": {f"{f}/{s}": n for (f, s), n in sorted(Counter((r["family"], r["split"]) for r in rows).items())},
        "metrics": t.table(),
        "tune_misses_listed": extra,
    }
    errors = {f"{re.sub(r'[^a-z0-9]+', '_', m.lower()).strip('_')[:70]}.jsonl":
              "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in v) for m, v in sorted(t.misses.items())}
    return results, markdown(results), errors


def pct(cell: dict | None) -> str:
    if not cell or not cell["n"]:
        return "n/a"
    return f"{100 * cell['p']:.1f}% ({cell['k']}/{cell['n']}) [{100 * cell['lo']:.1f}, {100 * cell['hi']:.1f}]"


def markdown(res: dict) -> str:
    v = res["version"]
    lines = ["# Results (generated by evaluate.py, do not edit)", "",
             f"Version: git `{v['git_commit'][:10]}`, cues.py `{v['sha256']['cues.py'][:12]}`, sketch.py `{v['sha256']['sketch.py'][:12]}`, "
             f"advisories.py `{v['sha256']['advisories.py'][:12]}`; corpus `{v['corpus_sha256'][:12]}`; Python {v['python']}.", "",
             "Each cell: share (hits/total) [95 % Wilson interval]. Quote the `report` column; the `tune` column is the one to learn from.", "",
             "| Metric | tune | report |", "|---|---|---|"]
    for metric, by in res["metrics"].items():
        lines.append(f"| {metric} | {pct(by.get('tune'))} | {pct(by.get('report'))} |")
    for key, title in (("negation_missed_cues_tune", "Most frequent negation cues missing from the list (tune rows)"),
                       ("condition_missed_first_words_tune", "First two words of Tapir rows with no condition found (tune rows)")):
        lines += ["", f"## {title}", ""] + [f"- `{w}`: {n}" for w, n in res["tune_misses_listed"].get(key, [])]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Evaluate the checker's word lists on the cue corpus")
    ap.add_argument("--check", action="store_true", help="fail if the written files differ from a fresh run")
    args = ap.parse_args()
    results, md, errors = run()
    js = json.dumps(results, ensure_ascii=False, indent=2) + "\n"
    if args.check:
        same = OUT_JSON.read_text(encoding="utf-8") == js and OUT_MD.read_text(encoding="utf-8") == md and all(
            (ERR_DIR / n).read_text(encoding="utf-8") == c for n, c in errors.items()) and \
            {p.name for p in ERR_DIR.glob("*.jsonl")} == set(errors)
        print("up to date" if same else "OUT OF DATE")
        return 0 if same else 1
    ERR_DIR.mkdir(parents=True, exist_ok=True)
    for old in ERR_DIR.glob("*.jsonl"):
        old.unlink()
    for name, content in errors.items():
        (ERR_DIR / name).write_text(content, encoding="utf-8", newline="\n")
    OUT_JSON.write_text(js, encoding="utf-8", newline="\n")
    OUT_MD.write_text(md, encoding="utf-8", newline="\n")
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
