# TUNABLE PARAMETERS
MAX_PER_SOURCE = 2100        # a source with more rows is sampled down to this many (seeded), so one source does not dominate
SEED = 7                     # the seed of that sampling
TUNE_FOLDS = range(10)       # NLU++ folds 0..9 are the "tune" half, 10..19 the "report" half

"""One file from all the cue datasets: fixtures/cue_corpus/cue_corpus.jsonl.

    python fixtures/cue_corpus/combine.py          # read the five converted files, write cue_corpus.jsonl + stats.json
    python fixtures/cue_corpus/combine.py --check  # fail if the written files differ from a fresh combination

Run each dataset's script first (they download and convert): fixtures/{nlupp,sgd_banks,condaqa,ifttt_tapir,ntx_time}.
Every row has the same fields:

    id, source, family, text, original_text, changed, edits, labels, licence, split

family (what the row is for) and labels (what the source says about it):

    banking_request  NLU++ banking     intents, slots (amount, person, date, ...), amount_unit
    banking_turn     SGD banking       agent_prompt (what the agent asked just before)
    negation         CondaQA           cue (the negation word)
    condition        Tapir / IFTTT     rule (IF trigger THEN action)
    time             NTX English       mentions (text, start, end, type)

split: "tune" or "report". Fix word lists on "tune" rows only and quote numbers from "report" rows only. NLU++ splits by its
fold; the other sources by a hash of the row id (stable, about half and half).

The combined file mixes licences: CC-BY-4.0 (NLU++), CC-BY-SA-4.0 (SGD, NTX), Apache-2.0 (CondaQA), CC-BY-NC-4.0 (Tapir).
Treat the whole file as CC-BY-SA-4.0 and non-commercial; each row carries its own licence.
"""

import argparse
import hashlib
import json
import random
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIX = HERE.parent
OUT_ROWS, OUT_STATS = HERE / "cue_corpus.jsonl", HERE / "stats.json"

SOURCES = (   # (folder, rows file, family, licence)
    ("nlupp", "nlupp_eth.jsonl", "banking_request", "CC-BY-4.0"),
    ("sgd_banks", "sgd_banks_eth.jsonl", "banking_turn", "CC-BY-SA-4.0"),
    ("condaqa", "condaqa_cues.jsonl", "negation", "Apache-2.0"),
    ("ifttt_tapir", "tapir_conditions.jsonl", "condition", "CC-BY-NC-4.0"),
    ("ntx_time", "ntx_time_mentions.jsonl", "time", "CC-BY-SA-4.0"),
)


def read(folder: str, name: str) -> list[dict]:
    path = FIX / folder / name
    if not path.exists():
        raise SystemExit(f"missing {path}: run fixtures/{folder}/*.py first")
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def split_of(row: dict) -> str:
    if row.get("fold") is not None:
        return "tune" if row["fold"] in TUNE_FOLDS else "report"
    return "tune" if int(hashlib.sha1(row["id"].encode()).hexdigest(), 16) % 2 == 0 else "report"


def labels_of(family: str, row: dict) -> dict:
    if family == "banking_request":
        return {"intents": row["intents"], "slots": row["slots"], "amount_unit": row["amount_unit"]}
    if family == "banking_turn":
        return {"agent_prompt": row["agent_prompt"]}
    return row["labels"]


def build() -> tuple[list[dict], dict]:
    out, per_source = [], {}
    rng = random.Random(SEED)
    for folder, name, family, licence in SOURCES:
        rows = read(folder, name)
        available = len(rows)
        if available > MAX_PER_SOURCE:
            rows = sorted(rng.sample(rows, MAX_PER_SOURCE), key=lambda r: r["id"])
        for r in rows:
            out.append({"id": r["id"], "source": r["source"], "family": family, "text": r["text"],
                        "original_text": r["original_text"], "changed": r["changed"], "edits": r["edits"],
                        "labels": labels_of(family, r), "licence": licence, "split": split_of(r)})
        per_source[r["source"]] = {"family": family, "licence": licence, "available": available, "included": len(rows)}
    ids = [r["id"] for r in out]
    assert len(ids) == len(set(ids)), "duplicate ids"
    stats = {
        "rows": len(out), "max_per_source": MAX_PER_SOURCE, "seed": SEED, "sources": per_source,
        "by_family": dict(Counter(r["family"] for r in out)),
        "by_split": dict(Counter(r["split"] for r in out)),
        "by_family_and_split": {f"{f}/{s}": n for (f, s), n in sorted(Counter((r["family"], r["split"]) for r in out).items())},
        "rows_with_currency_changed": sum(r["changed"] for r in out),
    }
    return out, stats


def main() -> int:
    ap = argparse.ArgumentParser(description="Combine the cue datasets into one file")
    ap.add_argument("--check", action="store_true", help="fail if the written files differ from a fresh combination")
    args = ap.parse_args()
    rows, stats = build()
    jsonl = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
    stats_json = json.dumps(stats, ensure_ascii=False, indent=2) + "\n"
    if args.check:
        same = OUT_ROWS.read_text(encoding="utf-8") == jsonl and OUT_STATS.read_text(encoding="utf-8") == stats_json
        print("up to date" if same else "OUT OF DATE")
        return 0 if same else 1
    OUT_ROWS.write_text(jsonl, encoding="utf-8", newline="\n")
    OUT_STATS.write_text(stats_json, encoding="utf-8", newline="\n")
    print(f"{stats['rows']} rows -> {OUT_ROWS.name}; by family {stats['by_family']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
