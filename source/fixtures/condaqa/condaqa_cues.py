# TUNABLE PARAMETERS
COMMIT = "bd4857f1f2819937f1505925ad8c809544e8e5ef"   # AbhilashaRavichander/CondaQA, the commit the data is pinned to
SPLITS = ("train", "dev", "test")

"""CondaQA: sentences that contain a negation cue, with the cue.

    python fixtures/condaqa/condaqa_cues.py          # download if missing, extract, write condaqa_cues.jsonl + stats.json
    python fixtures/condaqa/condaqa_cues.py --check  # fail if the written files differ from a fresh extraction

Source: CondaQA (Ravichander et al., EMNLP 2022, arXiv:2211.00295), Apache-2.0. Every item is a Wikipedia passage in which
one sentence carries a negation cue ("not", "never", "without", "unable", ...), annotated by crowdworkers. Here each
distinct (sentence, cue) pair becomes one row: `text` is the sentence, `labels.cue` the cue. Nothing is edited, so
`changed` is always false. The questions and edited passages of CondaQA are not used.

What it is for: the lexicon of negation cues people use, to measure how many the checker's negation list (cues.NEGATIONS)
knows. The sentences are encyclopaedic, not payment requests: they say nothing about whether "don't send" is understood.
"""

import argparse
import hashlib
import json
import sys
import urllib.request
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
RAW_DIR = HERE.parents[1].parent / "datasets_untrusted" / "condaqa"
BASE_URL = f"https://raw.githubusercontent.com/AbhilashaRavichander/CondaQA/{COMMIT}/data"
OUT_ROWS, OUT_STATS = HERE / "condaqa_cues.jsonl", HERE / "stats.json"
SOURCE = "CondaQA"


def raw_path(split: str) -> Path:
    return RAW_DIR / f"condaqa_{split}.json"


def ensure_downloaded() -> None:
    for split in SPLITS:
        if not raw_path(split).exists():
            RAW_DIR.mkdir(parents=True, exist_ok=True)
            print(f"downloading condaqa_{split}.json", file=sys.stderr)
            with urllib.request.urlopen(f"{BASE_URL}/condaqa_{split}.json", timeout=120) as r:
                raw_path(split).write_bytes(r.read())


def build() -> tuple[list[dict], dict]:
    ensure_downloaded()
    seen: dict[tuple[str, str], str] = {}
    for split in SPLITS:
        for line in raw_path(split).read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                seen.setdefault((r["original sentence"].strip(), r["original cue"].strip()), split)
    rows = []
    for i, ((sentence, cue), split) in enumerate(sorted(seen.items(), key=lambda kv: (kv[1], kv[0]))):
        rows.append({"id": f"condaqa-{i}", "source": SOURCE, "text": sentence, "original_text": sentence, "changed": False,
                     "edits": [], "labels": {"cue": cue, "condaqa_split": split}})
    cues = Counter(r["labels"]["cue"].lower() for r in rows)
    stats = {
        "source": SOURCE, "licence": "Apache-2.0", "commit": COMMIT,
        "files_sha256": {s: hashlib.sha256(raw_path(s).read_bytes()).hexdigest() for s in SPLITS},
        "rows": len(rows), "distinct_cues": len(cues), "cue_counts": dict(cues.most_common()),
    }
    return rows, stats


def main() -> int:
    ap = argparse.ArgumentParser(description="CondaQA negation-cue sentences")
    ap.add_argument("--check", action="store_true", help="fail if the written files differ from a fresh extraction")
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
    print(f"{stats['rows']} sentences, {stats['distinct_cues']} distinct cues -> {OUT_ROWS.name}, {OUT_STATS.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
