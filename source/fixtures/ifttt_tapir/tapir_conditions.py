# TUNABLE PARAMETERS
HF_REVISION = "4ec77ed8a93fa8122a4d7476df8c3dde21a33061"   # MattiaL/tapir-cleaned-top90, the revision the data is pinned to
FILE = "tapir_data_cleaned_scored_top90_2.json"

"""Tapir (IFTTT recipes): written if-then rules, with the trigger and the action.

    python fixtures/ifttt_tapir/tapir_conditions.py          # download if missing, extract, write tapir_conditions.jsonl + stats.json
    python fixtures/ifttt_tapir/tapir_conditions.py --check  # fail if the written files differ from a fresh extraction

Source: `MattiaL/tapir-cleaned-top90` on Hugging Face, a cleaned instruction-tuning version of the IFTTT recipe corpus
(Quirk et al., ACL 2015; cleaned by the Tapir authors, arXiv:2310.15024). Licence CC-BY-NC-4.0: non-commercial use only.
Each row's `text` is the natural-language description of a rule ("If your SpotCam detects motion, then make your Lifx
blink"), `labels.rule` the structured `IF trigger THEN action` form. Nothing is edited (`changed` is always false).

What it is for: how people word a condition ("if", "when", "whenever", "as soon as", "once", "unless", ...), to measure how many
of them the checker's condition clause finder (cues.CONDITION_CUES) recognises. The domain is smart-home devices, not money: it
says nothing about balance comparisons ("above 2 ETH").
"""

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
RAW_DIR = HERE.parents[1].parent / "datasets_untrusted" / "tapir"
URL = f"https://huggingface.co/datasets/MattiaL/tapir-cleaned-top90/resolve/{HF_REVISION}/{FILE}"
RAW = RAW_DIR / FILE
OUT_ROWS, OUT_STATS = HERE / "tapir_conditions.jsonl", HERE / "stats.json"
SOURCE = "Tapir IFTTT"


def ensure_downloaded() -> None:
    if not RAW.exists():
        RAW_DIR.mkdir(parents=True, exist_ok=True)
        print(f"downloading {URL}", file=sys.stderr)
        with urllib.request.urlopen(URL, timeout=120) as r:
            RAW.write_bytes(r.read())


def build() -> tuple[list[dict], dict]:
    ensure_downloaded()
    seen: dict[str, str] = {}
    for r in json.loads(RAW.read_text(encoding="utf-8")):
        text = " ".join(r["input"].split())      # collapse stray whitespace only
        if text:
            seen.setdefault(text, r["output"])
    rows = [{"id": f"tapir-{i}", "source": SOURCE, "text": t, "original_text": t, "changed": False, "edits": [],
             "labels": {"rule": rule}} for i, (t, rule) in enumerate(seen.items())]
    stats = {"source": SOURCE, "licence": "CC-BY-NC-4.0 (non-commercial)", "hf_revision": HF_REVISION, "file": FILE,
             "file_sha256": hashlib.sha256(RAW.read_bytes()).hexdigest(), "rows": len(rows)}
    return rows, stats


def main() -> int:
    ap = argparse.ArgumentParser(description="Tapir / IFTTT conditional rule descriptions")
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
    print(f"{stats['rows']} rule descriptions -> {OUT_ROWS.name}, {OUT_STATS.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
