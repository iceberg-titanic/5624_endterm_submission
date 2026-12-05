# TUNABLE PARAMETERS
HF_REVISION = "9ff952bb5e1099dc4705173ad57aabb4ad885137"   # tellarin-ai/ntx_llm_instructions, the revision the data is pinned to
FILE = "ntxt-EN-t.jsonl"                                   # English time-expression part
QUERY_MARKER = "what is the output result?\n\n"            # the sentence to analyse follows this line in `inputs`

"""NTX (English time expressions): sentences with the date/time words in them, and where.

    python fixtures/ntx_time/ntx_time_mentions.py          # download if missing, extract, write ntx_time_mentions.jsonl + stats.json
    python fixtures/ntx_time/ntx_time_mentions.py --check  # fail if the written files differ from a fresh extraction

Source: NTX (Almasian et al.-style multilingual temporal/numerical expression data, Tellarin AI), the Aya-format copy on
Hugging Face, CC-BY-SA-4.0. Each source item is an instruction prompt; the sentence is the text after the last
"what is the output result?" line, and the answer lists each time mention with its text, character offsets and type
("tomorrow", 13-21, datetimeV2.date). Here each distinct sentence is one row: `text` the sentence, `labels.mentions` the
mentions. Nothing is edited (`changed` is always false). The script checks that every offset pair selects the labelled text.

What it is for: how people say when ("tomorrow", "next Friday", "every week", "in 2 hours"), to measure how many the
checker's timing list (cues.TIMING_CUES) notices. The sentences are not payment requests.
"""

import argparse
import hashlib
import json
import sys
import urllib.request
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
RAW_DIR = HERE.parents[1].parent / "datasets_untrusted" / "ntx"
URL = f"https://huggingface.co/datasets/tellarin-ai/ntx_llm_instructions/resolve/{HF_REVISION}/{FILE}"
RAW = RAW_DIR / FILE
OUT_ROWS, OUT_STATS = HERE / "ntx_time_mentions.jsonl", HERE / "stats.json"
SOURCE = "NTX time"


def ensure_downloaded() -> None:
    if not RAW.exists():
        RAW_DIR.mkdir(parents=True, exist_ok=True)
        print(f"downloading {URL}", file=sys.stderr)
        with urllib.request.urlopen(URL, timeout=120) as r:
            RAW.write_bytes(r.read())


def build() -> tuple[list[dict], dict]:
    ensure_downloaded()
    seen: dict[str, list[dict]] = {}
    for line in RAW.read_text(encoding="utf-8").splitlines():
        item = json.loads(line)
        i = item["inputs"].rfind(QUERY_MARKER)
        if i < 0:
            raise AssertionError("sentence marker not found in an item")
        sentence = item["inputs"][i + len(QUERY_MARKER):].strip()
        mentions = []
        for m in json.loads("{" + item["targets"] + "}")["Results"]:
            start, end = m["Start"], m["End"]
            if sentence[start:end + 1].lower() == m["Text"].lower():   # NTX ends are inclusive in some items
                end += 1
            assert sentence[start:end].lower() == m["Text"].lower(), f"offsets do not select the mention: {sentence!r} {m['Text']!r}"
            mentions.append({"text": sentence[start:end], "start": start, "end": end,
                             "type": m.get("TypeName") or m["Typename"]})   # the source spells the key both ways (3 items)
        seen.setdefault(sentence, mentions)
    rows = [{"id": f"ntx-time-{i}", "source": SOURCE, "text": s, "original_text": s, "changed": False, "edits": [],
             "labels": {"mentions": m}} for i, (s, m) in enumerate(seen.items())]
    types = Counter(x["type"] for r in rows for x in r["labels"]["mentions"])
    stats = {"source": SOURCE, "licence": "CC-BY-SA-4.0", "hf_revision": HF_REVISION, "file": FILE,
             "file_sha256": hashlib.sha256(RAW.read_bytes()).hexdigest(), "rows": len(rows),
             "rows_without_mention": sum(not r["labels"]["mentions"] for r in rows), "mention_types": dict(types.most_common())}
    return rows, stats


def main() -> int:
    ap = argparse.ArgumentParser(description="NTX English time-expression sentences")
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
    print(f"{stats['rows']} sentences -> {OUT_ROWS.name}, {OUT_STATS.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
