# TUNABLE PARAMETERS
HF_REVISION = "20c80c4e0b2f14f397e1bc0ee8947d40ababd2c4"   # vidhikatkoria/SGD_Banks, the revision the data is pinned to
PARQUET = "data/train-00000-of-00001-7a3602b0aeb4b167.parquet"
USER_SPEAKER = 0                                          # `speaker` value of a user response in this file (0 = user, 1 = agent)

"""SGD banking: what the user typed, with the currency changed to ETH and nothing else changed.

    python fixtures/sgd_banks/sgd_banks_to_eth.py          # download if missing, convert, write sgd_banks_eth.jsonl + stats.json
    python fixtures/sgd_banks/sgd_banks_to_eth.py --check  # fail if the written files differ from a fresh conversion

Source: Schema-Guided Dialogue (Rastogi et al., 2020, arXiv:1909.05855), CC-BY-SA-4.0, banking dialogues as re-published
on Hugging Face by `vidhikatkoria` (a third-party mirror: the files are pinned by revision and hashed). Each source row is
one agent or user turn plus up to three turns of context. Here every distinct USER turn is kept, once, with the agent
turn that came right before it (the question it answers), so "Transfer $1200 to Raghav." sits next to what prompted it.

Currency conversion is the one in fixtures/nlupp/nlupp_to_eth.py (same rules, same proof that only the currency changed).
Needs `pyarrow` to read the parquet file (a local library; it makes no network call).
"""

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "nlupp"))
import nlupp_to_eth as base   # noqa: E402  (the shared currency rules)

RAW_DIR = HERE.parents[1].parent / "datasets_untrusted" / "sgd_banks"
URL = f"https://huggingface.co/datasets/vidhikatkoria/SGD_Banks/resolve/{HF_REVISION}/{PARQUET}"
RAW = RAW_DIR / Path(PARQUET).name
OUT_ROWS, OUT_STATS = HERE / "sgd_banks_eth.jsonl", HERE / "stats.json"
SOURCE = "SGD banks"


def ensure_downloaded() -> None:
    if not RAW.exists():
        RAW_DIR.mkdir(parents=True, exist_ok=True)
        print(f"downloading {URL}", file=sys.stderr)
        with urllib.request.urlopen(URL, timeout=120) as r:
            RAW.write_bytes(r.read())


def user_turns() -> list[tuple[str, str | None]]:
    """(user text, the agent turn just before it) for each distinct user turn, in file order."""
    import pyarrow.parquet as pq
    table = pq.read_table(RAW).to_pydict()
    seen: dict[str, str | None] = {}
    for context, response, speaker in zip(table["context"], table["response"], table["speaker"]):
        parts = [p for p in context.split(" <SEP> ") if p.strip()]
        for i, part in enumerate(parts):
            if part.startswith("User:"):
                prev = parts[i - 1][len("Agent:"):].strip() if i and parts[i - 1].startswith("Agent:") else None
                seen.setdefault(part[len("User:"):].strip(), prev)
        if speaker == USER_SPEAKER and parts and parts[-1].startswith("Agent:"):
            seen.setdefault(response.strip(), parts[-1][len("Agent:"):].strip())
        elif speaker == USER_SPEAKER:
            seen.setdefault(response.strip(), None)
    return [(t, p) for t, p in seen.items() if t]


def build() -> tuple[list[dict], dict]:
    ensure_downloaded()
    rows = []
    for i, (text, prompt) in enumerate(user_turns()):
        new_text, edits = base.apply_edits(text, base.find_edits(text))
        row = {"id": f"sgd-banks-{i}", "source": SOURCE, "text": new_text, "original_text": text,
               "changed": bool(edits), "edits": edits, "agent_prompt": prompt}
        base.verify_row({**row, "slots": {}})
        rows.append(row)
    stats = {
        "source": SOURCE, "licence": "CC-BY-SA-4.0", "hf_revision": HF_REVISION, "file": PARQUET,
        "file_sha256": hashlib.sha256(RAW.read_bytes()).hexdigest(), "replacement": base.REPLACEMENT,
        "user_turns": len(rows), "turns_changed": sum(r["changed"] for r in rows),
        "edits_total": sum(len(r["edits"]) for r in rows),
        "turns_with_agent_prompt": sum(r["agent_prompt"] is not None for r in rows),
    }
    return rows, stats


def main() -> int:
    ap = argparse.ArgumentParser(description="SGD banking user turns with the currency changed to ETH")
    ap.add_argument("--check", action="store_true", help="fail if the written files differ from a fresh conversion")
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
    print(f"{stats['user_turns']} user turns, {stats['turns_changed']} changed -> {OUT_ROWS.name}, {OUT_STATS.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
