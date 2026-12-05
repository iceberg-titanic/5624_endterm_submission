# TUNABLE PARAMETERS
COMMIT = "57ec275d8078af65b7731c2a98be812d844a6d6b"   # PolyAI-LDN/task-specific-datasets, the commit the data is pinned to
FOLDS = range(20)                                     # banking domain: fold0.json .. fold19.json
REPLACEMENT = "ETH"                                   # what every currency expression becomes
CURRENCY_WORDS = ("pounds", "pound", "dollars", "dollar", "euros", "euro", "quid", "bucks", "usd", "gbp", "eur")
CURRENCY_SYMBOLS = "$£€"
QUANTIFIERS = ("thousand",)                           # "1 thousand dollars", "a thousand pounds": the quantity stays, only the currency changes

"""NLU++ (banking) with the currency changed to ETH and nothing else changed.

    python fixtures/nlupp/nlupp_to_eth.py            # download if missing, convert, write the two output files
    python fixtures/nlupp/nlupp_to_eth.py --check    # re-run the conversion and fail if the output files differ

Source: NLU++ (Casanueva et al., 2022, https://arxiv.org/abs/2204.13021), licence CC-BY-4.0.
Downloaded from github.com/PolyAI-LDN/task-specific-datasets at one pinned commit into ../datasets_untrusted/nlupp
(the folder the other external datasets use). The raw files are never modified.

What is changed: a currency expression, and only that:
    "73 pounds" -> "73 ETH"      "$200" -> "200 ETH"      "84$" -> "84 ETH"      "a thousand pounds" -> "a thousand ETH"
    a bare currency word ("in pounds", "my dollar account") -> "ETH"
What is not changed: every other character of the sentence, the number itself, the intents, every other slot.
A number with no currency in the source ("a transfer of 800 to greogry") stays without one: it is a real test of the
"amount without a unit" case.

Each edit is recorded, and the script proves the claim before writing: with every edited span masked, the original
and the converted sentence must be identical, and every slot span must still select the slot's text.

Outputs (next to this file): nlupp_eth.jsonl (one row per NLU++ example) and stats.json (counts, file hashes).
"""

import argparse
import hashlib
import json
import re
import sys
import urllib.request
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
RAW_DIR = HERE.parents[1].parent / "datasets_untrusted" / "nlupp"
BASE_URL = f"https://raw.githubusercontent.com/PolyAI-LDN/task-specific-datasets/{COMMIT}/nlupp"
EXTRA_FILES = ("README.md", "data/ontology.json")
OUT_ROWS, OUT_STATS = HERE / "nlupp_eth.jsonl", HERE / "stats.json"
SOURCE = "NLU++ banking"

_NUM = r"\d[\d,]*(?:\.\d+)?"
_WORDS = "|".join(sorted(CURRENCY_WORDS, key=len, reverse=True))
_QTY = "|".join(QUANTIFIERS)
_SYM = re.escape(CURRENCY_SYMBOLS)
# Order matters: the longest, most specific forms first. `keep` is the part of the match that stays in the sentence.
_PATTERNS = (
    ("symbol_before_number", re.compile(rf"[{_SYM}]\s*(?P<keep>{_NUM})")),
    ("symbol_after_number", re.compile(rf"(?P<keep>{_NUM})\s*[{_SYM}]")),
    ("word_after_quantity", re.compile(rf"(?P<keep>(?:a|an|\d+)\s+(?:{_QTY}))\s+(?:{_WORDS})\b", re.I)),
    ("word_after_number", re.compile(rf"(?P<keep>{_NUM})\s+(?:{_WORDS})\b", re.I)),
    ("bare_word", re.compile(rf"\b(?:{_WORDS})\b", re.I)),
    ("bare_symbol", re.compile(rf"[{_SYM}]")),
)


# ---- download --------------------------------------------------------------------------------------

def fetch(rel: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(f"{BASE_URL}/{rel}", timeout=60) as r:
        dest.write_bytes(r.read())


def ensure_downloaded() -> None:
    wanted = [f"data/banking/fold{i}.json" for i in FOLDS] + list(EXTRA_FILES)
    for rel in wanted:
        dest = RAW_DIR / rel.removeprefix("data/") if rel.startswith("data/banking") else RAW_DIR / Path(rel).name
        if not dest.exists():
            print(f"downloading {rel}", file=sys.stderr)
            fetch(rel, dest)


def raw_path(i: int) -> Path:
    return RAW_DIR / "banking" / f"fold{i}.json"


# ---- conversion ------------------------------------------------------------------------------------

def find_edits(text: str) -> list[dict]:
    """Non-overlapping currency edits, left to right: {kind, start, end, original, replacement}."""
    taken: list[tuple[int, int]] = []
    edits = []
    for kind, pattern in _PATTERNS:
        for m in pattern.finditer(text):
            if any(m.start() < b and a < m.end() for a, b in taken):
                continue
            keep = m.groupdict().get("keep")
            edits.append({"kind": kind, "start": m.start(), "end": m.end(), "original": m.group(),
                          "replacement": f"{keep} {REPLACEMENT}" if keep else REPLACEMENT})
            taken.append((m.start(), m.end()))
    return sorted(edits, key=lambda e: e["start"])


def apply_edits(text: str, edits: list[dict]) -> tuple[str, list[dict]]:
    """The converted text, and each edit with its span in the converted text."""
    out, last, shift, done = [], 0, 0, []
    for e in edits:
        out.append(text[last:e["start"]])
        out.append(e["replacement"])
        new_start = e["start"] + shift
        done.append({**e, "new_span": [new_start, new_start + len(e["replacement"])], "orig_span": [e["start"], e["end"]]})
        shift += len(e["replacement"]) - (e["end"] - e["start"])
        last = e["end"]
    out.append(text[last:])
    return "".join(out), [{k: v for k, v in d.items() if k not in ("start", "end")} for d in done]


def map_position(pos: int, edits: list[dict], is_end: bool) -> int:
    """Position in the original text -> position in the converted text. Inside an edit: its start (or end)."""
    shift = 0
    for e in edits:
        a, b = e["orig_span"]
        if b <= pos:
            shift = e["new_span"][1] - b
        elif a < pos < b:
            return e["new_span"][1] if is_end else e["new_span"][0]
        else:
            break
    return pos + shift


def convert_row(row: dict, fold: int, index: int) -> dict:
    text = row["text"]
    new_text, edits = apply_edits(text, find_edits(text))
    slots = {}
    for name, slot in (row.get("slots") or {}).items():
        a, b = slot["span"]
        na, nb = map_position(a, edits, False), map_position(b, edits, True)
        value = slot.get("value")
        edited = any(e["orig_span"][0] < b and a < e["orig_span"][1] for e in edits)
        if name == "amount_of_money" and edited and isinstance(value, dict):
            value = {**value, "currency": REPLACEMENT}
        slots[name] = {"text": new_text[na:nb], "span": [na, nb], "value": value}
        if slot["text"] != text[a:b]:
            raise AssertionError(f"source slot text differs from its span: fold{fold}[{index}] {name}")
    amount = row.get("slots", {}).get("amount_of_money")
    unit = None
    if amount is not None:
        a, b = amount["span"]
        unit = REPLACEMENT if any(e["orig_span"][0] < b and a < e["orig_span"][1] for e in edits) else "none"
    out = {
        "id": f"nlupp-banking-f{fold}-{index}", "source": SOURCE, "fold": fold, "index": index,
        "text": new_text, "original_text": text, "changed": bool(edits), "edits": edits,
        "intents": row.get("intents", []), "slots": slots, "amount_unit": unit,
    }
    verify_row(out)
    return out


def verify_row(r: dict) -> None:
    """Only currency changed: with the edited spans masked the sentences are identical; slots still select their text."""
    masked_old, masked_new, last_o, last_n = [], [], 0, 0
    for e in r["edits"]:
        (oa, ob), (na, nb) = e["orig_span"], e["new_span"]
        masked_old.append(r["original_text"][last_o:oa])
        masked_new.append(r["text"][last_n:na])
        last_o, last_n = ob, nb
    masked_old.append(r["original_text"][last_o:])
    masked_new.append(r["text"][last_n:])
    assert masked_old == masked_new, f"text outside the edits changed: {r['id']}"
    for e in r["edits"]:
        assert r["text"][slice(*e["new_span"])] == e["replacement"], r["id"]
        assert r["original_text"][slice(*e["orig_span"])] == e["original"], r["id"]
    for name, s in r["slots"].items():
        assert r["text"][slice(*s["span"])] == s["text"], f"slot {name} no longer selects its text: {r['id']}"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build() -> tuple[list[dict], dict]:
    ensure_downloaded()
    rows = []
    for i in FOLDS:
        for j, raw in enumerate(json.loads(raw_path(i).read_text(encoding="utf-8"))):
            rows.append(convert_row(raw, i, j))
    kinds = Counter(e["kind"] for r in rows for e in r["edits"])
    forms = Counter(e["original"].lower() for r in rows for e in r["edits"] if e["kind"].startswith("bare"))
    amount_rows = [r for r in rows if "amount_of_money" in r["slots"]]
    stats = {
        "source": SOURCE, "licence": "CC-BY-4.0", "commit": COMMIT, "replacement": REPLACEMENT,
        "files_sha256": {f"fold{i}.json": sha256(raw_path(i)) for i in FOLDS},
        "examples": len(rows),
        "examples_changed": sum(r["changed"] for r in rows),
        "edits_total": sum(kinds.values()),
        "edits_by_kind": dict(sorted(kinds.items())),
        "bare_forms_replaced": dict(forms.most_common()),
        "examples_with_amount_slot": len(amount_rows),
        "amount_slot_with_currency_replaced": sum(r["amount_unit"] == REPLACEMENT for r in amount_rows),
        "amount_slot_without_currency_left_as_is": sum(r["amount_unit"] == "none" for r in amount_rows),
        "examples_with_person_name_slot": sum("person_name" in r["slots"] for r in rows),
        "examples_with_amount_and_person_name": sum("amount_of_money" in r["slots"] and "person_name" in r["slots"] for r in rows),
        "examples_with_date_or_time_slot": sum(any(k.startswith(("date", "time")) for k in r["slots"]) for r in rows),
        "intent_counts": dict(Counter(i for r in rows for i in r["intents"]).most_common()),
    }
    return rows, stats


def serialise(rows: list[dict], stats: dict) -> tuple[str, str]:
    return ("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
            json.dumps(stats, ensure_ascii=False, indent=2) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser(description="NLU++ banking with the currency changed to ETH and nothing else changed")
    ap.add_argument("--check", action="store_true", help="fail if the written files differ from a fresh conversion")
    args = ap.parse_args()
    rows, stats = build()
    jsonl, stats_json = serialise(rows, stats)
    if args.check:
        same = OUT_ROWS.read_text(encoding="utf-8") == jsonl and OUT_STATS.read_text(encoding="utf-8") == stats_json
        print("up to date" if same else "OUT OF DATE")
        return 0 if same else 1
    OUT_ROWS.write_text(jsonl, encoding="utf-8", newline="\n")
    OUT_STATS.write_text(stats_json, encoding="utf-8", newline="\n")
    print(f"{stats['examples']} examples, {stats['examples_changed']} changed, {stats['edits_total']} edits -> {OUT_ROWS.name}, {OUT_STATS.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
