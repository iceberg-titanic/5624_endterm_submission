# Cue corpus: public datasets for testing the checker's word lists

One combined file, `cue_corpus.jsonl` (8,009 rows), built from five public datasets. Its purpose is to check the word lists in `src/verify/cues.py` (send verbs, negations, conditions, timing, amounts) on phrasings we did not write ourselves, and to give a per-family recall number for the report.

Personal email addresses in the source rows (IFTTT/TAPIR) were replaced with `user@example.com` after the committed
results were produced, so the `corpus_sha256` recorded in `results*.json` is that of the file before the change.

Each dataset has its own folder with one script that downloads, converts and checks its data. `fixtures/cue_corpus/combine.py` joins the results.

| Family | Source | Folder | Rows | Licence | Cue lists it exercises |
|---|---|---|---|---|---|
| `banking_request` | NLU++ banking (Casanueva et al., Findings of NAACL 2022, [arXiv:2204.13021](https://arxiv.org/abs/2204.13021)) | `nlupp/` | 2,071 | CC-BY-4.0 | send verbs, amounts, recipients, questions vs commands, dates |
| `banking_turn` | Schema-Guided Dialogue, banking user turns (Rastogi et al., [arXiv:1909.05855](https://arxiv.org/abs/1909.05855)), via the Hugging Face copy `vidhikatkoria/SGD_Banks` | `sgd_banks/` | 1,597 | CC-BY-SA-4.0 | real payment commands ("Transfer $1200 to Raghav.") |
| `negation` | CondaQA (Ravichander et al., EMNLP 2022, [arXiv:2211.00295](https://arxiv.org/abs/2211.00295)) | `condaqa/` | 1,286 sentences, 219 distinct cues | Apache-2.0 | `NEGATIONS` |
| `condition` | Tapir, a cleaned IFTTT recipe corpus (`MattiaL/tapir-cleaned-top90`; Quirk et al., ACL 2015; [arXiv:2310.15024](https://arxiv.org/abs/2310.15024)) | `ifttt_tapir/` | 2,100 of 27,312 | CC-BY-NC-4.0 | `CONDITION_CUES` |
| `time` | NTX, English time expressions (`tellarin-ai/ntx_llm_instructions`) | `ntx_time/` | 955 sentences | CC-BY-SA-4.0 | `TIMING_CUES` |

**Licence of the combined file:** it mixes the licences above, so treat it as CC-BY-SA-4.0 and non-commercial (Tapir is NC). Each row carries its own `licence`. Attribution is the citations in the table.

## How it is produced

```
python fixtures/nlupp/nlupp_to_eth.py
python fixtures/sgd_banks/sgd_banks_to_eth.py
python fixtures/condaqa/condaqa_cues.py
python fixtures/ifttt_tapir/tapir_conditions.py
python fixtures/ntx_time/ntx_time_mentions.py
python fixtures/cue_corpus/combine.py
```

Every script takes `--check` (re-runs and fails if the committed output differs). Each downloads its raw files once, from a pinned commit or revision, into `../datasets_untrusted/<name>/` and records the SHA-256 of what it got in its `stats.json`. The raw files are never modified. After the download everything runs offline. `sgd_banks` needs `pyarrow` to read parquet (local library, no network).

## What is changed in the text

**Only the currency, and only in NLU++ and SGD** (the two banking sources). `73 pounds` becomes `73 ETH`, `$1,760` becomes `1,760 ETH`, `84$` becomes `84 ETH`, `270 bucks` becomes `270 ETH`, a bare `euros` becomes `ETH`. The numbers, wording, spelling and punctuation are untouched. The rules are in `fixtures/nlupp/nlupp_to_eth.py` (SGD imports them). Before writing, the scripts check on every row that, with the edited spans masked, the original and converted sentences are identical, and that NLU++ slot spans still select their text.

370 rows changed (116 NLU++ + 254 SGD). The other three sources are not edited (`changed` is false, `edits` empty). Details and the full rule table: `fixtures/nlupp/README.md`.

## Row format

```
id, source, family, text, original_text, changed, edits, labels, licence, split
```

`labels` by family: `banking_request` has `intents`, `slots` (with spans in `text`) and `amount_unit`; `banking_turn` has `agent_prompt` (what the agent asked just before); `negation` has `cue`; `condition` has `rule`; `time` has `mentions` (text, start, end, type).

`split` is `tune` or `report`. Fix word lists on `tune` rows only and quote numbers from `report` rows only. NLU++ is split by fold (0 to 9 tune, 10 to 19 report), the others by a hash of the row id (4,049 tune, 3,960 report).

## What each family can and cannot show

- **`banking_turn` (SGD)** is the closest to the real task: 254 turns have an amount, and many are commands. No row says what the wallet should do, so expected results must be derived or labelled by hand.
- **`banking_request` (NLU++)** is mostly customer-support talk: 600 of 2,071 rows end in `?`, and only 12 have both an amount and a person. Good for "a question or past-tense report must not become a payment", weak for command wording.
- **`negation` (CondaQA)** gives the vocabulary of negation (219 cues: "not", "unable", "without", "lack", "unlike", ...), which is much wider than a "don't send" list. The sentences are encyclopaedic: they show which negation words exist, not whether "don't send 1 ETH" is understood. Many cues are affixal ("unknown", "illegal"): decide first which count.
- **`condition` (Tapir)** shows how people word "if" and "when" ("as soon as", "whenever", "once"), but the domain is smart-home devices. It says nothing about balance comparisons. Some rows are recipe titles, not sentences (for example "NUEVO POST -> TWEET & FACE PAGE").
- **`time` (NTX)** has 955 sentences with date and time words (888 with at least one labelled mention, 67 with none) and their positions: "tomorrow", "every day at 3pm", "half an hour from now".
- **Not covered by any row:** "half", "all", "twice" quantity words, reported speech ("he said to send…"), "unless"/"otherwise" in money wording. Two datasets from the first search could not be used: Numeracy as NLI (not found as a download) and the LREC 2020 imperative corpus (no public download found). These need our own rows.
- **Tapir is sampled** to 2,100 rows (seed 7) so it does not outweigh the others. The other four are included in full.

## Evaluation of the checker's word lists

| File | What it is |
|---|---|
| `PROTOCOL.md` | The questions, metrics, ground truth and tune/report discipline, written before the first run; amendments listed at the end |
| `evaluate.py` | Runs the checker's own code (`build_sketch`, `advisories.run`, the negation list) over `cue_corpus.jsonl`; deterministic, `--check` verifies |
| `results.json`, `results.md` | Latest run (tied to the git commit and the SHA-256 of `cues.py`, `sketch.py`, `advisories.py`) |
| `results_v0.json`, `results_v0.md` | The frozen baseline, before any change to a word list |
| `errors/tune/` | Misses on `tune` rows, for reading. Misses on `report` rows are never written |
| `results_v1.json`, `results_v1.md` | After the word-list change described in `FINDINGS.md` ("v1"); `compare.py` applies the acceptance rule to two results files |
| `logs/` | Test runs before and after (`TEST_LOG.md`, raw pytest output) and the per-group comparison outputs |
| `FINDINGS.md` | The baseline result, one finding per question, with limits; and the v1 change with its before/after table |
| `SOURCES.md` | Exact download URLs, pinned commits, SHA-256 of every file, and the log of how the datasets were chosen |
| `reproduce.sh` | Rebuilds all five datasets, the corpus and the evaluation, and checks nothing differs |

## Reproducibility and external access

The only network access is the one-time download at development time from `raw.githubusercontent.com` (NLU++, CondaQA) and `huggingface.co` (SGD, Tapir, NTX). Nothing from the wallet or its users is sent. The Hugging Face copies of SGD and Tapir are third-party mirrors: they are pinned to a revision and hashed.
