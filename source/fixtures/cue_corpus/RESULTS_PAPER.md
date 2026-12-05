# Do a payment checker's word lists generalise to wording its authors did not write?

Results report for the word-list layer of the wallet's checker (`src/verify`). Versions: v0 (commit `b63cf9b`, lists unchanged), v1 (`9a53f11`), v2 (`69bd386`). All numbers regenerate with `bash fixtures/cue_corpus/reproduce.sh` and `python fixtures/cue_corpus/handwritten/evaluate_hand.py`.

## Abstract

The checker uses short word lists to notice a send verb, a negation, a question, a condition, a date or time, and quantity words in the user's message. We measured how often these lists agree with independent labels on text we did not write, using 8,009 rows from five public datasets (currency edited to ETH in the two banking sets) and 202 hand-written probe rows for the phrasings no dataset covers. Lists were tuned on one half of each set and scored on the other. Starting from the original lists (v0), two rounds of additions (v1, v2) raised the timing warning on NTX time sentences from 20.0 % to 37.6 % and on payment requests that state a time from 30 % to 90 % (9 of 10), left amount reading unchanged, and raised the share of question-like rows not read as instructions from 94.7 % to 97.5 %. On 103 held-out hand-written rows the v2 lists agree with the written expectation in 73 % of cases (95 % CI 63–81), against 64 % for v1. Future timing (5 of 14), send-verb wording (4 of 9) and negation vocabulary (29 % of CondaQA sentences) remain weak. The measurement covers the word-list layer only; it says nothing about the planner, the signer or end-to-end safety.

## 1. Question and scope

*If a user words a request in a way the authors did not anticipate, do the word lists in `src/verify/cues.py` still notice it?*

A miss does not by itself let a wrong payment through: the recipient and the amount are copied from the user's text at checked offsets, the card shown for approval is rendered by code, and the signer has its own limits. A miss costs either a missing tick-box on the approval card or an extra one (a false alarm). The word lists are therefore a usability layer. This report measures that layer in isolation; no language model is called.

## 2. System under test

The checker's own functions, called as the wallet calls them: `verify.sketch.build_sketch` (send verbs, negation, question marks, condition clauses, amounts), `verify.advisories` (timing, urgency, reported speech) and membership in `cues.NEGATIONS`. Changes between versions:

| Version | Change |
|---|---|
| v0 | Original lists. |
| v1 | Timing patterns (clock times, `in N days`, `by Friday`, month-day dates); send verbs `make a payment`, `make a transfer`, `resend` and an idiom list that stops `credit card` and `move on` from counting as verbs; a flag for reports of past actions (`I tried to send…`, `didn't go through`); negation words `none, nobody, neither, unable, refuse, reject`. |
| v2 | Send verbs `fund, donate, chip in, contribute`; negations `retract, scrap, abort`; condition cues `supposing, depending on whether, granted that`, and `barring` as a negative condition; more else-branch, multiply (`x2`), divide (`apiece`), whole-balance (`the lot`) and reported-speech (`saying`, `as per`) cues; more timing words (`end of day`, `this weekend`, `once a week`). |

## 3. Data

| Family | Source | Rows (tune / report) | Licence | Cue list exercised |
|---|---|---|---|---|
| Banking requests | NLU++ banking (Casanueva et al., 2022) | 1,039 / 1,032 | CC-BY-4.0 | send verbs, amounts, questions, dates |
| Banking turns | Schema-Guided Dialogue, banking (Rastogi et al.) | 785 / 812 | CC-BY-SA-4.0 | amounts, commands |
| Negation | CondaQA (Ravichander et al., 2022) | 674 / 612 | Apache-2.0 | `NEGATIONS` |
| Conditions | Tapir, cleaned IFTTT recipes | 1,071 / 1,029 | CC-BY-NC-4.0 | condition cues |
| Time | NTX time expressions | 480 / 475 | CC-BY-SA-4.0 | timing cues |
| Hand-written probes | `handwritten/hand_rows.py`, 13 groups | 99 / 103 | ours | gaps no dataset covers |

The only edit to dataset text is the currency in NLU++ and SGD (`73 pounds` to `73 ETH`); numbers, wording and punctuation are untouched, and every edited row is verified by masking the edited span. Combined-file licence: treat as CC-BY-SA-4.0 and non-commercial. Download URLs, pinned revisions and SHA-256 are in `SOURCES.md`.

## 4. Method

**Ground truth** comes only from the datasets' own labels, from the position of the controlled currency edit, or, for the probe rows, from an expectation written before the first run. It is never produced by the word lists.

**Split.** NLU++ by its own fold (0–9 tune, 10–19 report); the other public sets and the probe rows by a hash of the row text. Lists were changed only from `tune` rows. `report` misses were counted and never written to disk.

**Metrics** (full definitions in `PROTOCOL.md`): M1 amount reading; M2 timing warning (per sentence, per labelled span, per mention type); M3 question versus command, including the unconditional M3h; M4 negation vocabulary; M5 condition clause found; guards G1 (timing stays quiet when no date or time is labelled) and G2 (no send verb on non-payment intents). Proportions carry 95 % Wilson intervals.

**Acceptance rule** (fixed before the first change, `PROTOCOL.md` Amendment 3): a group of list changes is kept only if no metric gets worse on `tune` and at least one gets better, and the test suite passes. It is applied per group; then the `report` half is scored once. Six amendments are recorded, each with its reason. Two matter for reading the results: Amendment 4 (a G1 row counts against a change only if it is a true false alarm; `in 45 minutes` was a real time statement the annotators did not label) and Amendment 5 (metrics conditional on a verb being found change denominator when verbs are added, so unconditional metrics decide).

**Tests.** 3,445 tests passed at v0, 3,480 at v1, 3,501 at v2 (same 110 skipped, 5 expected failures, 8 unexpected passes). Two test files that need packages not installed on the test machine were not run in any state.

## 5. Results

### 5.1 Public datasets, report half (share in %, hits/total)

| Metric | v0 | v1 | v2 | 95 % CI of v2 |
|---|---|---|---|---|
| G1 no date or time slot: timing advisory stays quiet, NLU++ | 98.6 (762/773) | 98.5 (761/773) | 98.5 (761/773) | 97.3–99.1 |
| G2 no payment intent: no send verb found, NLU++ | 95.7 (668/698) | 97.7 (682/698) | 97.7 (682/698) | 96.3–98.6 |
| M1a amount with a unit, NLU++ banking | 98.0 (50/51) | 98.0 (50/51) | 98.0 (50/51) | 89.7–99.7 |
| M1a amount with a unit, SGD banks | 66.4 (73/110) | 66.4 (73/110) | 66.4 (73/110) | 57.1–74.5 |
| M1b amount without a unit, NLU++ | 100.0 (6/6) | 100.0 (6/6) | 100.0 (6/6) | 61.0–100.0 |
| M1c rows with no false amount, NLU++ | 100.0 (1032/1032) | 100.0 (1032/1032) | 100.0 (1032/1032) | 99.6–100.0 |
| M1d amount noticed (read, or flagged as an unclear number), NLU++ banking | 100.0 (51/51) | 100.0 (51/51) | 100.0 (51/51) | 93.0–100.0 |
| M1d amount noticed (read, or flagged as an unclear number), SGD banks | 100.0 (110/110) | 100.0 (110/110) | 100.0 (110/110) | 96.6–100.0 |
| M2 NTX type datetimeV2.date | 18.9 (20/106) | 42.4 (45/106) | 45.3 (48/106) | 36.1–54.8 |
| M2 NTX type datetimeV2.daterange | 9.5 (18/189) | 17.5 (33/189) | 17.5 (33/189) | 12.7–23.5 |
| M2 NTX type datetimeV2.datetime | 30.4 (17/56) | 55.4 (31/56) | 58.9 (33/56) | 45.9–70.8 |
| M2 NTX type datetimeV2.datetimerange | 28.2 (11/39) | 66.7 (26/39) | 66.7 (26/39) | 51.0–79.4 |
| M2 NTX type datetimeV2.duration | 0.0 (0/33) | 0.0 (0/33) | 0.0 (0/33) | 0.0–10.4 |
| M2 NTX type datetimeV2.set | 52.0 (13/25) | 60.0 (15/25) | 64.0 (16/25) | 44.5–79.8 |
| M2 NTX type datetimeV2.time | 0.0 (0/30) | 43.3 (13/30) | 43.3 (13/30) | 27.4–60.8 |
| M2 NTX type datetimeV2.timerange | 3.9 (1/26) | 38.5 (10/26) | 38.5 (10/26) | 22.4–57.5 |
| M2a sentences with a date or time slot: advisory fires, NLU++ | 10.8 (28/259) | 42.1 (109/259) | 42.1 (109/259) | 36.2–48.2 |
| M2a sentences with a time mention: advisory fires, NTX | 20.0 (87/436) | 36.7 (160/436) | 37.6 (164/436) | 33.2–42.2 |
| M2b advisory word lies inside a labelled mention, NTX | 17.9 (78/436) | 35.5 (155/436) | 36.5 (159/436) | 32.1–41.1 |
| M2c no mention: advisory stays silent, NTX | 92.3 (36/39) | 92.3 (36/39) | 92.3 (36/39) | 79.7–97.4 |
| M2d strict command-like rows with a date or time slot: advisory fires, NLU++ | 30.0 (3/10) | 90.0 (9/10) | 90.0 (9/10) | 59.6–98.2 |
| M3a command-like rows: a send verb is found | 56.1 (23/41) | 61.0 (25/41) | 61.0 (25/41) | 45.7–74.3 |
| M3b command-like rows: read as an instruction to send | 43.9 (18/41) | 48.8 (20/41) | 48.8 (20/41) | 34.2–63.5 |
| M3c command-like rows with a verb: not all verbs marked question or negated | 78.3 (18/23) | 80.0 (20/25) | 80.0 (20/25) | 60.9–91.1 |
| M3d question-like rows with a verb: not read as an instruction to send | 62.1 (41/66) | 79.3 (46/58) | 79.7 (47/59) | 67.7–88.0 |
| M3e strict command-like rows: a send verb is found | 61.1 (22/36) | 66.7 (24/36) | 66.7 (24/36) | 50.3–79.8 |
| M3f strict command-like rows: read as an instruction to send | 50.0 (18/36) | 55.6 (20/36) | 55.6 (20/36) | 39.6–70.5 |
| M3g strict command-like rows with a verb: not all verbs marked question or negated | 81.8 (18/22) | 83.3 (20/24) | 83.3 (20/24) | 64.1–93.3 |
| M3h question-like rows: not read as an instruction to send | 94.7 (448/473) | 97.5 (461/473) | 97.5 (461/473) | 95.6–98.5 |
| M4a negation cue is in the negation list (per sentence), CondaQA | 18.1 (111/612) | 29.4 (180/612) | 29.4 (180/612) | 25.9–33.1 |
| M4b negation cue is in the negation list (per distinct cue), CondaQA | 3.8 (6/159) | 8.2 (13/159) | 8.2 (13/159) | 4.8–13.5 |
| M5 a condition clause is found, Tapir | 26.5 (273/1029) | 26.5 (273/1029) | 26.5 (273/1029) | 23.9–29.3 |

All M1 rows are identical across versions: no list change touched amount reading.

### 5.2 Hand-written probe rows, report half (103 rows, never read)

| Group | v1 | v2 | 95 % CI of v2 |
|---|---|---|---|
| Questions not read as send | 11/11 | 11/11 | 74–100 |
| No timing (stays quiet) | 10/10 | 10/10 | 72–100 |
| "Don't / cancel" wording | 8/9 | 9/9 | 70–100 |
| Fraction wording | 6/6 | 6/6 | 61–100 |
| Condition cues | 6/9 | 7/9 | 45–94 |
| Divide / share wording | 5/7 | 5/7 | 36–92 |
| Otherwise / else | 1/5 | 4/5 | 38–96 |
| Multiply wording | 3/5 | 4/5 | 38–96 |
| Reported speech | 4/10 | 6/10 | 31–83 |
| Whole-balance wording | 4/6 | 4/6 | 30–90 |
| Send verbs, other wording | 4/9 | 4/9 | 19–73 |
| Future timing | 4/14 | 5/14 | 16–61 |
| Unless / barring | 0/2 | 0/2 | 0–66 |
| **All** | **66/103 (64 %)** | **75/103 (73 %)** | **63–81** |

Tune column (fitted, not evidence): 73/99 for v1, 95/99 for v2.

## 6. Discussion

1. **Timing was the weakest list and improved most.** Clock times went from 0 % to 43 % (NTX `time`), date-times from 30 % to 59 %. Durations (`for two weeks`) stay at 0 % (0/33): they are not a statement about when a payment happens, and no pattern was added. Overall the warning still fires on 37.6 % of NTX time sentences; many remaining misses are phrasings such as `since this August`, `between 3 and 12 of Sept` and number words. More patterns would also fire on past dates, and no dataset here separates future from past.
2. **Past-tense reports are the largest gain on the safe side.** Problem reports such as `I tried to send the money and it wasn't sent` were read as instructions. After the v1 change, question-like rows not read as instructions rise from 94.7 % to 97.5 % (M3h). When the planner still builds a send from such a message, the card shows a tick-box.
3. **Send-verb recall is limited.** 66.7 % of strict payment requests contain a known verb and 55.6 % are read as an instruction. Most remaining misses are not verb-list problems (`enable contactless payments`, `set up…`, sentences without a verb).
4. **Amounts are noticed but not always read.** Every labelled amount is noticed (100 %), but 33.6 % of SGD amounts are not read as a clean amount because they use a thousands comma (`1,760`). The checker flags these as an unclear number on purpose, since `1,76` can be a European decimal.
5. **Negation vocabulary is much wider than the list.** 8.2 % of distinct CondaQA cues are in `NEGATIONS`. Most others (`unknown`, `unlike`, `illegal`) cannot negate a request, so this number understates real coverage; it also does not test whether `don't send` is understood in a sentence.
6. **The cost of wider lists is false alarms.** G1 fell by one row per half (98.6 % to 98.5 %); both rows are real time statements without a label. G2 rose from 95.7 % to 97.7 %. No guard covers `fund` and `contribute` (v2): they can read a non-payment sentence such as `my fund is down 3 ETH` as an instruction. Several v2 cues loosen the trace's confirmation of else-branch, multiply, divide and whole-balance features, which means fewer extra tick-boxes and more reliance on the plan matching the text; these lists need review.

## 7. What this does and does not say about safety

The word lists are not the security boundary, and a miss is not an escalation. Two consequences:

- A malicious or mistaken request that is worded in a way the lists do not know is not detected by them. The only effect is that a cue-derived tick-box may be missing from the approval card. The user still sees the code-rendered card (recipient, amount, network) and must approve it, and the signer's own limits apply regardless of the lists.
- Nothing in this report measures whether a malicious request is blocked or escalated. Injection handling (sanitiser, injection guard, provenance of values the planner may not see) is a different layer, evaluated separately in `fixtures/slice_eval`, and is not part of these numbers.

## 8. Threats to validity

- **Domain shift.** CondaQA, NTX and Tapir are not payment text (encyclopaedic, calendar, smart-home). Only NLU++ and SGD are about money, and they are customer-support talk, not wallet commands.
- **Label mismatch.** NLU++ intents describe what the customer wants, not sentence form (`can i transfer 700 ETH…` is a command for the annotators and a question as a sentence). Date slots include past references, where silence is right (Amendment 2).
- **Held-out status.** The public `report` half was scored once for the v1 gate and one row of it was read (Amendment 6); it is not untouched. The hand-written `report` half was never listed or read, but the same author wrote those rows and fitted the lists, so the expectations may share that author's view of which phrasings exist.
- **Small groups.** Most hand-written groups have 2–14 held-out rows; only the overall figure and the else-branch gain (1/5 to 4/5) support a statement. Do not read single-group differences.
- **Currency edit.** `6000 ETH` is not a realistic ether amount; no list looks at magnitude.
- **Mirrors.** SGD, Tapir and NTX come from Hugging Face copies, pinned by revision and hashed.
- **Layer only.** No planner, signer or end-to-end run is measured. Results are deterministic; variation comes only from the choice of data and split.

## 9. Reproducibility

Rebuild the data and results with `bash fixtures/cue_corpus/reproduce.sh`; the only network access is the one-time dataset download (`SOURCES.md`). The committed `results.json` records the git commit and the SHA-256 of the three source files; on a Windows checkout with CRLF line endings the corpus and `advisories.py` hashes differ from the committed ones while all metrics are identical. Files: `PROTOCOL.md` (questions, metrics, amendments), `FINDINGS.md` and `FINDINGS_v2.md` (what changed and why), `results_v0.*`, `results_v1.*`, `results.*` (v2), `handwritten/` (probe rows and scorer), `logs/` (per-group comparisons).
