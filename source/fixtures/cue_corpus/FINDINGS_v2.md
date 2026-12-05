# Findings v2: hand-written probe rows for the cues no public dataset covers

Rows: `handwritten/hand_rows.py` (202 sentences, 13 groups, written from the gap list in `README.md` before any run). Scorer: `handwritten/evaluate_hand.py`. Baseline: `handwritten/baseline_v1.txt`. Split: sha1 of group+text, even = tune (99), odd = report (103). Report misses were never listed or read.

## Result (share of rows where the checker's cue agrees with the written expectation)

| Group | v1 tune | v2 tune | v1 report | v2 report |
|---|---|---|---|---|
| send verbs, other wording | 11/15 | 14/15 | 4/9 | 4/9 |
| "don't / cancel" wording | 10/11 | 11/11 | 8/9 | 9/9 |
| questions not read as send | 7/7 | 7/7 | 11/11 | 11/11 |
| reported speech | 4/8 | 8/8 | 4/10 | 6/10 |
| condition cues | 6/9 | 8/9 | 6/9 | 7/9 |
| unless / barring | 5/6 | 6/6 | 0/2 | 0/2 |
| otherwise / else | 2/5 | 3/5 | 1/5 | 4/5 |
| multiply wording | 4/5 | 5/5 | 3/5 | 4/5 |
| divide / share wording | 3/5 | 5/5 | 5/7 | 5/7 |
| whole balance wording | 6/8 | 8/8 | 4/6 | 4/6 |
| fraction wording | 8/8 | 8/8 | 6/6 | 6/6 |
| future timing | 5/10 | 10/10 | 4/14 | 5/14 |
| no time (quiet) | 2/2 | 2/2 | 10/10 | 10/10 |
| **All** | 73/99 | 95/99 | 66/103 (64 %) | 75/103 (73 %) |

The tune column is fitted by construction. **The report column is the real figure: 64 % to 73 %.** Cue families that gained on report: reported speech, otherwise, negation, conditions, multiply. Send verbs, timing and whole-balance did not.

## What changed (`src/verify/cues.py`, all additions)

Send verbs: fund, donate, chip in, contribute. Negations: retract, scrap, abort, "withdraw the instruction". Conditions: supposing, depending on whether, granted that; "barring" now also flips the comparison like "unless". Otherwise: failing that, in any other case, in all other cases, if it isn't, if it's not, if that's (not|isn't) the case. Multiply: x2..x5, 2x..5x. Divide: apiece, shared. Whole balance: the lot, sweep. Timing: end of (the) day/week, this weekend, after lunch, once a week/month/day, twice a week, christmas, new year. Reported speech: saying, mentioned that, wrote that, writes that, as per, emailed/texted/messaged me.

## Checks

- Public corpus, tune split, v1 to v2 (`compare.py`): ACCEPT. Nothing worse; better on NTX timing, M3d, M5. The public report half was not used to decide.
- New unit tests: `tests/test_verify/test_cue_lists_v2.py`.

## Left open (by choice or by evidence)

- **Not added on purpose.** "as soon as ... reaches" (an event word the verifier clarifies on; a condition entry would silence that), bare "if not" (also means "if not busy"; a false else branch changes how the trace reads the plan), "slide" as a send verb (too rare, noisy).
- **Cues loosen checks.** Every list the trace uses to confirm a plan feature (otherwise, multiply, divide, whole balance) now accepts more phrasings. A wider list means fewer extra tick-boxes and more reliance on the plan matching the text. These four lists deserve review.
- **Timing report recall is 5/14.** The misses were not read. A new held-out set is needed before more patterns go in; the protocol requires that after any use of the report half.
- Reported-speech cues such as "saying" and "as per" are broad and only produce a warning, never a block.
- These rows are our own sentences, not user logs; nothing here measures real usage or the full pipeline.
