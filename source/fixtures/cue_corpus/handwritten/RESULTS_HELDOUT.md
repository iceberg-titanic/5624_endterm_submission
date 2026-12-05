# Held-out results: hand-written rows (numbers to quote)

Source rows: `hand_rows.jsonl` (each row has `split`: `tune` or `report`; regenerate with `evaluate_hand.py --export-rows`). Score: `evaluate_hand.py`. Before: `baseline_v1.txt` (lists at commit 9a53f11). After: lists in this commit.

**Quote only the `report` column.** Those 103 rows were never read, listed or used to choose a list entry (only counted). The `tune` column was used to fit the lists and is not evidence. Intervals are 95 % Wilson on the after value. The rows are our own sentences, not user text.

| Group | report before | **report after** | 95 % interval | tune before | tune after (fitted) |
|---|---|---|---|---|---|
| send verbs, other wording | 4/9 | **4/9** | 19 to 73 | 11/15 | 14/15 |
| "don't / cancel" wording | 8/9 | **9/9** | 70 to 100 | 10/11 | 11/11 |
| questions not read as send | 11/11 | **11/11** | 74 to 100 | 7/7 | 7/7 |
| reported speech | 4/10 | **6/10** | 31 to 83 | 4/8 | 8/8 |
| condition cues | 6/9 | **7/9** | 45 to 94 | 6/9 | 8/9 |
| unless / barring | 0/2 | **0/2** | 0 to 66 | 5/6 | 6/6 |
| otherwise / else | 1/5 | **4/5** | 38 to 96 | 2/5 | 3/5 |
| multiply wording | 3/5 | **4/5** | 38 to 96 | 4/5 | 5/5 |
| divide / share wording | 5/7 | **5/7** | 36 to 92 | 3/5 | 5/5 |
| whole-balance wording | 4/6 | **4/6** | 30 to 90 | 6/8 | 8/8 |
| fraction wording | 6/6 | **6/6** | 61 to 100 | 8/8 | 8/8 |
| future timing | 4/14 | **5/14** | 16 to 61 | 5/10 | 10/10 |
| no time (stays quiet) | 10/10 | **10/10** | 72 to 100 | 2/2 | 2/2 |
| **All** | 66/103 (64 %) | **75/103 (73 %)** | 63 to 81 | 73/99 | 95/99 |

Limits: most groups have 5 to 14 held-out rows, so single-group intervals are wide; only the overall number and the "otherwise" gain (1/5 to 4/5) are worth stating. Timing (5/14), send verbs (4/9) and unless (0/2) are still weak.

Public corpus (`results.md`): tune half accepted by `compare.py`, nothing worse. Its report half was already used once (`PROTOCOL.md`, Amendment 6) and is not quoted for this change.
