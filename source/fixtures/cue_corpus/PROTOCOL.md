# Evaluation protocol: do the checker's word lists generalise to wording we did not write?

This file was written **before** the first evaluation run. It fixes the questions, the metrics, the ground truth and the way tuning is kept apart from reporting. `evaluate.py` implements it. If the protocol changes later, the change is listed in the "Amendments" section at the end with the reason; the old results are kept.

## 1. Question

The wallet's checker (`src/verify`) uses word lists (`src/verify/cues.py`) to find the send verb, a negation, a question, a condition, a date or time, and amounts in the user's message. A reader can ask: *if a user words a request in a way the authors did not think of, does the checker still notice?* A miss never lets a wrong payment through unflagged on its own (recipient and amount are copied from the user's text at checked offsets; the signer limits apply), but each miss costs either a silent pass of a cue-based row or an extra tick-box. This evaluation measures how often the lists miss on public, independently written text.

It does **not** measure the planner (the local LLM), the signer, or end-to-end payment safety. It is a measurement of the word-list layer only, and it makes no model call.

## 2. Data

`fixtures/cue_corpus/cue_corpus.jsonl`, built by `combine.py` from five public datasets (see `README.md` for sources, licences, hashes and the one edit made to the text: currency words and symbols replaced by ETH in the two banking sources).

Each row has `split` = `tune` or `report`:

- **tune** rows may be read, inspected row by row, and used to decide which words to add or remove.
- **report** rows are used only to compute the numbers that are quoted. Their misses are counted but never written to disk, read, or used to change any list.

NLU++ is split by its own fold (0 to 9 tune, 10 to 19 report). The other sources are split by a hash of the row id.

## 3. System under test

The checker's own code, called as the wallet calls it, with no model:

| Component | Entry point | List it uses |
|---|---|---|
| Amounts, send verbs, question and negation marks, condition clauses | `verify.sketch.build_sketch` | `SEND_VERBS`, `NEGATIONS`, `QUESTION_*`, `CONDITION_CUES`, amount tokeniser in `core.amount_tokens` |
| Timing, urgency, reported speech | `verify.advisories.run` with one send effect | `TIMING_CUES`, `URGENCY_CUES`, `REPORTED_SPEECH_CUES` |
| Negation words | membership in `cues.NEGATIONS` | `NEGATIONS` |

The run records the git commit, the SHA-256 of `cues.py`, `sketch.py` and `advisories.py`, the Python version and the dataset hashes, so a result is tied to one version of the lists.

## 4. Metrics and ground truth

Ground truth comes only from the datasets' own human labels or from the one controlled edit we made (the position of a replaced currency expression). It is never produced by our word lists. Proportions are reported with 95 % Wilson intervals, separately for `tune` and `report`.

**M1. Amount reading (NLU++, SGD).**
- Ground truth, NLU++: the `amount_of_money` slot span. Ground truth, SGD: the span of each edited "number + currency" expression (the number is what the user wrote; "ETH" is what we put in).
- M1a *recall with a unit*: of the labelled amounts that carry a currency (now ETH), the share for which the sketch has an amount token overlapping the span.
- M1b *recall without a unit*: of the labelled amounts with no currency in the source, the share for which the sketch has a bare or malformed number token overlapping the span (the checker should at least notice it as an unclear number).
- M1c *false amounts*: the share of NLU++ rows in which the sketch reads an amount token that overlaps no labelled amount.
- Number words ("six hundred ETH") are expected to be missed by a digit tokeniser; they are counted and listed separately.

**M2. Timing words (NTX, NLU++).**
- Ground truth, NTX: the labelled date/time mention spans. Ground truth, NLU++: the date and time slots (`date`, `date_from`, `date_to`, `date_period`, `time`, `time_from`, `time_to`, `time_period`).
- M2a *recall*: of sentences with at least one labelled mention, the share on which the `timing_not_applied` advisory fires. M2b *span-level recall*: the share on which the advisory's matched word lies inside a labelled mention. M2c *false alarm rate*: the share of NTX sentences with no labelled mention on which the advisory fires.
- Recall is also reported per NTX mention type (date, date range, time, duration, set, ...).

**M3. Question versus command (NLU++).**
- Ground truth, from the intents the annotators gave: *command-like* = has `make_open_apply_setup_get_activate` and one of `transfer_payment_deposit`, `standing_order`, `direct_debit`; *question-like* = has one of `request_info`, `how`, `why`, `when`, `how_much`, `how_long`, `wrong_notworking_notshowing` and no `make_open_apply_setup_get_activate`.
- M3a *send-verb recall*: of command-like rows, the share where the sketch finds a send verb. M3b *treated as an instruction*: of command-like rows, the share where the sketch says the user wants to send (`wants_send`: a verb that is neither negated nor a question). M3c *wrongly called a question*: of command-like rows with a verb, the share where every verb is marked as a question or negated. M3d *question not taken as a command*: of question-like rows in which the sketch finds a send verb, the share where it does not conclude `wants_send`.

**M4. Negation vocabulary (CondaQA).**
- Ground truth: the negation cue the annotators marked in each sentence (219 distinct cues).
- M4a *row recall*: the share of sentences whose cue is in `NEGATIONS`. M4b *type recall*: the share of the distinct cues that are in `NEGATIONS`.
- The most frequent missed cues on the `tune` rows are listed so they can be judged by a person (which are real negators of a request, which are not).
- Limit: it measures the vocabulary, not whether "don't send" is understood in a sentence.

**M5. Condition words (Tapir).**
- Ground truth: every row is a description of an if-then rule, so a perfect reader finds a condition in each row that verbalises one. Some rows are titles that do not, so M5 is a lower bound on recall.
- M5 *detection rate*: the share of rows where the sketch finds a condition clause. Misses are read on `tune` rows and grouped by their first words.
- Limit: smart-home rules, not money; it says nothing about balance comparisons.

**Not evaluated** (no independent labels): urgency, reported speech, "half"/"all"/"twice" quantity words, "unless"/"otherwise" in money wording, address lookalikes. They need new labelled rows.

## 5. Procedure

1. Build the data with the five scripts and `combine.py` (see `README.md`).
2. `python fixtures/cue_corpus/evaluate.py` writes `results.json`, `results.md` and the per-row miss files. No random numbers are used; two runs on the same inputs give identical files, and `--check` verifies that.
3. Read the `tune` miss files. Decide which words to add, remove or restrict. Make the change in `cues.py` as its own commit and re-run. Keep the previous `results.json` as `results_<version>.json`.
4. Quote the `report` numbers of the version being described, together with the version tag. A "before" and "after" on the report half is the evidence for a change.
5. Do not use the `report` miss files to decide a change. If they are ever used, say so in the Amendments and treat that half as tuned.

## 6. Threats to validity

- **Domain shift.** CondaQA is encyclopaedic, NTX is calendar talk and Tapir is smart-home rules; only NLU++ and SGD are about money. Results for those families say how well the vocabulary covers each phenomenon, not how well it covers payment requests.
- **Intent labels as ground truth (M3).** The intents were assigned by NLU++ annotators for a different purpose; a row can be command-like for the annotators and still have no send verb ("I need to move money").
- **Currency edit.** The edit changes only the currency, but the resulting amounts ("6000 ETH") are not realistic ether amounts. No list looks at magnitude.
- **Third-party mirrors.** SGD, Tapir and NTX come from Hugging Face copies. They are pinned by revision and hashed, but they are not the authors' own releases.
- **Single run, no model.** The word-list layer is deterministic. Variation comes only from the choice of data and split, which is fixed.

## Amendments

**Amendment 1 (after the first run, before any change to a word list).** The first run (v0) printed the `tune` and the `report` columns together, so the `report` numbers of the original metrics were seen. Reading the `tune` misses showed two problems with how the questions were posed, not with the data. Both are fixed by *adding* metrics; the original metrics and their v0 values stay in `results.json`.

- *M1d, amount noticed at all.* `core.amount_tokens` deliberately marks a number with a thousands comma ("1,760 ETH") as `malformed`, because "1,76" could be a European decimal, and the checker then raises an "unclear number" warning instead of reading it. M1a counts only a clean amount token, so it scores this deliberate choice as a miss. M1d counts a labelled amount as noticed if the sketch has either an amount token or a bare/malformed token overlapping it. M1a is kept as the strict reading.
- *M3e to M3g, strict command-like rows.* The first definition of command-like included standing orders and direct debits ("set up a direct debit", "enable that standing order"). The wallet does not do those, so a missing "send" verb in them is not a miss of the send list. The strict definition requires `make_open_apply_setup_get_activate` **and** `transfer_payment_deposit`, and excludes any row that also has `standing_order` or `direct_debit`. M3e to M3g repeat M3a to M3c on these rows.
- *Label noise in M3c.* NLU++ intents describe what the customer wants, not the form of the sentence: "can i transfer 700 ETH to guy kephart in 7 days" is command-like for the annotators and, as a sentence, a question about being allowed to. A row counted as "wrongly called a question" can therefore be a correct reading. M3c is kept, and the result is read with this in mind.

**Amendment 2 (same occasion as Amendment 1).** Many NLU++ date and time slots refer to the past ("last night", "8 weeks ago", "since last week"), where the timing advisory is right to stay silent, so M2a on NLU++ understates how well the advisory does its job. *M2d* restricts it to the strict command-like rows of Amendment 1 (a request to make a transfer that also states a date or time: "in 7 days", "in 8 hours", "the day after tomorrow"). The advisory should fire on these. M2a is kept.

**Amendment 3 (before the first change to a word list).** The baseline metrics reward finding more cues and do not punish false alarms, so a change could raise recall by flagging everything. Two guards are added, measured on the unchanged v0 lists and then on every later version; the values of all earlier metrics are untouched.

- *G1, timing stays quiet without a date or time.* Of NLU++ rows with no date or time slot, the share on which the timing advisory does not fire.
- *G2, no send verb outside payments.* Of NLU++ rows whose intents contain none of `transfer_payment_deposit`, `standing_order`, `direct_debit`, `refund`, `withdrawal`, the share where the sketch finds no send verb.

**Acceptance rule for a change (fixed now, applied to each change group separately).** A group of changes to the lists is kept only if (a) on `tune` rows no metric gets worse (point estimate, all metrics including M1c, M2c, M3c, M3g, G1, G2) and at least one targeted metric gets better, and (b) the existing unit and integration tests still pass. After all kept groups are in, the `report` rows are evaluated once. If any report metric is worse than v0, the group responsible is removed, and the report half is then recorded as having been used to decide (it is no longer held out for that group). The result of each step is logged in `logs/`.


**Amendment 4 (during group T, before the report half was evaluated for any v1).** The acceptance rule says "no metric worse". For group T, G1 on `tune` fell by one row (772/779 to 771/779). The row is `nlupp-banking-f7-76`, "can you execute that transfer already in 45 minutes?": the advisory fires on "in 45 minutes", which *is* a time statement in a payment request, and the annotators did not label it. A G1 row is therefore read, not only counted, when it is the only metric that got worse: if every newly flagged row is a true statement of when, missing a label, the group is kept and the row is listed in `logs/`. A second newly flagged row ("this afternoon" in a past-tense theft report) was a real false alarm and the pattern `this afternoon` / `this evening` was removed from the group before it was accepted. The rule is unchanged for every other metric.

**Amendment 5 (during group V, before the report half was evaluated for any v1).** M3c, M3d and M3g are computed only over rows where a send verb is found, so a change that finds a verb in a new row, or stops finding one in an idiom ("credit card"), changes the denominator and can lower the share without any row being read worse. Group V showed this: M3g fell from 23/30 to 25/33 because three rows gained a verb, one of them the question "How do I make the payment of 96.41 ETH to my sister?", which is correctly marked a question. Two fixes: (1) *M3h*, the unconditional counterpart of M3d (of all question-like rows, the share not read as an instruction to send), is added. It was computed on the unchanged v0 lists by running the new `evaluate.py` on a clean checkout of commit 06c38b1; every earlier metric is identical to the frozen `results_v0.json`, which now also holds M3h. (2) The unconditional metrics M3b, M3f (command-like rows read as an instruction) and M3h decide; if one of the verb-conditional metrics M3c, M3d, M3g falls while a denominator changed, the change is accepted only after the rows that entered or left are listed in `logs/` and each is read.

**Amendment 6 (after the one evaluation of v1 on the report half).** All report metrics were equal or better than v0 except G1 (762/773 to 761/773). Amendment 4 covers this case, so the newly flagged row was read: `nlupp-banking-f19-49`, "i wont be able to make it to my appointment in 35 minutes ...". It is the same class as the tune row: "in 35 minutes" is a true statement of when that the annotators did not label. The change is kept. This means **one report row was read** (listed here); every other report row, and all report misses, stay unread. Any further change to the lists needs a new held-out half.
