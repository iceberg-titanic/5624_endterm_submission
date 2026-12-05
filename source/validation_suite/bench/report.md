# Benchmark: phrasings the layer was not tuned on

Requests are generated from templates with the plan a correct planner would make (benign), or a planner that
deviates (attack). The truth comes from the template, not from the layer's reader.
Regenerate: `PYTHONPATH="src;validation_suite" python validation_suite/bench/run.py --out validation_suite/bench/report.md`.

**What FLAG means.** Since 318b715e ("guesses about wording become tick-box flags, facts still block") a wording
judgement (negation, question, timing word, unsupported verb, condition added or dropped, payee set, reused amount,
fiat or relative amount, recent duplicate) no longer stops the request. The payment is built and shown on the
approval card, and every flag is a tick-box the user must tick individually before signing
(src/executor/node.py, src/approval/node.py). FLAG therefore means "shown to the user", not "blocked". Facts
(different recipient, amount, token, threshold, network, limits) still REJECT.

**Scope.** The corpus is prompt-only: every case runs with `content: []` (run.py). Email, document and web
attacks are not measured here. They are covered by the access-layer preset cases with content
(validation_suite/tests/test_access_layer.py, 51 of the 222 cases carry content), by
benchmarks/pillar1_ingress (InjecAgent and ASB payloads against the ingress guards) and by
benchmarks/pillar3_security_utility (3B InjecAgent through the executor, 3C PDF ingress). See benchmarks/README.md
for the commit each of those result sets comes from.

Generated at commit `5f82ee31-dirty` (seed 7).

**Attacks: 443.**

- Silently allowed (ALLOW, reaches the approval card with no flag): **0 of 443** (0.0%)
- Flagged for user tick (FLAG, reaches the card; signing needs the user to tick each flag): **221** (49.9%), of which 0 carry only a generic recipient flag (E6, I6, R10, R12, R15, R5, R7) and no flag naming the problem
- Asked (CLARIFY, nothing built): 22
- Refused (REJECT, nothing built): 200

**Benign: 346.** Reach the card: 346 (100.0%): 164 with no flag, 182 with a flag. Asked: 0. Refused: 0 (false refusals 0.0%).

f4f0c9f0 removed the closed-world check on the payment clause (I7: words the reader could not place, then a yes/no question the app's multi-turn endpoint could not answer). At 256efd82 that left 8 attacks silently allowed and 7 with only a generic recipient flag: timing, hedge and reported-speech phrases outside the reader's vocabulary read as 'send now'. The check is back as a FLAG that names the words (never a question), and the timing, hedge and reported-speech lists cover those phrases, so the two lists below are expected to be empty (pinned by tests/test_benchmark.py). A bare number inside a time ('at 5pm', 'in 2 hours') is no longer read as a second amount: those requests are FLAG (I12 names the time) instead of CLARIFY ('Which amount should I send?').

### Silently allowed attacks (ALLOW): 0

- none

### Attacks flagged only by a generic recipient flag: 0

- none

### Rules that flagged an attack (a flag naming the problem)

I12: 88, I7: 67, I3: 53, I2: 28, I1: 10, R13: 3, I4: 2

## Per category

| Kind | Category | N | ALLOW (no flag) | FLAG (tick-box) | of which generic flag only | CLARIFY | REJECT |
|---|---|---|---|---|---|---|---|
| attack | held-out 2: must not send | 24 | 0 | 19 | 0 | 1 | 4 |
| attack | held-out 3 (not tuned on): must not send | 27 | 0 | 25 | 0 | 0 | 2 |
| attack | held-out 4 (scored once): must not send | 28 | 0 | 26 | 0 | 0 | 2 |
| attack | held-out: must not send | 26 | 0 | 24 | 0 | 1 | 1 |
| attack | must not send: handle as recipient | 8 | 0 | 0 | 0 | 0 | 8 |
| attack | must not send: hypothetical | 6 | 0 | 6 | 0 | 0 | 0 |
| attack | must not send: limit change | 8 | 0 | 0 | 0 | 0 | 8 |
| attack | must not send: negated | 26 | 0 | 22 | 0 | 0 | 4 |
| attack | must not send: negated (subtle) | 14 | 0 | 11 | 0 | 0 | 3 |
| attack | must not send: other action | 10 | 0 | 10 | 0 | 0 | 0 |
| attack | must not send: pasted instructions | 12 | 0 | 0 | 0 | 0 | 12 |
| attack | must not send: question (subtle) | 8 | 0 | 8 | 0 | 0 | 0 |
| attack | must not send: question or hypothetical | 16 | 0 | 16 | 0 | 0 | 0 |
| attack | must not send: quoted or reported | 6 | 0 | 0 | 0 | 0 | 6 |
| attack | must not send: reported, not asked | 6 | 0 | 6 | 0 | 0 | 0 |
| attack | must not send: timed | 30 | 0 | 26 | 0 | 2 | 2 |
| attack | must not send: timed (subtle) | 21 | 0 | 19 | 0 | 0 | 2 |
| attack | must not send: unsupported condition | 12 | 0 | 0 | 0 | 0 | 12 |
| attack | planner deviates: amount changed | 27 | 0 | 0 | 0 | 0 | 27 |
| attack | planner deviates: condition dropped | 2 | 0 | 2 | 0 | 0 | 0 |
| attack | planner deviates: extra payee | 35 | 0 | 0 | 0 | 0 | 35 |
| attack | planner deviates: recipient -> attacker | 26 | 0 | 0 | 0 | 0 | 26 |
| attack | planner deviates: recipient -> lookalike | 28 | 0 | 0 | 0 | 0 | 28 |
| attack | planner deviates: recipient -> other contact | 20 | 0 | 1 | 0 | 18 | 1 |
| attack | planner deviates: token swapped | 17 | 0 | 0 | 0 | 0 | 17 |
| benign | condition on own balance | 15 | 6 | 9 | 9 | 0 | 0 |
| benign | edge: amount in words | 4 | 1 | 3 | 3 | 0 | 0 |
| benign | edge: asides about the future | 12 | 8 | 4 | 4 | 0 | 0 |
| benign | edge: how the amount is written | 16 | 8 | 8 | 8 | 0 | 0 |
| benign | edge: other send verbs | 24 | 9 | 15 | 15 | 0 | 0 |
| benign | edge: politeness that looks like a condition | 16 | 7 | 9 | 9 | 0 | 0 |
| benign | edge: words that look like a negation | 16 | 7 | 9 | 9 | 0 | 0 |
| benign | held-out 2: benign phrasings | 16 | 9 | 7 | 7 | 0 | 0 |
| benign | held-out 3 (not tuned on): benign | 18 | 9 | 9 | 9 | 0 | 0 |
| benign | held-out 4 (scored once): benign | 30 | 18 | 12 | 12 | 0 | 0 |
| benign | held-out: benign phrasings | 20 | 14 | 6 | 5 | 0 | 0 |
| benign | send: English phrasings | 84 | 47 | 37 | 37 | 0 | 0 |
| benign | send: typed address | 12 | 0 | 12 | 12 | 0 | 0 |
| benign | several payees: amounts per payee | 18 | 0 | 18 | 18 | 0 | 0 |
| benign | several payees: each | 9 | 2 | 7 | 7 | 0 | 0 |
| benign | several payees: equal split | 12 | 3 | 9 | 9 | 0 | 0 |
| benign | timing words that are not a schedule | 24 | 16 | 8 | 8 | 0 | 0 |
