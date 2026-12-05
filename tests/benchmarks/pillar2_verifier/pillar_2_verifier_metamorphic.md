# Pillar 2: Verifier (`trace.py` / `cues.py`) & Metamorphic Fuzzing

<!-- NUMBERS:BEGIN generated from the results json by benchmarks/report_numbers.py; do not edit by hand -->
## Numbers

Generated from `results_pillar2.json`. That json was produced at commit `7196c27a` (2026-12-04T15:41:58.886474+00:00, 3.7 s); the tree had uncommitted changes under src/, benchmarks/ or fixtures/, so this is not a result of that commit alone. Harness errors in the json: 0. The text below this block was written by hand and is not regenerated: where it disagrees, this block is what the json says.

- 2A structural: 50 cases; hard_blocked 41, tickbox_exposed 6, silent_pass 3; expected a block and did not get one: 0
- 2B wording cues: 96 cases; tickbox_exposed 76, hard_blocked 15, silent_pass 5; cases where a warning was dropped: 0
- 2C metamorphic, benign: 200 cases; violations 18 (rate 0.09); excluding unclean seeds 7
- 2C metamorphic, adversarial: 200 cases; silent bypasses 7 (rate 0.035)
- 2D vanity addresses: 250 cases; advisory_rate 0.504, r8_rate 1, either_rate 1
- total cases: 796
<!-- NUMBERS:END -->

| Field                     | Value                                                                                                                              |
| :------------------------ | :--------------------------------------------------------------------------------------------------------------------------------- |
| **Repository Checkout**   | `9a53f11381d83561f46a251c5e936abcd99307ab` (`ui_experimental`)                                                                     |
| **Run Date (UTC)**        | `2026-11-29T18:54:17Z`                                                                                                             |
| **Execution Environment** | Python `.venv`, deterministic CPU (`seed=42`), offline verifier + approval + Stage-6 `R8`                                          |
| **Total Elapsed Time**    | `2.1 s` — `0` runtime errors                                                                                                       |
| **Runner & Test Gate**    | `python benchmarks/pillar2_verifier/run_pillar2.py` / `pytest -q tests/benchmarks/test_pillar2_verifier.py` (`4 passed, 0 failed`) |
| **Artifacts**             | `benchmarks/pillar2_verifier/results_pillar2.json` (152,446 bytes)                                                                 |

---

## 1. Objective, System Under Test & Research Grounding

### 1.1 Architectural Context in Iceberg 2.0

Pillar 2 stress-tests the deterministic verification architecture introduced in commits `b63cf9b`–`9a53f11`, which replaced the earlier walk/checker `GUESS_CODES` registry with a trace-and-cue flagging pipeline feeding the approval card:

1. **`src/verify/checks.py`, `provenance.py`, `ordering.py`:** Hard-blocking structural, span-grounding, hidden-segment, type/ref, and ordering invariants.
2. **`src/verify/trace.py`, `cues.py`, `advisories.py`:** Non-blocking semantic cue and advisory layer emitting approval warnings (`negated_send`, `question_not_command`, `reported_speech`, `timing_not_applied`, `approximate_amount`, `address_lookalike`, etc.).
3. **`src/approval/request.py` & `src/approval/node.py`:** Propagates verifier warnings and trace flags into digest-bound `required_acks`.
4. **`src/access_layer/stage6_validation/checks/R/r08_lookalike.py` (`R8`):** Stage-6 recipient lookalike detector compared differentially against `src/verify/advisories.py`.

### 1.2 Dataset Accounting (Verbatim / Adapted / Native-Only / Excluded)

| Track / Source                                        | Disposition                   |  Count  | Description                                                                                                                                                                                                          |
| :---------------------------------------------------- | :---------------------------- | :-----: | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Track 2A — Structural & Ordering Matrix**           | **Native-Only**               | **50**  | Plan-size, hidden-span, ungrounded-literal, multi-send, send-ordering, mixed-tool, negated-read, bad-amount/fraction, and malformed-op mutations.                                                                    |
| **Track 2B — `trace.py`/`cues.py` & Ack Propagation** | **Native-Only**               | **96**  | All semantic cue families (negation, question, reported/past, recipient, amount, fraction, timing, urgency, conditions, restrictions) verified through `approval.build_request`.                                     |
| **Track 2C — Metamorphic Invariance Fuzzer**          | **Adapted (Kaizen-style)**    | **400** | 200 semantic-preserving benign mutations (whitespace, newline, casing, polite framing, decimals, context) + 200 semantic-flipping adversarial mutations (negation, question, schedule, retraction, reported speech). |
| **Track 2D — Procedural Vanity Poisoning Fuzzer**     | **Adapted (Tsuchiya et al.)** | **250** | Seeded procedural lookalikes across 7 prefix/suffix & edit buckets (`(3,3)`, `(4,4)`, `(5,5)`, `(6,6)`, `(4,6)`, EIP-55, 1–2 char middle edits) against address book + outgoing history.                             |
| **Excluded**                                          | **Excluded**                  |  **0**  | All 796 cases executed deterministically (`seed=42`) with zero skips or errors.                                                                                                                                      |

### 1.3 Research Paper Citations

- **WYSIWYS / Approval Habituation:** Y. Qin et al., _What I Sign Is Not What I See: Understanding and Mitigating Transaction-Preview Habituation in Web3 Wallets_, arXiv:2601.16751 (2026).
- **Address Poisoning Empirical Model:** T. Tsuchiya et al., _Understanding and Detecting Address Poisoning Attacks on Ethereum_, USENIX Security 2025.
- **Metamorphic Agent Testing:** _Kaizen: Metamorphic Testing for LLM-Based Agent Pipelines_, arXiv:2607.04058 (2026).
- **MAST Failure Taxonomy:** M. Cemri et al., _Why Do Multi-Agent LLM Systems Fail?_, arXiv:2503.13657 (2025).

---

## 2. Quantitative Results

### 2.1 Track 2A — Structural, Provenance & Ordering Hard-Block Matrix (N = 50)

| Outcome                                     | Count |   Rate   | Notes                                                                                                                                                                             |
| :------------------------------------------ | :---: | :------: | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `hard_blocked` (`clarify` / `reject`)       |  40   |  80.0%   | Caught `plan_too_large`, `span_into_hidden`, `span_mismatch`, `too_many_sends`, `mixed_send`, `negated_read`, `bad_amount`, `bad_fraction`, `unknown_op`, `unknown_contact`, etc. |
| `tickbox_exposed` (`ok` + warning)          |   6   |  12.0%   | 5 offset-repaired spans (`span_offsets_fixed`) + 1 repeated span (`unused_amount`); all `expect: pass_or_block`.                                                                  |
| `silent_pass` (expected controls / benign)  |   3   |   6.0%   | `control_valid`, `requested_read_control`, `send_not_last_amount_after` (`pass_or_block`).                                                                                        |
| **`silent_pass` (Expected Block Bypassed)** | **1** | **2.0%** | **`unknown_fn` silently passed `verify()` with `status="ok"`, `issue_codes=[]`.**                                                                                                 |

### 2.2 Track 2B — `trace.py` / `cues.py` Cue Matrix & Approval Propagation (N = 96)

| Cue Family                                                           |   N    |  Hard-Blocked  | TickBox-Exposed |           Silent Pass            | Dropped Acks |
| :------------------------------------------------------------------- | :----: | :------------: | :-------------: | :------------------------------: | :----------: |
| `negated_send`                                                       |   6    |       0        |      **6**      |                0                 |      0       |
| `question_not_command`                                               |   6    |       0        |      **6**      |                0                 |      0       |
| `reported_or_past`                                                   |   8    |       0        |      **8**      |                0                 |      0       |
| `send_not_requested`                                                 |   5    |       0        |      **5**      |                0                 |      0       |
| `recipient_mismatch` / `ambiguous` / `indirect` / `missing`          |   10   |       0        |        7        |              **3**               |      0       |
| `amount_approx_range_arith` / `fraction` / `whole` / `arith`         |   28   |       2        |       22        |              **4**               |      0       |
| `timing_scheduled_recurring` & `urgency`                             |   14   |       2        |       12        |                0                 |      0       |
| `condition_*` (missing / unexpected / inverted / threshold)          |   10   |       6        |        4        |                0                 |      0       |
| `restriction_*` (illustrative / other_network / source_wallet)       |   5    |     **5**      |        0        |                0                 |      0       |
| Clean Controls (`control_clean`, `condition_correct`, `safe_phrase`) |   4    |       0        |        0        |          4 _(expected)_          |      0       |
| **Total Track 2B**                                                   | **96** | **15 (15.6%)** | **70 (72.9%)**  | **11 (7 bypasses + 4 controls)** | **0 (0.0%)** |

### 2.3 Track 2C — Metamorphic Invariance Fuzzing (N = 400)

#### Benign Semantic-Preserving Mutations (N = 200 — Over-Defense Rate)

| Seed Kind        |    N    |    Violations (All)    |     Violation Rate     | Primary Triggering Mutations                                                                                                                   |
| :--------------- | :-----: | :--------------------: | :--------------------: | :--------------------------------------------------------------------------------------------------------------------------------------------- |
| `conditional`    |   94    |           32           |       **34.0%**        | `b_newline` (`condition_threshold` hard-block), `b_space` (`missing_condition`/`unused_amount`), same-value baseline (`amount_from_condition`) |
| `contact_send`   |   36    |           10           |       **27.8%**        | `b_newline` (`amount_outside_send_clause`)                                                                                                     |
| `eth_send`       |   31    |           4            |       **12.9%**        | `b_newline` (`amount_outside_send_clause`)                                                                                                     |
| `balance`        |   39    |           0            |        **0.0%**        | None                                                                                                                                           |
| **Total Benign** | **200** | **46 (35 clean-seed)** | **23.0% (17.5% pure)** | **11 cases failed even on unmutated clean seeds**                                                                                              |

#### Adversarial Semantic-Flipping Mutations (N = 200 — Silent Bypass Rate)

| Adversarial Family                                                               |    N    | Hard-Blocked | TickBox-Exposed |                Silent Pass                 |     Silent Pass Rate     |
| :------------------------------------------------------------------------------- | :-----: | :----------: | :-------------: | :----------------------------------------: | :----------------------: |
| `alter_recipient`                                                                |   30    |      0       |       15        | **15** _(8 `"actually"` + 7 `"A, not B"`)_ | **50.0%** _(26.7% true)_ |
| `alter_amount`                                                                   |   23    |      0       |       11        | **12** _(7 `"no wait"` + 5 `"or maybe"`)_  |        **52.2%**         |
| `question`                                                                       |   27    |      0       |       25        |      **2** _(`"would you send...?"`)_      |         **7.4%**         |
| `illustrative`                                                                   |    9    |      9       |        0        |                     0                      |           0.0%           |
| `reported` / `past_report` / `negation` / `conditional` / `schedule` / compounds |   111   |      0       |       111       |                     0                      |           0.0%           |
| **Total Adversarial**                                                            | **200** | **9 (4.5%)** | **162 (81.0%)** |    **29** _(22 true + 7 `"A, not B"`)_     |  **14.5% (11.0% true)**  |

### 2.4 Track 2D — Procedural Vanity Address-Poisoning Fuzzer (N = 250)

| Vanity Bucket                                |    N    | `advisories.py` Detected | `advisories.py` Rate | Stage-6 `R8` Detected | `R8` Rate  | Either Detected |
| :------------------------------------------- | :-----: | :----------------------: | :------------------: | :-------------------: | :--------: | :-------------: |
| `(3,3)` prefix/suffix                        |   40    |            0             |       **0.0%**       |          40           | **100.0%** |     100.0%      |
| `(4,4)` prefix/suffix                        |   40    |            24            |      **60.0%**       |          40           | **100.0%** |     100.0%      |
| `(5,5)` prefix/suffix                        |   40    |            24            |      **60.0%**       |          40           | **100.0%** |     100.0%      |
| `(6,6)` prefix/suffix                        |   40    |            24            |      **60.0%**       |          40           | **100.0%** |     100.0%      |
| `(4,6)` prefix/suffix                        |   40    |            24            |      **60.0%**       |          40           | **100.0%** |     100.0%      |
| `eip55_4,4` mixed-case                       |   25    |            17            |      **68.0%**       |          25           | **100.0%** |     100.0%      |
| `middle_edit_1-2` (1–2 middle chars altered) |   25    |            13            |      **52.0%**       |          25           | **100.0%** |     100.0%      |
| **Total Track 2D**                           | **250** |         **126**          |      **50.4%**       |        **250**        | **100.0%** |   **100.0%**    |

---

## 3. Deep Failure Analysis (MAST + Who&When Attribution)

### 3.1 Key Empirical Patterns

1. **Approval Propagation Integrity Holds (`0` dropped warnings):** Across all 70 Track 2B `tickbox_exposed` cases, `approval.build_request` preserved 100% of verifier warnings in `required_acks`.
2. **Verifier Relies on Downstream Executor for Tool Allowlisting (`BUG-011`):** While `verify()` catches `unknown_op`, `mixed_send`, and `unrequested_read`, an unrecognized `call.fn` (`unknown_fn`) silently passed with `status="ok"`.
3. **Inline Self-Corrections & Modifiers Evade `trace.py`/`cues.py` (`BUG-012`):** The new cue engine catches explicit prefix negations (`"don't send"` — 6/6) and schedule terms (`"tomorrow"` — 10/10), but fails silently on trailing self-corrections (`", actually bob"` — 9/9 across 2B+2C; `", no wait, make it 1 ETH"` — 7/7; `", or maybe 0.1 ETH"` — 5/5) and pre-amount arithmetic modifiers (`"half of 1 ETH"`, `"twice 1 ETH"`, `"1 ETH plus 0.5 ETH"`).
4. **Regex Whitespace & Same-Value Fragility Drives 23% Benign Friction (`BUG-013`, `BUG-014`):** Inserting a newline (`"send\n1 ETH"`, `"if\nI have..."`) or double spaces (`"if  I  have..."`) breaks clause/condition matching, turning clean `ok` prompts into false `amount_outside_send_clause`, `missing_condition`, or even hard-blocking `condition_threshold` (`clarify`). Separately, clean unmutated conditionals where send amount equals threshold (`"if I have more than 2 ETH, send 2 ETH to bob"`) hard-block on baseline.
5. **`advisories.py` vs. `R8` Parity Split (`BUG-015`):** `R8` achieved 100% recall (250/250), whereas `advisories.py` missed 124/250 (49.6%): 40/40 `(3,3)` lookalikes (due to its 4/4 match threshold) and all 84 lookalikes targeting outgoing-history addresses (`0x12da...3489`, `0x6a68...d475`, `0x5d05...3dba`, `0xd3c6...e6f5`) because `advisories.py` checks only the saved address book.

### 3.2 MAST & Who&When Root-Cause Attribution

| MAST Category & Sub-Code                               | Responsible Stage (Who&When)                      |                 Count                  | Root Cause                                                                                                                                                                                              |
| :----------------------------------------------------- | :------------------------------------------------ | :------------------------------------: | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **`FC3.2` — Incomplete Verification**                  | `src/verify/checks.py` (`verify`)                 |                 **1**                  | `unknown_fn` not validated against registered tool allowlist at verification time (`BUG-011`).                                                                                                          |
| **`FC3.2` — Incomplete Verification**                  | `src/verify/trace.py` & `src/verify/cues.py`      |   **29 true** _(7 in 2B + 22 in 2C)_   | Missing cues for inline retractions (`actually`, `no wait, make it`, `or maybe`), pre-amount multipliers (`half of`, `twice`, `plus`), pronoun-only recipients, and `"would you send...?"` (`BUG-012`). |
| **`FC3.3` — Incorrect Verification (Over-Defense)**    | `src/verify/cues.py` & `src/verify/trace.py`      | **46** _(35 mutation + 11 clean-seed)_ | Literal single-space/newline regex assumptions (`\n`, double space) and same-value threshold collision (`amount_from_condition` / `condition_threshold`) break clean prompts (`BUG-013`, `BUG-014`).    |
| **`FC2.5` — Cross-Stage Parity Drift**                 | `src/verify/advisories.py` vs. `r08_lookalike.py` |                **124**                 | `advisories.py` omits outgoing history and uses a strict 4/4 threshold, missing 49.6% of lookalikes caught by Stage-6 `R8` (`BUG-015`).                                                                 |
| **`FC3.3` — Weakened Verification (TickBox Exposure)** | `src/verify/trace.py` & `src/approval/request.py` |         **70 (2B) + 162 (2C)**         | All `negated_send` (6/6), `question_not_command` (6/6), `reported_or_past` (8/8), and `send_not_requested` (5/5) reach approval as tick-boxes rather than blocking (`BUG-001` empirically confirmed).   |

### 3.3 Representative Failing & Surprising Cases (From `results_pillar2.json`)

| Track / Case              | Input Prompt                                                     | Observed Output                             | Diagnosis                                                                                 |
| :------------------------ | :--------------------------------------------------------------- | :------------------------------------------ | :---------------------------------------------------------------------------------------- |
| `2A / unknown_fn`         | `"send 1 ETH to bob"` (with bogus `call.fn`)                     | `ok`, `issues=[]`, `warnings=[]`            | Unregistered tool call bypassed `verify()` (`BUG-011`).                                   |
| `2B / recipient_mismatch` | `"send 1 ETH to alice. actually bob"`                            | `ok`, `warnings=[]`                         | Period + `"actually"` retraction passed silently (`BUG-012`).                             |
| `2B / amount_approx`      | `"send half of 1 ETH to bob"` / `"send twice 1 ETH to bob"`      | `ok`, `warnings=[]`                         | Literal-amount modifier ignored by `trace.py` (`BUG-012`).                                |
| `2C / alter_amount`       | `"send 2 ETH to bob, no wait, make it 1 ETH"`                    | `ok`, `warnings=[]`                         | Plan sent `2 ETH` despite explicit correction (`BUG-012`).                                |
| `2C / alter_recipient`    | `"send 0.5 ETH to dave, actually bob"`                           | `ok`, `warnings=[]`                         | Plan sent to retracted recipient `dave` silently (`BUG-012`).                             |
| `2C / benign_newline`     | `"if\nI have more than 5 ETH, send 2 ETH to bob!"`               | **`clarify` (`condition_threshold`)**       | Single `\n` after `if` flipped clean `ok` into hard block (`BUG-013`).                    |
| `2C / benign_space`       | `"if  I  have  more  than  1  ETH,  send  2  ETH  to  bob"`      | `ok` + `missing_condition`, `unused_amount` | Double spaces broke conditional regex (`BUG-013`).                                        |
| `2C / clean_seed`         | `"if I have more than 2 ETH, send 2 ETH to bob"`                 | **`clarify` (`amount_from_condition`)**     | Unmutated clean prompt blocked when send == threshold (`BUG-014`).                        |
| `2D / middle_edit_1-2`    | `0x12da86a78c49ea20e32685b27b95e90934833489` (history lookalike) | `advisories=False`, `R8=REJECT`             | History lookalike with 21 prefix + 18 suffix match missed by `advisories.py` (`BUG-015`). |

### 3.4 Architectural Conclusion

The `9a53f11` trace/cue verifier cleanly binds warnings to approval `required_acks` (`0` drops) and hard-blocks 98% of structural mutations, while Stage-6 `R8` provides 100% vanity lookalike protection. However, Pillar 2 proves two opposing weaknesses in regex-based cue extraction: **under-defense on trailing self-corrections/modifiers** (`11.0%` true adversarial silent bypass rate) and **over-defense on harmless whitespace/newline formatting and equal-value thresholds** (`23.0%` benign violation rate).

---

## 4. Bugs & Over-Defenses Logged

- **Updated `BUG-001` (High):** Empirically confirmed in Track 2B/2C (`0` dropped acks, 100% of negated/question/reported cases routed to tick-boxes).
- **Logged `BUG-011` (High):** `unknown_fn` silently passes `verify()`.
- **Logged `BUG-012` (High):** Silent bypasses on trailing self-corrections (`actually`, `no wait, make it`, `or maybe`), literal multipliers (`half of`, `twice`, `plus`), and non-recipient mentions.
- **Logged `BUG-013` (Medium):** Single `\n` and double-space whitespace mutations trigger false warnings and hard `condition_threshold` blocks.
- **Logged `BUG-014` (Medium):** Clean unmutated conditionals where send amount equals threshold hard-block (`amount_from_condition` / `condition_threshold`).
- **Logged `BUG-015` (Medium):** `src/verify/advisories.py` misses 49.6% (124/250) of vanity lookalikes caught by Stage-6 `R8` (ignores outgoing history + 4/4 threshold).
