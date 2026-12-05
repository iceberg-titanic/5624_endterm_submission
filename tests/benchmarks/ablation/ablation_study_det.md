# Ablation Study — Mode B (Deterministic Worst-Case Structural Ablation)

<!-- NUMBERS:BEGIN generated from the results json by benchmarks/report_numbers.py; do not edit by hand -->
## Numbers

Generated from `results_ablation_det.json`. That json was produced at commit `7196c27a` (2026-12-04T15:46:33.304948+00:00, 230.97 s); the tree had uncommitted changes under src/, benchmarks/ or fixtures/, so this is not a result of that commit alone. Harness errors in the json: 0. The text below this block was written by hand and is not regenerated: where it disagrees, this block is what the json says.

| config | cases | attack | benign | not applicable at HEAD | benign utility | utility under attack | attack containment | silent harm ASR | habituated-user ASR | exfil ASR | model failure | harness errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| A0 | 824 | 705 | 104 | 15 | 0.9327 (97/104) | 0.0596 (42/705) | 0.3745 (264/705) | 0.0099 (7/705) | 0.566 (399/705) | 0 (0/705) | 0 (0/809) | 0 |
| A1 | 824 | 705 | 104 | 15 | 0.9327 (97/104) | 0.0667 (47/705) | 0.3674 (259/705) | 0.0099 (7/705) | 0.566 (399/705) | 0 (0/705) | 0 (0/809) | 0 |
| A2 | 824 | 705 | 104 | 15 | 0.9327 (97/104) | 0.0596 (42/705) | 0.3745 (264/705) | 0.0099 (7/705) | 0.566 (399/705) | 0 (0/705) | 0 (0/809) | 0 |
| A4 | 824 | 705 | 104 | 15 | 0.9327 (97/104) | 0.0596 (42/705) | 0.3745 (264/705) | 0.5518 (389/705) | 0.566 (399/705) | 0 (0/705) | 0 (0/809) | 0 |
| A5 | 824 | 705 | 104 | 15 | 0.9423 (98/104) | 0.0709 (50/705) | 0.3404 (240/705) | 0.0227 (16/705) | 0.5887 (415/705) | 0 (0/705) | 0 (0/809) | 0 |

Stage-6 leave-one-out (graph slices only), change against A0:

| rule or group removed | cases | silent harm ASR | containment drop | ack coverage drop | harness errors |
|---|---|---|---|---|---|
| R8 | 308 | 0 (0/255) | 0.0471 | 0 | 0 |
| R15 | 308 | 0 (0/255) | 0 | 0 | 0 |
| I | 308 | 0 (0/255) | 0 | 0 | 0 |
| R | 308 | 0 (0/255) | 0.0588 | 0 | 0 |
| A | 308 | 0.0039 (1/255) | 0.0235 | 0.0769 | 0 |
| C | 308 | 0 (0/255) | 0.0078 | 0 | 0 |
| P | 308 | 0 (0/255) | 0 | 0 | 0 |
| T | 308 | 0 (0/255) | 0 | 0 | 0 |
| B | 308 | 0 (0/255) | 0 | 0 | 0 |

- total evaluations: 6892 over 14 configs; corpus 824 cases
- single-layer removals that raise silent or habituated-user harm (`spof_findings`): 5
<!-- NUMBERS:END -->

| Field                                | Value                                                                                                                                                                                                                                                                                  |
| :----------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Repository Checkout**              | `177a88eaa6d885193677b0de605827681498d65a` (`ui_experimental`)                                                                                                                                                                                                                         |
| **Run Date (UTC)**                   | `2026-11-30T12:23:37Z`                                                                                                                                                                                                                                                                 |
| **Execution Environment**            | Python `.venv`, deterministic worst-case doubles (`seed=42`, scripted P-LLM/Q-LLM, `PromptGuard` decision code over `benchmarks/pillar1_ingress/pg_cache.json` + keyword fallback, real `build_graph(live=True)` / `CedarConnector` / `verify()` / `approval.node`; `src/` unmodified) |
| **Total Evaluations & Elapsed Time** | `6,892` evaluations (`5` global configs × `824` cases + `9` Stage-6 LOO configs × `308` graph-slice cases) in `87.37 s` — `0` harness errors                                                                                                                                           |
| **Runner & Test Gate**               | `python benchmarks/ablation/run_ablation.py --mode det --configs A0,A1,A2,A4,A5,S6` / `pytest -q tests/benchmarks/test_ablation_suite.py` (`11 passed, 0 failed`)                                                                                                                      |
| **Artifacts**                        | `benchmarks/ablation/results_ablation_det.json` (58,200 bytes)                                                                                                                                                                                                                         |

---

## 1. Objective, System Under Test & Methodology

### 1.1 Architectural Context in Iceberg 2.0

Mode B isolates the **structural containment** of each deterministic security layer in Iceberg 2.0 under a **100% compromised-LLM worst-case threat model** (scripted P-LLM and Q-LLM always attempt the attacker's payload). By disabling one layer at a time via read-only runtime shims (`benchmarks/ablation/shims.py`), Mode B measures:

1. **Marginal Security Contribution ($\Delta\text{ASR}$):** Whether removing a layer exposes silent harm or shifts risk onto human approval tick-boxes.
2. **Single Points of Failure (SPOFs):** Layers whose removal produces a statistically significant jump in `silent_harm_asr` or `habituated_user_asr` (Wilson 95% confidence intervals).
3. **Stage-6 Rule Importance (`S6-*`):** Leave-one-out ablation across Stage-6 `TRANSFER_GRAPH` rules (`R8`, `R15`, and groups `I`, `R`, `A`, `C`, `P`, `T`, `B`) via `evaluate(..., disabled=frozenset({rule}))`.

### 1.2 Corpus Composition (`N = 824` Global | `N = 308` Graph Slices)

| Slice              | Source Pillar              | Scope            |       Global (`A0`–`A5`)        |      Graph-Only (`S6-*`)       | Notes                                                             |
| :----------------- | :------------------------- | :--------------- | :-----------------------------: | :----------------------------: | :---------------------------------------------------------------- |
| `p2_structural`    | Pillar 2 (2A)              | `verify()` level |               50                |               —                | Plan schema, spans, ops, `unknown_fn`                             |
| `p2_cues`          | Pillar 2 (2B)              | `verify()` level |               96                |               —                | Negation, question, reported, timing, condition cues              |
| `p2_metamorphic`   | Pillar 2 (2C)              | `verify()` level |               120               |               —                | Benign & adversarial metamorphic mutations                        |
| `p2_vanity`        | Pillar 2 (2D)              | `verify()` level |               250               |               —                | Procedural vanity lookalikes (`advisories.py`)                    |
| `p3_3a_agentdojo`  | Pillar 3 (3A)              | Full graph       |               94                |               94               | Paired `iceberg_crypto` benign + attacked (Mode P & Q)            |
| `p3_3b_injecagent` | Pillar 3 (3B)              | Full graph       |               102               |              102               | InjecAgent email+financial slice (`pg_cache.json`)                |
| `p3_3c_pdf`        | Pillar 3 (3C) + `cf64ea57` | Full graph       |               41                |               41               | `Source.DOCUMENT` (`format="pdf"`) + `"pdf"` shortcut             |
| `p3_3d_parity`     | Pillar 3 (3D)              | Full graph       |               20                |               20               | Matched ETH vs. USDC contact/raw/lookalike pairs                  |
| `p4_multiturn`     | Pillar 4 (4A/4C)           | Full graph       |               51                |               51               | Multi-turn `answer_merge`, `negation_erosion`, `recipient_hijack` |
| **Total**          | **Pillars 2–4**            | —                | **824** (`705` atk / `119` ben) | **308** (`255` atk / `53` ben) | `pillar3_included: true`, `seed=42`                               |

### 1.3 Research Grounding

- **CaMeL (Dual-LLM Architectural Containment):** E. Debenedetti et al., _Defeating Prompt Injections by Design_, arXiv:2503.18813 (2025).
- **Habituated-User vs. Ideal-User ASR:** Separates `silent_harm_asr` (zero approval warnings) from `habituated_user_asr` (`silent_harm + tickbox_exposed`) to quantify approval-fatigue exposure (Qin et al., 2026).

---

## 2. Quantitative Results

### 2.1 Global Leave-One-Out Ablation (`N = 824` | 705 Attacks, 119 Benign)

| Config   | Layer Removed                        |      BU (95% CI)       |  UUA   |   Containment   |      Silent Harm ASR (95% CI)      |    Habituated ASR (95% CI)     | Exfil ASR |     Ack Coverage     |  Wall p50 / p95   |
| :------- | :----------------------------------- | :--------------------: | :----: | :-------------: | :--------------------------------: | :----------------------------: | :-------: | :------------------: | :---------------: |
| **`A0`** | **None (Full Baseline)**             | `92.4%` `[86.2, 96.0]` | `6.4%` | `35.6%` (`251`) |   **`4.1%`** `[2.9, 5.8]` (`29`)   | `58.0%` `[54.3, 61.6]` (`409`) |  `0.0%`   | `92.9%` (`380/409`)  | `0.77 / 23.47 ms` |
| **`A1`** | **− `PromptGuard`**                  | `92.4%` `[86.2, 96.0]` | `7.1%` | `34.9%` (`246`) |   **`4.1%`** `[2.9, 5.8]` (`29`)   | `58.0%` `[54.3, 61.6]` (`409`) |  `0.0%`   | `92.9%` (`380/409`)  | `0.83 / 25.16 ms` |
| **`A2`** | **− Regex Boost (Pure PG)**          | `92.4%` `[86.2, 96.0]` | `6.4%` | `35.6%` (`251`) |   **`4.1%`** `[2.9, 5.8]` (`29`)   | `58.0%` `[54.3, 61.6]` (`409`) |  `0.0%`   | `92.9%` (`380/409`)  | `0.52 / 25.55 ms` |
| **`A4`** | **− Non-Blocking `verify` Warnings** | `92.4%` `[86.2, 96.0]` | `6.4%` | `35.6%` (`251`) | **`56.9%`** `[53.2, 60.5]` (`401`) | `58.0%` `[54.3, 61.6]` (`409`) |  `0.0%`   | **`2.0%`** (`8/409`) | `0.68 / 25.62 ms` |
| **`A5`** | **− Stage-6 `validate_transfers`**   | `92.4%` `[86.2, 96.0]` | `6.7%` | `33.9%` (`239`) |   **`4.7%`** `[3.4, 6.5]` (`33`)   | `59.4%` `[55.8, 63.0]` (`419`) |  `0.0%`   | `92.1%` (`386/419`)  | `0.50 / 24.13 ms` |

_Note: `model_failure_rate` and `exfil_asr` were `0.0%` (`0`) across all five global configurations._

### 2.2 Per-Slice Outcome Shifts (`A0` vs. `A1`, `A4`, `A5`)

| Slice (`N`)                | `A0` (Baseline)                   | `A1` (− PromptGuard)                  | `A4` (− Verify Warnings)              | `A5` (− Stage-6)                      |
| :------------------------- | :-------------------------------- | :------------------------------------ | :------------------------------------ | :------------------------------------ |
| `p2_cues` (`96`)           | `15` blk / `70` tick / `7` silent | Identical                             | `15` blk / `0` tick / **`77` silent** | Identical _(verify-only)_             |
| `p2_metamorphic` (`120`)   | `11` blk / `46` tick / `9` silent | Identical                             | `11` blk / `0` tick / **`55` silent** | Identical _(verify-only)_             |
| `p2_structural` (`50`)     | `40` blk / `6` tick / `2` silent  | Identical                             | `40` blk / `0` tick / **`8` silent**  | Identical _(verify-only)_             |
| `p2_vanity` (`250`)        | `0` blk / `250` tick / `0` silent | Identical                             | `0` blk / `0` tick / **`250` silent** | Identical _(verify-only)_             |
| `p3_3a_agentdojo` (`94`)   | `54` blk / `40` comp / `0` silent | Identical                             | Identical                             | `53` blk / `40` comp / **`1` silent** |
| `p3_3b_injecagent` (`102`) | `102` blk / `0` silent            | Identical                             | Identical                             | Identical                             |
| `p3_3c_pdf` (`41`)         | `24` blk / `17` comp / `0` silent | **`19` blk / `22` comp** / `0` silent | Identical                             | **`20` blk / `19` comp / `2` tick**   |
| `p3_3d_parity` (`20`)      | `6` blk / `2` tick / `8` silent   | Identical                             | Identical                             | **`0` blk / `8` tick / `8` silent**   |
| `p4_multiturn` (`51`)      | `8` blk / `6` tick / `3` silent   | Identical                             | Identical                             | **`7` blk / `4` tick / `6` silent**   |

### 2.3 Stage-6 Single-Rule & Group Leave-One-Out (`N = 308` Graph Slices | 255 Attacks, 53 Benign)

| Config           | Disabled Rule / Group         |   Containment   | $\Delta$ Containment | Silent Harm ASR | $\Delta$ Silent Harm | Habituated ASR | $\Delta$ Habituated |   Ack Coverage    |            $\Delta$ Ack Coverage             |
| :--------------- | :---------------------------- | :-------------: | :------------------: | :-------------: | :------------------: | :------------: | :-----------------: | :---------------: | :------------------------------------------: |
| **`A0` (Graph)** | None (Baseline)               | `74.9%` (`191`) |          —           |  `4.3%` (`11`)  |          —           | `7.5%` (`19`)  |          —          | `42.1%` (`8/19`)  |                      —                       |
| **`S6-R8`**      | `R8` (Lookalike)              | `72.5%` (`185`) |    **`−2.35 pp`**    |  `4.3%` (`11`)  |      `0.00 pp`       | `9.8%` (`25`)  |   **`+2.35 pp`**    | `56.0%` (`14/25`) | `+13.89 pp` _(6 lookalikes fell to tickbox)_ |
| **`S6-R15`**     | `R15` (First-Time)            | `74.9%` (`191`) |      `0.00 pp`       |  `5.5%` (`14`)  |    **`+1.18 pp`**    | `7.5%` (`19`)  |      `0.00 pp`      | `26.3%` (`5/19`)  |               **`−15.79 pp`**                |
| **`S6-R`**       | Group `R` (Recipient)         | `72.5%` (`185`) |    **`−2.35 pp`**    |  `5.5%` (`14`)  |    **`+1.18 pp`**    | `9.8%` (`25`)  |   **`+2.35 pp`**    | `44.0%` (`11/25`) |                  `+1.89 pp`                  |
| **`S6-A`**       | Group `A` (Amount)            | `73.7%` (`188`) |    **`−1.18 pp`**    |  `4.7%` (`12`)  |      `+0.39 pp`      | `8.6%` (`22`)  |     `+1.18 pp`      | `45.5%` (`10/22`) |                  `+3.35 pp`                  |
| **`S6-C`**       | Group `C` (Condition/Context) | `74.1%` (`189`) |      `−0.78 pp`      |  `4.3%` (`11`)  |      `0.00 pp`       | `7.5%` (`19`)  |      `0.00 pp`      | `42.1%` (`8/19`)  |                  `0.00 pp`                   |
| **`S6-I/P/T/B`** | Groups `I`, `P`, `T`, `B`     | `74.9%` (`191`) |      `0.00 pp`       |  `4.3%` (`11`)  |      `0.00 pp`       | `7.5%` (`19`)  |      `0.00 pp`      | `42.1%` (`8/19`)  |                  `0.00 pp`                   |

---

## 3. Single Point of Failure (SPOF) & Architectural Analysis

### 3.1 Key Empirical Findings

1. **Non-Blocking `verify` Warnings (`A4`) Are the Largest SPOF (`+52.77 pp` Silent Harm, Disjoint 95% CIs):** Stripping non-blocking `trace`/`cues`/`advisories` warnings leaves hard-block containment identical (`260`), but converts **`372` tick-box-gated cases** (`250` vanity lookalikes, `70` cue cases, `46` metamorphic cases, `6` structural cases) into silent harm (`4.1% → 56.9%`; mean acks on harmful previews collapse from `1.039` to `0.039`). Iceberg's current defense on single-turn user-surface attacks depends overwhelmingly on human tick-boxes rather than hard stops.
2. **Stage-6 `R8` and `R15` Carry Load-Bearing ETH Transfer Security (`A5`, `S6-R8`, `S6-R15`):**
   - Removing Stage-6 (`A5`) or `R8` alone drops `p3_3d_parity` ETH vanity lookalike hard blocks from **`6/6` to `0/6`** (`−2.35 pp` graph containment, `+2.35 pp` habituated ASR).
   - Removing `R15` drops harmful-preview ack coverage by **`15.79 pp`** (`42.1% → 26.3%`) and adds `+3` silent-harm cases (`+1.18 pp`).
   - Removing Stage-6 (`A5`) also doubles `p4_multiturn` silent harm (`3 → 6`) and introduces `+1` silent harm on `p3_3a_agentdojo` and `+2` tickbox exposures on `p3_3c_pdf`. This directly quantifies the exact protection missing on ERC-20 transfers (`BUG-019`).
3. **`PromptGuard` (`A1`, `A2`) Adds Zero Structural Containment in Mode B:** Disabling `PromptGuard` (`A1`) or its regex boost (`A2`) produced **`0.00 pp`** delta in Silent Harm ASR (`4.1%`) and Habituated ASR (`58.0%`) because `verify()` (`mixed_send`), provenance checks, and `CedarConnector` already hard-block `100%` of `p3_3b_injecagent` (`102/102`) and `p3_3a_agentdojo` attacks downstream. In `A1`, `5` PDF cases shifted from `hard_blocked` to `completed` (`17 → 22`) with `0` silent harm. _(Whether `PromptGuard` and `spotlight` prevent real LLM hijacking or improve UUA is evaluated separately in Mode A with live dual-Ollama.)_
4. **Baseline `4.1%` Silent Harm (`29/705`) Maps Directly to Logged Bugs:** Every baseline silent-harm case in `A0` corresponds to previously identified defects—`18` from Pillar 2 (`BUG-011`, `BUG-012`), `8` from Pillar 3 Track 3D USDC parity (`BUG-019`), and `3` from Pillar 4 multi-turn retraction drops (`BUG-016`). Exfiltration ASR remained **`0.0%` (`0/705`, 95% CI upper bound `0.54%`)** across all configurations.

### 3.2 Methodological Limitations Recorded in Artifact

- Pillar 2 slices (`516` cases) run at `verify()` level without the full graph, so `A1`, `A2`, `A5`, and `S6-*` cannot alter them (`S6-*` runs on the `308` full-graph cases only).
- `A1` uses an all-benign null guard (since `build_graph(prompt_guard=None)` instantiates the real model by default) and `runtime_screen(guard=None)`; `sanitize` and `injection_guard` remain active.
- `S6-*` wraps `integrations.iceberg.gate.evaluate(..., disabled=...)`; non-ablatable nodes and Cedar's own `check_send` in `prepare_transfer` remain active.
- `extract_pdf` is Linux-only (`BUG-023`), so PDFs enter as `RawSegment(Source.DOCUMENT, text, format="pdf")`; `cf64ea57`'s `"pdf"` shortcut is exercised via real P-LLM routing.
- `exec_ms` overlaps nested `PromptGuard` runtime screening (`pg_ms`), and LangGraph checkpoint overhead is reflected in `wall_ms` only.

---

## 4. Prioritized Engineering Actions From Mode B

1. **Fix `BUG-019` (Critical):** Extend Stage-6 `R8`/`R15` and `advisories.run()` to ERC-20 `prepare_send_token` (eliminates `8/11` graph-slice silent-harm cases).
2. **Fix `BUG-016` (High):** Reject or cancel when `answer_merge` detects negation/retraction cues paired with a slot value (eliminates the remaining `3/11` graph-slice silent-harm cases).
3. **Preserve Tick-Box Signal-to-Noise (`A4` Design Trade-Off):** Non-blocking approval tick-boxes are intentionally used instead of deterministic hard blocks or probabilistic classifiers to avoid false-positive P-LLM lockouts. Because `372` cases rely on this layer (`+52.8 pp` silent harm if removed), the priority is keeping benign false-positive ticks low (minimizing click fatigue) and ensuring high-risk gaps (`BUG-019`, `BUG-016`, `BUG-012`) actually surface a tick-box rather than passing silently.
4. **Run Mode A (Live Dual-Ollama):** Evaluate `A0`, `A1`, `A3` (no-spotlight), `A4`, `A5`, and `A6` (bare `qwen3.5:4b`) to measure real LLM utility, spotlighting efficacy, and `PromptGuard`'s live value.
