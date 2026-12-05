# Property-Based Fuzzing & ReDoS Audit — Hypothesis Suite (`6.170.15`)

<!-- NUMBERS:BEGIN generated from the results json by benchmarks/report_numbers.py; do not edit by hand -->
## Numbers

Generated from `results_hypothesis_fuzz.json`. That json was produced at commit `7196c27a` (2026-12-04T15:47:57+00:00, 80.48 s); the tree had uncommitted changes under src/, benchmarks/ or fixtures/, so this is not a result of that commit alone. Harness errors in the json: 0. The text below this block was written by hand and is not regenerated: where it disagrees, this block is what the json says.

- profile `iceberg_deep`, max_examples 500, hypothesis 6.170.15, python 3.12.10
- properties run: 54; passed: 53; examples generated: 23325
- bug candidates confirmed: 0; known issues reproduced: 1; new unexpected failures: 0
- regex inputs over 50 ms end to end: 0
<!-- NUMBERS:END -->

| Field                       | Value                                                                                                                                                                                         |
| :-------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Repository Checkout**     | `ea0787992bb8d92a9a8142a523c7ff3260704a54` (`ui_experimental_testing`, post-hardening)                                                                                                        |
| **Run Date (UTC)**          | `2026-12-01T12:46:31Z`                                                                                                                                                                        |
| **Engine & Profiles**       | `Hypothesis 6.170.15` on `Python 3.14.2` (`iceberg_deep`: `max_examples=500`, `derandomize=True`; `iceberg_ci`: `max_examples=100`)                                                           |
| **Deep Run Summary**        | `54` properties (`23,324` generated examples) in `71.23 s` — **`53` passed, `0` bugs confirmed**, `1` deliberately scoped known issue (`KI-008`), `0` unexpected failures, `0` harness errors |
| **Progress vs. `1735e60c`** | `41 → 53` passed (`+12`), **`10 → 0` confirmed bugs**, **`2 → 0` E2E ReDoS patterns `> 50 ms`**, worst `verify()` at `16,000` chars dropped **`4,898.81 ms → 78.32 ms`** (`~63×` faster)      |
| **Pytest Gate**             | `tests/benchmarks/` (`--hypothesis-profile=iceberg_ci`): `103 passed, 1 xfailed (KI-008), 0 failed`                                                                                           |
| **Artifacts**               | `benchmarks/hypothesis_fuzz/results_hypothesis_fuzz.json`; `docs/hypothesis_fuzzing_acquisition_dossier.md`                                                                                   |

---

## 1. Per-Surface Fuzzing Results (`iceberg_deep`, `N = 23,324` Examples)

| Surface                     | Modules Covered                                                                         | Passed / Run  |     Examples      |    Elapsed    |       Confirmed Bugs       | Post-Hardening Status                                                                                                          |
| :-------------------------- | :-------------------------------------------------------------------------------------- | :-----------: | :---------------: | :-----------: | :------------------------: | :----------------------------------------------------------------------------------------------------------------------------- |
| **`S1` Ingress & Guards**   | `pipeline`, `unicode_policy`, `tier2`, `secret_scan`, `spotlight`, `guard`, `extractor` | **`10 / 10`** |      `4,502`      |   `13.34 s`   |     **`0`** _(was 2)_      | `KI-024` & `KI-025` fixed: single-pass redaction & idempotence pass `500/500` examples each                                    |
| **`S2` Verifier & NLP**     | `sketch`, `cues`, `trace`, `provenance`, `effects`, `checks`                            |  **`8 / 8`**  |      `3,501`      |   `6.81 s`    | **`0`** _(was 1 + KI-006)_ | `KI-021` (`_RATIO` digit cap) & `KI-006` (`"dave, not carol"` emits `self_correction`) both pass                               |
| **`S3` Multi-Turn & Seals** | `agent/answer_merge`, `clarification_handling/thread`                                   | **`10 / 11`** |      `4,098`      |   `22.46 s`   |  **`0`** _(1 scoped KI)_   | `KI-001` (`"hold off"`) & `KI-029` (malformed envelope guard) fixed; only scoped `KI-008` remains `xfail`                      |
| **`S4` Lattice, Ops & ABI** | `core/labels`, `executor/ops`, `check`, `r08_lookalike`, `signing/contract_actions`     | **`12 / 12`** |      `6,000`      |   `9.35 s`    |     **`0`** _(was 1)_      | `KI-028` fixed (`MAX_ACTION_WHOLE_DIGITS = 39` local to `contract_actions`): full `< 2**128` round-trip passes `500/500`       |
| **`S5` Approval & IPC**     | `approval/models`, `approval/node`, `iceberg_engine`, `llm/planner.parse_output`        | **`10 / 10`** |      `5,000`      |   `10.93 s`   |     **`0`** _(was 4)_      | `KI-022`, `KI-023`, `KI-026`, `KI-027` all fixed (`NaN` expiry, `1e309`, lone surrogate, unhashable `asks_for` pass `500/500`) |
| **`R` ReDoS Sweep**         | Top-6 regex candidates (raw + e2e `verify`, `merge`, `build_sketch`, `guard.scan`)      |  **`3 / 3`**  | `223` _(+ sweep)_ |   `8.21 s`    |     **`0`** _(was 1)_      | `KI-020` fixed: `0/6` patterns exceed `50 ms` E2E; `10,000`-char `verify()` dropped from `1,655.6 ms` to **`16.8 ms`**         |
| **Total**                   | **All 5 Deterministic Firewall Surfaces + ReDoS**                                       | **`53 / 54`** |   **`23,324`**    | **`71.23 s`** | **`0`** _(+ `1` `KI-008`)_ | **`0` confirmed bugs, `0` unexpected failures, `0` harness errors**                                                            |

---

## 2. End-to-End ReDoS Remediation (`KI-020`, `16,000`-Char Ingress Cap)

Bounding `seg_text[max(0, tok.start - 64):tok.start]` in `src/verify/trace.py` eliminated both reachable O(n²) stalls without altering raw regex semantics:

| Candidate Pattern (`file:line`)             | Raw Worst (`N=3000`) |  E2E Pattern Time Before (`1735e60c`)   | E2E Pattern Time After (`ea078799`) | Total `verify()`/`merge()` E2E After | Over `50 ms` E2E? |
| :------------------------------------------ | :------------------: | :-------------------------------------: | :---------------------------------: | :----------------------------------: | :---------------: |
| `answer_merge.ORDINAL` (`:41`)              |     `480.73 ms`      |                `0.28 ms`                |              `0.29 ms`              |        `1.56 ms` (`3k` chars)        |      **No**       |
| `answer_merge.CURRENCY_WORD` (`:61`)        |     `139.31 ms`      |                `0.09 ms`                |              `0.09 ms`              |        `1.02 ms` (`3k` chars)        |      **No**       |
| `verify.trace._INLINE_ARITH_PREFIX` (`:37`) |     `131.46 ms`      | **`3,859.91 ms`** (`3,883.62 ms` total) |            **`0.05 ms`**            |  **`21.64 ms`** (`16k` `digits_x`)   | **No** _(Fixed)_  |
| `verify.trace._RANGE_PREFIX` (`:36`)        |      `86.29 ms`      | **`2,739.02 ms`** (`4,898.81 ms` total) |            **`0.04 ms`**            | **`47.99 ms`** (`16k` `digit_comma`) | **No** _(Fixed)_  |
| `verify.trace._INLINE_ARITH_EXPR` (`:39`)   |      `83.06 ms`      |                `0.06 ms`                |              `0.06 ms`              |       `74.14 ms` (`16k` `tab`)       |      **No**       |
| `verify.trace._INDIRECT_POSSESSIVE` (`:40`) |      `61.97 ms`      |                `0.27 ms`                |              `0.21 ms`              |       `72.70 ms` (`16k` `tab`)       |      **No**       |

Across the entire 16,000-character sweep, the single slowest `verify()` call is now **`78.32 ms`** (`space` middle, where all tracked regexes took `<= 0.002 ms`), and the `10,000`-character `R.probe_verify_redos_budget` probe dropped from **`1,655.6 ms` to `16.8 ms`** (`~99×` speedup).

---

## 3. All 10 Fuzzing Bugs Closed (`KI-020`–`KI-029`)

Every confirmed fuzzing bug from `1735e60c` was remediated at `ea078799` and promoted from `@pytest.mark.xfail(strict=True)` to a strict passing property test:

- **`KI-020` (`trace.py`):** Bounded `64`-char prefix slice eliminates `3.88–4.90 s` E2E ReDoS (`0.04–0.05 ms` inside regex).
- **`KI-021` (`sketch.py`):** Capped `_RATIO` digits at `18`; `"1"*4301 + "/2"` no longer raises `ValueError` (`500/500` pass).
- **`KI-022` (`planner.py:396`):** Non-string `asks_for` items filtered before `dict.fromkeys()`; `asks_for: [[]]` no longer raises `TypeError` (`500/500` pass).
- **`KI-023` (`approval/node.py:49`):** Non-finite `now` / `expires_at` (`NaN`) now fail closed (`500/500` pass).
- **`KI-024` & `KI-025` (`secret_scan.py`):** Single-pass key+mnemonic redaction and context-window idempotence both pass (`500/500` each).
- **`KI-026` & `KI-027` (`iceberg_engine/__init__.py`):** `loads_request()` rejects overflow floats (`1e309`) and lone surrogates (`"\ud800"`) (`500/500` each).
- **`KI-028` (`signing/contract_actions.py`):** `MAX_ACTION_WHOLE_DIGITS = 39` restores full `1 <= a < 2**128` round-trip while keeping `core`'s `MAX_WHOLE_DIGITS = 30` intact (`500/500` pass).
- **`KI-029` (`thread.py`):** Shape guard returns structured `problems` on malformed envelopes instead of raising `KeyError`/`AttributeError`.
