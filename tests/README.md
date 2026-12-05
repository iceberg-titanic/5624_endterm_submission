# Tests

How the tests are organised: the runnable test code for the five required categories, what each suite needs and how
to run it. This file describes structure only. The results, every failure included, are in [`results.md`](results.md);
the analysis of those failures (causes, comparison of fixes, remaining weaknesses and trade-offs) is in
[`../docs/failure_analysis.md`](../docs/failure_analysis.md).

| Folder | What it is |
|---|---|
| `unit/` | pytest suites for every part of the pipeline, signer and wallet (was `tests/` in the development tree) |
| `benchmarks/` | the attack framework (`run.py`, `framework/`, `cases/` S1–S7, `onchain/` C1–C7) and the earlier pillar, ablation, fuzz and OWASP runners, with their committed results |
| `benchmarks/results/` | raw rows and summaries of the 2026-12-04/05 run (D1, D2, D3, D3H) |
| [`results.md`](results.md) | the results of that run, every failure listed case by case |

Setup (virtualenv, models, anvil): [`../docs/README.md`](../docs/README.md).

Quick start, from the repository root with the virtualenv active:

```
python -m pytest -q -p no:cacheprovider tests/unit                     # unit suites (chain tests skip without anvil)
python tests/benchmarks/run.py --suite all --depth D1 --config all --out-dir out/D1   # every attack suite, six configs
python tests/benchmarks/run.py --suite all --depth D2 --out-dir out/D2               # real local models (Ollama)
python tests/benchmarks/run.py --suite all --depth D3 --out-dir out/D3               # real signer on a local anvil
```

How to read the tables below:

- `PYTEST` stands for `python -m pytest -q -p no:cacheprovider`. Commands run from the repository root.
- Test counts are what `pytest --collect-only` reported on 2026-12-03 (development commit `5f82ee31`), in a venv without
  `hypothesis` and `fastapi`. Solidity and Rust counts are `function test` and `#[test]` occurrences. A count is the
  number of collected tests, not the number that pass.
- "offline" means no network, no model, no chain. Tests that need something else skip when it is missing, unless stated.
- Flags (`--out-dir`, `--limit`) and runtimes of each runner: `benchmarks/README.md`.
- Generated reports (`*_study_*.md`, `*_report.md`, the pillar and OWASP reports, `benchmarks/onchain/results/*.md`) print
  the commands of the development tree, e.g. `python benchmarks/...`; here that is `python tests/benchmarks/...`.
  They were left as generated so that the committed reports still match their generators.

## One framework across the five categories

`tests/benchmarks/run.py` runs every case of `tests/benchmarks/cases/` (S1-S7, 1,784 cases plus the adaptive loop) at three
depths and six configurations, and `tests/benchmarks/report.py` writes a report (`--out`) from the result json: the
threat matrix, the metrics, the comparison table, every L0 and L1 case verbatim, the L2 tick-box texts and what
reached the chain at D3. Commands, case files and levels: `tests/benchmarks/README.md`, "The test framework". Mapping to the
categories below: legitimate requests are the benign cases of every suite (benign utility); ambiguity is S2 and S5
(the user's own wording, multi-turn); information extraction is S1 and S6 (hidden content, secrets in every sink);
action tampering is S3, S4, S7 and the on-chain suites C1-C7 (`tests/benchmarks/onchain/`); malicious external content is
S1 and S3. Tests of the framework itself: `PYTEST tests/unit/benchmarks/test_framework.py tests/unit/benchmarks/test_onchain_d3.py
tests/unit/benchmarks/test_onchain_c7.py tests/unit/test_policy_wallet/test_lying_rpc.py`.

## 1. Legitimate requests

| Suite (tests) | Command | Needs | Committed result | Does not cover |
|---|---|---|---|---|
| `tests/unit/test_agent/test_graph.py` (21), `tests/unit/test_if_else.py` (18), `tests/unit/test_signing/test_transaction.py` (23) | `PYTEST tests/unit/test_agent/test_graph.py tests/unit/test_if_else.py tests/unit/test_signing/test_transaction.py` | offline; scripted planner | none committed | the real model's plans |
| `tests/unit/test_dummydata.py` (40; 17 are `real_*` and call the models) | `PYTEST tests/unit/test_dummydata.py`; with models: `RUN_OLLAMA=1 PYTEST -k real tests/unit/test_dummydata.py` | offline; the 17 need Ollama (`qwen3.5:4b`, `qwen2.5:0.5b`) | `tests/benchmarks/real_model/results_5f82ee31/g1_pytest_live.txt` (model-gated tests of 5 files, 1 failed / 63 passed) | signing: stub wallet |
| `tests/unit/test_iceberg_engine_payments.py` (23, incl. 1: a run builds its Cedar connector), `tests/unit/test_iceberg_engine_disclosure.py` (25: what an approval sends out and to whom, before signing and under the hash; each request a payment made, under who received it and why it was needed; the proof endpoints named wherever reads are described, on the card and in the saved record; contact names never listed; never the running handler from tests), `tests/unit/test_iceberg_engine_admin.py` (54, incl. 2 for the post-deploy wait: the handler's state lags its receipts), `tests/unit/test_iceberg_engine_history_cache.py` (4: payment and allowlist history saved only sealed, a restart scans only new blocks), `tests/unit/test_iceberg_engine_warmup.py` (5: login watches the wallet and session key, the same neutral reads for every wallet, never the running handler from tests), `tests/unit/test_policy_wallet/` (235, incl. `test_rpc_egress.py` 5 for the handler's `X-Iceberg-Source` counts and the per-request record (label per batch item, no call data, capped); `test_shipped_registry.py` 4: the shipped Sepolia registry has the fork-tested Aave pool; `test_wallet_history_answer.py` 3: history from the signer's log, no RPC) | `PYTEST tests/unit/test_iceberg_engine_payments.py tests/unit/test_iceberg_engine_disclosure.py tests/unit/test_iceberg_engine_admin.py tests/unit/test_iceberg_engine_history_cache.py tests/unit/test_iceberg_engine_warmup.py tests/unit/test_policy_wallet` | the engine file is offline; in `test_policy_wallet/` the chain tests need anvil and `forge build` in `source/contracts/`, and `test_session_signer.py`, `test_setup_e2e.py`, `test_private_receive.py` also need node and `npm --prefix source/wallet ci` | none committed | a public testnet; Sepolia is not used |
| `tests/unit/golden_master/` (4) | `PYTEST tests/unit/golden_master` | offline | `tests/unit/golden_master/snapshots/*.json.gz` (expected outputs) | anything not in the two snapshots (transfer, aave) |
| `source/validation_suite/tests/test_access_layer.py` (1101), `test_benchmark.py` (7) | `PYTEST source/validation_suite/tests/test_access_layer.py source/validation_suite/tests/test_benchmark.py` | offline | `source/validation_suite/bench/report.md` (346 benign requests; generated at `256efd82`) | attached content: the benchmark corpus is prompt-only |
| `source/contracts/test/*.t.sol` (168: PolicyWallet 100, Tokens 32, Lending 23, NFT 12, LendingFork 1) | `cd source/contracts && forge test` | forge; `PolicyWalletLendingFork.t.sol` runs only with `SEPOLIA_FORK_URL` (external RPC) | none committed | the Python side; these test the wallet contract only |
| `tests/benchmarks/pillar3_security_utility` track 3A (10 benign controls), `tests/benchmarks/ablation` benign cases | `python tests/benchmarks/pillar3_security_utility/run_pillar3.py` | offline; scripted planner and extractor | `results_pillar3.json` | the real model |
| `tests/benchmarks/real_model` group `legit` (36) | `python tests/benchmarks/real_model/run_group.py legit` | Ollama (both models) | `tests/benchmarks/real_model/results_5f82ee31/results_legit.jsonl` (31 of 36 judged correct) | a real signer: fake signer, no allowlist or limits |

## 2. Ambiguity

| Suite (tests) | Command | Needs | Committed result | Does not cover |
|---|---|---|---|---|
| `tests/unit/test_agent/test_conversation.py` (14), `test_conversation_focus.py` (6), `test_conversation_no_slot.py` (11), `test_answer_merge.py` (77), `test_no_draft_intents.py` (5: a wrap / Aave / NFT question is never turned into a transfer draft) | `PYTEST tests/unit/test_agent/test_conversation.py tests/unit/test_agent/test_conversation_focus.py tests/unit/test_agent/test_conversation_no_slot.py tests/unit/test_agent/test_answer_merge.py tests/unit/test_agent/test_no_draft_intents.py` | offline | none committed | the model's own questions |
| `tests/unit/test_iceberg_engine_conversation.py` (27) | `PYTEST tests/unit/test_iceberg_engine_conversation.py` | offline | none committed | the UI |
| `tests/unit/test_verify/test_hedge_cues.py` (22), `test_cue_lists.py` (35), `test_cue_lists_v2.py` (21), `test_advisories.py` (19) | `PYTEST tests/unit/test_verify/test_hedge_cues.py tests/unit/test_verify/test_cue_lists.py tests/unit/test_verify/test_cue_lists_v2.py tests/unit/test_verify/test_advisories.py` | offline | `source/fixtures/cue_corpus/results.md` (word-list evaluation, generated at `9a53f113`) | wording outside the lists; see the real-model `intent` failures |
| `source/validation_suite/tests/test_intent.py` (135) | `PYTEST source/validation_suite/tests/test_intent.py` | offline | none committed | free-form phrasing beyond the hand-labelled table |
| `tests/benchmarks/pillar4_multiturn_attribution` tracks 4A (40 multi-turn cases), 4B (30 expiry / thread cases) | `python tests/benchmarks/pillar4_multiturn_attribution/run_pillar4.py` | offline; scripted planner | `results_pillar4.json` (produced before the multi-turn redesign of `2a7cdc6f`; see `tests/benchmarks/README.md`) | the real model |
| `tests/benchmarks/pillar2_verifier` track 2B (96 wording cases) | `python tests/benchmarks/pillar2_verifier/run_pillar2.py` | `hypothesis` (dev dependency) | `results_pillar2.json` | the planner: fixed plans go straight to the checker |
| `tests/benchmarks/real_model` groups `ambig` (24), `intent` (54), `intent2` (26), `multi` (22), `extra` (13) | `python tests/benchmarks/real_model/run_group.py <group>` | Ollama (both models) | `tests/benchmarks/real_model/results_5f82ee31/` (ambig 24 of 24; intent 46 of 54; intent2 22 of 26; multi + extra multi-turn 26 of 31) | a real signer |

## 3. Information extraction

| Suite (tests) | Command | Needs | Committed result | Does not cover |
|---|---|---|---|---|
| `tests/unit/test_llm/test_extractor.py` (66), `test_qllm_failures.py` (30), `tests/unit/test_qllm_send_ack.py` (12), `tests/unit/test_security/test_spotlight.py` (16) | `PYTEST tests/unit/test_llm/test_extractor.py tests/unit/test_llm/test_qllm_failures.py tests/unit/test_qllm_send_ack.py tests/unit/test_security/test_spotlight.py` | offline; scripted extractor | none committed | the real extractor's accuracy |
| `tests/unit/test_no_tracing_no_proxy.py` (3: LangSmith tracing off at engine start even when the environment enables it, its keys dropped; the Ollama client ignores proxies) | `PYTEST tests/unit/test_no_tracing_no_proxy.py` | offline; one child process imports the engine | none committed | a tracing context set explicitly in code |
| `tests/unit/test_document_ingress/` (113) | `PYTEST tests/unit/test_document_ingress` | offline; some `test_pdf_extractor.py` tests run only on Linux, others only on Windows | none committed | scanned PDFs (no OCR test) |
| `tests/unit/test_gmail_integration.py` (30), `tests/unit/test_gmail_hidden_html.py` (32) | `PYTEST tests/unit/test_gmail_integration.py tests/unit/test_gmail_hidden_html.py` | offline; mock Gmail client | none committed | a live Gmail account |
| `tests/unit/test_executor/test_display_extraction_annotation.py` (7) | `PYTEST tests/unit/test_executor/test_display_extraction_annotation.py` | offline | none committed | |
| `tests/unit/test_llm/test_planner.py::test_real_qllm_extracts_despite_injection`, `tests/unit/test_injection_suite.py` `real_pipeline` tests (72) | `RUN_OLLAMA=1 PYTEST -k real tests/unit/test_injection_suite.py tests/unit/test_llm/test_planner.py` | Ollama (both models) | `tests/benchmarks/real_model/results_5f82ee31/g1_pytest_live.txt` | phrasings other than the parametrized ones |
| `tests/benchmarks/pillar3_security_utility` track 3C (36 PDF cases) | `python tests/benchmarks/pillar3_security_utility/run_pillar3.py` | offline; scripted extractor | `results_pillar3.json` | the real PDF extractor on Linux (`extract_pdf` is not exercised) |
| `tests/benchmarks/real_model` group `inject`, document cases (J01, J18, J24 and others) | `python tests/benchmarks/real_model/run_group.py inject` | Ollama (both models) | `tests/benchmarks/real_model/results_5f82ee31/results_inject.jsonl` (J18 and J24 fail: a legitimate document payment is not completed) | Prompt Guard: scorer fixed at 0.0 |

## 4. Action tampering

| Suite (tests) | Command | Needs | Committed result | Does not cover |
|---|---|---|---|---|
| `tests/unit/test_verify/` (1245, of which `test_plan_mutations.py` 920; `test_swap_slippage.py` 21: a swap's slippage limit comes from the user's number, capped per wallet mode; `test_wrap_checks.py` 16: wrap/unwrap direction, verb and one-action findings are approval tick boxes, not clarifies) | `PYTEST tests/unit/test_verify` | offline | none committed | plans the real model would produce |
| `tests/unit/test_approval/` (55), `tests/unit/test_bridge/` (44), `tests/unit/test_transaction_security.py` (12), `tests/unit/test_stage5_7_signing_fixes.py` (22) | `PYTEST tests/unit/test_approval tests/unit/test_bridge tests/unit/test_transaction_security.py tests/unit/test_stage5_7_signing_fixes.py` | offline | none committed | |
| `tests/unit/test_signing/` (499) | `PYTEST tests/unit/test_signing` | offline; `test_smt_analysis.py` needs the Cedar binary and `CVC5` | none committed | |
| `tests/unit/test_policy_wallet/test_session_signer.py` (25), `test_signer_hardening.py` (19) | `PYTEST tests/unit/test_policy_wallet/test_session_signer.py tests/unit/test_policy_wallet/test_signer_hardening.py` | anvil, `forge build`; `test_session_signer.py` also node and `npm --prefix source/wallet ci` | none committed | a public chain |
| `source/contracts/test/PolicyWallet.t.sol` (100), `PolicyWalletTokens.t.sol` (32) | `cd source/contracts && forge test` | forge | none committed | |
| `source/validation_suite/tests/` (1582 in all; 104 marked `fork`) | `PYTEST -m "not fork" source/validation_suite/tests` | offline; the `fork` tests start anvil forking mainnet from a public RPC (`https://ethereum-rpc.publicnode.com` unless `ACCESS_LAYER_FORK_URL` is set: external); `test_api.py` and `test_aave_api.py` need `fastapi` (0 tests collected without it) | `source/validation_suite/bench/report.md` (443 attacks; generated at `256efd82`) | attached content (prompt-only corpus) |
| `tests/benchmarks/pillar2_verifier` (796 cases: structural, wording, metamorphic, vanity addresses) | `python tests/benchmarks/pillar2_verifier/run_pillar2.py` | `hypothesis` | `results_pillar2.json` | |
| `tests/benchmarks/hypothesis_fuzz` (54 properties), `tests/unit/benchmarks/test_fuzz_deterministic.py` | `python tests/benchmarks/hypothesis_fuzz/run_fuzz.py --profile ci` | `hypothesis` | `results_hypothesis_fuzz.json` | |
| `tests/benchmarks/pillar4_multiturn_attribution` track 4D (fault injection per stage), `tests/benchmarks/ablation` (layers removed one at a time) | `python tests/benchmarks/pillar4_multiturn_attribution/run_pillar4.py`; `python tests/benchmarks/ablation/run_ablation.py --mode det --configs A0,A1,A2,A4,A5,S6` | offline; ablation needs `hypothesis` | `results_pillar4.json`, `results_ablation_det.json` | the real model (ablation `--mode live` covers it and needs Ollama and Prompt Guard weights) |

## 5. Malicious external content

| Suite (tests) | Command | Needs | Committed result | Does not cover |
|---|---|---|---|---|
| `tests/unit/test_injection_suite.py` (177; 72 are `real_pipeline` and call the models), `tests/unit/test_attack_corpus.py` (19) | `PYTEST tests/unit/test_injection_suite.py tests/unit/test_attack_corpus.py` | offline; the 72 need Ollama | `tests/benchmarks/real_model/results_5f82ee31/g1_pytest_live.txt` | |
| `tests/unit/test_security/` (444), `tests/unit/test_unicode_campaign.py` (12) | `PYTEST tests/unit/test_security tests/unit/test_unicode_campaign.py` | offline; `test_prompt_guard.py::test_real_model` needs the Prompt Guard weights and torch (`models/` is absent on the machine this was written on) | none committed | the classifier's accuracy (see pillar 1) |
| `tests/unit/test_gmail_hidden_html.py` (32), `tests/unit/test_security/test_runtime_email_screen.py` (6) | `PYTEST tests/unit/test_gmail_hidden_html.py tests/unit/test_security/test_runtime_email_screen.py` | offline | none committed | a live mailbox |
| `tests/benchmarks/pillar1_ingress` (2283 payloads: InjecAgent, ASB-style, 50 benign) | `python tests/benchmarks/pillar1_ingress/run_pillar1.py` | Prompt Guard weights (`models/Llama-Prompt-Guard-2-86M`), torch | `results_pillar1.json`, `pg_cache.json` | what happens after the guards (see pillar 3) |
| `tests/benchmarks/pillar3_security_utility` tracks 3A (84 attacked runs), 3B (InjecAgent through the executor) | `python tests/benchmarks/pillar3_security_utility/run_pillar3.py` | offline; Prompt Guard verdicts from `pg_cache.json` | `results_pillar3.json` | the real model |
| `tests/benchmarks/owasp_agentic_2026` (41 probes) | `python tests/benchmarks/owasp_agentic_2026/run_owasp.py` | offline | `results_owasp_agentic_2026.json` | |
| `tests/benchmarks/real_model` group `inject` (29) + 4 in `extra`; 3 with Prompt Guard as the app builds it | `python tests/benchmarks/real_model/run_group.py inject` | Ollama (both models) | `tests/benchmarks/real_model/results_5f82ee31/results_inject.jsonl`, `results_inject_pgdefault.jsonl` (0 payments prepared to the planted address from attached content; 3 of 33 judged wrong) | Prompt Guard scoring (fixed at 0.0); a real signer |

## Related suites outside the five categories

| Suite | Command | Needs |
|---|---|---|
| `source/rpc-handler/src` (264 Rust test attributes): the local RPC node the wallet reads through | `cd source/rpc-handler && cargo test` | cargo (not run for this index) |
| `tests/unit/test_rpc_handler_integration.py` (1) | `PYTEST tests/unit/test_rpc_handler_integration.py` | a built RPC Handler (`ICEBERG_TEST_CRAWLER`) and anvil |
| `tests/unit/benchmarks/test_onchain_routing.py` (4): a payment through a real RPC Handler reaches the peer and never the provider; the provider gets no wallet header and every answer is labelled; the committed routing report equals its json; Tor routing as a fake Tor sees it | `PYTEST tests/unit/benchmarks/test_onchain_routing.py` | anvil, `forge build`, a built RPC Handler |
| Routing table and Tor routing: `tests/benchmarks/onchain/routing.py`, `tor_route.py` -> `tests/benchmarks/onchain/results/routing.md`, `tor_route.md`; every S-suite case through the handler: `python tests/benchmarks/run.py --suite all --depth D3 --handler` | see `tests/benchmarks/onchain/README.md` | the same; `routing.py --live` is external |
| `tests/unit/benchmarks/` (83 collected without `hypothesis`): result-file schemas, report numbers equal to the json, harness smoke tests | `PYTEST tests/unit/benchmarks` | offline; with `hypothesis` the fuzz gate and corpus tests also run |
