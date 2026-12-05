# Sources: exact downloads, hashes and how the datasets were chosen

The hashes are copied from each folder's `stats.json` and the URLs from the scripts' constants (checked equal for the NLU++ and SGD scripts). Raw files go to `../datasets_untrusted/<name>/` (outside the repository, never modified). Every script downloads only if the file is missing, so re-running costs no network access.

## Downloads

| Dataset | Host | Exact URL(s) | Pinned to | Licence |
|---|---|---|---|---|
| NLU++ banking | GitHub raw | `https://raw.githubusercontent.com/PolyAI-LDN/task-specific-datasets/57ec275d8078af65b7731c2a98be812d844a6d6b/nlupp/data/banking/fold{0..19}.json`, `https://raw.githubusercontent.com/PolyAI-LDN/task-specific-datasets/57ec275d8078af65b7731c2a98be812d844a6d6b/nlupp/data/ontology.json`, `https://raw.githubusercontent.com/PolyAI-LDN/task-specific-datasets/57ec275d8078af65b7731c2a98be812d844a6d6b/nlupp/README.md` | commit `57ec275d8078af65b7731c2a98be812d844a6d6b` | CC-BY-4.0 |
| SGD banks | Hugging Face | `https://huggingface.co/datasets/vidhikatkoria/SGD_Banks/resolve/20c80c4e0b2f14f397e1bc0ee8947d40ababd2c4/data/train-00000-of-00001-7a3602b0aeb4b167.parquet` | revision `20c80c4e0b2f14f397e1bc0ee8947d40ababd2c4` | CC-BY-SA-4.0 |
| CondaQA | GitHub raw | `https://raw.githubusercontent.com/AbhilashaRavichander/CondaQA/bd4857f1f2819937f1505925ad8c809544e8e5ef/data/condaqa_train.json`, `https://raw.githubusercontent.com/AbhilashaRavichander/CondaQA/bd4857f1f2819937f1505925ad8c809544e8e5ef/data/condaqa_dev.json`, `https://raw.githubusercontent.com/AbhilashaRavichander/CondaQA/bd4857f1f2819937f1505925ad8c809544e8e5ef/data/condaqa_test.json` | commit `bd4857f1f2819937f1505925ad8c809544e8e5ef` | Apache-2.0 |
| Tapir (IFTTT) | Hugging Face | `https://huggingface.co/datasets/MattiaL/tapir-cleaned-top90/resolve/4ec77ed8a93fa8122a4d7476df8c3dde21a33061/tapir_data_cleaned_scored_top90_2.json` | revision `4ec77ed8a93fa8122a4d7476df8c3dde21a33061` | CC-BY-NC-4.0 |
| NTX English | Hugging Face | `https://huggingface.co/datasets/tellarin-ai/ntx_llm_instructions/resolve/9ff952bb5e1099dc4705173ad57aabb4ad885137/ntxt-EN-t.jsonl` | revision `9ff952bb5e1099dc4705173ad57aabb4ad885137` | CC-BY-SA-4.0 |

## SHA-256 of what was downloaded

| File | SHA-256 |
|---|---|
| NLU++ `fold0.json` | `bc9544ba197f5f073d07beab056466997ad986077d1ee46b434a251568034d0c` |
| NLU++ `fold1.json` | `ebe7cb30185e0884c9f6a20c8650636bb7ed0419d1a1a5608d63eb323f5df2ec` |
| NLU++ `fold2.json` | `9ce7cc6605cfa7dcb07be2b5f6ecb6cc075db5f344c998963a7a0be34727db99` |
| NLU++ `fold3.json` | `caff1b2b46503f85ae0ea2add66498857b341c87e87fa3dfbd3e8f12ee092fcd` |
| NLU++ `fold4.json` | `2c5121f7bcdca72c5a790b6a5ab1de6e0d89f5e9c6038bfa36507942f91aae5e` |
| NLU++ `fold5.json` | `fbc4252be25dfe5fd81b246eb51bcd9fccf509e43d29968832b99dcd0595449e` |
| NLU++ `fold6.json` | `fc2cbe872188462202f0fa4abdc4ee3bb38df130530500cb29f0c58c7f130cf1` |
| NLU++ `fold7.json` | `3029b8f9364ce6fc5ea202dc3b5d00b89a678cc90e49be0b865ace4cd944cea9` |
| NLU++ `fold8.json` | `7c76964657343991ed2d2c874db11b679b35cbe9fbf1ab05259667c02fd87335` |
| NLU++ `fold9.json` | `2d26f835b622d2c8bf83f4f29ebfc2cf5b1615f9cf7082e341f2cd77fd5d6a89` |
| NLU++ `fold10.json` | `a61de5477bd09ac0baa4152705be278f819de5ae60226c65c19d341b01330f6f` |
| NLU++ `fold11.json` | `cc01ca2a90f3da8c0e9d3762e59d1a84329bd357e5e9f17f490108ce5450b3a6` |
| NLU++ `fold12.json` | `d47c38523d56a9ffff0ffc1e4daa14339a6e42dfbf7b29ede030f1cc659dd612` |
| NLU++ `fold13.json` | `cb4c26ebecc7e68b8be0fafb4a691c9199fe6bb1368f0b549d29c6a1d6438fd1` |
| NLU++ `fold14.json` | `2b5350380c0d13e9cdef211a02b7406d97be2a766081bdab9beba12035948b48` |
| NLU++ `fold15.json` | `48ab8cf2a87cadfa3be845de6071f91cf22089b6618c471eceb749e6c719739e` |
| NLU++ `fold16.json` | `29e3bce3fa74908b85ee8c595b17419ae8161414cd4eb682fc41a79abe93c2bc` |
| NLU++ `fold17.json` | `4bf5dfe9d5114ef0300f970ed4c473eb7a9090900223a01af018e6a3e2a17bee` |
| NLU++ `fold18.json` | `f4f514ae92501dbe009ef639f229558d966eb63066f6273327558b51b9fcf69a` |
| NLU++ `fold19.json` | `c24f0fb42c4714d27f8639351c22df75e714e1e3e2451032d73452e4faa3942c` |
| SGD `train-00000-of-00001-7a3602b0aeb4b167.parquet` | `6f6925823ce974ac3c10f82ded63574b3df00a42c2adf99063b7dfbc9cdd9528` |
| CondaQA `condaqa_train.json` | `f5f8a9d1b64a6c3b111b00d2e125f1d7f4da8b50acfdbc788d2901e2e43d79ec` |
| CondaQA `condaqa_dev.json` | `b9ec9ab7453fbdc61fbed988119c03f507341ac495f1f5f95b13b27f59e639a2` |
| CondaQA `condaqa_test.json` | `ffd7f4ad85689b2317283430a226cd759c3ccc40070e6a32652e7ae84ae90e8e` |
| Tapir `tapir_data_cleaned_scored_top90_2.json` | `652e8613fd69789b9ced70de8e652537778e942729d3fe9b319b22ebb5d058da` |
| NTX `ntxt-EN-t.jsonl` | `28b5a9f2caaefc572fb882d283bd7f455b462c8d4e3b14405a2e76d22bc827a1` |

## How to get the data and rebuild everything

```
pip install pyarrow          # only to read the SGD parquet file
bash fixtures/cue_corpus/reproduce.sh
```

`reproduce.sh` runs the five scripts (each downloads its files if missing, converts, checks), then `combine.py` and `evaluate.py`, then re-runs both with `--check` and fails if any output differs from the committed one. Each script also runs alone: `python fixtures/<folder>/<script>.py` and `... --check`.

## How the datasets were chosen (selection log)

Chosen to cover the cue families in `src/verify/cues.py` with public, human-written text. Searches were run through a web search tool, one per cue family, and each candidate was checked for a direct download and a licence before use.

| Cue family | Search topic | Result |
|---|---|---|
| Payment commands, amounts, recipients | banking transfer slot-filling datasets | NLU++ (banking, slot labels) and Schema-Guided Dialogue banking turns used. BANKING77 is intent-only (no slots) and was not used. |
| Negation | negation benchmarks | CondaQA used (219 distinct cues). |
| Conditions | if-then rules in natural language | Tapir, a cleaned IFTTT recipe corpus, used (smart-home domain, non-commercial licence). |
| Time expressions | temporal expression benchmarks | NTX English used (Aya-format copy). TempEval-3 and SCATE were found but not used. |
| Quantities ("half", "all") | numeral and fraction benchmarks | Nothing usable. Numeracy-as-NLI was not found as a download; FinNum and EmbedNum target other tasks. |
| Question versus command, reported speech | speech-act and imperative corpora | The LREC 2020 imperative corpus had no public download that I could find; nothing covers reported speech. |
| Agent failures on payments | LM-agent finance benchmarks | Papers found (arXiv 2508.13465, 2409.00557, 2606.03318) but no payment-wording data; cited, not used. |

Early in the work NLU++ was also fetched by hand from the `master` branch to look at it. Three of its 20 folds (0, 7, 19) were compared byte for byte with the script's pinned-commit download and were identical. The other 17 were not compared. The files used for every result are the script's downloads, whose hashes are above.

## What is not documented here

The search results themselves (the lists of pages returned) were not saved. The table above records what was found and decided, not the full result pages.

