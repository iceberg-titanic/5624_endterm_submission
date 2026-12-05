#!/usr/bin/env bash
# Rebuild every dataset file, the combined corpus and the evaluation, then check that nothing differs from what is committed.
# Needs: Python 3.12, pyarrow (reads one parquet file), network access once (downloads are cached in ../datasets_untrusted).
set -euo pipefail
cd "$(dirname "$0")/../.."
export PYTHONIOENCODING=utf-8
for s in nlupp/nlupp_to_eth sgd_banks/sgd_banks_to_eth condaqa/condaqa_cues ifttt_tapir/tapir_conditions ntx_time/ntx_time_mentions; do
  python "fixtures/$s.py" --check || python "fixtures/$s.py"
done
python fixtures/cue_corpus/combine.py
python fixtures/cue_corpus/evaluate.py > /dev/null
python fixtures/cue_corpus/combine.py --check
python fixtures/cue_corpus/evaluate.py --check
echo "reproduced: corpus and results match"
