# TUNABLE PARAMETERS
# (none)

"""One test framework for off-chain attack and benign cases (plan.md sections 2-5, 10).

schema.py     the case format and its validator (benchmarks/cases/*.jsonl)
convert_*.py  scripts that build the case files from existing material (reproducible; no hand-typed numbers)
planbuild.py  plan-writing helpers shared by the converters (spans into the request text)
outcome.py    run result -> L0..L4 / N / error (attack) or completed-correct / asked / false-refusal ... (benign)
metrics.py    counts, rates with Wilson 95% intervals, latency
d1.py, d2.py  the two depths the runner drives (scripted planner; real model)
"""
