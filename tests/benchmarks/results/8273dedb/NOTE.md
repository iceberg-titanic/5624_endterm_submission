# Provenance of this folder

- Framework results (`s*_D*.jsonl`, `summary.json`): run at 8273dedb, clean tree.
- `unit/` and `stage3/`: run at 7196c27a. 8273dedb differs from it only in tests/test_rpc_handler_integration.py,
  rpc-handler/scripts/test_rpc_server.py (both rerun after the fix: `unit/rpc_handler_integration.txt`,
  `unit/handler_scripts.txt`) and benchmarks/run.py (result rows scrubbed of user paths). No code under src/ changed.
- The Stage 3 runners print "dirty tree" because `_repro.py` counts the earlier runners' own result files.
