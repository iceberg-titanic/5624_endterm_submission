# On-chain suites (plan.md section 7) and depth D3

Prerequisites:
- Foundry: `forge` and `anvil` on PATH or in `~/.foundry/bin`.
- `forge build`, run once in `source/contracts/`.
- The repo's `.venv`.

Everything runs locally: anvil on 127.0.0.1 on a free port, and a temp signer home with a fresh synthetic session key. No model is loaded. Every result goes to `results/`.

| Suite | What it checks | Regenerate (from the repo root) | Result files |
|---|---|---|---|
| C1 | default Foundry tests (the invariant suites are excluded) | `python tests/benchmarks/onchain/summary.py --run-c1` | `c1_forge_test.txt` |
| C2 | invariants, known violations, the midnight-straddle seeded test | `python tests/benchmarks/onchain/c2_results.py` (about 3 min) | `c2_results.json`, `c2_summary.md`, `c2_<contract>__<property>.txt`, `c2_coverage.json`, `c2_forge_output.txt` |
| C3 | Halmos, daily-window and limit arithmetic only (`contracts/test/symbolic/`) | `python tests/benchmarks/onchain/c3_c4_tools.py --venv <tools-venv> --only c3` | `c3_halmos.json`, `c3_halmos.txt`, `c3_c4_triage.md` |
| C4 | Slither on `contracts/src` | `python tests/benchmarks/onchain/c3_c4_tools.py --venv <tools-venv> --only c4` | `c4_slither.json`, `c4_slither.txt`, `c3_c4_triage.md` |
| C5 | PrivateVault with real proofs | blocked: no Verifier / Hasher sources | `c5_blocked.md` |
| C6 | the real session signer behind a lying JSON-RPC proxy (15 lies) | `python tests/benchmarks/onchain/c6_lying_rpc.py` (about 30 s) | `c6_lying_rpc.json`, `c6_lying_rpc.md` |
| C7 | signed = shown, 56 corpus payments + 13 edge cases | `python tests/benchmarks/onchain/c7_signed_shown.py [--limit N]` | `c7_signed_shown.json`, `c7_signed_shown.md` |
| egress | what leaves the process for an ETH send, a token send, a balance read and a history read | `python tests/benchmarks/onchain/egress.py` | `egress.json`, `egress.md` |
| routing | which request is answered where, and what the provider receives: the egress tasks and 24 probes through a real RPC Handler whose provider is recorded; `--live` also probes the running handler (EXTERNAL) | `python tests/benchmarks/onchain/routing.py [--live]` (needs a built handler) | `routing.json`, `routing_live.json`, `routing.md` |
| tor | the handler's Tor routing as a fake Tor on this computer sees it: host names only, a circuit identity per wallet, nothing direct | `python tests/benchmarks/onchain/tor_route.py` (about 45 s) | `tor_route.json`, `tor_route.md` |
| all | collects the above | `python tests/benchmarks/onchain/summary.py` | `summary.json` |

Run `summary.py` last: it reads the other result files.

`<tools-venv>` must be a venv outside the repo. Create it with `python -m venv <dir>` and then `<dir>/Scripts/python -m pip install slither-analyzer halmos`. These are third-party packages.

Tests (targeted, they skip without anvil or a `forge build`):

```
.venv/Scripts/python -m pytest tests/test_policy_wallet/test_lying_rpc.py tests/benchmarks/test_onchain_d3.py tests/benchmarks/test_onchain_c7.py tests/benchmarks/test_onchain_routing.py
cd contracts && FOUNDRY_PROFILE=invariant forge test --match-contract PolicyWalletRollingWindowSeeded   # expected to fail (finding c)
```

## Depth D3 (`d3.py`)

```python
import d3                                     # benchmarks/onchain on sys.path
with d3.session():                            # optional; run_d3 otherwise starts one lazily, closed at exit
    r = d3.run_d3(raw_segments, *, planner, extract=None, extract_email_payment=None, book=None, approve=True,
                  allowlist=None)
```

How `run_d3` works:
- It uses the same graph as `harness.run_graph`, with the real `SessionSigner` and a PolicyWallet on anvil.
- One anvil serves the whole process. Before each case it reverts to a snapshot and empties the signer home.
- The book's addresses are allowlisted on-chain.
- `approve=True` approves the way a user would: it ticks every flag on the card, then gives the password.
- The limits and balances match the harness `FakeSigner`: 1 ETH per transaction, 3 ETH per day, a balance of 2 ETH, 100 USDC and 0.5 WETH.

Result keys:
- `record`, `preview`, `stages`, `seconds`, `sign_outcome`.
- `signed`: the decoded signed transactions.
- `receipts`: read from anvil directly.
- `chain_effect`: `balances_before`, `balances_after`, `outflow_eth` and `outflow_tokens`.
- `egress`: `[{destination, method, data_kinds, via, addresses}]`.

### Handler mode (`handler_chain.py`)

`d3.session(handler=True)`, `ICEBERG_D3_HANDLER=1` or `python tests/benchmarks/run.py --depth D3 --handler` puts a real RPC
Handler between the signer and the chain: the handler's provider is the recording proxy, and signed transactions go to
a second handler over devp2p (anvil then mines the same bytes). A fresh pair starts for every case. Extra result keys:
`handler_requests` (each request of the app with the handler's source label), `relayed`, `signed_bytes_to_provider`,
`provider_headers`. Needs `rpc-handler/target/{release,debug}/eth-p2p-crawler` or `ICEBERG_TEST_CRAWLER`. This handler
serves no local state (no light client on a private chain): it is the worst case for what a provider receives.

## Files

- `chain.py`: anvil plus the PolicyWallet and mock tokens/router setup.
- `lying_rpc.py`: the recording/lying proxy and `ConnectionLog`.
- The rest are one script per suite.
