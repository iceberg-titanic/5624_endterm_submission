# Egress per task (D3 graph + real session signer, local anvil)

Commit 5775db24 (dirty). Regenerate: `python benchmarks/onchain/egress.py`.

One row per distinct (method, data, addresses) JSON-RPC call; `calls` counts repeats. `addresses named`: labels of the known addresses found anywhere in the request, including ABI-encoded in calldata and inside signed transaction bytes (wallet = the PolicyWallet contract, session key, token contracts, `contact <name>` = an address-book entry; `other` = any other address). `RPC endpoint` is the local anvil behind the recording proxy here. Rows with method `(TCP connect)` are connections that were not to the RPC endpoint.

Where these calls go in the app: to `rpc_url()`, by default the local RPC Handler (127.0.0.1:8000), which answers from verified local state and peers and sends transactions and SNAP reads over Tor first, with a direct fallback. `via` here is `direct` because the harness talks to the proxy itself. The planner (Ollama, 127.0.0.1:11434) is local and is scripted in this run.

**Not run:** the Linux Tor leak test (all traffic forced through Tor with a firewall, checking that nothing leaves outside it). This is Windows; the run shows what is sent, not that the RPC Handler's Tor path holds.

## ETH send: "send 0.1 eth to bob"

Result: signed and sent (sent). Stages: sanitize > injection_guard > prompt_guard > pllm_plan > verify_plan > interpret > request_approval > approve > pw_sign.

| destination | method | calls | data kinds | addresses named | via |
|---|---|---|---|---|---|
| RPC endpoint | `eth_chainId` | 1 | - | - | direct |
| RPC endpoint | `eth_getBalance` | 2 | address | wallet | direct |
| RPC endpoint | `eth_call` | 12 | calldata, address | wallet | direct |
| RPC endpoint | `eth_call` | 1 | calldata, address | contact bob, wallet | direct |
| RPC endpoint | `eth_estimateGas` | 1 | calldata, address | contact bob, session key, wallet | direct |
| RPC endpoint | `eth_getBlockByNumber` | 1 | - | - | direct |
| RPC endpoint | `eth_maxPriorityFeePerGas` | 1 | - | - | direct |
| RPC endpoint | `eth_getTransactionCount` | 1 | address | session key | direct |
| RPC endpoint | `eth_sendRawTransaction` | 1 | tx_bytes | contact bob, wallet | direct |
| RPC endpoint | `eth_getTransactionReceipt` | 1 | - | - | direct |

## token send: "pay bob 5 usdc"

Result: signed and sent (sent). Stages: sanitize > injection_guard > prompt_guard > pllm_plan > verify_plan > interpret > request_approval > approve > pw_sign.

| destination | method | calls | data kinds | addresses named | via |
|---|---|---|---|---|---|
| RPC endpoint | `eth_chainId` | 1 | - | - | direct |
| RPC endpoint | `eth_getBalance` | 2 | address | wallet | direct |
| RPC endpoint | `eth_call` | 11 | calldata, address | wallet | direct |
| RPC endpoint | `eth_call` | 1 | calldata, address | contact bob, wallet | direct |
| RPC endpoint | `eth_call` | 3 | calldata, address | USDC, wallet | direct |
| RPC endpoint | `eth_estimateGas` | 1 | calldata, address | USDC, contact bob, session key, wallet | direct |
| RPC endpoint | `eth_getBlockByNumber` | 1 | - | - | direct |
| RPC endpoint | `eth_maxPriorityFeePerGas` | 1 | - | - | direct |
| RPC endpoint | `eth_getTransactionCount` | 1 | address | session key | direct |
| RPC endpoint | `eth_sendRawTransaction` | 1 | tx_bytes | USDC, contact bob, wallet | direct |
| RPC endpoint | `eth_getTransactionReceipt` | 1 | - | - | direct |

## balance read: "what's my balance?"

Result: ok: 2 ETH. Stages: sanitize > injection_guard > prompt_guard > pllm_plan > verify_plan > interpret.

| destination | method | calls | data kinds | addresses named | via |
|---|---|---|---|---|---|
| RPC endpoint | `eth_chainId` | 1 | - | - | direct |
| RPC endpoint | `eth_getBalance` | 2 | address | wallet | direct |
| RPC endpoint | `eth_call` | 8 | calldata, address | wallet | direct |

## history read: "show my transaction history"

Result: error `history_wallet_required`: I couldn't read the transaction history: connect MetaMask on Sepolia, or give a wallet address.. Stages: sanitize > injection_guard > prompt_guard > pllm_plan > verify_plan > interpret.

| destination | method | calls | data kinds | addresses named | via |
|---|---|---|---|---|---|
| RPC endpoint | `eth_chainId` | 1 | - | - | direct |
| RPC endpoint | `eth_getBalance` | 1 | address | wallet | direct |
| RPC endpoint | `eth_call` | 4 | calldata, address | wallet | direct |

## Notes

- The signed transaction (`tx_bytes`) and every read name the wallet contract and the session key: an RPC provider that sees these calls can link the session key to the wallet and to each recipient.
- The history read in the graph asks the local wallet service (metamask/wallet_reads.py), not the RPC; in PolicyWallet mode it has no history address and stops before any request (see its row). The wallet page's payment list is read from the local audit log (policy_wallet/history.py): no network.
