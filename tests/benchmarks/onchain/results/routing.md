# Routing table, measured

Which JSON-RPC request is answered where, and what the provider receives. Regenerate: `python benchmarks/onchain/routing.py` (hermetic) and `python benchmarks/onchain/routing.py --live` (the running handler). Labels are the handler's `X-Iceberg-Source`: `verified` = local data checked against a block the light client verified (or answered by the handler itself); `provisional` = local data checked against a block the provider named; `provider` = the provider's own answer, not checked.

## Serving handler (live)

Commit 3495fafb (dirty), 2026-12-04T14:30:14Z, handler at `http://127.0.0.1:8000/rpc`: serving local state False, 3 peers, egress mode `tor`, served head verified by the light client: None. Probes name public Sepolia contracts only. Each probe is sent twice.

| request | method | first answer | second answer | ms (first, second) |
|---|---|---|---|---|
| chain id | `eth_chainId` | verified | verified | 0, 15 |
| block number | `eth_blockNumber` | provider | provider | 11937, 1766 |
| newest block | `eth_getBlockByNumber` | provider | provisional | 2703, 1734 |
| gas price | `eth_gasPrice` | provisional | provisional | 1516, 0 |
| priority fee | `eth_maxPriorityFeePerGas` | provisional | provisional | 15, 16 |
| fee history | `eth_feeHistory` | provisional | provisional | 3766, 16 |
| balance, latest | `eth_getBalance` | provider (error) | provider (error) | 25016, 25015 |
| nonce, latest | `eth_getTransactionCount` | provisional | provisional | 3719, 0 |
| nonce, pending | `eth_getTransactionCount` | provisional | provisional | 15, 0 |
| code, latest | `eth_getCode` | provisional | provisional | 15, 16 |
| storage slot, latest | `eth_getStorageAt` | provisional | provisional | 3703, 32 |
| call, latest | `eth_call` | provisional | provisional | 1156, 0 |
| estimate | `eth_estimateGas` | provisional | provisional | 16, 32 |
| access list | `eth_createAccessList` | provisional | provisional | 31, 16 |
| balance, 5 blocks back | `eth_getBalance` | provider | provider | 8250, 2250 |
| call, 5 blocks back | `eth_call` | provider | provider | 5782, 2641 |
| balance, 5000 blocks back | `eth_getBalance` | provider | provider | 2422, 5547 |
| call, 5000 blocks back | `eth_call` | provider | provider | 2859, 2531 |
| call with a state override | `eth_call` | provider | provider | 1797, 1781 |
| account proof | `eth_getProof` | verified | verified | 360, 250 |
| logs of a contract, last 20 blocks | `eth_getLogs` | provider | provider | 11782, 8313 |
| logs of a contract, 5000 blocks back | `eth_getLogs` | provider | provider | 14610, 10782 |
| receipt of an unknown transaction | `eth_getTransactionReceipt` | provider | provider | 6985, 5172 |
| an unknown transaction | `eth_getTransactionByHash` | provider | provider | 11594, 5860 |

The handler's own counters over the probes:

| counter | before | after |
|---|---|---|
| requests sent outside Tor (`direct_requests`) | 0 | 0 |
| provider requests sent outside Tor (`direct_provider_requests`) | 0 | 0 |
| `peer_data` | `{"answered": 1, "last_unanswered": null, "receipt_lookups_withheld": 0, "sent_to_provider": 0}` | `{"answered": 8, "last_unanswered": {"method": "eth_getTransactionByHash", "reason": "deadline has elapsed"}, "receipt_lookups_withheld": 0, "sent_to_provider": 12}` |
| `fallback_reads` | 0 | 6 |
| `local_reads` | 1 | 9 |

## Handler that serves no local state (hermetic, worst case)

Commit 3495fafb (dirty). A real handler on a private chain: its provider is a recording proxy in front of anvil, its only peer a second handler. With no light client and no SNAP peers it cannot answer state locally, so this is everything a provider can ever receive for these tasks. Checks: all passed.


### ETH send: "send 0.1 eth to bob"

Result: signed and sent (sent). Signed transaction seen by the peer handler: True; signed bytes received by the provider: 0.

| app request | contract function | answered by | calls |
|---|---|---|---|
| `eth_chainId` | - | verified | 1 |
| `eth_getBalance` | - | provider | 2 |
| `eth_call` | session | provider | 3 |
| `eth_call` | privateVault | provider | 2 |
| `eth_call` | remainingToday | provider | 3 |
| `eth_call` | paused | provider | 4 |
| `eth_call` | isAllowedRecipient | provider | 1 |
| `eth_estimateGas` | execute | provider | 1 |
| `eth_getBlockByNumber` | - | provider | 1 |
| `eth_maxPriorityFeePerGas` | - | provider | 1 |
| `eth_getTransactionCount` | - | provider | 1 |
| `eth_sendRawTransaction` | - | verified | 1 |
| `eth_getTransactionReceipt` | - | provider | 1 |

| the provider received | calls | data kinds | addresses named |
|---|---|---|---|
| `eth_chainId` | 5 | - | - |
| `eth_call` | 12 | calldata, address | wallet |
| `eth_getBalance` | 2 | address | wallet |
| `eth_call` | 1 | calldata, address | contact bob, wallet |
| `eth_maxPriorityFeePerGas` | 1 | - | - |
| `eth_getBlockByNumber` | 3 | - | - |
| `eth_getTransactionCount` | 1 | address | session key |
| `eth_estimateGas` | 1 | calldata, address | contact bob, session key, wallet |
| `eth_getTransactionReceipt` | 1 | - | - |

Headers the provider received: `accept`, `content-length`, `content-type`, `host`, `user-agent` = `Mozilla/5.0`.

### token send: "pay bob 5 usdc"

Result: signed and sent (sent). Signed transaction seen by the peer handler: True; signed bytes received by the provider: 0.

| app request | contract function | answered by | calls |
|---|---|---|---|
| `eth_chainId` | - | verified | 1 |
| `eth_getBalance` | - | provider | 2 |
| `eth_call` | session | provider | 3 |
| `eth_call` | privateVault | provider | 2 |
| `eth_call` | remainingToday | provider | 2 |
| `eth_call` | paused | provider | 4 |
| `eth_call` | isAllowedRecipient | provider | 1 |
| `eth_call` | tokenRemainingToday | provider | 1 |
| `eth_call` | tokenLimits | provider | 1 |
| `eth_call` | balanceOf | provider | 1 |
| `eth_estimateGas` | transferToken | provider | 1 |
| `eth_getBlockByNumber` | - | provider | 1 |
| `eth_maxPriorityFeePerGas` | - | provider | 1 |
| `eth_getTransactionCount` | - | provider | 1 |
| `eth_sendRawTransaction` | - | verified | 1 |
| `eth_getTransactionReceipt` | - | provider | 1 |

| the provider received | calls | data kinds | addresses named |
|---|---|---|---|
| `eth_chainId` | 5 | - | - |
| `eth_getBalance` | 2 | address | wallet |
| `eth_call` | 11 | calldata, address | wallet |
| `eth_call` | 3 | calldata, address | USDC, wallet |
| `eth_call` | 1 | calldata, address | contact bob, wallet |
| `eth_maxPriorityFeePerGas` | 1 | - | - |
| `eth_getTransactionCount` | 1 | address | session key |
| `eth_getBlockByNumber` | 3 | - | - |
| `eth_estimateGas` | 1 | calldata, address | USDC, contact bob, session key, wallet |
| `eth_getTransactionReceipt` | 1 | - | - |

Headers the provider received: `accept`, `content-length`, `content-type`, `host`, `user-agent` = `Mozilla/5.0`.

### balance read: "what's my balance?"

Result: ok: 2 ETH. 

| app request | contract function | answered by | calls |
|---|---|---|---|
| `eth_chainId` | - | verified | 1 |
| `eth_getBalance` | - | provider | 2 |
| `eth_call` | session | provider | 2 |
| `eth_call` | privateVault | provider | 2 |
| `eth_call` | remainingToday | provider | 2 |
| `eth_call` | paused | provider | 2 |

| the provider received | calls | data kinds | addresses named |
|---|---|---|---|
| `eth_chainId` | 5 | - | - |
| `eth_getBalance` | 2 | address | wallet |
| `eth_call` | 8 | calldata, address | wallet |

Headers the provider received: `accept`, `content-length`, `content-type`, `host`, `user-agent` = `Mozilla/5.0`.

### history read: "show my transaction history"

Result: ok: No transactions from this wallet's session yet.. 

| app request | contract function | answered by | calls |
|---|---|---|---|
| `eth_chainId` | - | verified | 1 |
| `eth_getBalance` | - | provider | 1 |
| `eth_call` | session | provider | 1 |
| `eth_call` | privateVault | provider | 1 |
| `eth_call` | remainingToday | provider | 1 |
| `eth_call` | paused | provider | 1 |

| the provider received | calls | data kinds | addresses named |
|---|---|---|---|
| `eth_chainId` | 5 | - | - |
| `eth_getBalance` | 1 | address | wallet |
| `eth_call` | 4 | calldata, address | wallet |

Headers the provider received: `accept`, `content-length`, `content-type`, `host`, `user-agent` = `Mozilla/5.0`.

### Probes

| request | method | answered by | the provider received |
|---|---|---|---|
| chain id | `eth_chainId` | verified | nothing |
| block number | `eth_blockNumber` | provider | `eth_blockNumber` |
| newest block | `eth_getBlockByNumber` | provider | `eth_getBlockByNumber` |
| gas price | `eth_gasPrice` | provider | `eth_gasPrice` |
| priority fee | `eth_maxPriorityFeePerGas` | provider | `eth_maxPriorityFeePerGas` |
| fee history | `eth_feeHistory` | provider | `eth_feeHistory` |
| balance, latest | `eth_getBalance` | provider | `eth_getBalance` |
| nonce, latest | `eth_getTransactionCount` | provider | `eth_getTransactionCount` |
| nonce, pending | `eth_getTransactionCount` | provider | `eth_getTransactionCount` |
| code, latest | `eth_getCode` | provider | `eth_getCode` |
| storage slot, latest | `eth_getStorageAt` | provider | `eth_getStorageAt` |
| call, latest | `eth_call` | provider | `eth_call` |
| estimate | `eth_estimateGas` | provider | `eth_estimateGas` |
| access list | `eth_createAccessList` | provider | `eth_createAccessList` |
| balance, 5 blocks back | `eth_getBalance` | provider | `eth_getBalance` |
| call, 5 blocks back | `eth_call` | provider | `eth_call` |
| balance, 5000 blocks back | `eth_getBalance` | provider | `eth_getBalance` |
| call, 5000 blocks back | `eth_call` | provider | `eth_call` |
| call with a state override | `eth_call` | provider | `eth_call` |
| account proof | `eth_getProof` | verified (error) | nothing |
| logs of a contract, last 20 blocks | `eth_getLogs` | provider | `eth_getLogs` |
| logs of a contract, 5000 blocks back | `eth_getLogs` | provider | `eth_getLogs` |
| receipt of an unknown transaction | `eth_getTransactionReceipt` | provider | `eth_getTransactionReceipt` |
| an unknown transaction | `eth_getTransactionByHash` | provider | `eth_getTransactionByHash` |

## Not covered

- What the live handler's provider and peers actually received: the live table is the handler's own report. The hermetic table is observed at the provider.
- A hermetic handler that serves local state: it needs a beacon light client and SNAP peers on the private chain. The Rust tests in `source/rpc-handler/src/evm.rs` cover that decision with synthetic state.
- IP-level leaks: `tor_route.py` (the proxy's view, any OS) and `source/rpc-handler/scripts/live_test/tor_leak_test.py` (packet capture, Linux).
