# Ethereum P2P Transaction Broadcaster & Mempool Crawler

Broadcast locally signed transactions directly to connected Ethereum execution peers,
observe their mempools, and run a durable transaction queue without using a public
transaction RPC provider. Built with Rust, Reth v2.10.0, Axum and a Python signer.

Read [how peer-to-peer transaction submission works](docs/transaction-lifecycle.md)
for the complete signing, gossip, inclusion and confirmation process, including
which parts of the current app still use RPC.

## Terminal dashboard

Install the Python dependencies, then open Control Room from the repository root:

```powershell
.\.venv\Scripts\python.exe -m pip install -r scripts/requirements.txt
.\.venv\Scripts\python.exe scripts/dashboard.py
```

The dashboard builds and starts its own Sepolia crawler, writes crawler output to
`logs/crawler-<rpc-port>.log`, and stops that process when you quit. Your existing
`transactions.local.toml` and SQLite journal are reused. If the queue file is missing,
it is created from the disabled example configuration. The sender starts paused.
The dashboard now keeps the configuration's `rpc_listen_addr` rather than selecting
a new RPC port at startup. With the bundled profiles, the wallet URL stays
`http://127.0.0.1:8000/rpc`. Startup waits for RPC readiness and reports a port conflict
instead of silently selecting another port. To use an already running crawler,
launch with `--connect http://127.0.0.1:8000/rpc`.

Open **Settings** (also in the F1 menu) to select Ethereum mainnet, Sepolia or Hoodi
and toggle the shared relay. Switching stops the current sender and owned crawler,
then opens the selected profile with its sender paused. Each network uses a separate
queue: `transactions.mainnet.local.toml`, `transactions.local.toml` (Sepolia), or
`transactions.hoodi.local.toml`. Their journal may share the same SQLite file, which
isolates nonce reservations by chain ID and signing address. Missing queues start
with disabled examples. Network and relay preferences are stored in
`.state/dashboard.json`; `--network sepolia` overrides the saved network at launch.
For an attached crawler, the network selector is disabled; wallet and relay controls
remain available. Custom networks still use `--crawler-config` and `--queue`.

If the selected wallet key is absent or invalid, the app opens a masked key dialog.
The default is session-only storage in Python memory. Check **Save to local .env**
to persist it in the ignored `.env` file. The default setting names are
`MAINNET_PRIVATE_KEY`, `SEPOLIA_PRIVATE_KEY`, and `HOODI_PRIVATE_KEY`; existing queue
files retain their configured `private_key_env`. **Settings → Configure wallet key**
can update it after pausing the sender. Entering a key never starts the sender.

| Workspace | Controls |
| --- | --- |
| Overview | Network, stable peers, queue counts and recent peer activity |
| New transaction | Recipient, exact ETH value, gas, EIP-1559/legacy fees and calldata; Save draft |
| Queue | Enable/pause an entry, start/pause the sender, set the initial nonce |
| History | Paginated persistent app queue submissions, nonces, hashes and receipt status |
| External Transactions | Persistent MetaMask/other RPC submissions, nonce, next local nonce, attempts and receipt status |
| Peers | Connected client versions, endpoints, protocol, age and message counters |
| Activity | Search received ETH activity or filter by a selected peer |
| Resolved TXs | Latest 200 cached transaction bodies, with sender, recipient, nonce, size and age |
| Statistics | Lifetime sent/received message, hash, body, byte, fetch and cache counters |
| MetaMask RPC | Copy endpoint and chain ID, inspect incoming RPC methods/errors, and test a configured state node |

Select a row to inspect its complete details. **C** or **Copy a value** opens a picker
for individual full addresses, hashes, IDs and other public values. **Copy complete
details** copies the JSON. Clipboard copying uses the OS clipboard, with terminal
OSC 52 as a fallback. Narrow terminals use the value picker in place of the inspector;
a window of at least 140 columns is recommended. Use **Tab**, arrow keys and Enter
or the mouse to navigate. **F1** opens the menu; **Ctrl+N** composes, **Ctrl+R** refreshes,
and **Ctrl+Q** or the Quit button opens the exit dialog.

Saving a draft never signs or broadcasts. Enable entries in Queue, then explicitly
start the sender. While running, newly enabled entries are eligible to send.
Pausing stops later attempts; a request already in flight may finish. Existing
durable nonce reservations and signed bytes survive restarts.

```powershell
# Preview with synthetic data; no wallet reads, peer connections or signing
.\.venv\Scripts\python.exe scripts/dashboard.py --demo
# Explicitly choose a network instead of the saved preference
.\.venv\Scripts\python.exe scripts/dashboard.py --network sepolia
# Use an already built crawler with another profile and separate queue
.\.venv\Scripts\python.exe scripts/dashboard.py --no-build --crawler-config config.hoodi.toml --queue transactions.hoodi.local.toml
# Attach to an existing crawler; quitting leaves that crawler running
.\.venv\Scripts\python.exe scripts/dashboard.py --connect http://127.0.0.1:8000/rpc
```

Network and queue chain IDs must match before sending. Authoritative balances,
pending nonces and receipts still require the optional state node described below.
History covers this queue's persistent journal, not every transaction ever made by
the wallet through other applications. **External Transactions** records new signed
transactions submitted to this crawler's RPC from MetaMask, Remix or other clients.
Select a row to inspect/copy sender, recipient, hash, fees, calldata, errors and receipt.
Valid signed attempts rejected by the relay (for example, no connected peers) appear
as `rejected`; accepted entries become `submitted`, then `observed` when a peer returns
the body. Observation proves propagation only. A receipt from the configured state
provider changes the entry to `confirmed` or `reverted` and stops its relay broadcast.
History survives restarts; the external journal stores metadata, not raw signed bytes,
and does not automatically resubmit transactions after restart. Older submissions
made before this feature were not recorded.

Accepted RPC transactions atomically reserve `nonce + 1` in the same per-chain,
per-sender allocator used by the app queue. Repeating the same hash increases its
attempt count without consuming another nonce. Rejected attempts do not reserve a
nonce. The pending nonce returned to wallets is the maximum of the state provider's
pending nonce and this local reservation; `latest` remains the chain value. A signed
transaction's nonce cannot be edited: the next transaction must be signed with the
next nonce. Concurrent wallets can still sign the same nonce before either submits.

Rust uses `transaction_journal_path` (default `.state/transactions.sqlite3`). When the
dashboard starts its crawler it sets this to the queue's journal automatically. When
attaching to a separately started crawler, configure both to use the same journal.
`crawler_externalTransactions` accepts `[offset, limit]` (maximum 50 rows), and
`crawler_nextNonce` accepts `[sender]`, returning a hex local nonce floor or `null`.
The app marks its own submissions with `X-Crawler-Source: queue` to avoid duplicate
rows in External Transactions; this header is a display label, not authentication.

Peer activity records connection events, transaction announcements/bodies and
application-visible ETH requests. Rust retains the latest 2,000 events; the dashboard
keeps the latest 1,000 it receives. Each event has a 64 KiB detail limit. Transaction
body previews include up to eight bodies, with raw encoding omitted for large input;
hash lists and counts identify the remaining transactions. This is bounded activity
inspection, not an archive of every wire packet or encrypted frame. The local RPC
method `crawler_peerMessages` accepts `[peer_id_or_empty, after_cursor, limit]` (up to
200 records per call); `crawler_peerStatus` includes peer endpoints and counters.

### Shared transaction relay

Shared relay is enabled by default (`relay_enabled = true` in a Rust config).
Received eligible transactions enter the general cache; locally submitted transactions
have a protected reserve. Both use the same gossip schedule. Every 750–1,500 ms, a random subset of peers gets
full bodies and the others get protocol-version-appropriate hash announcements.
Per-peer knowledge suppresses duplicates and echoes; peers can request cached bodies
with `GetPooledTransactions`. New peers also receive the cache through this path.
No synthetic transactions or extra wallet payments are created as background traffic.

The general cache holds at most **16,384 transactions or 128 MiB** of encoded bodies
and expires entries after ten minutes. A separate in-memory **local reserve holds up
to 1,024 submitted transactions or 16 MiB**, expiring after 24 hours or retiring
earlier when receipt/nonce evidence ends the job. Peer traffic cannot evict reserve
entries. If the reserve is full, new local submissions receive an error for retry;
existing local entries are retained. Submitting a previously received transaction
promotes it into the reserve without storing a second body. These are encoded-body
budgets; metadata and the rest of the application use additional memory.

Each gossip batch prioritizes up to eight local transactions within half of the
512 KiB byte budget, then fills with general traffic. Remaining local entries can
use spare capacity. Final ordering is shuffled; both groups use the same protocol
messages, schedule and per-peer duplicate suppression. Priority can affect observable
traffic patterns and does not guarantee anonymity. The dashboard shows reserve
counts/bytes separately in Statistics and labels local bodies in Resolved TXs.

Body batches/responses remain capped at 512 KiB. Unknown transaction
fetches are deduplicated and limited to 512 outstanding hashes, with timeouts.
Replay protection, chain ID, signature, size and basic gas/fee checks apply equally
to both sources. Blob transactions are excluded. This is a **stateless relay**, not
a state-validating mempool: balances, canonical nonces, complete intrinsic gas rules,
current fork eligibility and inclusion are not checked. The TTL substitutes for
chain-based eviction. Other clients may reject transactions it relays.

This removes the special immediate-broadcast path for local transactions while relay
mode is enabled. It does not guarantee origin anonymity or hide the public on-chain
sender; timing, wallet patterns and observations across peers can still correlate
transactions. With relay disabled, local submissions use immediate direct broadcast.
The cache remains available for incoming body requests. Runtime local RPC controls:
`crawler_relayStatus` takes `[]`, and `crawler_setRelay` takes `[true]` or `[false]`.

### Traffic and propagation observations

Peer rows now show RX/TX message and transaction-body counts plus sent hash
announcements. Select **Sent messages** under a peer to inspect its outgoing gossip,
transaction-body requests and responses. Activity can filter sent, received or event
records; each record includes complete copyable hash lists and available detail.
The Overview summarizes live traffic and the Statistics workspace separates unique
resolved bodies from duplicate arrivals, outstanding fetch reservations, missing
requested bodies, cache bytes and evictions. Counters last until crawler restart,
even when old activity records expire. Encoded-body bytes exclude packet framing;
outgoing counts mean queued to a session, not acknowledged delivery. Telemetry covers
transaction traffic and application-visible requests, not every transport message
or response produced internally by Reth.

Every 3–7 seconds, relay mode asks a random connected peer for a mixed batch of up
to 16 hashes: up to four watched transactions, up to four missing bodies requested
by peers, and up to eight randomly sampled cached transactions. Requests use their
own request IDs and bounded response timeouts. Only matching, basically validated
returned bodies can establish a watched hash's peer-presence evidence. Announcements,
our own cache, and our own sends do not establish that evidence. Missing hashes or
empty replies do not establish failure or inclusion. Watches last at most 24 hours
and are limited to 4,096; queued jobs can register them again after crawler restart.

The queue distinguishes these states:

| State | Meaning |
| --- | --- |
| `broadcast` | Signed bytes were accepted by the local broadcast endpoint; scheduled retries may continue |
| `observed` | Another peer returned the exact transaction body; stop queue resubmissions and keep checking for a receipt |
| `confirmed` | The configured state node returned a successful execution receipt |
| `reverted` | The configured state node returned a failed execution receipt |
| `nonce_conflict` | The state node reports the nonce consumed without this transaction's receipt; inspect the account |

`observed` persists in SQLite, so a restart does not restart broadcasts for that job.
The dashboard labels `broadcast` as **submitted** and `observed` as **peer seen**,
so a saved submission status is not mistaken for continuous network broadcasting.
Receipt-confirmed, reverted or nonce-conflicting transactions are retired from the
relay cache, with a bounded ten-minute suppression window against reinsertion.
**Peer possession proves propagation, not completion.** A mined transaction may no
longer be in a peer's pool, and an unmined transaction may disappear too. Execution
status still requires the configured state provider's receipt; mixed probing does not
replace verified chain state. Here `confirmed` means receipt observed, not a chosen
confirmation depth or consensus finality.

History's **Check propagation** action registers a watch and shows its evidence in
the inspector. Local RPC additions: `crawler_stats` and `crawler_relayTransactions`
take `[]`; `crawler_transactionStatus` takes `[hash]` and registers a watch;
`crawler_retireTransaction` takes `[hash]` and removes it from gossip.

Dashboard tests run without using your wallet:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s scripts -p test_dashboard.py
```

## What it does

- Discovers peers through UDP discovery and signed EIP-1459 DNS directories.
- Negotiates current ETH protocols, checks network identity and fork compatibility,
  and excludes discovery-only `enrscout` probes from execution-peer counts.
- Accepts `eth_sendRawTransaction` at a local JSON-RPC endpoint and queues the full
  signed transaction to every connected execution peer.
- Runs an editable TOML transaction list with persistent nonce allocation, retries,
  restart recovery and optional receipt tracking.
- Keeps wallet private keys in Python; Rust receives signed transaction bytes only.
- Offers optional WebSocket transaction streams, REST queries and a mempool gas oracle.

**This is a broadcaster/crawler, not a synced execution node.** P2P broadcast does
not prove acceptance, execution or inclusion. A public peer can reject a connection
with `TooManyPeers`. Balance, nonce, gas estimation and receipt queries need your own
synced execution node if you want authoritative chain state.

## Supported networks

| Profile | Chain ID | Rust configuration |
| --- | ---: | --- |
| Ethereum mainnet (`mainnet`, `eth`, `ethereum`) | 1 | `config.toml` |
| Sepolia (`sepolia`, `sep`) | 11155111 | `config.sepolia.toml` |
| Hoodi (`hoodi`) | 560048 | `config.hoodi.toml` |
| Custom Ethereum-protocol network | From genesis | `config.custom.example.toml` |

Network support is modular, **not universal blockchain support**. A custom network
must speak the Ethereum execution `devp2p/eth` protocol and use header/transaction
formats supported by the pinned Reth release. A chain being EVM-compatible alone
is insufficient. Bitcoin, Solana, rollup sequencer submission, and chain-specific
protocols require separate adapters. The queue supports EIP-1559 and legacy signed
Ethereum transactions; blob transactions/sidecars are not supported for submission.

Sepolia has been exercised against live peers. Mainnet/Hoodi/custom profile selection
and transaction-chain checks are covered by local tests; no live mainnet transfer
is part of the test suite.

## Requirements and installation

- Rust **1.96+**, Cargo and a platform C/C++ toolchain for native dependencies.
- Python **3.11+**.
- Outbound TCP for peers and UDP for discovery. Inbound access helps others find you.
- A dedicated wallet funded on the network you intend to use.
- PostgreSQL is optional: database writes are currently disabled by
  `ENABLE_DB_WRITES` in `src/main.rs`. Database REST queries need a configured server.

```powershell
cd source/rpc-handler
cargo build --release --locked
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r scripts/requirements.txt
Copy-Item .env.example .env
```

On Linux/macOS use `.venv/bin/python` and `cp` in place of the Windows commands.

Debug and test builds (`cargo build`, `cargo test`) optimize every dependency
and keep only line tables as debug information, so the debug binary runs close
to release speed while edits to this crate still rebuild quickly. The first
build after a clean checkout takes longer. Use `--release` for measurements.
If `.env` already exists, edit it instead of overwriting it.

## Run a crawler

```powershell
cargo run --release --locked -- --config-path config.sepolia.toml
```

For mainnet use `config.toml`; for Hoodi use `config.hoodi.toml`. You can also use
`--chain sepolia` or `--chain eth`; a CLI chain override resets configured peer
seeds to the selected network's defaults unless `--bootnodes` is explicitly supplied.

The local endpoint is `http://127.0.0.1:8000/rpc` (also `/`). Keep it on loopback
unless you add your own authentication and network controls. Web pages and
extensions are refused unless their origin is in `rpc_allowed_origins` (see
[Browser access](#browser-access)). Ctrl+C stops the process.

Important configuration fields:

| Field | Purpose |
| --- | --- |
| `chain` | Select mainnet, Sepolia, Hoodi or custom |
| `rpc_listen_addr` | Local HTTP/JSON-RPC binding |
| `p2p_listen_addr` / `discv4_listen_addr` | TCP and UDP bindings |
| `bootnodes` | Optional explicit enode seeds; required for custom networks |
| `max_peers_outbound` / `max_peers_inbound` | Peer limits |
| `state_rpc_url` | Optional synced node or explicitly selected read-only provider on the same chain |
| `discovery_list_url` | Optional base URL of a copy of github.com/ethereum/discv4-dns-lists; the signed EIP-1459 trees are downloaded from it instead of looked up over DNS (plain-DNS discovery is then off) |
| `discovery_list_fallback_urls` | Further copies, tried in order |
| `node_key_file` | Optional persistent P2P identity key, separate from wallet keys |
| `chain_spec_path` / `network_id` | Custom genesis JSON / optional distinct devp2p network ID |
| `debug_logging` | Handshake/discovery diagnostics |

Sepolia/Hoodi examples download the signed peer directories (EIP-1459 trees) from
github.com/ethereum/discv4-dns-lists instead of looking them up over DNS. The tree
is rebuilt from the files and reth verifies its root signature against the key in
the chain spec and every record hash, so the file host cannot add or swap peers.
GitHub receives these downloads only; transactions and account-state requests are
not sent to it. Remove the setting to use system DNS and UDP discovery only, or
point it at another copy of the repository.

For MetaMask, add the crawler URL, the selected chain ID and symbol `ETH`.
Ordinary MetaMask sends also need `state_rpc_url` configured for balances, nonce
and estimates. It must not point back to the crawler. There is no implicit provider
selection: only the URL explicitly configured for the active chain is queried.

The Sepolia profile temporarily enables
`https://ethereum-sepolia-rpc.publicnode.com` for these read calls. PublicNode is a
third-party service listed in
[MetaMask's Ethereum/Sepolia documentation](https://docs.metamask.io/embedded-wallets/connect-blockchain/evm/ethereum/react-native/)
and [ethereum-lists/chains](https://github.com/ethereum-lists/chains/blob/master/_data/chains/eip155-11155111.json),
not an Ethereum-operated or Ethereum-guaranteed server. It sees queried addresses,
transaction hashes and unsigned call/gas-estimation details. Signed submissions
remain on the P2P relay and are never forwarded to it. Remove `state_rpc_url` from
`config.sepolia.toml` to disable these public reads, or replace it with your own node.
Mainnet and Hoodi profiles have no public state provider enabled by this change.

### Connecting MetaMask

For MetaMask on the same computer, start the dashboard and open **MetaMask RPC**.
Use these values when adding or editing the network's RPC URL in MetaMask:

| Setting | Sepolia example |
| --- | --- |
| Network name | Sepolia P2P broadcaster |
| RPC URL | `http://127.0.0.1:8000/rpc` |
| Chain ID | `11155111` |
| Currency symbol | `ETH` |

Ethereum mainnet uses chain ID `1`; Hoodi uses `560048`. The bundled profiles use
the same port, so the active dashboard network must match MetaMask's selected chain.
The endpoint accepts HTTP POST JSON-RPC at `/rpc` and `/`, including batched calls,
and handles CORS preflight for allowed origins. Opening the URL with a browser GET shows basic
connection information and the expected request method.

**With a state provider configured:** MetaMask's block, balance, nonce, fee,
gas-estimation and receipt reads use that provider. The local endpoint checks its
chain ID before forwarding reads. The RPC panel displays the provider's hostname
without exposing URL credentials. The HTTP client sends a generic User-Agent
(some public endpoints require one). Read results are provider-supplied,
not independently proven by this crawler. Provider outages and rate limits can
still cause errors. On Sepolia, balance, nonce, code and storage reads and
call/gas simulations are instead answered locally from verified state; see
[Verified local state](#verified-local-state-eip-7928-light-client-local-evm).

**If you disable the provider:** MetaMask can identify the network, and the
endpoint can receive and relay already-signed transactions through
`eth_sendRawTransaction` when peers are connected. Normal MetaMask sends still need
balance, nonce, gas, block and receipt data. Those calls return a clear error until
`state_rpc_url` is configured; the server never fabricates values or falls back to
another provider. Continue using the app's composer and durable nonce allocator in
this mode. No `.env` key is required for MetaMask itself: it keeps and uses its own
wallet keys. The app's key setting belongs to its separate Python queue signer.

When you have an own synced node, add its URL to the active Rust configuration:

```toml
state_rpc_url = "http://127.0.0.1:8545"
```

Restart the crawler after editing the URL, then use **Test state node**. This verifies reachability and
chain identity, not synchronization freshness. Forwarded reads reuse a confirmed
chain ID for 60 s (a failed check is not reused), so each forwarded read is one
round trip. JSON-RPC batches run their requests concurrently, except batches
with `eth_sendRawTransaction`, which keep their order. State reads are
allowlisted and forwarded only to that configured node; transaction submission always stays local
and uses the P2P relay. The server has no unlocked accounts and does not sign via
`eth_sendTransaction`, `eth_sign`, or `personal_sign`.

The RPC panel shows the last 100 wallet-facing method calls with timings and error
codes. Parameters, signatures and raw signed transaction bytes are not retained in
these diagnostics. Counts include dashboard and queue calls as well as wallet calls.
`crawler_rpcStatus` takes `[]` for diagnostics or `[true]` to probe the state node.
The default URL is local to the computer running the crawler; `127.0.0.1` on a
separate phone refers to that phone, not this computer.

### Verified local state (EIP-7928, light client, local EVM)

On Sepolia, wallet reads and simulations can be answered on this machine from
state that is verified end to end, instead of being forwarded to the state
provider. Three parts build on each other:

**1. Consensus-verified head.** A beacon light client (`beacon_api_url`) follows
Sepolia's sync committee: it verifies the committee's BLS signatures, committee
hand-overs and Merkle branches with `helios-consensus-core`, and yields the
execution block hash proven for the latest attested slot. Under Gloas this is
the bid's parent payload, so the verified head trails the newest block by about
one slot. The beacon API receives only global light-client requests, never
addresses. On the first start its finalized block is the trust anchor (saved to
`.state/beacon_checkpoint` and advanced as finality moves); set
`beacon_checkpoint` to pin a root you checked yourself. Without
`beacon_api_url`, the head comes from the provider's latest block, unverified.
The light client follows the beacon API's `light_client_optimistic_update`
event stream and verifies the update each event carries as it arrives, without
fetching it again (polling every 4 s remains the fallback, and also brings
finality updates); a newly verified head wakes the block access list sync at
once.

**Provisional tip (`provisional_tip`, default on).** The verified head trails
the newest block by about two slots: the sync committee signs a block one slot
later, and the light client verifies it early in the slot after that. With a
state provider configured, the sync also follows the provider's newest block
when it is at most 4 blocks above the verified head. Only its hash comes from
the provider; its header and block access list come from peers and are checked
against that hash and against each other, so forging it needs the provider and
a peer to collude. It is applied as a diff layer above the verified head and
served at once; about two slots later the light client either confirms it or
replaces it (the layers above the verified head are dropped and the verified
chain applied). Blocks, logs, receipts and proofs taken from peers are served
at the provisional block as well; with `provisional_tip = false` only
consensus-verified blocks are served, about one slot later. Audits always run
at the verified head. `crawler_balStatus`
reports `provisional` (applied, confirmed, dropped), `verified_block`, whether
`served_head` is verified, and local answers served at a provisional block.

**2. Verified state from block access lists and proofs.**

1. The header of the verified block is fetched from P2P peers and its hash
   recomputed. Its state root is therefore verified too.
2. The block access list is fetched from an eth/71 peer and accepted only if
   `keccak256(rlp)` equals the header's `blockAccessListHash`.
3. The block's final values, for every account and slot it changed, become an
   in-memory diff layer on top of the previous block. The newest
   `bal_head_buffer` blocks (default 32) stay as layers, so a reorg within that
   depth drops layers instead of restarting. Older layers are flattened into a
   flat SQLite disk layer in `.state/bal_state.sqlite3`, which also keeps the
   verified headers of the last 256 blocks (for BLOCKHASH). This follows Geth's
   snapshot design (a disk layer plus diff layers).
4. A newly watched address, or an account, code or slot read for the first
   time (by any address's read, or by a simulation), is acquired once, checked
   against the served block's state root, and recorded at that block: from
   SNAP peers as a range proof, or failing that with `eth_getProof`
   (`eth_getCode`) at a proof endpoint (see "State and chain data from
   peers"). Its later changes arrive through block access lists, so the state
   is verified end to end.
5. Reads merge the layers top-down and fall through to the disk layer. A
   block that may have destroyed an account (code emptied, or balance and nonce
   both zero) hides that account's older storage, which is then looked up again.
   Every read of one request uses a single snapshot; if the disk layer moves
   past that snapshot's block, the request is forwarded instead of mixing
   blocks.
6. The disk layer stays within `flat_state_budget_bytes` (default 1 GB):
   rows of unwatched accounts are evicted least recently used first (keys that
   are read but rarely written cost a proof to relearn, while written keys come
   back through block access lists, so recency of use is what predicts the next
   miss). Rows of watched addresses, and their code, are never evicted. The
   layer is written with multi-row statements, indexed for eviction and for
   deleting old-epoch rows, and flattened only after the new block is already
   served. Restarting the state
   (first start, a gap too large to bridge) moves to a new epoch, which hides
   all older rows at once; they are deleted in batches afterwards.
7. At shutdown the diff layers, with the facts proven at each, are saved to
   `layers_journal_path`; the next start restores them if they sit on the same
   disk block and epoch. After downtime, a gap of up to
   `catch_up_limit_blocks` (default 512, about 1.7 hours) is bridged by
   walking back the verified headers and applying every missed block access
   list (four fetched at a time); a larger gap starts the state over. A
   catch-up that applies no block for 180 s (`CATCH_UP_STALL` in `bal.rs`:
   peers cannot serve the missed access lists) also starts the state over,
   instead of serving nothing until the gap grows past the limit;
   `crawler_balStatus` counts these in `catch_up.stall_resets`.
8. An auditor re-verifies one random account and slot of a recent block at
   the verified head against a proof every `audit_interval_secs` (default 300,
   0 disables). It
   picks from the block's public changes, never watched addresses. A mismatch
   is logged and starts the state over.

Proof lookups go through `proof_rpc_pool`, a list of keyless endpoints. Each
lookup is one `eth_getProof` (or `eth_getCode`) request for one account, slot or
bytecode (no batches). Lookups run in parallel (at most 12 at once) and rotate
across endpoints, so consecutive lookups go to different ones; identical
lookups (same block, account and slot) share one request, also across wallet
requests. An answer that does not verify is discarded and asked of another
endpoint, which is demoted for 2 minutes; so is one that does not answer. An
endpoint that answers with an RPC error for a block (for example "outside the
proof window") is skipped for that block and older ones only. Endpoints whose
answers average over twice as slow as the fastest one are used after the
faster ones. `miss_jitter_ms_range` (default off) adds a random delay before
each lookup. Endpoints are probed for chain ID and `eth_getProof` support.
The Sepolia profile lists publicnode and ethPandaOps (Ethereum Foundation;
proofs up to 32+ blocks back, but about 2 s per answer).

Direct (non-Tor) HTTP clients test-connect each resolved address of a host once (cached
for five minutes) and connect only to addresses that answered. Some networks
drop connections to individual addresses of a multi-address host; without this,
a fresh connection that picks such an address stalls, and the connect timeout
(3 s) is split across all addresses, so the working one may run out of time.

**3. Local execution (revm).** `eth_call`, `eth_estimateGas` and
`eth_createAccessList` at the synced head run in revm 43 with Sepolia's
Amsterdam rules (including EIP-8037 and EIP-2780 gas), the block environment of
the served header, and three state tiers: a per-request cache that all
estimate iterations share, the layered verified state above (no network), and
proof lookups for misses. Misses are found before they are fetched: the
sender, recipient, fee recipient and the request's access list are fetched
together first (a contract's code at the same time as its proof), then
speculative passes run the request with unknown accounts treated as empty and
unknown slots as zero, and fetch everything each pass found missing at once,
until a pass finds nothing missing (at most 8 passes, 256 keys). The answer
always comes from a final pass over proven values, so speculation decides
only what is fetched, never the result. A cold call costs about one round trip
per level of calls and storage dependencies instead of one per value. Proven values are recorded in the layered state, and
every block access list carries the new values of everything a block changed,
so state a simulation touched once stays known locally as blocks advance.
Repeated simulations therefore do not leak the same lookups again. `eth_estimateGas` follows Geth's
estimator step for step, so on the same block it returns the same number as a
Geth node: a cap at the block gas limit and the EIP-7825 transaction cap, a
balance-derived cap when fees are given, a first guess of gas used plus refund
and call stipend times 64/63, then a search to within 1.5%. A transfer that
runs no code and creates no account returns its exact cost (21000 with value
and 15000 without under Sepolia's current rules). Reverts return error 3
with the revert data. `estimate_gas_buffer_bps` adds a margin (default 0, as
wallets pad estimates themselves). `eth_call` and `eth_createAccessList`
without fee fields read `BASEFEE` as zero, as Geth answers them; estimates
keep the block's base fee.

What is served where. Each request is answered by the first source in its row
that can, so a later source sees only what the earlier ones could not answer:

| Request | Answered by, in order |
| --- | --- |
| `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt` at the served block, any address | Verified local state. A value not known yet: SNAP peers, then proof endpoints (see "State and chain data from peers") |
| `eth_call`, `eth_estimateGas`, `eth_createAccessList` at the served block | Local revm over the same state |
| The same reads and calls at an older retained block (one of the diff layers or the disk block, at or below the newest verified block), by number, hash or EIP-1898 object | Local state and revm at that block (`StateView::resolve`); no proof healing for it |
| The same reads and calls at another block, with state overrides, or with blob or EIP-7702 fields | Provider. A `latest` or untagged state request is sent with the served block's number (`rpc::pin_latest`); on "unknown block" it is asked again after 1 s, then sent unchanged |
| `eth_blockNumber` | The served block's number; provider while nothing is served |
| Blocks, block receipts, `eth_feeHistory`, `eth_gasPrice`, `eth_maxPriorityFeePerGas` | Peers, checked against authenticated headers; then provider. `eth_getBlockReceipts` takes a number, a tag, an EIP-1898 object or a bare block hash (as Geth does) |
| `eth_getLogs`, up to 10000 blocks per request | Peers: headers from the history archive (or the retained heads), then the receipts of blocks whose bloom matches, and the body only where a log matches; then provider. A range ending past the served block is an error ("block range extends beyond current head block"), never a shortened answer |
| Receipt or transaction of a submission made through this crawler | Peers: the inclusion block is found from the sender's nonce change in the verified access lists. `null` while it cannot be mined yet. Provider only if peers fail after that |
| Receipt or transaction by hash, not sent through here | Peers, when it is in the last 32 blocks; then provider |
| `eth_getProof` at the served block | SNAP peers (never forwarded) |
| `eth_simulateV1` | The loopback node in `simulation_rpc_url`, when set; otherwise not supported |

With `execution_rpc_enabled = false` there is no provider and no proof
endpoint: a request the earlier sources cannot answer fails.

Limits:

- When the sync falls behind (no eth/71 peer, a peer that does not have the
  next block yet, a block access list failing verification), local answers
  continue from the last published block while it was published within the
  last 30 s and is at most a per-request-kind number of blocks behind
  (`serving_lag_blocks`): 2 for balances, code, storage, nonces and calls, 1
  for gas estimates (a stale estimate can come out too low). The lag is
  measured when each request arrives, from the timestamps of the served block
  and of the newest head known (the light client's, or the provider's newest
  block); while neither is known, it is estimated as the time since the block
  was published divided by 12 s. Past that, or when every proof endpoint
  fails, requests are forwarded to `state_rpc_url`; `crawler_balStatus`
  counts forwards by reason (`lag`, `age`, `beacon_unknown`, `not_ready`,
  `over_budget`, ...) and local answers by the lag they were served at.
  A request at most one block past its bound waits up to 6 s for the next
  block before it is forwarded (`lag_waits`: `waited`, `caught_up`).
  A `pending` nonce is raised to this crawler's own submissions and past
  contiguous pending transactions of the sender seen in peer gossip. A
  transaction sent from another wallet in the last two blocks and not yet
  gossiped can still be missing from it.
- Peers: public Sepolia nodes are often full and drop new sessions with
  `TooManyPeers` (measured: 28 of 30 sessions in a 6-minute run), so eth/71
  peers can take minutes to find. Every known peer is saved to
  `known_peers_path` (every 10 minutes and at shutdown) and dialed at the next
  start before discovery. A peer that served a verified block access list over
  an outgoing connection becomes a trusted peer and is saved to
  `good_peers_path` with its success rate and latency; at start the best 8 are
  dialed at once, the rest only if fewer than 2 eth/71 sessions are up after
  30 s. At most 4 saved peers share a /16 range. A saved peer loses its trusted
  status after 5 consecutive failed requests or 24 h of running time without
  a verified answer (counted across restarts; downtime does not count). The
  peer book and the layers journal are saved on Ctrl-C, SIGTERM, and on
  Windows Ctrl-Break and console close.
- Header and block access list requests go to the best-scored peers (with 20%
  random choice so new peers are tried). If a peer has not answered within its
  hedge delay (500 ms until it has 20 samples, then its p95, within 250 ms to
  2 s), the next peer is asked too, up to 3 at once and 6 in total; the first
  answer that verifies wins. Each request times out after 3 s, and a peer that
  keeps failing is skipped for min(2^n s, 30 s). Peers can withhold data but
  never forge it: every header and block access list is still hash-checked.
- Inbound connections: `p2p_nat` (`none`, `upnp`, or `extip:<ip>`) advertises
  an address peers can dial; TCP and UDP `p2p_listen_addr` must be reachable
  (forward the port on a home router). Off by default.
  `scripts/peer_health.py` samples peers and local serving over time.
- Receipts: a transaction sent through this crawler goes to peers, so the
  provider does not learn who sent it. Asking the provider for its receipt
  while it is still pending would undo that. The receipt comes from peers
  (the block where the sender's nonce changed, with its verified receipts),
  for a wallet's `eth_getTransactionReceipt` and for the crawler's own status
  check alike. While the sender's nonce at the served block has not passed
  the transaction, the answer is `null` and nobody else is asked
  (`peer_data.receipt_lookups_withheld` in `crawler_balStatus`). The provider
  is asked only when peers fail after that point, or when the local state is
  not serving or does not know the sender.
- Proof lookups show an endpoint which account or slot a cold read or
  simulation touches. They are made only for values SNAP peers could not
  provide (`healing.proof_endpoints` in `crawler_balStatus` counts them), and
  are spread across the endpoints.
- What a peer can still infer: for a log query it is asked for the blocks
  whose bloom filter matches, so a peer that serves many of them could narrow
  down which contract is of interest. It is never sent the address or topics.
- `eth_call` with an uncached contract costs one proof lookup per account and
  slot touched, fetched a round at a time; warm calls are local.
  `local_execution_budget_ms` is a hard limit on a request's cold lookups,
  including retries on other endpoints. A read waits at most 4 s on lookups
  (7 s while the endpoints are reached over Tor).
  Past the limit the request is forwarded, or, with
  `forward_over_budget = false`, answered with an error so the calldata is not
  also sent to the provider (counted as `over_budget`).
- A `pending` tag is answered at the synced head; a `pending` nonce is raised as
  described above.

`scripts/evm_conformance.py` re-executes recent Sepolia transactions locally and
on a reference node at the same block and compares outputs, exact `gasUsed`
and access lists, and estimates. Each method is compared right after its own
local call and progress is printed per transaction; requests that were
forwarded are reported separately, not compared. By default it compares 3
transactions against Tenderly and finishes in seconds once the crawler is
synced; `--count` and `--reference` widen it.

`scripts/workload.py` replays a fixed wallet load: every 12 s balance, nonce,
code and slot 0 of three watched Sepolia addresses at `latest`, and every 60 s
`eth_call` and `eth_estimateGas` of a recent transaction. It reports time to
the first local answer, the share of reads and executions answered locally,
proof lookups per call, time from a new verified head to it being served, peer
requests that hit a full timeout, and local answers that differ from a
reference node at the same block (`--duration`, `--started`, `--out`). It also
reports seconds per local execution (all, and those that needed lookups) and
the share of executions that ran over their budget.
`crawler_balStatus` also reports `head_to_served` (median and p95 in ms) and
`first_local_answer_s`; local execution reports `expired_snapshots`, requests
forwarded because the disk layer moved past their block mid-request.

Addresses become watched in three ways: `watched_addresses` in the config file,
`crawler_watchAddress`, and automatically for the sender of every transaction
accepted by `eth_sendRawTransaction`.

| Setting | Default | Purpose |
| --- | --- | --- |
| `tor_enabled` | `false` (Sepolia profiles: `true`) | Send execution-endpoint requests (and by default Beacon and peer-list downloads) through a local Tor client; see [Tor](#tor) |
| `tor_socks_addr` | `127.0.0.1:9150` | Tor SOCKS port (loopback only) |
| `tor_control_addr` | `127.0.0.1:9151` | Tor control port, asked for bootstrap progress (cookie authentication) |
| `tor_fallback_direct` | `true` | While Tor is unreachable or not bootstrapped: send directly (`true`) or fail (`false`) |
| `tor_startup_wait_secs` | `6` | How long requests wait for Tor at startup before that applies |
| `tor_first_connect_timeout_ms` | `10000` | Connect timeout over Tor |
| `tor_keepalive_secs` | `1800` | How long an idle connection over Tor is kept |
| `tor_for_beacon` | `true` | Route the Beacon API over Tor |
| `tor_for_discovery` | `true` | Download the peer lists (`discovery_list_url`) over Tor |
| `tor_broadcast` | `false` (Sepolia profiles: `true`) | Send local transactions to peers over Tor sessions of their own; see [Tor](#tor). Needs `tor_enabled`; `--tor-enabled false` turns both off |
| `tor_broadcast_sessions` | `4` | Broadcast sessions kept open (2 to 16) |
| `tor_broadcast_pull_timeout_ms` | `10000` | Time a peer has to ask for an announced transaction before it is sent unasked |
| `tor_snap_reads` | `true` | With `tor_broadcast` and `snap_enabled`: wallet SNAP reads use leased broadcast sessions (2 per wallet, 10 min, never the last 2 ready); with none free they go to the proof endpoints, never to the direct SNAP peers |
| `tor_prewarm` | `true` | Open a wallet's cold connection to the proof endpoints while a lookup waits for peers |
| `rpc_allowed_origins` | MetaMask (Chrome, Brave) | Web origins allowed to call the local RPC; see [Browser access](#browser-access) |
| `beacon_api_url` | unset (Sepolia profile: Lodestar) | Beacon API with light-client endpoints |
| `beacon_checkpoint` | unset | Finalized beacon block root to trust instead of the first-start one |
| `watched_addresses` | `[]` | Addresses baselined ahead of their first read, and whose rows are never evicted |
| `bal_head_buffer` | `32` | Recent blocks kept as in-memory diff layers (2 to 256) |
| `flat_state_budget_bytes` | `1073741824` | Size limit of the verified state database; watched rows are never evicted |
| `proof_rpc_pool` | `state_rpc_url` | Keyless endpoints for proof lookups, a list of URLs |
| `max_serving_lag_blocks` | `2` | Blocks behind the verified head at which local answers continue |
| `serving_lag_blocks` | `{reads = 2, nonce = 2, call = 2, estimate = 1}` | The same bound per request kind (unset kinds follow `max_serving_lag_blocks`, estimates at most 1) |
| `good_peers_path` | `.state/good_peers.json` | Saved peers that served verified block access lists, with scores |
| `known_peers_path` | `.state/known_peers.json` | Every known peer, dialed at start before discovery |
| `p2p_nat` | `none` | Address advertised for inbound connections: `none`, `upnp`, `extip:<ip>` |
| `layers_journal_path` | `.state/layers.journal` | Diff layers saved at shutdown |
| `catch_up_limit_blocks` | `512` | Largest downtime gap bridged block by block |
| `audit_interval_secs` | `300` | Seconds between proof audits of a random local value; 0 disables |
| `miss_jitter_ms_range` | `[0, 0]` | Random delay before each lookup (off) |
| `provisional_tip` | `true` | Serve the provider's newest block (peer-checked) above the verified head |
| `print_transactions` | `false` | Print every received mempool transaction to stdout |
| `local_execution` | `true` | Run calls and estimates in local revm |
| `estimate_gas_buffer_bps` | `0` | Margin added to local estimates |
| `local_execution_budget_ms` | `12000` | Hard limit on one request's cold lookups |
| `forward_over_budget` | `true` | Over the limit: forward (`true`) or return an error (`false`) |
| `snap_enabled` | `true` | Ask SNAP peers for state that is not known yet, before any proof endpoint |
| `execution_rpc_enabled` | `true` | Use `state_rpc_url` and `proof_rpc_pool` for what local state and peers cannot answer. `false`: never contact them |
| `auto_complete_storage_slots` | `2048` | A contract missed repeatedly is acquired whole over SNAP when it holds at most this many slots (0 disables) |
| `auto_complete_after_misses` | `4` | Storage misses of one contract before that happens |
| `preload_contracts` | `[]` | Contracts kept completely covered (up to 16384 slots each) |
| `history_header_blocks` | `100000` | Final headers kept on disk below the final block, filled in the background (0: only what log queries ask for) |
| `history_max_blocks` | `1000000` | How far below the final block a log query may extend that archive |
| `simulation_rpc_url` | unset | HTTP endpoint on a numeric loopback address that runs `eth_simulateV1` bundles; nothing else is sent to it |

| Method | Params | Result |
| --- | --- | --- |
| `crawler_watchAddress` | `[address]` | Starts watching; `changed` is false if already watched |
| `crawler_unwatchAddress` | `[address]` | Stops watching; its state rows can then be evicted |
| `crawler_balStatus` | `[]` | Verified head, served block (`served_head`, and whether it is verified), provisional tip counters, sync state and lag, time from a verified head to it being served, answers by served lag and forwards by reason, peer health, peer requests (outcomes, hedges, fetch times, revoked peers), proof pool, layered state (layers, disk block, epoch, disk use and rows, reads by layer/disk/miss, journal), catch-up and audit counters, local execution and read counters |
| `crawler_walletStatus` | `[]` | Short summary for a wallet UI: chain ID, whether local state is served and at which block (number, hash, timestamp, verified or provisional), lag, connected peers and those connected for 30 s or more, the fallback provider's host, the proof endpoints' hosts (`proof_endpoints`: where a first read of an account goes when peers do not serve it; such answers are proof-checked and labelled `verified`), and whether a simulation node is configured. Contacts nobody |
| `eth_simulateV1` | as the standard method | Relayed to `simulation_rpc_url` after checking its chain ID |
| `crawler_simulationParent` | `[block number]` | Hash of that block on the simulation node, so a caller can check both sides are on the same block |

`crawler_rpcStatus` also includes a `local` summary of the same counters.

HTTP integration checks use an isolated crawler and a synthetic loopback state
server. They do not read wallet keys or submit valid transactions:

```powershell
cargo build --locked
.\.venv\Scripts\python.exe -m unittest discover -s scripts -p test_rpc_server.py
```

### State and chain data from peers (`snap_enabled`, `execution_rpc_enabled`)

What the verified local state does not hold yet is asked of Ethereum peers
before any HTTP endpoint. Two switches choose the sources:

| `snap_enabled` | `execution_rpc_enabled` | Behaviour |
| --- | --- | --- |
| `true` | `true` | Peers first, then `proof_rpc_pool` and `state_rpc_url`. The Sepolia profiles and the default |
| `true` | `false` | Provider-free: no execution endpoint is ever contacted. What peers cannot answer fails, counted as `would_be_rpc_fallbacks` with reasons in `provider_free` |
| `false` | `true` | Missing state is proven at the proof endpoints directly; blocks, receipts and logs still come from peers first |

Peers were asked first for the answer, not for trust: everything they send is
checked against the authenticated head (range proofs against the state root;
bodies and receipts against the header's roots), exactly as an endpoint's
proof is. The difference is what the other side learns. A proof endpoint or
the provider sees the address, slot, calldata or log filter. A peer sees a
request for a trie range or for whole blocks.

How much peers answer depends on how many are connected. In a 100-minute live
test of the provider-free mode, local serving was up 99% of the time with 3–4
peers and 8–31% with 0–2 (`docs/live-test-2026-11-29.md`). With the endpoints
enabled, those gaps are filled by the provider instead of failing.

- **Order for missing state.** SNAP peers at the pinned block; then an older
  anchor healed forward (below); then the proof endpoints, when enabled. With
  endpoints enabled a caller waits at most 1.5 s for peers at each step, and
  after four requests in a row that no peer answered, SNAP is left alone for
  30 s (`snap.responsive`), so unresponsive peers cost one slow request, not
  every one.
- **Which peers serve SNAP (Sepolia, measured).** Geth 1.17.7 and 1.17.8
  speak snap/1, Geth 1.17.10 and Nethermind 2.2.2 also snap/2; every Geth peer
  answered (202 of 221 requests verified, none unanswered, median 286 ms). reth
  2.10 peers offer no SNAP at all, and they are most of the peers that accept
  a connection. Nethermind peers answered most requests but dropped the
  session within about 30 s ("too many peers"), leaving requests unanswered;
  a peer that leaves three in a row unanswered is skipped for SNAP for 5
  minutes (doubling, at most an hour) and stays connected for the rest. Peers
  that served verified state are saved (`good_peers.snap.json`) and dialed at
  the next start: with 11 saved, the first SNAP session came after 2 to 4 s,
  against 205 s with one.
- **Blocks, receipts, logs.** Bodies and receipts are fetched over the eth
  protocol and accepted only if they reproduce the header's transaction,
  receipt and withdrawal roots and its bloom. The last 32 verified blocks are
  kept in memory.
- **History archive.** Log ranges below the retained headers are read from an
  archive of final headers on disk (`history_headers` in the state database,
  about 650 bytes per block). It is one run of headers, each the parent of the
  next, up to the block the light client reports final; every read recomputes
  each hash and checks every link, and a final block that is not the stored
  one starts it over. A background task follows finality and fills
  `history_header_blocks` (default 100000, about two weeks of Sepolia and
  65 MB) below the final block. A log query further down extends it there,
  at most `history_max_blocks` (default 1000000) below the final block, and
  each step is stored as it completes, so a query that ran out of time still
  leaves the archive further down for the next one. Headers are requested by
  number in batches of 1024, one per connected peer at a time (up to four);
  measured here, a batch took about 1 s per peer.
- **Log queries.** Only blocks whose bloom matches are fetched, and of those
  only the receipts (checked against the receipt root and the bloom); the
  body follows only when one of their logs really matches, for the
  transaction hashes. Receipts and bodies are requested 16 blocks at a time,
  four requests at once, spread over the connected peers; each block is
  checked against its own header, and blocks a peer left out are asked for
  again. Sepolia blooms are about 38% full (measured on 200
  blocks), so a query by address alone falsely matches about 6% of blocks,
  and by address and event topic about 0.7% (some 70 in 10000 blocks). With a
  provider to fall back on, the downloads a query needs are counted before
  any is made, and the provider answers at once when they would take more
  than 6 s at the speed measured so far, or when the archive does not reach
  the range yet and extending it would take more than 4 s; the background
  then extends it, so the next query stays with peers. A query that runs past
  8 s anyway goes to the provider, so the answer stays under the 10 s some
  clients wait. Providers prune old logs (publicnode answered "pruned history
  unavailable" for ranges 10000 blocks back), so when the provider refuses a
  log query, peers get it after all, for up to 7 s more. Measured with
  batching: about 30 ms per block of receipts. Without a provider a query
  gets 25 s.
- **Fees.** `eth_maxPriorityFeePerGas` and `eth_gasPrice` sample tips as Geth's
  oracle does: the three lowest tips of each of the last 20 blocks (none from
  the block producer, none under 2 wei), then their 60th percentile, capped at
  500 gwei. `eth_feeHistory` is computed from authenticated headers as Geth
  computes it, blob fields included.
- **Transport.** snap/2 uses Reth's native support. snap/1 runs as an RLPx
  satellite alongside it, and a peer that announces both negotiates snap/2.
  SNAP peers are a separate logical pool from the eth/71 BAL peers. Peers that
  served verified SNAP data are saved to `.state/good_peers.snap.json`, kept as
  trusted peers, and redialed when fewer than two SNAP sessions are up.
- **Verification.** Accounts are exact-key range proofs against the
  beacon-authenticated state root. Storage is checked against the storage root
  proven at the same block, and bytecode against its code hash. An empty
  answer means "root not served" and never establishes absence.
- **Failure handling.** An invalid proof excludes the peer from SNAP for 30
  minutes. An unavailable root is only recorded in that depth's availability
  statistics.
- **Request scheduling.** Requests are hedged across at most three peers at
  once (six in total), with up to four in flight per peer. Identical account
  and bytecode acquisitions in flight are shared.
- **Pinning and healing.** Every execution is pinned to one block. If peers
  do not serve that block's root, the value is acquired at an older
  authenticated ancestor (1–127 blocks back). It is then rolled forward through the retained
  verified access lists (the last 128 blocks), and a lifecycle wipe in between
  stops it.
- **Complete storage.** Small or frequently missed contracts
  (`auto_complete_storage_slots`, `auto_complete_after_misses`) and
  `preload_contracts` are acquired whole, page by page. If the pivot root
  expires during the download, the pivot advances and the earlier pages are
  healed with the access lists in between (EIP-8189 style). The final set must
  reproduce the final pivot's storage root before the contract is marked
  completely covered.
- **Audits.** Audits rotate between latest-BAL candidates, random held
  accounts, random held slots, and whole covered regions. Any mismatch
  quarantines local answers and rebuilds the state.
  `crawler_clearQuarantine` resumes serving only after that rebuild.

| Method | Params | Result |
| --- | --- | --- |
| `crawler_snapStatus` | `[]` | Sessions (snap/1, snap/2, durations, disconnect reasons, outages, recovery), outcomes (verified, unavailable, invalid, timeouts), latency percentiles, per-peer table, per-depth availability |
| `crawler_snapProbe` | `[address, slot?, depth?]` | One hedged, authenticated acquisition at HEAD-`depth` (≤ 127) |
| `crawler_snapPeerProbe` | `[[addresses], slot?]` | Asks every SNAP peer directly at HEAD, HEAD-1 … HEAD-127: which roots it actually serves |
| `crawler_prefetch` | `[[addresses], {"storage": bool}?]` | Warms accounts and code at the served head; `storage` also queues complete storage |
| `crawler_preloadStorage` | `[address]` | Acquires one contract's complete storage now |
| `crawler_clearQuarantine` | `[]` | Ends an integrity quarantine after the state was rebuilt |
| `crawler_historyProbe` | `[blocks back?, headers?]` | One request for old headers by number (default 192 headers, 1000 blocks back): how many peers sent and how long it took |

`crawler_balStatus` adds `snap`, `healing`, `coverage`, `audits.by_kind` and
`provider_free`. Local execution also reports `latency_ms` by method and
`dependency_waves` per cold request.

`crawler_balStatus` also reports `peer_data`: block, receipt, log and fee
requests answered from peers, those sent on to the provider, receipt lookups
withheld, and the last request peers could not answer with its reason.
`history_archive` shows the archive's lowest and highest block, the lowest a
query asked for, and the last error; `peer_requests.history_headers` counts
the header batches fetched for it, and `peer_requests.blocks_and_receipts` the
block downloads queued, cached and their median time.
`crawler_historyProbe [blocks back, headers]` measures what peers send for one
old header request.

Peer availability is measured with `scripts/snap_probe.py`. Use
`--duration 86400` for a 24-hour run, then `--summarize FILE` for the results
by depth and by peer.

Limitations: state at blocks other than the served one is not served locally
(peers keep roughly the last 100 state roots, and only the pinned block is
executed). A transaction by hash that was not sent through this crawler is
found only in the last 32 blocks. Peers that prune history do not have old
receipts. The light client still uses the Beacon API.

## Automatic transaction list

### 1. Keep the private key local

Edit the ignored `.env` file. The checked-in `.env.example` contains no key:

```dotenv
SEPOLIA_PRIVATE_KEY=YOUR_DEDICATED_SEPOLIA_WALLET_KEY
```

For another chain choose another environment variable, such as `MAINNET_PRIVATE_KEY`,
and reference its name in `queue.private_key_env`. Keys are never placed in the
transaction TOML, journal, Rust environment or logs. `.env`, `.venv`, local configs,
queue state and node identity keys are ignored by Git. Never commit them.

### 2. Configure the queue

```powershell
Copy-Item transactions.toml transactions.local.toml
```

The checked-in example is disabled and sends nothing. Edit the local copy:

```toml
[queue]
chain_id = 11155111
rpc_url = "http://127.0.0.1:8000/rpc"
private_key_env = "SEPOLIA_PRIVATE_KEY"
state_file = ".state/transactions.sqlite3"
stable_seconds = 30
retry_seconds = 30
poll_seconds = 5
max_attempts = 0
# Only needed to INITIALIZE a wallet when there is no state backend:
initial_nonce = 0

[[transactions]]
id = "self-transfer-001"
enabled = true
type = "eip1559"
to = "self"
value_wei = "0"
gas = 21000
max_fee_gwei = "2"
priority_fee_gwei = "1"
data = "0x"
```

Use `initial_nonce = 0` **only** for a sender that has never sent on that network.
Otherwise supply the next unused nonce, including pending transactions. With your
own `state_rpc_url`, omit `initial_nonce`: the worker queries the pending account
nonce through the crawler. Without chain state it cannot discover an unknown
starting nonce; it refuses to guess. Fees are user-specified caps, not live estimates.

`to = "self"` uses the signing wallet. Use a real address for payments/calls, or
`to = ""` and deployment bytecode for contract creation. `value_wei` is a base-10
integer string; `data` is even-length `0x` hex. Set a suitable gas limit for calls
and deployments. A 21,000-gas self-transfer assumes an ordinary account without
delegated code. Zero-value transactions still consume gas when included.

Legacy fee configuration replaces the EIP-1559 fee fields:

```toml
[[transactions]]
id = "legacy-transfer-001"
enabled = false
type = "legacy"
to = "self"
value_wei = "0"
gas = 21000
gas_price_gwei = "2"
data = "0x"
```

### 3. Validate, then run

Validation is the default. It performs no network requests and signs nothing:

```powershell
.\.venv\Scripts\python.exe scripts/transaction_queue.py --config transactions.local.toml
```

With a crawler already running:

```powershell
.\.venv\Scripts\python.exe -u scripts/transaction_queue.py --config transactions.local.toml --run
```

Or start Rust and the queue together on independent local ports:

```powershell
.\.venv\Scripts\python.exe -u scripts/transaction_queue.py --config transactions.local.toml --run --start-crawler config.sepolia.toml
```

Use `--no-build` to reuse a current debug binary. `--once` performs one actual cycle
instead of watching continuously; it does not wait indefinitely for a peer. If it
starts Rust, it keeps the process alive for 10 seconds after that cycle to allow
queued P2P sends to flush. Use `--run` for continuous availability/retries.

The queue reloads the TOML each polling interval. Add new uniquely named entries
while it is running. Partially written TOML pauses processing until the file is
valid again. Changing chain, wallet variable, RPC URL or journal path requires a
restart. Stop with Ctrl+C; a started Rust subprocess is cleaned up by the runner.

Inspect the durable journal without signing:

```powershell
.\.venv\Scripts\python.exe scripts/transaction_queue.py --config transactions.local.toml --status
```

### Nonces, retries and restart guarantees

1. The RPC chain ID must match the queue before any signing.
2. At least one execution peer must have stayed connected for `stable_seconds`.
3. A nonce is allocated per **chain ID + signing address**. The worker signs once,
   saves the exact signed bytes and hash, and advances the local next nonce in one
   SQLite transaction **before** making a broadcast request.
4. Retries and restarts reuse those exact bytes/hash/nonce. A lost acknowledgement
   does not create a second payment or reserve another nonce. There is no automatic
   fee replacement, repricing, cancellation or resubmission under a new nonce.
5. New entries reserve the next nonce once. With an own node, its pending nonce can
   move the allocator forward. `initial_nonce` is ignored after initialization.
6. A matching mined receipt marks an entry `confirmed` or `reverted`; both consume
   that nonce. A consumed nonce without the expected receipt is flagged
   `nonce_conflict` for inspection, not assumed to be this transaction's success.

`broadcast` means queued for P2P, **not mined**. Without a state backend,
receipts cannot be checked: the worker retries the same transaction until a peer
observation stops resubmissions. `max_attempts = 0` means unlimited retries before
an observation/receipt; a positive value caps
attempts per entry. The cap includes requests whose acknowledgement was lost.

Keep `.state/transactions.sqlite3` and its associated WAL files. Do not delete the
journal to reset a funded wallet's nonce. A single-writer OS lock prevents two
workers from using the same journal simultaneously. Use one journal per wallet
workflow; do not run separate journals against the same sender concurrently.
Avoid using that wallet from another application while the queue is active.
Different private networks reusing the same chain ID need separate state files.

Once signed, an ID's transaction fields are immutable. Editing its value, recipient,
fees or data stops the worker with an error. A **new ID means a new transaction**.
Disabling/removing an unconfirmed entry stops retries and can leave a nonce gap;
re-enable it to resume. Removing the config entry does not cancel it on-chain.

## Custom Ethereum-protocol networks

Copy `config.custom.example.toml` to `config.local.toml`. Supply the network's
actual Geth-format genesis JSON, its chain ID/fork schedule and reachable enode
seeds. `examples/genesis.dev.json` is only a parsing/development fixture, not the
configuration of an existing public network or a complete block-producing devnet.

```toml
chain = "custom"
chain_spec_path = "genesis.json"
bootnodes = ["enode://YOUR_PEER_PUBLIC_ID@192.0.2.10:30303"]
# network_id = 12345  # only when different from the chain ID
rpc_listen_addr = "127.0.0.1:8000"
```

Paths in the Rust configuration are relative to the working directory. Queue
journal paths are relative to the transaction TOML. Match `queue.chain_id` to the
RPC-reported chain ID and use the correct wallet/funding for that network.
Custom protocol/header differences need a Rust adapter, not just another ID.

## Architecture and RPC

```text
transactions.local.toml + .env
             | Python signs once
             v
      SQLite signed journal
             | retry same bytes
             v
    Local eth_sendRawTransaction ---> Reth network ---> connected execution peers
             |
             +--- allowed state reads ---> explicitly configured state provider
```

| Module | Responsibility |
| --- | --- |
| `src/config.rs`, `src/chain.rs` | Network profiles, custom genesis, discovery seeds |
| `src/network.rs`, `src/discovery.rs` | Peer lifecycle, ETH requests, UDP discovery and the published peer lists |
| `src/rpc.rs`, `src/api.rs` | Local JSON-RPC, REST and WebSocket routes |
| `src/analysis.rs`, `src/oracle.rs` | Mempool analysis and observational fee estimates |
| `scripts/transaction_queue.py` | Queue validation, durable signing, nonces, retries, receipts |
| `scripts/crawler_process.py` | Shared subprocess ownership and wallet-environment filtering |
| `scripts/wallet.py` | Chain-independent local settings, fee and RPC utilities |
| `scripts/sepolia_tools.py` | One-off Sepolia smoke-test adapter |

RPC methods include `eth_chainId`, `net_version`, `net_peerCount`, `net_listening`,
`web3_clientVersion`, `eth_sendRawTransaction` and `crawler_peerStatus`.
`crawler_peerStatus` accepts `[minimum_connected_seconds]` (default 30) and reports
execution-peer ages/readiness. State methods such as `eth_getTransactionCount`,
`eth_getBalance`, `eth_estimateGas` and `eth_getTransactionReceipt` require the
configured own node; its chain ID is checked before forwarding. Remote signing
and admin methods are not exposed. JSON-RPC batches are limited to 100 entries;
HTTP bodies to 2 MiB and submitted signed transactions to 128 KiB.

Existing endpoints: `/ws`, `/api/gas/oracle`, `/tx/:hash`, `/txs/latest`.

## Tor

With `tor_enabled`, requests to `state_rpc_url`, `proof_rpc_pool`, the Beacon API
and `discovery_list_url` go through a Tor client you run (SOCKS5 with names
resolved by the exit). Ethereum peer traffic does not. Every wallet (request
header `X-Iceberg-Wallet`, else `default`) and host has its own circuit. A
watched address's baseline and a submitted transaction's receipt checks use the
wallet whose request added it (stored in the state and journal databases), or a
circuit per address when none was named. The crawler's other requests use
`node/<host>`, and `beacon` and `dns` have their own.

While a lookup waits for peers, a cold connection to a proof endpoint is opened
with `eth_chainId` (`tor_prewarm`; counted as `prewarms`). The endpoint probe
runs again when Tor returns.

A request over Tor that times out or is answered HTTP 429 or 403 is retried once
on another circuit and then fails. A 403 whose body is a JSON-RPC error is the
service refusing the request itself, so it is not retried. A proof lookup silent for 3 s also gets a
second attempt on another circuit while the first keeps running (9 s per endpoint
together); the endpoint then receives that lookup twice. A provider request ends
within 25 s including its retry, and a state read waits up to 7 s on lookups
(4 s without Tor). Only when the
SOCKS port refuses connections, or the control port reports Tor not bootstrapped,
does the process switch to direct requests (`tor_fallback_direct`), which expose
your IP address; it switches back when Tor is healthy, dropping direct clients.
`crawler_walletStatus` and `crawler_rpcStatus` report `egress` (`mode`,
`reason`, `direct_requests`, `direct_provider_requests`, `circuit_rotations`,
`prewarms`, `hedges`).

With `tor_broadcast`, `src/tor_broadcast.rs` keeps sessions to peers open over
Tor (each dial its own circuit and node key, never a peer of the main node) and
announces a local transaction on two of them; a peer pulls the exact bytes, or
is sent them after the pull timeout, and the session is closed. The main node
keeps quiet about these transactions (`Relay::keep_quiet`). With no session
ready, or if all fail, the main node sends it (`direct_broadcasts`).
`crawler_relayStatus` reports both.

With `tor_snap_reads`, the same pool serves wallet SNAP reads: a wallet leases
sessions for its account and slot lookups. Pool candidates are SNAP servers
only: peers saved in `good_peers.snap.json` first, then DNS-discovered peers
whose ENR has a `snap` entry, each once. A wallet read with no free session goes
to the proof endpoints (over Tor), not to the main node's direct SNAP peers.

Each HTTP reply carries `X-Iceberg-Source`: one entry per request, in request
order, `verified`, `provisional` (checked against a provider-named block the
light client has not verified) or `provider` (forwarded, unchecked). The
JSON-RPC body is unchanged; `rpc_metrics::source` sets it per request.

All outbound HTTP is built in `src/net.rs`; a test fails if another module builds
a client or calls `tokio::spawn` (use `net::spawn`, which keeps the wallet key).
`scripts/live_test/tor_leak_test.py` captures every packet that leaves.

## Browser access

Every page in a browser can reach 127.0.0.1, so the RPC refuses with HTTP 403:
a `Host` other than `localhost` or an IP address of this server (DNS
rebinding); an `Origin` not listed in `rpc_allowed_origins`; and, without an
`Origin`, requests marked `Sec-Fetch-Site: cross-site` or `same-site`. The check
runs before every route. Clients that are not browsers send no `Origin`.

## Tests and troubleshooting

```powershell
cargo fmt --check
cargo test --locked
.\.venv\Scripts\python.exe -m unittest discover -s scripts -p "test_*.py" -v
.\.venv\Scripts\python.exe scripts/test_sepolia.py
```

The Python unit tests use unfunded throwaway keys, temporary journals and mocked
RPC responses. They do not submit transactions. The last command runs a live
connection-only smoke test. `scripts/test_sepolia.py --broadcast` explicitly sends
one Sepolia self-transfer using the local `.env`; that legacy smoke-test command
uses `SEPOLIA_NONCE` and does not share the durable queue allocator. Prefer the
transaction queue for repeated payments and automated nonce management.

For handshake diagnostics add `--debug true` to the crawler command. `RUST_LOG`
overrides this filter if set in the terminal. Operational logs go under `logs/`;
owned-process console output goes to `logs/sepolia-test-console.log`.

- **Zero/short-lived peers:** inspect disconnect reasons. Discovery probes are not
  execution peers; `TooManyPeers` is remote capacity, and wrong genesis/fork IDs
  indicate a profile mismatch. A controlled peer with a free slot is useful for tests.
- **Nonce initialization error:** configure an own state node or supply the correct
  `initial_nonce` once. Never fix it by blindly deleting the journal.
- **Pending forever:** check gas fees, balance, nonce gaps and receipt visibility
  through your own node/explorer. A queue acknowledgement cannot establish inclusion.
- **Wrong chain:** the queue refuses to sign; match the crawler and queue configs.
- **Queue locked:** another worker owns the journal. Stop that worker; the OS releases
  the lock on exit, including after a crash.

References: [Ethereum JSON-RPC](https://ethereum.org/developers/docs/apis/json-rpc/),
[Ethereum networks](https://ethereum.org/developers/docs/networks/),
[Reth v2.10.0](https://github.com/paradigmxyz/reth/releases/tag/v2.10.0).

## License

See the repository license files. The Rust package is declared MIT OR Apache-2.0.

Original crawler by [Suyash Nayan / 7suyash7](https://github.com/7suyash7/eth-p2p-mempool-crawler).
