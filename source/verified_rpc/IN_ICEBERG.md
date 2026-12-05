# Verified RPC demo in Iceberg

A separate section of Iceberg, like the cloud key demo (`unlinkable_api/`). It is not part of the main flow.

It is a copy of the RPC Handler (RPC_Handler repository, branch `rev2`, 4 December 2026) with strict review, explicit consensus-anchor recovery and background renewal. The app's **Verified RPC · demo** page drives it.

## What stays separate

| | The core flow | This section |
| --- | --- | --- |
| Handler folder | `rpc-handler/` | `verified_rpc/` (this folder) |
| Profile | `config.iceberg.sepolia.strict.toml` | `config.verified.sepolia.toml` |
| RPC address | 127.0.0.1:8000 | 127.0.0.1:8020 |
| P2P ports | 30303, 30304 | 30323, 30324 |
| State | `rpc-handler/.state/iceberg-sepolia-strict/` | `verified_rpc/.state/verified-sepolia/` |
| Started by | the app, at launch | the page's **start** button only |
| Wallets, signer, spending rules, ledgers, audit files | used | never read or written |
| The real transfer | from your PolicyWallet | from this section's own demo key (`.state/verified-sepolia/demo_key.json`, encrypted with its password) |

The app's own RPC setting, its default handler and its payments are not changed by this section.

**Files outside this folder:**
- `src/iceberg_engine/vrpc.py` (engine operations) and `src/iceberg_frontend/src/vrpc.rs` (the page);
- `tests/test_vrpc.py`;
- registration lines, the same kind the cloud key page has:
  - one page entry in the frontend (`app.rs`, `view/mod.rs`, `view/shell.rs`, `auth.rs`, `devscript.rs`, `main.rs`);
  - one `OPS.update` in `src/iceberg_engine/__init__.py`;
  - the operation names in `src/iceberg_engine/auth.py`.

## The page

- **Handler:** start or stop this section's handler, and watch it:
  - the verified block it serves;
  - its peers, and those able to prove state;
  - how many requests were answered here, and how many would have needed an execution provider (always 0: none is configured).
- **Consensus anchor:** its state and age, and where its trust comes from.
  - When the anchor expires (offline for more than 256 epochs, about 27 h), **ask 3 consensus operators** for a candidate. ChainSafe, PublicNode and ethPandaOps must all name the same finalized root; the handler verifies it; you authorize it.
  - Background renewal: status, install (every 4 h) and remove (`packaging/checkpoint-renewal/`).
- **Try it, no key:**
  - a verified read of any address;
  - the strict review of a 1-wei transfer from any public account. It executes the exact transfer against verified state; nothing is signed or sent.
- **A real transfer:**
  - create the demo key and fund it with a little Sepolia ETH;
  - review a transfer of at most 0.01 ETH, then approve it with the key's password;
  - the review is checked again before signing, the handler relays the bytes to Ethereum peers only with that live review, and the receipt comes back through the handler.

Status, the handler and the no-key checks are open to everyone, like the cloud key page. Anchor recovery, the renewal task and the demo key need a login (admin or session).

## Build and run

```sh
cd verified_rpc
cargo build --release --locked                     # once; then the page's "start" runs it
cargo run --release --locked -- --config-path config.verified.sepolia.toml   # or by hand
```

The app looks for `verified_rpc/target/release/eth-p2p-crawler[.exe]`. To use another binary, set `ICEBERG_VERIFIED_RPC_BIN`. On a Windows machine without a native build, set `ICEBERG_VERIFIED_RPC_WSL_BIN` to a WSL build's Linux path and the page runs it through `wsl.exe`.

The handler started by the page stops with the app. Natively it is given the engine's process id (`--owner-pid`); under WSL the engine stops it on exit.

## Keep it in step with the RPC Handler repository

This folder is a plain copy. Copy the repository's tracked and new files again, without `machine-a/`, `docs/evidence/` and `sample.log`, and keep `config.verified.sepolia.toml`, `IN_ICEBERG.md` and `packaging/checkpoint-renewal/`.

The crawler's own documentation is in `README.md` and `docs/`. Consensus recovery: `docs/checkpoint-recovery.md`, `docs/fresh-trust-anchors.md`.

## Validation (4 December 2026, before any merge)

**The core flow is unchanged.**
- Branch `verified-rpc-demo` from `ui_experimental` at `367aaafb`. Outside `verified_rpc/` it adds `src/iceberg_engine/vrpc.py`, `src/iceberg_frontend/src/vrpc.rs` and `tests/test_vrpc.py`; core files get 32 added and 5 extended registration lines.
- The whole Python test suite ran on pristine `367aaafb` and on this branch, with the same environment and artifacts. Every test had the same outcome, except:
  - `test_vrpc.py`: 11 new tests, all passed;
  - three tests known to be timing-sensitive, which differed once: `test_bridge_page_and_deploy_flow` and two `test_private_receive` tests. All three passed 3 of 3 times on both trees when rerun.
- The failures present on both trees are the same set: the PDF tests that need POSIX resource limits, the live benchmark cases and `test_lying_rpc`.
- `cargo check -p iceberg-frontend`: the same 20 warnings on both trees.
- `cargo test -p iceberg-frontend`: 31 passed on both trees (three runs each). One run on this branch failed `crawler::tests::a_listening_port_is_detected`; it binds a random port, closes it and expects it silent, and another process took the port meanwhile (`crawler.rs` is unchanged). It passed 3 of 3 times on rerun.

**This section, live on Sepolia, through the engine's own operations (WSL build, this machine):**
- **Start:** started from the engine with Tor off, because no Tor client runs here.

  **Found:** with the profile's Tor routing and no Tor client, peer discovery found no peer in 15 minutes. Starting with Tor off when no client answers, as the core launcher does, connected peers within 2 minutes.
- **Serving:** verified blocks from a fresh state, consensus anchor current (first use of Lodestar), three-operator recovery available.
- **Read:** WETH (balance, nonce, code) answered locally, 0 requests needing a provider.
- **Review:** a 1-wei transfer from a public Sepolia account reviewed from verified state (`eth_transfer_v1`, valid). The first three senders tried were refused while their state was not yet proven (a fresh peer set).
- **Stop:** worked.
- **Renewal task:** installed (Windows Task Scheduler, every 4 h, WSL build). Triggered once: 13 s, exit 0, renewed to finalized slot 11,721,056.
- **Not run:** the real transfer from the demo key (needs Sepolia ETH on it), and a native Windows build.
