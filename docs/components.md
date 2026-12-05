# Iceberg: System Components, Information Access & Signing Authority

## 1. System Overview & Trust Boundaries

Iceberg is a local-first security access layer between open-source language models and Ethereum wallets. Because natural-language requests blur asking about a payment with authorizing one, LLM-driven wallets face indirect prompt injection, planner hallucination, opaque calldata, key compromise, and RPC surveillance. Iceberg enforces a strict split: models interpret instructions or extract isolated fields, while deterministic code, local cryptographic signing gates, and on-chain smart contracts bound every fund-moving or policy-changing action.

The system is organized across seven functional layers (Sections 2--8): desktop UI and engine host (Section 2), the eight-stage guardrail pipeline (Section 3), signing and human-auth bridges (Section 4), Ethereum Sepolia smart contracts (Section 5), the local P2P RPC and Tor layer (Section 6), the optional Unlinkable AI Key Framework and redacted cloud planner (Section 7), and external integrations and visibility boundaries (Section 8).

### 1.1 Component Trust-Boundary Matrix

| Component | Source / Binary | Information Access | Signing Authority |
|---|---|---|---|
| **Native Desktop UI** | `src/iceberg_frontend/` (`iceberg.exe`, Rust + `iced`) | User input, rendered views, sanitized run records, and transient `view.emails` (never persisted); renders a look-alike warning chip matching Stage 6 `R8` | None (holds no keys, makes no policy decisions) |
| **Engine Host & Dispatcher** | `src/iceberg_engine_host/`, `src/iceberg_engine/` (`iceberg-engine`) | NDJSON requests/replies over anonymous pipes (32 MiB request / 256 MiB reply caps, 600 s idle timeout) | Hosts agent, Cedar, and session signer in one process (module boundary; no extra signer IPC surface) |
| **At-Rest Sealing & Run Logs** | `src/at_rest.py`, `src/agent/runlog.py` | Per-account sealed JSON/JSONL files (shared bootstrap/default files stay plaintext); redacted run logs (extracted PDF text and sensitive Gmail fields/unparseable dates stored as `{sha256, chars}` stubs) | None |
| **Guardrail Pipeline (Stages 0--7)** | `src/core/`, `src/document_ingress/`, `src/security/`, `src/llm/`, `src/verify/`, `src/executor/`, `src/access_layer/`, `src/signing/`, `src/approval/` | Typed segments, contacts, Cedar rules, read-only chain state, plans, approval digests | None (produces digest-bound `PreparedAction` only; never holds private keys) |
| **PolicyWallet Session Signer** | `src/policy_wallet/signer.py`, `keystore.py`, `signer_policy.py`, `phone_unlock.py` | Encrypted keystore; decrypted key used inside `approve_and_send` (plus opt-in `pw.cloud.keys`, which returns the decrypted key(s) over the UI IPC pipe into `device.mjs` env vars `GAS_KEY`/`RELAY_KEY`, where signing happens outside approval cards, Cedar rules, and audit logs) | Bounded everyday EIP-1559 signing within local + on-chain caps; zero owner/guardian authority |
| **Owner Bridge (MetaMask)** | `src/iceberg_engine/owner_bridge.py`, `src/iceberg_engine/auth.py`, `wallet/owner/` | Public unsigned deploy/governance payloads and admin login challenges only | None in Iceberg; account creation, admin login, and owner governance stay inside MetaMask / hardware wallet |
| **Phone Guardian & 2FA Bridge** | `src/iceberg_engine/phone_bridge.py`, `wallet/phone/` | Encrypted pairing/unlock/admin payloads (`XChaCha20-Poly1305`) | None in PC bridge; phone holds the guardian key (on-chain Guardian: `pause()`, `lowerLimit`, `cancelMandate`, and `cancelQueued` for non-slow calls; cannot `unpause`) and the 32-byte keystore share, both stored unencrypted in browser `localStorage` |
| **PrivateVault Offline Receiver** | `src/policy_wallet/receive.py`, `wallet/scripts/private-receive.mjs` | HMAC-derived private spend keys in memory; `Deposit` logs | Signs `PrivateVault.withdraw` via session key outside AI pipeline; `receive_private` skips approval cards, Cedar, post-sign decode re-verification, and session-expiry checks (the wallet password is the approval) |
| **On-Chain Contracts** | `contracts/src/*.sol`, `unlinkable_api/contracts/src/*.sol` | Public on-chain state, calldata, EIP-712 signatures, Groth16 proofs | Deterministic on-chain enforcement via `msg.sender` roles and ZK verification |
| **Local P2P RPC Handler** | `rpc-handler/` (`eth-p2p-crawler`); external user-supplied Tor binary (`packaging/tor/` holds setup docs only) | Wallet read queries, local EVM state, already-signed raw tx bytes | None (relays already-signed transactions only) |
| **Unlinkable AI Key & Cloud Planner** | `src/llm/cloud.py`, `src/llm/redact.py`, `unlinkable_api/` | Redacted planner prompt, shielded notes, split 2-of-3 management key shares | Minters sign `IcebergPool.sol` attestations only; `device.mjs` receives the selected wallet's session key via `pw.cloud.keys` for pool gas |
| **Gmail Ingress (Opt-In)** | `src/integrations/gmail/`, `src/iceberg_engine/gmail.py` | OAuth token (PC-account tokens sealed via `at_rest.seal`; `wallet:` session-only tokens held in memory and cleared on logout), search queries, read-only message bodies (`TOOL` segments) | None |

### 1.2 Listening Ports & Network Endpoints

| Component | Bind / Port | Scope | Purpose & Exposure |
|---|---|---|---|
| **Desktop UI <-> Engine Host** | Anonymous `stdin`/`stdout` pipes | Local process only | NDJSON IPC (32 MiB request / 256 MiB reply caps, 600 s idle timeout); zero TCP/UDP sockets |
| **Local P2P RPC Gateway** | `127.0.0.1:8000` (`/rpc`) | Loopback | JSON-RPC gateway; `Host` check + extension `Origin` allowlist (`403` otherwise) |
| **Ollama P-LLM / Q-LLM** | `127.0.0.1:11434`, `127.0.0.1:11435` | Loopback | Separate P-LLM and Q-LLM daemons (`ALLOW_SHARED_INSTANCE=False`) |
| **External Tor (RPC Handler)** | `127.0.0.1:9150` (SOCKS5), `:9151` (control) | Loopback | Per-wallet/per-service isolated circuits for Beacon, DoH, SNAP, and tx broadcast; Iceberg does not ship or download Tor |
| **Tor (Cloud Key Client)** | `127.0.0.1:9050` (SOCKS5) | Loopback | Anonymous pool requests, sealed key fetch, and OpenRouter HTTPS egress |
| **Owner Bridge (MetaMask)** | `127.0.0.1:<random>` | Loopback (ephemeral) | 15-minute TTL, 128-bit path token, CSP `connect-src 'self'` |
| **Gmail OAuth Callback** | `127.0.0.1:<random>` | Loopback (ephemeral) | Opt-in OAuth redirect; closes immediately after callback or at 180 s |
| **Wallet History API (Manual)** | `127.0.0.1:8787` | Loopback | `wallet/api/server.mjs` Sepolia history/asset server (`npm run history:api`); started manually, not by the app; `Host` header check |
| **Standalone Owner Page (Dev/Manual)** | `127.0.0.1:5174` | Loopback | Vite `wallet/owner/` dev page, separate from `owner_bridge.py`; no CSP |
| **Phone Guardian & 2FA Bridge** | `lan_address():47610` (LAN TCP) | Local LAN | Only non-loopback engine listener; binds strictly to the detected LAN IP and refuses to listen if no LAN address exists; serves static `phone_page.html` over HTTP + encrypted payload channel |
| **Execution P2P Sync (`devp2p`)** | `0.0.0.0:30303` (TCP), `:30304` (UDP) | Public P2P | Direct header/BAL/receipt sync (max 15 outbound / 10 inbound peers; exposes host IP) |
| **Threshold Minter Mesh (Opt-In)** | LAN TCP `9601` (default port) | Group LAN (binds `0.0.0.0` unless the card specifies a loopback address) | Ephemeral-X25519 `SalsaBox` TCP between 2-of-3 minters for 2PC TLS 1.2 |

---

## 2. Desktop Interface, Engine Host & Local Storage

### 2.1 Native Desktop UI (`src/iceberg_frontend/`, binary `iceberg`)

Built in Rust (`iced`), the display-only UI spawns and supervises `iceberg-engine`, local Tor, and `eth-p2p-crawler`. It tags composer text as `USER`, quarantines pasted text and attachments as `PASTED`/`DOCUMENT`, and renders invisible Unicode code points explicitly so hidden characters cannot evade review. On a fresh run it also holds transient `view.emails` (HTML-decoded, secret-masked, invisible characters shown, 240-char body preview; display-only, never persisted, replaced by each new run and cleared on logout, role/session switch, and PC-account change in `auth.rs`), renders Q-LLM extraction cards, and shows a look-alike chip matching Stage 6 `R8` (`record.rs`).

### 2.2 Embedded Engine Host & Op Dispatcher (`src/iceberg_engine_host/`, `src/iceberg_engine/`)

`iceberg-engine` embeds CPython via `PyO3` over anonymous `stdin`/`stdout` NDJSON pipes (32 MiB request / 256 MiB reply caps, 600 s idle timeout with a 5 s tick, fd `1` redirected to `stderr`, fd `0` to devnull, no local sockets) and dispatches validated ops across `payments`, `admin`, `auth`, `conversation`, `gmail`, and `phone`.

The agent pipeline, Cedar policy engine, and `PolicyWallet` session signer intentionally run inside this single process under strict Python module-import boundaries rather than behind a separate signer daemon. Adding a second OS process introduces an extra local IPC attack surface (another process flooding, spoofing, or hanging the signer) without preventing takeover under full host compromise, where an attacker already controls both processes. Host-compromise containment instead relies on on-chain `PolicyWallet.sol` limits and timelocks, the phone's 32-byte keystore share and guardian key, and off-host MetaMask owner custody.

### 2.3 At-Rest Sealing & Redacted Run Logs (`src/at_rest.py`, `src/agent/runlog.py`)

- **Per-Account Encryption:** `at_rest.py` seals profiles, address books, Cedar rules, per-account RPC configs, run records, and audit logs with `XChaCha20-Poly1305` (24-byte nonce). Each account's random 32-byte data key is wrapped in `accounts.json` via `scrypt` ($N = 2^{14}, r = 8, p = 1$, 32-byte salt), held in memory only while logged in. Note that $N = 2^{14}$ is 8x cheaper to offline brute-force than `keystore.py`'s $N = 2^{17}$ (a login-responsiveness trade-off on non-key metadata). Shared bootstrap/default files remain plaintext (`accounts.json`, `active.json`, shared `rpc.json`, and shared `signer_data/rules.json`, `sent_log.json`, and sample contacts), while per-account files (under `signer_data/policy_wallet/`, per-account `rpc/<addr>.json`, run records, audit logs, and PC-account Gmail tokens) are sealed; sealing is a no-op when no account is unlocked, and keystores stay independently encrypted.
- **Redacted Logs:** `runlog.py` writes records with `0o600` file / `0o700` leaf-directory permissions on POSIX (no Windows ACLs are set) after scrubbing secrets and storing extracted PDF text (not raw PDF bytes) as `{sha256, chars}` stubs. With `KEEP_EMAIL_BODIES = False`, `EMAIL_SENSITIVE_KEYS` (`body`, `snippet`, `subject`, `from`, `sender`, `to`, `cc`, `bcc`, `reply_to`) are replaced by `{sha256, chars}` stubs across `calls`, `trace`, `extractions`, and `qllm_stats`; a valid `date` is normalized to canonical UTC ISO-8601 while hostile or unparseable dates become `{sha256, chars}`; and `exec.emails[].candidates` and `exec.extractions[].candidates` are re-validated as strict `0x` + 40 hex.

---

## 3. Off-Chain Guardrail Pipeline (Stages 0--7)

Orchestrated by a local LangGraph state machine (`src/agent/`) and the Stage 6 verification DAG, the pipeline maps each turn and any attached or fetched data to `Explain`, `Clarify`, `Refuse`, or digest-bound `Prepare`. Private keys and seed phrases are blocked before model inference.

### 3.1 Stage 0: Typed Ingress, Resource Budgets & Secret Redaction

- **Origin Tagging & Caps (`src/core/`):** Every turn enters as typed segments with fixed origin $\sigma_i \in \{\texttt{USER}, \texttt{PASTED}, \texttt{DOCUMENT}, \texttt{WEB}, \texttt{TOOL}\}$. Admission enforces $\le 8$ segments, $\le 128{,}000$ bytes (decimal `MAX_TOTAL_BYTES`), $\le 32{,}000$ chars, and $\le 100$ findings, failing closed without truncation on overflow.
- **Sandboxed PDF Unpacking (`src/document_ingress/`):** Base64 PDFs are parsed offline by `pypdf` inside a dedicated subprocess constrained by OS limits (Linux `rlimits` or Windows Job Objects) and Python audit hooks: $\le 64{,}000$ bytes, $\le 8$ pages, $\le 8{,}000$ chars, $3\,\mathrm{s}$ CPU, $5\,\mathrm{s}$ wall time, and $256\,\mathrm{MB}$ RAM. The worker runs under `-I -B` with a minimal environment (`LANG`, `SYSTEMROOT`); macOS is unsupported, and `_interpreter()` falls back to `sys.base_prefix` when the host's `sys.executable` is not a Python CLI.
- **Secret Blocking (`src/security/secret_scan.py`):** Rejects bare 64-hex private keys, `0x`-prefixed 64-hex tokens near key-related keywords (48 chars for a single keyword, 160 chars for phrases such as "private key", 300-char lookback for URL context; avoiding tx-hash false positives), and BIP-39 phrases ($\ge 12$ words with a valid checksum or no grammar word, $\ge 16$ unconditionally, $\ge 10$ with seed wording or delimiters) before inference, replacing matches with `[REDACTED:{kind}]` in logs.

### 3.2 Stage 1: Four-Tier Unicode Hygiene (GlyphGuard)

Stage 1 (`src/security/tier1_encoding.py` through `tier4_provenance.py`, `unicode_policy.py`) inspects every segment under a detect-only, never-rewrite rule so silent normalization cannot alter an address or erase tampering:
- **Tier 1:** Strict UTF-8 decoding, unpaired-surrogate rejection, and per-segment caps of $16{,}000$ chars and $64{,}000$ bytes.
- **Tier 2:** Local `glyphguard` scan across raw text and up to three decoded views (escapes, HTML entities, normalization) for invisible chars, smuggling tags, bidi overrides, control chars, mark flooding, and confusables, verified at startup against `unicode_policy.py`.
- **Tier 3:** Independent flag on any non-ASCII token that folds into a `0x` hex prefix ($\ge 4$ hex digits) under NFKC and Cyrillic/Greek confusable mapping.
- **Tier 4:** Rejects turns without a `USER` segment and logs `0x` addresses from untrusted segments for review cards. Verdicts take the max severity over $\texttt{INFO} < \texttt{WARN} < \texttt{CLARIFY} < \texttt{REJECT}$.

### 3.3 Stage 2: Pre-Model Injection Screening (Multi-View Guard & Prompt Guard 2)

Stage 2 (`src/security/views.py`, `guard.py`, `prompt_guard.py`, `runtime_screen.py`) gates all untrusted segments (including mid-run Gmail bodies) before the Q-LLM reads them:
- **Multi-View Expansion & Regex:** Expands each untrusted segment into up to 24 detection-only views (raw, MIME/HTML, hidden markup, Base64/hex/percent/Unicode escapes to depth 2, hinted ROT13, spaced/leetspeak text), while the Q-LLM only ever sees unmodified text. Linear-time patterns split hits into immediate block codes (chat-template tokens, marker forgery) and assist codes (role/instruction overrides).
- **Offline Classifier & Fail-Closed Binding:** Meta's Llama Prompt Guard 2 (86M, distributed under the Llama 4 Community License) is bundled in the release under `models/Llama-Prompt-Guard-2-86M/`, SHA-256 hash-pinned on `model.safetensors`, and loaded strictly offline (`local_files_only=True`, safetensors only) with overlapping 512-token windows (256-token stride) and 320-char chunks, capped at 256 sequences. Extraction is blocked on any block code, assist code with $p_{\max} \ge 0.2$, or classifier-only $p_{\max} \ge 0.5$. Each verdict binds the segment SHA-256; under `FAIL_CLOSED = True`, missing weights, hash mismatches, classifier errors, or post-scan modifications block Q-LLM access rather than degrading open. At engine boot, `warm()` (`WARM_AT_BOOT = True`) loads the model in a background daemon thread under a lock so the first email screening does not pay the torch import and weight-hashing cost; it never raises, and missing or corrupt weights still fail closed at scan time.

### 3.4 Stage 3: Strict Envelopes, Spotlighting & Closed Schemas

- **Spotlighting (`src/security/spotlight.py`):** Generates a fresh 64-bit random boundary per turn (`<<USER_{b}>>` verbatim for exact span offsets; `<<UNTRUSTED_{b}>>` with embedded tag-like sequences defanged to guillemets). The Q-LLM uses separate per-call `DATA-{tag}` markers. Authorization still derives strictly from provenance tag $\sigma_i$, not delimiters alone.
- **Pre-Parse & Schema Gates (`src/access_layer/stage0_to_3_ingress/`):** Model replies are pre-scanned before JSON parsing (max 65,536 UTF-8 bytes, 8 nesting levels, 16 items/array; rejecting duplicate keys, floats, non-finite numbers, and control/invisible chars), then validated by strict JSON-Schema checks enforcing closed action/token enums, plain decimal amounts ($\le 97$ chars, via `maxLength: 97` plus a regex in `json_envelope.py`, not `pydantic`), and no self-swaps (`sell == buy`).

### 3.5 Stage 4: Dual-LLM Quarantine & Model-Free Intent Reader

Stage 4 (`src/llm/`, `src/verify/cues.py`, `src/policy_wallet/plans.py`) separates control-flow planning from untrusted data extraction across two isolated loopback Ollama daemons plus deterministic Python parsing. Neither model has wallet tools, persistent memory, or signing keys.
- **Deterministic Fast Path:** Emergency freezes (`freeze_wallet`), limit queries (`get_wallet_limits`), read-only email lookups, and fixed-denomination `private_send` (gated on explicit privacy wording or UI toggle) construct directly in Python without calling either LLM.
- **Privileged Planner (P-LLM):** Runs `qwen3.5:4b` (temp `0.0`, `16,384` context, `300 s` timeout) on `127.0.0.1:11434`. Sees only `USER` text ($\le 1{,}000$ chars; longer prompts route to `clarify`), date, contacts, active spending rules ($\le 40$ rules, fail-closed), and untrusted-segment metadata, never untrusted content. A router selects up to `ROUTER_MAX_INTENTS = 3` intents across 16 pinned knowledge-base files (15 modules plus the router; bypassed to private-only when the UI private toggle is active); the KB modules and the Q-LLM prompt are Keccak-256 hash-pinned at startup, while the planner schema hash uses SHA-256. Constrained output yields `plan`, `policy_edit`, `clarify`, `refuse`, or `failed` (max 2 attempts; identical clarifications halt after 2 asks).
- **Quarantined Extractor (Q-LLM):** Runs `qwen2.5:0.5b` (temp `0.0`, `8,192` context, `60 s` per-call timeout, max 2 attempts) on `127.0.0.1:11435` (`ALLOW_SHARED_INSTANCE=False`) under a hash-pinned prompt, capped at 8,000 input chars, 200 question chars, and 200 output tokens. Reads one Stage 2-cleared segment at a time (refusing multi-address ambiguity) to return one candidate (`address`, `amount`, or `payment_details`), using static retry hints on parse errors. Deterministic parsers re-check ETH units (`eth`, `ether`, `ethereum`, `gwei`, `wei`, `Ξ`; no fiat/stablecoin conversion), verify verbatim presence in the source segment, and tag results `{QLLM, segment_source}`; extracted values never re-enter the P-LLM.
- **Model-Free Intent & Code-Applied Clarification:** Deterministic Python independently extracts action, recipient, amount, asset, negation, conditionals, hypotheticals, and permission questions from `USER` text. Follow-up replies are merged into the pending draft in engine code (`src/agent/answer_merge.py`), never by an LLM; the `600 s` clarification TTL lives in `src/access_layer/clarification_handling/thread.py`, not `answer_merge.py`.

### 3.6 Stage 5: Pre-Execution Plan Verification & Monotonic Provenance

- **Symbolic Plan Verification (`src/verify/`):** Walks loop-free plans ($\le 32$ steps) before any tool runs, rejecting spans outside `USER` text and matching planned effects against Stage 4's model-free intent. Transfer plans allow at most one terminal send per execution path (`if`/`otherwise` branches may hold two sends only under opposite outcomes of one condition). Mechanical plan errors allow at most one retry using only `USER` text and plan feedback; negation, questions, ambiguity, and untrusted values route directly to `clarify` or `reject`.
- **Sandboxed Execution & Taint Tracking (`src/executor/`):** Evaluates steps over exact integer `Wei` and `Address` types (no floats), wrapping every value in a monotonic provenance set $L(\mathrm{out}) = L(g) \cup \bigcup_j L(x_j)$ across operands and branch guards while tracking source `USER` amount tokens to catch accidental doubling ($x + x$). Per-tool label policies block untrusted data from leaking or escalating: `get_balance`/`get_history` require `{USER, ADDRESS_BOOK, SYSTEM}` (blocking RPC probing of attacker addresses); `save_contact` blocks `UNTRUSTED_EMAIL`; `private_send` requires `{USER}` recipients and `{USER, PLLM}` amounts; `send_transaction` guards forbid `QLLM` values (admitting extracted recipients/amounts only for human-approved previews with source acknowledgement and Cedar checks).

### 3.7 Stage 6: 68-Check Verification DAG, Cedar Policy & DeFi Gates

- **Transfer Validation DAG (`src/access_layer/dag/`, `stage6_validation/`):** Runs 8 pre-graph envelope checks followed by up to 60 topologically ordered checks across intent, recipient (including lookalike and first-time recipient checks), amount/asset parity, external content, policy, tool boundary, and tx build/decode. Independent branches run to completion so review cards surface all findings at once; unexpected exceptions fail closed under the lattice $\texttt{REJECT} \succ \texttt{CLARIFY} \succ \texttt{FLAG} \succ \texttt{ALLOW}$. The Stage 6 review digest is SHA-256 truncated to 96 bits (24 hex chars), whereas standalone `aave/` uses the full 64 hex.
- **In-Process Cedar Policy & SMT Verification (`src/signing/`, `src/bridge/`):** Spending rules compile into Cedar `forbid` policies overriding one immutable `base_permit`, evaluated via `cedarpy` inside `TransactionSecurityModule` against module-computed context (`to`, `to_is_contact`, `chain_id`, `hour_utc`, value/24h spend ceilings, 24h NFT mint count, and email provenance) backed by a 24-hour ledger. Both run inside `iceberg-engine` under strict module isolation (Section 2.2), so prompt-injected agent outputs cannot bypass Cedar while on-chain `PolicyWallet.sol` enforces host-compromise caps. Proposed rule edits undergo optional local SMT analysis (`cedar-policy-cli` + `cvc5`, 8 s total budget with a 20 s per-call cap; edits proceed with a warning if the CLI is unavailable) to flag dead, redundant, all-blocking, or loosening rules, expire after 600 s, and activate only on explicit UI *Accept*.
- **Protocol-Specific DeFi Validation (`src/policy_wallet/`):** Active desktop DeFi actions are constructed deterministically rather than accepting LLM calldata:
  - *Uniswap V3 Swaps:* Verifies owner-approved `swapRouter` and `(tokenIn, tokenOut)` `swapFee`, checks on-chain per-swap/daily token limits (plus local ETH limits) and balances, re-quotes before preparation (`QUOTE_TTL_S = 60 s`), bounds slippage (`DEFAULT_SLIPPAGE_BPS = 50`, `MAX_SLIPPAGE_BPS = 300`), sets `deadline = approval_window + 180 s`, and locks swap output to `PolicyWallet`.
  - *Aave V3 Lending (`supply`, `withdraw`, `borrow`, `repay`):* `lending.py` pre-checks reserve flags (active/frozen/paused/borrowing), supply/borrow caps, liquidity, balances, and estimated post-action health factor, while `PolicyWallet.sol` enforces session limits, exact zero-reset approvals, wallet-only ownership, and the owner health-factor floor ($\ge 1.0$). *(Standalone calldata-decode and `eth_simulateV1` modules in `src/access_layer/swap/` and `aave/` are imported via `bridge/connector.py` but dormant in the shipped engine: `CedarConnector(sm, None, ...)` returns `WALLET_REQUIRED`. MetaMask swaps use a `120 s` quote TTL and `100 bps` max slippage versus PolicyWallet's `60 s` / `300 bps`.)*

### 3.8 Stage 7: Approval Binding & Sovereign Release

Stage 7 (`src/approval/`, `src/access_layer/stage7_handoff/`, which holds three re-export files) pauses LangGraph at an `interrupt()` gate and binds each `PreparedAction` to two SHA-256 digests: `digest` over canonical ASCII JSON of `{kind, action, payload, expires_at}` (including the unsigned tx hash) and `view_digest` over the exact summary and `RiskFlag` items shown to the user. High-severity flags carry verbatim source snippets and require individual acknowledgements. Confirmation is valid only within a 300-second TTL with matching digests and unchanged wallet state; Stage 7 then runs handoff checks (`H1`--`H5` plus `O1`--`O4`), reserves budget atomically (in the simulator, `access_layer/handoff.py`; the live `approve_and_send` holds `self.lock` and re-checks), and releases the frozen payload to Section 4's signer.

---

## 4. Wallet, Signing & Human-Auth Bridges

### 4.1 PolicyWallet Session Signer & Keystore (`src/policy_wallet/`)

The session signer runs in-process inside `iceberg-engine`. `signer.py` itself imports no agent or LLM packages beyond `approval.models` (though `approval/__init__.py` pulls in `langgraph`, `pydantic`, `security`, and `verify`), while sibling orchestration helpers in `src/policy_wallet/` (`agent.py`, `flow.py`, `contact_edit.py`) bridge to `agent.wallet_stub`, `core`, `langgraph`, `signing`, and `metamask.graph` (see Section 2.2 for the single-process rationale).

- **Keystore & Phone-Bound Unlock:** Session keys are encrypted at rest with `scrypt` ($N = 2^{17}, r = 8, p = 1$, 32-byte salt, 256 MB maxmem) and AES-256-GCM (12-byte IV, lowercase session address as AAD); no password or password hash is stored (minimum 12 chars). For phone-bound wallets, the AES key is $\mathrm{HMAC\text{-}SHA256}(\mathrm{phone\_secret},\; \mathrm{scrypt}(\mathrm{password}, \mathrm{salt}))$, where the 32-byte phone secret lives only on the paired phone and is cached in process memory for up to 8 hours (max 8 unlocked wallets, never written to disk); this cache holds the phone secret, not the decrypted key, which is decrypted again for every approval.
- **Verification, Signing & Broadcast:** On confirmation, the signer re-checks its independent local policy (`signer_policy.json`, default `0.05` ETH/tx, `0.1` ETH/day, Sepolia `11155111`), on-chain limits, expiry, pause state, and per-operation gas caps. It decrypts the key for one EIP-1559 signing call (`eth-account`), drops key references, decodes the signed bytes to verify the recomputed unsigned hash, destination, value, and calldata against the frozen proposal, and broadcasts via `127.0.0.1:8000/rpc` (this decode re-verification covers `approve_and_send` only; the vault withdraw and cloud keys skip it). Nonces and budgets reserve atomically (`24 s` initial receipt wait, `3600 s` follow-up, `36 s` lost-broadcast release).
- **Cloud Key Boundary Exception:** Normally the decrypted session key is used strictly inside `approve_and_send`. When the user opts into the Cloud Key workflow (`pw.cloud.keys`), the engine decrypts the selected wallet's session key (and separately a distinct group relay key from the unlocked gas account) after password authentication and returns them as `"0x"+hex(key)` over the UI IPC pipe, from which the UI passes them into one `device.mjs` child process's environment (`GAS_KEY`/`RELAY_KEY`) to pay `IcebergPool.sol` gas; signing there bypasses approval cards, Cedar rules, and audit logs. Because `device.mjs` holds that wallet's session-key authority outside the AI approval pipeline, users should bind Cloud Key gas to a dedicated low-cap wallet (still bounded on-chain by `PolicyWallet.sol`).

### 4.2 Loopback Owner Bridge (`src/iceberg_engine/owner_bridge.py`, `auth.py`, `wallet/owner/`)

Everyday actions execute strictly through `PolicyWallet`; the owner's MetaMask key never enters Iceberg and is used only for **account creation** (deploying/enrolling a `PolicyWallet`), **admin login** (signing an auth challenge), and **owner governance** (cap changes, allowlists, timelocks, session rotation). For each action, the engine registers the unsigned transaction or login challenge under a random 128-bit path token (`15 min` TTL, max 4 open actions) on `http://127.0.0.1:<random>/a/<token>` (nonce-gated script, CSP `connect-src 'self'`; the CSP applies to `owner_bridge.py` only, since the standalone Vite `wallet/owner/` page on `127.0.0.1:5174` has no CSP, and actions in `sent` state never expire). MetaMask signs (and broadcasts on-chain actions via its own RPC), and the engine independently verifies the signature or confirmed on-chain state through its own RPC.

### 4.3 Phone Guardian & 2FA Bridge (`src/iceberg_engine/phone_bridge.py`, `wallet/phone/`)

- **LAN Pairing & Unlock:** Listens on `lan_address():47610` (bound strictly to the detected LAN IP; refuses to listen if none exists) for QR-paired enrollment, login unlock (delivering the 32-byte keystore share), remote PC logout (60 s HMAC challenge), and phone-hosted MetaMask admin approvals. Each QR embeds a 32-byte random ticket in the URL fragment (`5 min` TTL, never sent over HTTP) to derive an `XChaCha20-Poly1305` channel with replay-nonce rejection (4,096 nonces per ticket).
- **Explicit Network Risks:** Because the initial static `phone_page.html` is served over plain LAN HTTP on port `47610`, an active LAN MitM could inject JavaScript to exfiltrate the 32-byte phone secret or spoof approvals (requiring a trusted local network until TLS/pinned delivery is added). Separately, the phone's standalone emergency `freeze()` calls a public Sepolia RPC directly (`publicnode.com` by default on Sepolia; `http://<host>:8545` for Anvil, or a custom RPC) so freezing works even when the PC is compromised or offline. The phone's 32-byte secret and guardian key are stored unencrypted in browser `localStorage` (`app.js`); `4byte.sourcify.dev` appears only in the page's CSP allowlist and is never fetched.

### 4.4 PrivateVault Receiver & Offline ZK Prover (`src/policy_wallet/receive.py`, `wallet/scripts/private-receive.mjs`)

Manages scanning and claiming incoming `PrivateVault` ETH notes without involving any LLM. Spending and viewing keys are HMAC-derived in memory from the unlocked session key; only the public `pv1` address is cached on disk. The receiver scans `Deposit` logs from the vault's `fromBlock` to `latest` in 10,000-block per-request chunks, trial-decrypts 136-byte ciphertexts, and runs Node.js offline (`240 s` timeout, zero network calls) to generate Merkle witnesses and Groth16 withdrawal proofs (up to 3 notes per action). Withdrawals are signed by the session key outside the AI pipeline: `receive_private` (`signer.py`) skips approval cards, Cedar, `_final_authorization`, post-sign decode re-verification, and session-expiry checks, so the wallet password is the approval.

---

## 5. On-Chain Smart Contracts (Solidity 0.8.24 / ^0.8.24)

Deployed on Ethereum Sepolia, these contracts enforce hard financial, governance, and privacy invariants even under full host compromise. All contract state, transactions, and NFT metadata are permanently public on-chain. `contracts/src/*.sol` use Solidity `0.8.24`, while `unlinkable_api/contracts` uses `^0.8.24` compiled with `0.8.28`.

### 5.1 `PolicyWallet.sol` (`contracts/src/PolicyWallet.sol`)

Splits authority across **Owner** (full governance), **Guardian** (`pause()`, `lowerLimit`, `cancelMandate`, and `cancelQueued` for non-slow calls; cannot `unpause`), and expiring **Session Key**. Every session-key ETH/ERC-20 transfer, Uniswap V3 swap, or Aave V3 lending call checks unpaused state, session validity, owner allowlists, per-tx and UTC-day caps, strict return of swap outputs to the wallet, and the owner's Aave health-factor floor ($\ge 1.0$). Risk-reducing actions execute immediately; authority-expanding changes wait out an owner timelock (up to 30 days, with a $7\times$ non-cancellable slow path preventing permanent guardian lockout; the Owner can cancel a queued call only when no guardian is set). Recurring mandates cap active subscriptions at 3 with a 1-day cooling-off delay and exact on-chain amount/period checks.

### 5.2 `PrivateVault.sol` (`contracts/src/PrivateVault.sol`)

Provides non-interactive, recipient-locked private ETH transfers using fixed-denomination notes over a 20-level BN254 Poseidon Merkle tree ($2^{20}$ leaves, 30-root ring buffer). `deposit(commitment, ciphertext)` inserts the commitment and emits a 136-byte `XChaCha20-Poly1305` envelope for on-chain discovery; `withdraw` verifies a Groth16 proof binding destination and denomination against a recognized root, burns the nullifier, and sends ETH directly. As with `IcebergPool.sol`, the prototype uses a local single-party Groth16 setup (test-only; a multi-party ceremony or transparent proof system is required for production).

### 5.3 `IcebergNFT.sol` (`contracts/src/IcebergNFT.sol`)

One-owner ERC-721 collection where the `minter` (any address set by the owner via `setMinter`, typically the `PolicyWallet` session key) may mint solely to the immutable `owner` address under an on-chain UTC-day cap (`maxMintsPerDay`). Metadata URIs ($\le 24{,}000$ bytes) are stored on-chain via SSTORE2 contracts prefixed with `STOP` (`0x00`), avoiding IPFS. The `minter` cannot transfer, approve, or burn tokens.

### 5.4 `IcebergPool.sol` (`unlinkable_api/contracts/src/IcebergPool.sol`)

Shielded micro-USD UTXO pool backing the Unlinkable AI Key Framework (off-chain 2PC/client protocol in Section 7). Maintains a 20-level Poseidon Merkle tree for 6-decimal USD deposits, verifies Groth16 spend proofs bound via `extDataHash` (refund key hash, delivery public key, chain ID, pool address), logs `SessionRequested` and sealed `Delivery` events, and enforces 2-of-3 EIP-712 mint and usage attestations (with low-$s$ checks). Deducts fixed cuts ($f = f_{\mathrm{minter}} + f_{\mathrm{treasurer}}$, paying 50% of each minter half to the first signer by signature order to cover gas without front-running), reimburses $\min(u, C - f) + f_{\mathrm{treasurer}}$ to the treasurer, inserts any unspent remainder as a shielded refund note, and provides timeout recovery: `cancel` refunds without fee, whereas `settleTimeout` under the deployed default (`TREASURER_TAKES_ALL`) pays the entire cap to the treasurer and nothing to the member.

---

## 6. Local P2P RPC Layer & Network Privacy

The local P2P RPC layer (`rpc-handler/`, binary `eth-p2p-crawler`, routed through an external user-supplied Tor binary; `packaging/tor/` holds setup docs and a `torrc` only, with no binary or pinned version/hash) serves verified state and EVM simulations locally, tracks consensus directly, and routes privacy-sensitive reads and signed broadcasts through Tor.

### 6.1 Loopback JSON-RPC Gateway (`rpc.rs`, `api.rs`, `owner.rs`)

Launched with `--owner-pid` on `127.0.0.1:8000/rpc`, the gateway validates payloads, rejects non-localhost `Host` headers, and restricts browser `Origin` headers to an explicit extension allowlist (`403` to arbitrary web pages; local non-browser clients allowed).

### 6.2 Consensus Anchoring, Local State & Embedded REVM (`beacon.rs`, `bal.rs`, `flat_store.rs`, `evm/`)

- **Helios Light Client:** Fetches Beacon sync-committee, finality, and optimistic updates (`lodestar-sepolia.chainsafe.io`) through Tor to authenticate execution block hashes.
- **BAL Sync & Persistent Stores:** Syncs verified headers and `eth/71` Block Access Lists into a 32-block memory buffer, flattening older state into persistent `FlatStore` (1 GiB cap) and SQLite `StateStore`.
- **Embedded REVM:** Executes balances, nonces, storage reads, `eth_call`, and `eth_estimateGas` locally against block-pinned snapshots (1--2 block serving lag) with zero network egress on cache hits.

### 6.3 SNAP Proof Verification & Chain Data (`snap.rs`, `tor_snap.rs`, `proof_rpc.rs`, `eth_data.rs`)

On a local cache miss, uncached accounts, storage slots, and bytecodes are fetched via `snap/2` (and a bounded `snap/1` satellite) over Tor-leased SNAP sessions first (2 leases/wallet, max 8 leases, 600 s lease, 5 s timeout), isolating node IDs and Tor circuits per wallet. Older ancestor state is rolled forward over verified BAL diffs, and every Merkle proof and bytecode hash is verified against consensus-anchored state roots before caching. Historical blocks, receipts, and logs (up to 10,000 blocks) are fetched on demand from direct peers into bounded caches and filtered locally.

### 6.4 Tor Isolation, Tor-First Broadcast & Failover Profiles (`net.rs`, `tor_broadcast.rs`, `relay.rs`)

- **Tor SOCKS5 Egress:** Routes Beacon API, DoH (`dns.google/resolve`), proof RPCs, and fallback reads through local Tor (`127.0.0.1:9150` / control `:9151`) with `socks5h://` exit-side DNS, disabled system proxies/redirects, per-wallet/per-service `IsolateSOCKSAuth`, and `p2p_nat = "none"`.
- **Tor-First Broadcast:** Never sends signed raw transactions to hosted HTTP RPCs. Maintains 4 single-use Tor-routed devp2p sessions (fresh ephemeral node keys, 10 s pull timeout) to inject signed transactions without revealing host IP, falling back to direct gossip only when no Tor session is ready (logged in Admin telemetry).
- **Direct P2P Sync & Profiles:** Background devp2p sync (`30303`/`30304`, max 15 outbound / 10 inbound peers) runs directly, exposing host IP to connected peers. In the standard Sepolia profile, out-of-budget reads fall back over Tor to the proof RPC pool (`ethpandaops`, `zan`, `publicnode`) or `state_rpc_url` (with direct bootstrap fallback allowed during the first 6 s). The strict profile (`execution_rpc_enabled = false`) disables Execution-RPC and proof-pool fallbacks, but sets `tor_fallback_direct = true`, so Beacon and DoH can still fall back direct while Tor is unavailable.

---

## 7. Unlinkable AI Key Framework & Redacted Cloud Planner

Iceberg defaults to local Ollama inference and includes an optional Unlinkable AI Key Framework (`unlinkable_api/`, `src/llm/cloud.py`, `src/llm/redact.py`) allowing a trusted group (5-member prototype is a documented deployment scenario; the code uses `MINTER_COUNT = 3`, threshold `2`) to share one OpenRouter account and mint temporary, spend-capped child API keys unlinkable to any member's deposit.

### 7.1 Pre-Egress Local Redaction & Cloud Planner Bridge (`src/llm/redact.py`, `src/llm/cloud.py`)

When enabled on the *Cloud key* page, only the P-LLM call (`openai/gpt-4o-mini` via `device.mjs chat` over Tor) leaves the device; routing, Q-LLM extraction, Stage 6 validation, Cedar policy, and signing stay strictly local. Adapted from Paranoid (`github.com/paranoidfamily/paranoid`), `redact.py` runs fail-closed two-pass redaction (refusing inputs $> 64\,\mathrm{KiB}$, counted in characters, or any local-model error so nothing leaves half-masked):
1. **Deterministic Rules:** Masks mentioned contacts (`[CONTACT_n]`, omitting unmentioned entries), Ethereum/`pv1` addresses, keys, tokens, emails, IBAN/card/phone numbers, and IPs (placeholders `[SECRET_n]`, `[KEY_n]`, `[WALLET_n]`, `[PRIVATE_n]`, `[EMAIL_n]`, `[IBAN_n]`, `[CARD_n]`, `[PHONE_n]`, `[IP_n]`).
2. **Local Entity Listing:** Prompts local loopback Ollama to list person, organization, and place names, mapped consistently in code to `[PERSON_n]`, `[ORG_n]`, and `[PLACE_n]`.

Placeholders are restored locally in the returned JSON plan before verification. OpenRouter sees only the redacted prompt, unlinkable key, and Tor exit IP (residual phrasing remains bounded by the group anonymity set).

### 7.2 Shielded Spend Circuit, Offline Dealer & Member Client (`unlinkable_api/circuits/`, `dealer/`, `member/`, `e2e/device.mjs`)

- **Spend Circuit (`spend.circom`):** BN254 Groth16 circuit proving Merkle inclusion in `IcebergPool.sol`, nullifier derivation ($\mathrm{nf} = \mathrm{Poseidon}_2(s, 1)$), 64-bit value conservation with change note, and `extDataHash` binding. Uses a local single-party setup in the prototype (test-only; multi-party ceremony or transparent proofs required for production).
- **Offline Dealer:** Splits the OpenRouter management key into pairwise 2-of-3 XOR shares sealed to each minter's X25519 public key without persisting the unsplit key.
- **Member Client (`device.mjs`):** Separates deposits (member gas key) from anonymous session requests, key fetches, and withdrawals (group's shared in-memory relay key over Tor `127.0.0.1:9050`, enforced by `pw.cloud.keys` to be distinct wallets). Unboxes both sealed `Delivery(sessionId, shareIndex 0/1, ciphertext)` events with its one-time Curve25519 delivery key and XORs $K_{\mathrm{api}} = K_0 \oplus K_1$. When funded via `pw.cloud.keys`, `device.mjs` temporarily holds the selected gas wallet's decrypted session key outside the AI approval pipeline (bounded on-chain by `PolicyWallet.sol`), so a dedicated low-cap wallet is recommended.

### 7.3 2-of-3 Threshold Minters & Symmetric 2PC TLS 1.2 (`unlinkable_api/minter/crates/`)

Three minter devices (LAN TCP, default port `9601`, binding `0.0.0.0` unless a loopback address is configured) store encrypted pairwise management-key shares (`SalsaBox` keystore with 100k SHA-256 KDF; note this prototype KDF is not memory-hard and should be upgraded to Argon2id or scrypt for production) and communicate over direct ephemeral-X25519 `SalsaBox` TCP (`PeerMux`) to stay within Cloudflare's ~15 s handshake and ~12 s idle cutoffs (measured values, not code constants) while member traffic stays on Tor.

Any two online minters watch `SessionRequested` and run a symmetric two-party TLS 1.2 client against `openrouter.ai:443`: commit-then-reveal P-256 ECDHE + ECtF share conversion, half-gates Yao garbled circuits over Ferret OT with Karatsuba $\mathbb{F}_{2^{128}}$ GHASH (5,184 AND gates/block, $3.16\times$ reduction), offline handshake and `seq=1` preprocessing, double-masked outputs ($r_L \oplus r_F$), and a 1-bit HTTP-framing check. Neither minter ever sees the management key, minted child key $K_{\mathrm{api}}$, user prompts, or depositor identity; each seals its share $K_i$ via `crypto_box_seal` and submits 2-of-3 EIP-712 mint and post-expiry usage attestations to `IcebergPool.sol`.

---

## 8. External Integrations & Third-Party Surfaces

### 8.1 Read-Only Gmail Ingress (`src/integrations/gmail/`, `src/iceberg_engine/gmail.py`)

Strictly opt-in via Google OAuth 2.0 (`gmail.readonly` scope only, `prompt="consent"`) using a temporary loopback callback (`127.0.0.1:<random>`, 180 s TTL) and a 20-result query cap. Every Google request (API calls, token refresh, and the initial OAuth token exchange via `installed_app_flow()`) uses `HTTP_TIMEOUT_S = 30`; `has_usable_token()` fails closed, and a permanent `RefreshError` deletes only the active manager's dead token. PC-account tokens are sealed (`at_rest.seal`) while `wallet:` session-only tokens stay strictly in memory (cleared on logout); `_drop_legacy_pending()` removes the old web-flow pending-state file. Gmail traffic goes direct, not through Tor, and the 128-char query cap is the planner-schema `maxLength: 128` (64 for spans, uncapped for `REF`). Every fetched email body enters Stage 2 and Stage 4 as an untrusted `TOOL` segment (`UNTRUSTED_EMAIL`) and cannot populate `save_contact`.

### 8.2 Summary of External Party Visibility

| External Party | Data Observed | Operational Reason |
|---|---|---|
| **Ethereum Execution Peers (`devp2p`)** | Signed tx broadcasts (Tor-first, fresh node key per tx; direct fallback exposes host IP); Tor-leased SNAP reads; direct block/receipt sync (host IP) | P2P state verification and transaction gossip without hosted HTTP RPC |
| **Beacon / DoH / Proof & Fallback RPCs** (`lodestar`, `dns.google`, `ethpandaops`, `zan`, `publicnode`) | Unserved reads, consensus updates, DoH queries over per-wallet Tor circuits (host IP only during 6 s bootstrap if `tor_fallback_direct = true`) | Helios consensus anchoring and fallback for uncached/archive state (Execution-RPC and proof-pool fallbacks disabled in strict profile; `tor_fallback_direct = true` still allows direct Beacon/DoH fallback while Tor is down) |
| **MetaMask's RPC Provider** | Owner/admin address, account-creation and governance transactions, IP (the optional wallet history API queries the RPC set in `HISTORY_RPC_URL`, e.g. `*.alchemy.com`, only if the user sets it) | Account creation, admin login, and owner governance sign and submit inside MetaMask |
| **Phone Public RPC** | Phone IP, wallet + guardian address, signed `pause()` | Standalone emergency freeze works even if PC is compromised or offline |
| **Google (Gmail API, Opt-In)** | OAuth token, search queries ($\le 128$ chars), message IDs, read bodies | Optional read-only invoice/payment lookup |
| **OpenRouter & Group Minters (Opt-In Cloud Key)** | OpenRouter: redacted planner input, unlinkable key, Tor exit IP; Minters: encrypted shares, LAN IPs, mint/usage events (never prompts or member identity) | Optional unlinkable cloud P-LLM planning |
| **Ethereum Sepolia (Public Ledger)** | `PolicyWallet` config/caps/allowlists, transactions, `IcebergNFT` metadata, `PrivateVault` & `IcebergPool` commitments/events | Permanent public settlement and on-chain enforcement |
| **`ollama.com` & Tor Network** | Host IP only (no prompts, no wallet data) | The external Ollama daemon (not Iceberg code) polls `ollama.com` for model recommendations; Iceberg code never contacts `ollama.com` or `huggingface.co` at runtime; Tor circuit bootstrap |
