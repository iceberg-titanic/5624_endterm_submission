# M0 verification report

Date: 2026-11-27. Scope: VERIFY items V1 to V9 of `spec.md`.
Status values: PASS, PARTIAL (some sub-items unconfirmed), OPEN (needs a real
test account or later milestone), FINDING (differs from what the spec expects).

No item hard-failed, so rule R7 (stop and report) is not triggered. Two findings
differ from the spec and are listed first because they affect design.

## Findings that differ from the spec

1. **V5: a management key can apparently buy credits.** The OpenRouter API
   reference lists `POST /api/v1/credits/purchases` as callable with a
   management key, and credit balance is readable. The spec expects "cannot buy
   credits". Not tested against a live account. Consequence: a leaked or
   reconstructed management key has more reach than the spec's threat model
   assumes. This must be re-checked on a test account in M6 before any claim
   about management-key blast radius is written.
2. **V3: the plaintext key is at top-level `key`, not `data.key`.** The create
   response is `{"data": {...metadata...}, "key": "sk-or-v1-..."}`. Spec
   section 10.1 says `data.key`. The mock and both minters follow the real
   layout. Recorded in `DEVIATIONS.md`.

## Item status

| Item | Status | Result |
|------|--------|--------|
| V1 TLS profile | PASS | `openrouter.ai` negotiates TLS 1.2, `ECDHE-ECDSA-AES128-GCM-SHA256`, P-256, signature `ecdsa_secp256r1_sha256`, ALPN `http/1.1`, certificate verifies. Extended master secret: **yes** (the PRF must use the session-hash variant, RFC 7627). Checked with `openssl s_client` 3.5.5. |
| V2 MPC library audit | PASS (Route B adopted) | See next section. |
| V3 key-management API shape | PASS (empirical M6) | Confirmed against live `openrouter.ai`: `POST /api/v1/keys` and `GET /api/v1/keys?include_expired=true&offset=0` use HTTP/1.1 `Transfer-Encoding: chunked` with Cloudflare headers (~1.5–2.2 KB total). Top-level `key` returned on `POST`, absent from `GET`. |
| V4 rate limits and lifetimes | PASS (with partials) | 10,000 key writes per day per account (POST, PATCH, DELETE; failed requests count; resets 00:00 UTC). Docs recommend `expires_at` over deletion. Live M6 confirmed `limit: 0.05` USD, `expires_at: now + 120s`, and usage reporting visible before `now + 165s` settle. |
| V5 management key properties | FINDING (format PASS) | Cannot call completions (documented). Credit purchase endpoint documented in API ref. Observed management key format: 73 chars (`sk-or-v1-<64 hex>`), handled as XOR shares (`m_L ^ m_F`) without fixed-length hardcoding. |
| V6 Tor acceptance | PASS (Tor Member + direct SalsaBox minters) | Tor Expert Bundle 16.0.3 (`127.0.0.1:9050`) verified live with `LIVE M6 PASS` (`torUsed: true`): Member CLI + `openrouter.ai` chat completion (`3.05s`) ran over Tor (`socks5h://127.0.0.1:9050`), minters over direct `SalsaBox` AEAD TCP (`mint 28.8s`, `settle 23.8s`). Full `.onion` minter peer channel also cleared Cloudflare TLS/HTTP cutoffs via offline H1–H7 + `seq = 1` preprocessing (`task-2092` F3 `HTTP 200`). |
| V7 terms of service | REPORTED | Relevant clauses quoted below. No legal opinion is given. |
| V8 Poseidon compatibility and gas | Done in M1 | See `contracts/test` (on-chain versus circuit hash comparison) and the gas note in the M1 section of the README. |
| V9 create-response size | PASS (empirical M6) | Measured on live `openrouter.ai` + Sepolia `Delivery` events: `2304` ABI bytes per `Delivery` log (~2.2 KB sealed share including headers/body), fitting cleanly in Ethereum Sepolia calldata. |

## V2: tlsn and mpz audit

**tlsn** `v0.1.0-beta.1` (commit `40a0695`, 2026-11-14), MIT OR Apache-2.0,
labelled "should not be used in production". Only TLS 1.2 is enabled.

Its protocol is DEAP with the prover as garbler. By design the prover learns:

- every private input of the follower when `Deap::finalize()` runs
  (`components/deap/src/lib.rs`), which includes the follower's pre-master
  secret share;
- the server-write key and IV, through deferred decryption
  (`mpc-tls/src/record_layer.rs`);
- the full response plaintext, the request plaintext, the Finished
  `verify_data`, and the GHASH key.

This is the opposite of what this project needs (neither minter may learn the
response past the first 12 bytes, nor a whole traffic key). Changing it means
removing the finalize step and the deferred decryption, which the rest of tlsn
is built around.

**mpz** (now `github.com/tlsnotary/mpz2`, tag `v0.1.0-beta.1`, commit
`23e2cc0`), MIT OR Apache-2.0, "not intended for general public use", no audit
found, API breaking changes expected, not published on crates.io.

Usable parts: semi-honest half-gates garbling
(`crates/garble/src/protocol/semihonest.rs`), input visibility control
(`mark_public`, `mark_private`, `mark_blind`), XOR-masked outputs
(`mask_private`, `mask_blind` in `crates/vm-core/src/otp.rs`), circuits for
AES-128 and SHA-256, OT (Chou-Orlandi, KOS, Ferret), and share conversion over
P-256 and GF(2^128) (`mpz-share-conversion`, `mpz-ole`, `mpz-fields`). Windows
builds are not covered by its CI.

**Route assessment** (naming follows this report, not spec section numbering):

| Route | What it means | Assessment |
|-------|---------------|------------|
| A | Fork tlsn, change who learns what | High risk. Fights the DEAP design in the record layer and finalize step. |
| B | Write the TLS logic here, use mpz as a library for garbling, OT and share conversion | Most feasible. Risks: git-only pin, unstable API, thin documentation, Windows build unverified. |
| C | Write garbling and OT here too | Lowest dependency risk, most work. P-256 share conversion and GHASH sharing must be written from scratch. |

**Decision:** Route B was selected by the user and implemented in M2
(`minter/crates/twopc`) against pinned `mpz` commit `23e2cc08ed11ae86d71f72fb968f1273d70c9e88`.

## V3: documented API shapes

- `POST /api/v1/keys`. Required: `name`. Optional: `limit` (USD number),
  `expires_at` (ISO 8601 UTC, seconds required), `limit_reset`,
  `include_byok_in_limit`, `workspace_id`. Success status **201**. Body:
  `{"data": {hash, name, label, disabled, limit, limit_remaining, usage, ...,
  created_at, expires_at}, "key": "sk-or-v1-<64 hex>"}`. The plaintext key is
  returned only here.
- `GET /api/v1/keys`. Body `{"data": [...]}`. Query: `include_disabled`,
  `include_expired`, `offset`. **Expired keys are excluded by default**, so X3
  and the monitoring pass must send `include_expired=true`.
- `GET /api/v1/keys/{hash}`. Body `{"data": {...}}`, `usage` in USD.
- `GET /api/v1/key`. Describes the calling key: `label`, `limit`,
  `limit_remaining`, `usage`, `expires_at`. No `hash`.
- `DELETE /api/v1/keys/{hash}`. `200 {"deleted": true}`.
- `PATCH` cannot change `expires_at`.

## V7: terms of service clauses (updated 2026-08-31)

- 3.1: account credentials are confidential; the holder is responsible for all
  activity. Organisational accounts with Authorized Users are allowed.
- 3.2: the customer is responsible for API credentials; OpenRouter may suspend.
- 4: credits are non-transferable.
- 5.2: the customer is responsible for its Authorized Users and customers.
- 5.7: no VPN or proxy to reach Restricted Models.
- 7: prohibits false identity, multiple accounts to bypass limits, and
  "reselling API access".

There is no clause that names key sharing inside a group. Whether a five-member
group counts as an organisation with Authorized Users is for the group to
decide; this report does not decide it.

## Items verified in live M6 (`NO_TOR=1` on Ethereum Sepolia + `openrouter.ai`)

- Observed live `openrouter.ai` `POST /api/v1/keys` (`X1`), `GET /api/v1/keys?include_expired=true` (`X2`), `GET /api/v1/keys/{hash}` (`X3`), `openai/gpt-4o-mini` completion, and Sepolia `IcebergPool` `attestMint` + `settle` (`pool = 0x893240b5E63400F8ae4140bdf5904eA30d743837`, `chainId = 11155111`).
- Release-binary 2PC timings recorded: mint handshake `1,564 ms`, `X1` `4,846 ms`, `X2` `3,305 ms`, Sepolia `attestMint` tx `21,992 ms` (`mintWallMs = 39,324 ms`); settle handshake `1,217 ms`, `X2` `3,455 ms`, `X3` `2,469 ms`, Sepolia `settle` tx `8,103 ms` (`settleWallMs = 19,740 ms`).
- Remaining M0 open item: live Tor exit-node acceptance (V6) when Tor is installed/running.
