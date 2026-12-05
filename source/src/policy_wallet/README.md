# PolicyWallet (from the `pv` branch): spending limits, private payments, freeze

The agent pays from a **PolicyWallet contract**. That contract only accepts payments from a **session key**,
and only within the limits the **owner** set on-chain. The session key is kept encrypted on disk (scrypt +
AES-256-GCM). Everything runs in **one process** (the Iceberg UI): there is no signer server and no inter-process
channel to authenticate. The human types the password in the UI's approval panel for **every** transaction.

```
 one process (the native app's engine)
 ──────────────────────────────────────────────────────────────────────────────────────────────────────
 user text ─► policy_plan / P-LLM plan ─► executor: labels + Cedar + DAG
          ─► PolicyWalletAccount ─► SessionSigner.prepare_*()      checks PAUSED, signer_policy.json, on-chain
                                                                   rules; builds the exact tx; NO key, NO signing
          ─► graph PAUSES (approve): preview + digest + risk acks  (policy_wallet.flow)
          ─► human approves AND types the password in the approval panel (form cleared on submit)
          ─► graph checks digest / expiry / acks, PAUSES again (pw_sign)
          ─► panel calls SessionSigner.approve_and_send(pendingId, digest, password) directly:
             decrypt → re-check → sign → decode the signed bytes and compare → send → drop the key
          ─► graph resumes and reads back only the public outcome (sent / declined + tx hash)
                                                                   │
 owner (MetaMask, wallet/owner/) ──► PolicyWallet contract ◄───────┘  execute / depositToVault / pause
                                     on-chain: session key, expiry, per-tx + daily limit, recipient
                                     allowlist, private-vault daily limit, paused flag
```

The password is a function argument of `approve_and_send` only. It is not put in graph state, the
checkpointer, the resume value, `st.session_state` (by our code), the run log or the audit log.

Three independent limits apply to every payment: the agent's Cedar rules, the signer's policy file, and the
contract. Even with a stolen key and password, the contract still enforces the expiry, the allowlist and the
daily limit.

Who can be paid: the agent turns names into addresses with the active wallet's address book
(`<profile folder>/contacts.json`, edited by that session in its Wallet tab; a wallet without one uses the shared sample book
`fixtures/dummydata/contacts.json` until its first edit copies it),
and only the contract's on-chain allowlist decides whether that address may be paid. The signer reads that allowlist
before preparing and shows the address-book name on the approval card for display only. Payments already sent (the wallet's
`audit.jsonl`: a `prepared` line and its `sent` line) are the validator's payment history, so a recipient paid
before is no longer flagged as first-time. (An older
`signer_policy.json` may still hold a `"recipients"` list; it is ignored and dropped at the next save.)

## What the agent can do

| User text (exact form, USER segment only) | Plan | Signer action |
|---|---|---|
| `send 0.01 ETH to bob` (any plan the P-LLM makes) | `send_transaction` | `execute(bob, value)` after approval + password |
| `privately send 0.01 ETH to bob` / `send 0.05 ETH to bob anonymously` | `private_send` (built by code) | `depositToVault(commitment, ciphertext)` per note after approval + password: the amount must be 1–10 whole notes (`MAX_PRIVATE_NOTES`); several notes are one approval card and one password, then one transaction each on consecutive nonces (not atomic: a stop part way reports `partial` with the notes sent) |
| `freeze my wallet` | `freeze_wallet` (built by code) | writes `PAUSED` at once, then `pause()` on-chain after approval + password |
| `what are my wallet limits?` | `get_wallet_limits` (built by code) | read only |
| `wrap 0.01 eth` / `unwrap 0.01 weth` (shortcut), or messier wording through the router's `wrap` intent (`kb/wrap.policy_wallet.md`) | `prepare_wrap_eth` / `prepare_unwrap_weth` | `wrap(amount)` / `unwrap(amount)` after approval + password |

- The PolicyWallet tools are **not** in the P-LLM schema. The executor runs `private_send` / `freeze_wallet`
  only if the plan equals `policy_plan(user text)`, so an injected or model-made plan cannot call them.
- Privacy is chosen only by the user's own words. A private request without PolicyWallet mode **fails**. It never
  falls back to a public send.
- One PolicyWallet transaction per request (one approval = one signature).
- Signer limits (`signer.py` TUNABLE block): 3 wrong passwords cancel that payment; 5 wrong in a row lock
  approvals for 15 min; at most 3 payments waiting for approval; a prepared payment expires after 300 s.
- Swap slippage: the limit is the number the user typed (`with 1% slippage`, `150 bps`), else 0.5%
  (`assets.DEFAULT_SLIPPAGE_BPS`), at most 3% (`assets.MAX_SLIPPAGE_BPS`). The checker sets it from the user's words
  (`verify/checks.py` `swap_slippage`), not from the planner's value, and asks back when the number is over 3%, not a
  whole number of bps, given twice, or missing next to the word "slippage". The `swap ... with <n> bps slippage`
  shortcut uses the same 3% cap (`llm/direct_plans.py` `max_slippage_bps`).
- Swap timing: the planning quote (`get_swap_quote`) is used for at most 60 s (`agent.py` `QUOTE_TTL_S`). Preparing
  the swap quotes again and sets the minimum output to that quote minus the slippage limit. The on-chain deadline is
  preparation time + the 300 s approval window (`PENDING_TTL_S`) + 180 s to be mined (`SWAP_DEADLINE_MARGIN_S`), 8 min
  in all; the card shows it ("Must be mined before HH:MM UTC"). It cannot be shorter than the approval window: the
  transaction is built, and its digest shown, before approval. A price move after preparation is bounded by the
  minimum output, not by the deadline.
- Wrap / unwrap: ETH <-> the wallet's swap WETH (`PolicyWallet.weth`, set with the swap router in Admin -> Tokens &
  swaps; `WrapDisabled` while unset). The value stays in the wallet, so neither the contract, the signer nor the Cedar
  rules count it against a limit. Spending the result later is limited as usual: ETH by the ETH limits, WETH by its
  on-chain token limits (a WETH with no limit can only be unwrapped) and by the Cedar ETH rules. The session key may
  call it while the session is live and the wallet is not paused; the owner's call goes through the timelock. A
  contract deployed before this (2026-12-04) has no `wrap()`: the signer says so; deploy a new one.
- Unfreezing is owner-only: `unpause()` from the owner page, and delete `signer_data/policy_wallet/PAUSED` by hand.

## Admin panel (native app)

The **admin** tab of the native UI (`iceberg.exe`) manages several PolicyWallets; one is active and the agent's
signer uses it. Each wallet has its own encrypted session key, signer policy and freeze switch
(`profiles.py`, folder per wallet). On-chain owner actions open a `127.0.0.1` page in the default browser where
MetaMask signs them with the owner account; Iceberg never holds that key (`src/iceberg_engine/owner_bridge.py`).
After a deploy, the engine checks the receipt and `owner()` through its own RPC before recording the address.

- **Setup is one transaction.** For a wallet without a contract, Admin shows one form: limits and validity, ETH to
  fund the wallet, ETH for the session key's gas, and the address-book contacts to allow (all ticked by default).
  **deploy and set up** sends a single MetaMask transaction: the constructor sets the owner (the connected account),
  the session key and limits, the allowlist, keeps the funds and forwards the gas to the session key. After the
  engine verifies the deploy, it sets this computer's signer limits to the same values.
- Deploying uses the committed artifact `contracts/artifacts/PolicyWallet.json` (no compiler needed). After
  changing `PolicyWallet.sol`, rebuild it: `python contracts/build_artifact.py <solc 0.8.24>`;
  `tests/test_contract_artifacts.py` fails until you do. A build with the older one-argument constructor is refused.
- **No user can deploy a PrivateVault from the app, admins included.** Shared vaults are deployed once, outside
  the app, and recorded in `wallet/vault/deployment.json` (current vault, older ones under `previous`, which are
  still scanned when receiving). For the demo one person does it; for production the verifier comes from a
  multi-party ceremony. Both are in `docs/TRUSTED_SETUP.md`. "set vault" checks the contract before using it:
  `hasher()` and `verifier()` must be the shared ones, and its code must equal what the committed
  `contracts/artifacts/PrivateVault.json` deploys (simulated with `eth_call`). Any other contract is refused.
- **Paying from a wallet (native app):** on the **Wallet** tab, type the wallet's name (or click it) and its
  session-key password, then **log in**. The engine only checks the password (decrypts the key, then drops it), makes
  that wallet the active one and sends requests through it; each payment is approved on Home with the password again.
  5 wrong login passwords lock login to that wallet for 15 min. Making another wallet active in Admin logs you out.
  Logged out, requests run against the demo stub wallet and nothing is sent.
- The native app needs no restart: recipient and limit edits apply to the next payment (a waiting payment
  and the wrong-password lockout are kept). A changed contract address or another active wallet drops a waiting
  payment at once.
- A single-wallet setup made with the old command-line tool shows an **import** button that moves its files into a wallet folder.
- **view on-chain details** (Contract section) reads the contract's exact state at one block: code size/hash (and
  whether it matches this repo's artifact or `forge build`), owner, guardian, paused, session, today's spend, vault, subscriptions,
  and the full allowlist (rebuilt from RecipientSet events, each address confirmed with `isAllowedRecipient`).
  The Recipients list itself shows no allowed flag, so contacts are never sent to the RPC
  (`src/iceberg_engine/chain_details.py`).

## Setup (Sepolia)

```powershell
cd contracts; forge test; cd ..                   # optional: the Admin panel deploys contracts/artifacts/PolicyWallet.json
target\debug\iceberg.exe                          # the native app (build: SETUP.md)
```

In the app, the Login page offers two roles (`src/iceberg_engine/auth.py`; the engine refuses every op of the
other role):
- **admin**: signs a one-time message in MetaMask (no transaction). Allowed: the registered admin
  (`signer_data/policy_wallet/admin.json`) or the owner of a wallet on this computer; on a fresh install the first
  signer is registered. Manages wallets and on-chain rules, edits the default off-chain rules and its own address
  book, sees every run. Cannot make requests or approve payments.
- **session**: a wallet's name and its session-key password. Makes requests, approves its payments, edits its own
  off-chain rules (`<profile folder>/rules.json`, a copy of the admin's defaults made at its first login) and its own
  address book, sees its own runs only, and sees the contract's rules read only (Rules page).

As the admin:
1. **Admin → Network**: pick a Sepolia RPC (or paste your own; it is tested before it is saved).
2. **Admin → new wallet**: a name, the chain and a 12+ character password. This creates the wallet's own
   encrypted session key.
3. **deploy and set up** (Contract section): limits, validity, ETH for the wallet and for the session key's gas,
   and the contacts to allow. One MetaMask transaction with the OWNER account (never the session key). An already
   deployed contract can be recorded with **use address** instead.
4. Optional: **Set vault** (a deployed PrivateVault), **Set guardian**, private contacts (pv1 addresses).
5. **Log out**, then on the Login page type the wallet's name and password (session). Each payment is approved
   on Home with the password again.

**Freeze** (a session's Wallet tab, or Admin): writes `PAUSED` at once, no password, works even with the RPC down. Only the
owner can lift the on-chain freeze; the local switch is cleared in Admin.

**Local Anvil:** create the wallet with the chain "Local Anvil" and pick the anvil RPC in Admin → Network.
There is no password environment variable; tests call `approve_and_send` with the password directly.

## Files

Signer side (imports no other Iceberg package except `approval.models`): `config`, `keystore`, `abi`, `rpc`,
`signer_policy`, `note`, `signer` (`SessionSigner`: prepare / approve_and_send / cancel / outcome), `profiles`
(one folder per wallet; the Admin panel creates and edits them). There is no command-line tool.
Agent side: `agent` (`PolicyWalletAccount`, prepares only), `flow` (graph nodes), `plans` (`policy_plan`), `specs`.
UI: the native app (`src/iceberg_frontend/`: Admin page, approval card with the password field).
The dual-process version (separate signer over loopback HTTP) is on branch `v3_pw_dualproc`.
Contracts: `Iceberg/contracts/src/{PolicyWallet,PrivateVault}.sol` (copied unchanged from `pv`).
Owner page: `wallet/owner/`. Note builder: `wallet/scripts/private-note.mjs` (sees no keys).
State: `signer_data/policy_wallet/` (`session_keystore.json`, `signer_policy.json`, `wallet.json`, `audit.jsonl`,
`spend.json`, `PAUSED`), which is git-ignored. With wallets made in the admin panel these live in
`signer_data/policy_wallet/profiles/<id>/` and `active.json` names the active one. Override the root with
`ICEBERG_SESSION_ROOT`, or pin one folder with `ICEBERG_SESSION_HOME`.

## Not included (yet)

- Subscriptions/mandates. The contract has them, but no signer or agent path uses them.

## Receiving private payments (Private tab)

A session's **Private** tab shows the wallet's `pv1` address and receives notes sent to it: the password unlocks the session key, the receiving keys are derived from it (`receive.py`), every vault in `deployment.json` is scanned (current and previous; amounts are summed in wei since note sizes differ), a zero-knowledge proof is built locally (`wallet/scripts/private-receive.mjs`, files in `wallet/vault/`) and the session key sends `withdraw`, paying into the wallet's own contract. "Nothing for you", "already received" and "no gas" are normal answers, not errors. Tested on anvil with the real verifier: `tests/test_policy_wallet/test_private_receive.py`.

## Phone wallets

Optional, chosen when a wallet is created in Admin ("phone: yes", then scan the QR code with the phone on the same network).

- **What the phone holds:** a 32-byte secret and a guardian key, both created on the phone at pairing, kept in its browser storage.
- **Keystore:** `AES key = HMAC-SHA256(phone secret, scrypt(password))` (`keystore.py`). The key file plus the password is not enough.
- **Login:** Login page -> pick the wallet -> "unlock from phone" -> scan. The engine keeps the secret in memory for `PHONE_SESSION_HOURS` (`phone_unlock.py`) or until logout. Each payment still needs the password, typed on this computer.
- **Guardian:** the setup transaction makes the phone's key the wallet's guardian and sends it gas. The phone page's Freeze signs `pause()` on the phone and sends it to an RPC itself.
- **Not protected:** code running on this computer during an unlocked session can read the secret and the typed password. Spending stays capped by the on-chain limits and allowlist.
- **Files:** `src/iceberg_engine/phone_bridge.py` (LAN server, encrypted tickets), `phone.py` (engine ops), `wallet/phone/` (page source; rebuild with `node scripts/build-phone.mjs` in `wallet/`).

The contract also has an owner timelock (`queueCall` / `executeQueued` / `cancelQueued` / `setDelay`) and `lowerLimit` / `setLimits`. `delay` starts at 0 (no timelock); the Admin panel does not set it or queue calls yet.
