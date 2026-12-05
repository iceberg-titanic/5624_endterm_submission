# Iceberg: private API-key minting for a trusted group

Proof of concept of `spec.md`. A group of five members shares one OpenRouter
account. A member deposits tokens into a pool contract, later asks for a session
with a zero-knowledge proof, and receives an API key that cannot be linked to the
deposit. Three minter devices hold shares of the account's management key.

**Status: milestones M0, M1, M2, M3, M4, and M5.** The pool contract, spend
circuit, member client, mock OpenRouter server, offline `dealer` CLI, two-party
cryptographic crates (`twopc`, `joint-tls`, `openrouter-mpc`), and real
two-process `minter` binary pass unit, integration, and multi-process MPC E2E
tests (`node e2e/run_mpc.mjs`). Live testnet + Tor integration (M6) and final
review write-up (M7) remain.

## What this is not

- Not production-ready.
- Not secure against a malicious minter. See "Security level".
- Does not hide prompts from OpenRouter.
- The plain minter in this repository holds the whole management key and the
  whole minted key in one process. It is **test-only** and exists to exercise
  the contract, the client and the recovery paths. It is not the real minter.

## Assumptions (spec section 3)

    A1  Members are honest toward each other. Share-splitting protects against a
        lost or compromised device, not against a dishonest member.
    A2  At most one minter device is compromised at any time (fewer than t = 2).
    A3  The treasurer correctly splits the management key at creation and destroys
        the whole copy. This cannot be proven.
    A4  Standard cryptographic assumptions hold (hash functions, elliptic-curve
        discrete log, AES, oblivious transfer, garbled circuits).
    A5  The zero-knowledge proving system is sound. The PoC uses a locally
        generated, single-party trusted setup, which is NOT secure for real use.
    A6  The smart contract is implemented correctly.
    A7  Each member keeps their note secrets private. A leaked secret lets others
        link that member's past sessions.
    A8  Members hide network metadata themselves (Tor) and avoid identifying
        content in prompts. The anonymity set is the group: "one of five".
    A9  The two minters running a mint follow the protocol (semi-honest).
    A10 Two minters are online together whenever a mint or usage check runs.
    A11 OpenRouter sees prompt content. It behaves as its API documentation says.
    A12 Usage figures reported by the minters are honest (follows from A1).
    A13 The treasurer keeps the account funded and in good standing.
    A14 Using a shared account this way is permitted by OpenRouter's terms.
        VERIFY. The account owner is responsible for checking the current terms
        of service before any use beyond private testing.

A14 is not confirmed. `docs/M0_VERIFICATION.md` also records that a management
key can apparently buy credits, which is more reach than the spec assumes.

## Security level

The planned two-party computations are semi-honest. The threat addressed is a
stolen or compromised device holding one share at rest, not a minter who runs a
modified program during a mint. A minter who deviates from the protocol could
learn secrets. Malicious security needs a symmetric maliciously-secure two-party
protocol (for example authenticated garbling) and is future work.

## Trusted setup is for testing only

`circuits/scripts/build.mjs` runs a single-party Groth16 setup on this machine.
Whoever runs it could forge proofs and drain the pool. The proving key, the
verification key and the generated verifier contract must never guard real
funds.

## Layout

| Path | Content |
|------|---------|
| `circuits/` | Spend circuit (circom), test-only setup, shared note, Merkle tree and prover library |
| `contracts/` | `IcebergPool` (Foundry), generated verifier, deploy script |
| `member/` | Member command-line client (TypeScript) |
| `dealer/` | Offline 2-of-3 secret-splitting dealer CLI (`dealer split`) |
| `minter/crates/` | Minter libraries (`openrouter-http`, `attestation`, `delivery`, `chain`, `twopc`, `joint-tls`, `openrouter-mpc`), real `minter` binary, and test-only `plain-minter` |
| `mock-openrouter/` | Mock of the OpenRouter key-management API over TLS |
| `e2e/` | End-to-end runs on Anvil (`run.mjs`, `run_mpc.mjs`) and live M6 testnet/OpenRouter/Tor runner (`run_live.mjs`) |
| `docs/M0_VERIFICATION.md` | Results of the VERIFY items |
| `DEVIATIONS.md` | Every difference from `spec.md` |

## Prerequisites

Node.js 22.18 or later, Rust (stable), Foundry (`forge`, `anvil`, `cast`) and
the `circom` 2 compiler, all on `PATH`.

    git clone https://github.com/foundry-rs/forge-std contracts/lib/forge-std
    cd circuits && npm install && npm run build
    cd ../member && npm install

`npm run build` in `circuits/` downloads a powers-of-tau file, compiles the
circuit, runs the test-only setup and writes the verifier into
`contracts/src/generated`.

## Tests

    cd circuits  && npm test
    cd contracts && forge test
    cd member    && npm test
    cargo test --workspace --lib --bins
    node e2e/run.mjs              # plain-minter E2E (M1)
    node e2e/run_mpc.mjs          # two-process MPC minter + dealer E2E (M5)

`e2e/run.mjs` and `e2e/run_mpc.mjs` start Anvil and the mock, deploy the pool, and
exercise deposit, session request, mint, key fetch, settlement, recovery paths
(F1/F2/F3), pair failover (`run_mpc.mjs`), withdrawal, token conservation, and
log/state secret scans. Every key used is random and discarded.

## Notes for operators

- **Gas.** A deposit costs about 931,000 gas, mostly the on-chain Poseidon
  Merkle insertion at depth 20.
- **Settle-timeout policy.** If no usage is attested before the settle deadline,
  the contract either pays the whole cap to the treasurer (default) or refunds
  the member. The first protects the group against a member who blocks
  settlement; the second protects a member against absent minters. It is a
  constructor parameter.
- **Tree sync.** The member client rebuilds the Merkle tree from events on every
  run. This is slow on a long chain history.
- **Tor.** The client refuses every command that could link a member to a
  session unless a SOCKS proxy is reachable or `--no-tor-i-understand` is given.
  Tor itself is not installed or tested here (deviation D3).
- **`--extra-root-ca`.** Adds a root certificate to the built-in set. It exists
  for the mock server. It does not disable certificate checks.
- **Secrets.** Pass keys and passwords through environment variables. Wallet
  files, minter state and deployment records are git-ignored.

## Not built or tested yet

Testing against a live Tor daemon, testnet deployment, and a real OpenRouter test
account (M6), followed by the final summary write-up (M7).
