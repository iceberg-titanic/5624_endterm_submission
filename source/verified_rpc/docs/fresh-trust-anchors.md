# Fresh trust anchors after long downtime

4 December 2026. This document asks how other Ethereum clients and wallets get a new trust anchor after the old one has expired, and which of their approaches fit Iceberg's threat model.

Iceberg's threat model, as the owner set it:
- Iceberg participants are never trusted for a checkpoint.
- A consensus provider is never trusted silently.
- Declared consensus-only endpoints are allowed in fallback mode.
- A sufficiently recent trusted checkpoint must exist, or the crawler fails closed.

Background: [checkpoint-recovery.md](checkpoint-recovery.md). Sepolia's weak-subjectivity period is 279 epochs. The approved limit of 256 epochs (27.3 h) is kept.

## 1. What others do

| Client or wallet | How a new anchor is obtained | Age rule | Past the rule | Who is trusted |
| --- | --- | --- | --- | --- |
| Helios 0.12.1 (source read) | A configured checkpoint, the saved one, one `fallback` URL, or `load_external_fallback`. The external fallback asks every healthy checkpoint-sync service in ethPandaOps' list (fetched from GitHub), keeps the answers at the newest epoch and takes the most common root, with no minimum count | 14 days for every network, Sepolia included; only a warning unless `strict_checkpoint_age` is set | Warns and continues by default | The list's publisher and a plurality of the services, silently |
| Kohaku (Ethereum Foundation wallet roadmap) | Helios in the browser extension | As Helios | Falls back to an RPC provider if a kill switch allows | The provider |
| Nimbus light client | `--trusted-block-root`, from a trusted beacon node or provider | Its docs say about 1 to 2 weeks old | A new root is needed (its docs and maintainers disagree on whether progress persists across restarts) | The operator's source |
| geth `blsync` | `--beacon.checkpoint`, from a trusted endpoint's finalized header or a block explorer | Its docs say less than 2 weeks old; no enforcement documented | Not documented | The operator's source |
| Teku | Checkpoint sync URL or initial state | Weak-subjectivity check at start-up, including after being offline | Refuses, unless overridden with `--ignore-weak-subjectivity-period-enabled` (documented as unsafe) | The URL's operator |
| Prysm | Checkpoint sync URL, plus `--weak-subjectivity-checkpoint root:epoch` to check the synced chain contains that root | Weak-subjectivity checkpoint | Halts if the root is not on its chain | Two sources if the second is independent |
| Lodestar beacon node | `checkpointSyncUrl`, `wssCheckpoint` | Weak-subjectivity check | Errors; overrides exist (`forceCheckpointSync`, `ignoreWeakSubjectivityCheck`) | The URL, or the given checkpoint |
| Lighthouse proposal: "decentralized checkpoint sync" | A trusted root only, then the light-client protocol to a recent state | The root must be inside the weak-subjectivity period | Not addressed | The root's source ("trust-minimizing, not trustless") |
| ethereum.org guidance | Cross-check a checkpoint against several independent sources, such as block explorers and nodes | — | — | Several sources |

**The common pattern.** No client avoids a fresh, out-of-band anchor once the bound has passed. They differ in:
- who supplies the anchor (the operator, one URL, a plurality of services);
- whether a second independent source checks it (Prysm's flag, ethereum.org's advice);
- whether a stale anchor is refused (Teku, Lodestar, Iceberg) or only warned about (Helios's default).

## 2. A longer window for light clients? Not on Sepolia

DendrETH's long-range-syncing study argues that a light client's window can exceed a full node's:
- Its attacker controls validators that have exited.
- An attack needs a sync committee whose malicious share reaches the signing threshold, with probability at most 2^-80.
- On mainnet that gives about 129 days at 2/3. Requiring 95% of signers while catching up gives about 231 days.
- A Nimbus proposal to pin a trusted root per release or hard fork depends on windows of that size.

The same calculation for Sepolia: 60,918 ETH of active stake, and an exit churn of 128 ETH per epoch.

| Signers required | Safe share of exited validators | Exits take | With the 256-epoch withdrawal delay |
| --- | --- | --- | --- |
| 2/3 (342 of 512, today's rule) | 44.3% | 211 epochs, 22.5 h | 49.8 h |
| 80% (410) | 58.7% | 280 epochs, 29.8 h | 57.1 h |
| 85% (436) | 64.9% | 309 epochs, 33.0 h | 60.3 h |
| 89% (456) | 70.1% | 334 epochs, 35.6 h | 62.9 h |
| 95% (487) | 79.2% | 377 epochs, 40.2 h | 67.5 h |

What the table shows:
- **Pinned roots per release cannot work on Sepolia.** Even the most generous row is under three days.
- **Today's 27.3 h limit is safe under the standard weak-subjectivity assumption.** That assumption is that members cannot leave with their stake for 256 epochs after the anchor.
- **It is not safe under DendrETH's pessimistic one at 2/3.** That model treats an exited validator's key as hostile at once, which is reasonable because sync-committee signatures are never slashable. On Sepolia it gives 22.5 h.
- **Requiring at least 85% of signers for updates applied while catching up would close that gap.** It gives 33.0 h, above the 27.3 h limit.
  - The recorded Sepolia period updates had 458 to 490 signers (89% to 96%), so they would have passed.
  - An update below 85% would then stop the catch-up. That fails closed and costs liveness.
  - This is a candidate hardening for the owner, not a change made here. The figures depend on the measured stake, which a light client cannot verify; they would have to be re-measured.

## 3. Which approaches fit Iceberg

| Approach | Fits? | Why |
| --- | --- | --- |
| **A. Keep the anchor fresh while the app is closed.** Run a small background renewal (the light client alone) that verifies the period update and finality at least every 12 h and saves the new checkpoint. Each wake-up costs about 60 to 120 KB from the declared Beacon endpoint | **Yes** | No new trust: the same verification and provenance as today. Covers the app being closed, not the machine being off for more than about 27 h. It needs a background service or scheduled task on each operating system |
| **B. Explicit re-anchoring with independent corroboration.** When the anchor has expired, the app says so and the operator chooses to fetch the current finalized root from every declared consensus endpoint. All of at least two independent operators must agree. Ethereum P2P execution peers must serve the matching finalized execution block. The root, slot and sources are shown before acceptance, and provenance is recorded as "operator-approved: agreement of …" | **Yes, as an explicit operator action** | It is still trust in providers, but visible, approved each time, and checked by two independent ecosystems: Beacon API operators and execution peers. Unlike Helios's fallback, it needs unanimity rather than a plurality, uses no third-party list, and is never silent. Fallback mode only: strict consensus mode has no Beacon API |
| **C. A root the operator brings.** The operator pastes or scans a block root from an explorer, a trusted friend or their own other node; the app shows its slot after bootstrap | **Yes** | Already possible through `beacon_checkpoint` in the profile. It needs a screen in the app instead of a configuration edit |
| **D. Walk from the stale anchor and corroborate.** Verify the committee hand-overs from the expired anchor to now, and accept only if the result matches approach B's sources | **Only as an addition to B** | Beyond the limit the walk alone proves nothing against a long-range attack, so it cannot replace a fresh anchor. Combined with B, an attacker would need old committee keys and every declared endpoint and the execution peers. That is defense in depth, not a way around the approved rule |
| **E. The user's own second device** (for example the guardian phone) keeps an anchor fresh and hands it over | **Owner decision** | It is the user's own trust, not a participant's. But the phone freeze page still uses a provider today, and a device-to-device channel would have to be authenticated |
| F. Helios's external fallback (plurality from a GitHub list) | No | Silent; a plurality with no minimum; a third-party list decides who is asked |
| G. Roots pinned per release or hard fork | No | Sepolia's window is one to two days (section 2) |
| H. An RPC fallback (Kohaku) | No | It trusts the provider |
| I. Iceberg participants vouch for a checkpoint | No | Excluded by the owner |
| J. Zero-knowledge light-client proofs (SP1 Helios, DendrETH) | No help | They compress the same committee walk; the weak-subjectivity assumption is unchanged |
| K. Warn and continue (Helios's default, Teku's override) | No | A silent downgrade |

## 4. Recommendation

1. **Approach A**: background renewal. It removes the problem for every downtime of the app shorter than the machine's, with no new trust. This is the change with the most effect.
2. **Approaches B and C** as a single "anchor expired" screen. It offers "paste or scan a checked root" and "agreement of the declared consensus endpoints and Ethereum peers". Either one needs the operator's confirmation and records its provenance. Nothing is automatic.
3. **Owner decision**: whether to require at least 85% of signers for updates applied while catching up (section 2).
4. **Not recommended**: approaches F to K. Approach D only together with B.

**Owner decisions needed:**
- whether approach B is acceptable, and the minimum number of independent consensus endpoints and execution peers it requires;
- whether the background renewal may run while the app is closed (a service or scheduled task);
- the catch-up signer threshold;
- whether to pursue approach E.

## 5. Owner decisions (4 December) and what was built

| Decision | Built |
| --- | --- |
| Automatic recovery from endpoints and peers: rejected | Nothing automatic: every new anchor needs the admin's authorization |
| Explicit recovery assisted by endpoints: three independent operators, unanimous, user authorization | `crawler_checkpointFromEndpoints`, then `crawler_authorizeCheckpoint`. Admin → Network, "ask 3 consensus operators". Profile: ChainSafe, PublicNode, ethPandaOps |
| Participants: data suppliers, not trust authorities | Not asked for anchors |
| Background renewal: approved, every 4 hours to start with | `--renew-checkpoint`, scheduled by `packaging/checkpoint-renewal/` |
| The 85% signer requirement: rejected | 342 of 512 kept |
| Guardian-phone recovery: approved with secure pairing and explicit delegated trust | Delegation per wallet, named to the paired guardian address; an EIP-191 statement with a one-time request number over the encrypted LAN ticket; verified before the handler sees the root; the admin authorizes it |
| 256 epochs; no transaction processing without synchronization; no silent downgrade | Unchanged |

Details: [checkpoint-recovery.md](checkpoint-recovery.md) section 3, and progress note 32.

## Sources

- Helios 0.12.1 source: `ethereum/src/config/checkpoints.rs` (`fetch_latest_checkpoint_from_services`), `ethereum/src/consensus.rs` (`bootstrap`, `is_valid_checkpoint`), `ethereum/src/config/networks.rs` (`max_checkpoint_age: 1_209_600`)
- [Kohaku roadmap](https://notes.ethereum.org/@niard/KohakuRoadmap)
- [Nimbus light client](https://status-im.github.io/nimbus-eth2/el-light-client.html); [nimbus-eth1 issue 1882](https://github.com/status-im/nimbus-eth1/issues/1882)
- [geth blsync](https://geth.ethereum.org/docs/fundamentals/blsync)
- [Teku: weak subjectivity](https://docs.teku.consensys.io/concepts/weak-subjectivity)
- [Prysm: checkpoint sync](https://prysm.offchainlabs.com/docs/configure-prysm/checkpoint-sync/); [Prysm weak-subjectivity design note](https://hackmd.io/@prysmaticlabs/BkgaxH8Ud)
- [Lodestar `initBeaconState.ts`](https://cdn.jsdelivr.net/npm/@chainsafe/lodestar@1.42.0/src/cmds/beacon/initBeaconState.ts); [`weakSubjectivity.ts`](https://cdn.jsdelivr.net/npm/@lodestar/state-transition@1.40.0/src/util/weakSubjectivity.ts)
- [Decentralized checkpoint sync note (Lighthouse)](https://hackmd.io/@conache/HymxRw6fGe)
- [ethereum.org: weak subjectivity](https://ethereum.org/developers/docs/consensus-mechanisms/pos/weak-subjectivity/)
- [DendrETH: long-range syncing](https://github.com/metacraft-labs/DendrETH/tree/main/docs/long-range-syncing)
- [Consensus specs: weak subjectivity (Electra)](https://ethereum.github.io/consensus-specs/electra/weak-subjectivity/)
