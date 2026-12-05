# Checkpoint age, weak subjectivity and offline recovery

4 December 2026. This covers the question "can a participant that was offline longer than the checkpoint age limit (256 epochs, about 27.3 h) recover by itself?" in three parts:
- the security bound;
- what the light client (Helios 0.12.1 `consensus-core` plus `src/beacon.rs`) already does, and what it restricts;
- tests on recorded and live Sepolia data.

## 1. Security bound

**Weak-subjectivity period (Electra and later, `specs/electra/weak-subjectivity.md`):**

    WS = MIN_VALIDATOR_WITHDRAWABILITY_DELAY + SAFETY_DECAY * T / (2 * delta * 100)
    delta = max(MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA, T / CHURN_LIMIT_QUOTIENT)   (get_balance_churn_limit)

- `T` is the total active stake.
- `SAFETY_DECAY` is 10.

**Sepolia on 4 December 2026.** The constants come from the declared Beacon endpoint's `/eth/v1/config/spec`; the validator set comes from its finalized state.

| Input | Value |
| --- | --- |
| Active validators | 1,873 |
| `T` | 60,918 ETH |
| `delta` | max(128 ETH, 60,918 / 65,536 ETH) = 128 ETH |
| Churn term | 10 × 60,918 / (2 × 128 × 100) = 23 epochs |
| `MIN_VALIDATOR_WITHDRAWABILITY_DELAY` | 256 epochs |
| **WS** | **279 epochs, about 29.8 h** |

For comparison, mainnet's stake gives about 3,530 epochs (15.7 days). Helios's 14-day default checkpoint age comes from mainnet. On Sepolia it is about 11 times the safe bound.

**Why the bound applies to a light client.**
- Walking forward from a checkpoint is a chain of signatures: each period's sync committee signs the committee of the next period.
- Sync-committee signatures cannot be slashed. The walk is therefore only as safe as the committee of the starting period was honest when its signatures are checked.
- A member that has exited and withdrawn has nothing at stake, and its key can be sold. A set of old keys can sign a different "next committee", and from there a different chain. This is a long-range attack, and nothing in the light-client objects can tell the two chains apart.
- Members active at the checkpoint cannot withdraw for at least `MIN_VALIDATOR_WITHDRAWABILITY_DELAY` (256 epochs) after it. This is the floor of the period. The churn term adds the time the exit queue needs before a meaningful share of the stake could leave.

The light client's newest verified header is its anchor. Its age must stay within the weak-subjectivity period, whether the light client is starting from a checkpoint or catching up after an outage.

**Why the limit stays at 256 epochs rather than 279:**
- The 23 extra epochs depend on `T`. A light client cannot verify `T`: no light-client object carries validator balances, and a Beacon API's validator list is not authenticated.
- A bound computed from an unverified `T` lets whoever answers that query widen the trust window.
- 256 epochs is the floor of the formula and holds for any validator set.
- The 23 epochs would buy about 2.5 h of extra offline time and would not change the class of the problem: past about 30 h, a new trusted root is needed anyway.

**A stricter model.** DendrETH's light-client analysis assumes a validator's key is hostile as soon as it exits, which is plausible because sync-committee signatures are never slashable. On Sepolia that model gives 22.5 h at the 2/3 threshold, shorter than the limit. Requiring at least 85% of signers for updates applied while catching up raises it to 33 h. This is a candidate hardening for the owner ([fresh-trust-anchors.md](fresh-trust-anchors.md), section 2).

**Sepolia caveat.** Sepolia's validator set is permissioned, and its ether has no value. The economic argument behind the weak-subjectivity period is therefore weak there. What protects Sepolia is that its few operators are honest. The age limit bounds what a set of old, leaked keys could do.

**Conclusion.** A participant offline for more than the limit needs a new trusted root. This is a property of every sync-committee light client, not of this architecture. Lifting it safely is not possible. Within the limit, recovery is automatic, including across a committee hand-over (section 3).

## 2. Implementation audit

| Capability | Helios 0.12.1 | `src/beacon.rs` | Finding |
| --- | --- | --- | --- |
| Bootstrap checked against the trusted root | `verify_bootstrap` | same | Kept |
| Checkpoint age | `max_checkpoint_age` 14 days for every network, Sepolia included; by default only a warning (`strict_checkpoint_age` off) | 256 epochs, refused | Helios's default is unsafe on Sepolia. Not an unnecessary restriction |
| Walking forward over several periods | `sync()`: period updates from the checkpoint's period, 128 per request, verified one by one | `tick()`: the same, 16 per request, one verified hand-over at a time | Already supported. Within 256 epochs a bootstrap needs at most one hand-over (one period is 256 epochs) |
| Signers required | Verification accepts 1 signer; finality advances with 2/3 | 2/3 for every object (N8) | Kept (owner rule) |
| Relayed objects | — | Verified from the receiver's own store; a relay can never bootstrap | Kept |
| Age of a running light client | Not checked | **Was not checked** | **Gap, fixed** (below) |
| Force update after a long non-finality (`process_light_client_store_force_update`) | Not implemented | Not implemented | Leaving it out keeps the light client fail-closed; it trades safety for liveness |

**The gap.**
- The age rule ran only at bootstrap.
- Case: a crawler that kept running while every endpoint and participant was silent for more than 256 epochs, for example during a long outage or rate limiting.
- On recovery it walked forward and accepted hand-overs signed by committees older than the limit. That is the exposure the rule refuses at bootstrap.
- A restart in the same situation was refused. So whether the old committees were trusted depended on whether the process had restarted.

**The fix.**
- `require_recent_anchor` runs before every step, every relayed object and every event-stream update.
- When the newest verified header is older than the limit, it drops the store. The light client then starts only from a checkpoint that passes the limit, and a stale saved one is refused there, as before.
- The anchor is the newest verified header, not only the finalized one. During a finality stall, optimistic updates are still signed by the current committee, so the store stays current while they arrive.
- **Races (owner's review item, 4 December).**
  - A step, a relayed object and an event each take the store lock, check the age and apply their object under that same lock, so no other step can act between the check and the walk. A test runs them together in 12 rounds on four threads: nothing is applied, only a refused bootstrap is requested, and the saved checkpoint stays.
  - The run loop used to take the lock a second time to tell "not bootstrapped" apart; it now uses a typed error.
  - The anchor's age is the larger of its wall-clock age and its age on the monotonic clock since it was verified, so setting the wall clock back cannot hide a stale anchor. A clock that was wrong before start-up is not caught; that remains a limit of any age rule without a trusted time source.

**Unnecessary restrictions found.** None that can safely be lifted. The only candidate, 256 to 279 epochs, relies on stake data the light client cannot verify (section 1).

**Remedy past the limit (unchanged).** Either configure `beacon_checkpoint` with a finalized root checked through a channel you trust, or remove the saved checkpoint file to allow first use of the primary endpoint's finalized block. Both are explicit operator actions; nothing is replaced silently.

## 3. Recovery and background renewal (owner decisions, 4 December)

The owner's decisions:
- No automatic recovery from endpoints and peers.
- Explicit endpoint-assisted recovery: three independent operators, unanimous agreement, and the user's authorization.
- Participants are data suppliers, not trust authorities.
- Background renewal every 4 hours.
- Guardian-phone recovery, with secure pairing and explicit delegated trust.
- Unchanged: 256 epochs, 342 of 512 signers, no transaction processing without synchronization, no silent downgrade.

**Recovery is two steps, both explicit.**
- **Step 1: a candidate** (`crawler_checkpointFromEndpoints`, or `crawler_checkpointFromRoot` for a root the app vouches for). It is allowed only while the anchor is expired or missing (`anchor_problem`), never to replace a running one.
  - The endpoint path requires at least `RECOVERY_OPERATORS` (3) declared endpoints of distinct operators, on distinct hosts, all naming the same finalized root. It asks up to 3 rounds, because finality moves once per epoch.
  - In both paths the root's bootstrap (from the light-client endpoint) must match the root and be within the age limit.
- **Step 2: authorization** (`crawler_authorizeCheckpoint`). It needs the candidate's one-time token within 10 minutes, while the anchor is still expired, and the root still within the limit. The store then starts from it, and the checkpoint is saved with lineage `operator-authorized <provenance> (<source>), at unix <time>`.

**The app** (`src/iceberg_engine/anchor.py`, Admin → Network):
- It authorizes only when the token and the root shown both match the waiting candidate.
- For the guardian phone, the admin first delegates checkpoint trust to the wallet's paired guardian address (`checkpoint_delegation.json`, void if the paired guardian changes).
- A `checkpoint` ticket (QR code, encrypted LAN channel) carries a one-time request number.
- The phone signs an EIP-191 statement (chain, root, slot, request number) with the guardian key.
- The app checks that the signature recovers to the delegated guardian before the handler sees the root, and that the handler's slot for the root equals the signed slot.

**Background renewal** (`--renew-checkpoint`; scheduler scripts in Iceberg's `packaging/checkpoint-renewal/`, every 4 h):
- One `tick` from the saved or configured anchor, under the same rules, saving the newer finalized checkpoint.
- A stale anchor is refused; with no anchor nothing is trusted (first use is off in this mode).
- It is skipped while the profile's handler answers on its RPC address.
- The outcome goes to `<checkpoint>.renewal.json`, shown by `crawler_checkpointStatus`.

## 4. Tests

**Recorded data.** `src/testdata/lc_recovery/` holds objects recorded from the declared Beacon endpoint on 4 December 2026 with `scripts/record_lc_recovery.py`:
- bootstraps for the finalized checkpoints at epoch 230 of period 1429 and epoch 240 of period 1426;
- the period updates of periods 1426 to 1430, with 458 to 490 of 512 signers;
- the finality and optimistic updates current at recording;
- the canonical root at the finalized slot.

Every signature is a real sync-committee signature. The tests set the light client's clock to the recording time.

| Test (`src/beacon.rs`) | Shows |
| --- | --- |
| `an_offline_participant_recovers_across_a_committee_handover_within_the_age_limit` | From the period-1429 checkpoint (about 160 epochs old), through the real request sequence: bootstrap, then `updates?start_period=1429&count=2`, finality, optimistic. Period 1430's committee is the one period 1429 handed over. The verified finalized block is the canonical one, and the saved checkpoint is renewed to it |
| `the_age_limit_holds_at_its_boundary_on_a_real_checkpoint` | Exactly 256 epochs old is accepted. One second older is refused after the bootstrap request alone, with the remedy named and nothing saved |
| `committee_handovers_verify_period_by_period_and_the_age_rule_refuses_an_old_start` | From the period-1426 checkpoint, four verified hand-overs reach the same canonical block, so the walk itself is sound. At the recording time that checkpoint is about 918 epochs old, and the light client refuses it without walking |
| `forged_or_out_of_order_committee_handovers_are_rejected` | Rejected, with the store unchanged: a substituted next-committee member or aggregate key, a skipped period, 341 of 512 signers, a moved finalized header, a changed signature. The genuine update still applies afterwards |
| `a_running_light_client_that_verified_nothing_for_longer_than_the_limit_stops` | At the limit it keeps running. One second past it, a relayed object is refused, nothing is requested, the store is dropped, and the restart is refused after one bootstrap request |
| `a_stale_store_stops_the_next_step_before_any_request` | A stale store stops a step before any request |
| `explicit_recovery_needs_three_operators_in_agreement_and_an_authorization` | Three operators name the same root: a candidate is verified and offered and nothing changes until authorization. A wrong token changes nothing; the authorized root is saved with its provenance and walked forward to the canonical block. A token works once, and no candidate is offered while the anchor is current |
| `explicit_recovery_refuses_disagreement_silence_and_too_few_operators` | One endpoint naming another root, one not answering, or two endpoints of the same operator: refused, and nothing offered |
| `a_root_the_operator_brings_is_verified_before_it_can_be_authorized` | An unknown root, a stale root, or an empty or multi-line provenance is refused. A candidate expires after 10 minutes. The provenance is saved in the lineage |
| `background_renewal_walks_a_saved_anchor_forward_and_never_replaces_a_stale_one` | A saved anchor is renewed to the canonical block with its lineage kept. A stale one is refused and left as it is. With none, nothing is trusted, even where first use is allowed |
| `recovery_endpoints_must_be_https_named_and_on_distinct_hosts` | Endpoint validation |
| `concurrent_steps_relays_and_events_on_a_stale_anchor_never_walk_forward` | Steps, relayed objects and events arriving together on a stale anchor, in 12 rounds on four threads: all refused, no update requested, the checkpoint unchanged |
| `a_wall_clock_set_back_does_not_hide_a_stale_anchor` | An anchor stale by the monotonic clock is refused while the wall clock reads two days earlier. An event before any bootstrap is a typed refusal |


