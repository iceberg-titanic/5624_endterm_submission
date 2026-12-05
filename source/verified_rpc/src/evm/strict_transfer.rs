//! Preparation and cache-only execution of the strict operations on Sepolia.
//!
//! Preparation proves every fact the operation reads at one pinned block.
//! A transfer and `execute` declare their reads. The token, swap and lending
//! operations discover theirs (plan 5.3): a pass over the prepared facts
//! records what is missing, each missing key is classified and proven at the
//! pin from the first permitted source, and the pass restarts from the
//! beginning. Sources, in order: verified local state; another Iceberg
//! participant, for keys the registry marks shared and never for
//! wallet-specific or unclassified ones; Ethereum peers. Rounds, re-pins and
//! one deadline bound the whole preparation. The final execution reads the
//! prepared facts only: a key that is still missing is an error, never zero.
use super::operations::{OperationKind, Plan, PreparedState, Registry, approved_policy_wallet_code};
use super::*;
use crate::bal::Published;
use crate::registry::{Class, Coverage, PrivateSet, SharedRegistry};
use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_primitives::KECCAK256_EMPTY;
use std::time::Instant;

pub(crate) const SEPOLIA: u64 = 11_155_111;
const REVIEW_TTL: std::time::Duration = std::time::Duration::from_secs(20);

struct TransferV1 {
    sender: Address,
    tx: TxEip1559,
    pin: Arc<Published>,
}

#[derive(Debug, PartialEq)]
pub(crate) enum TransferError {
    Unsupported,
    Pin(&'static str),
    PeerData(Address, String),
    MissingCoverage,
    Execution(Outcome),
    /// A bound of plan 5.3 step 6 was exceeded: `rounds`, `repins` or `deadline`.
    Budget(&'static str),
}

/// Where the facts of one prepared operation came from (plan D-2a), and
/// what preparing them took.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Dependencies {
    pub local: u64,
    pub iceberg: u64,
    pub ethereum: u64,
    /// Discovery rounds after the declared facts, and re-pins.
    pub rounds: u64,
    pub repins: u64,
    /// Keys by class, of those discovered by execution.
    pub shared: u64,
    pub wallet_specific: u64,
    pub unclassified: u64,
    /// The accounts whose evidence a participant supplied.
    pub from_participants: Vec<Address>,
    /// Why participants did not supply what they were asked for, by failure class.
    pub refused: Vec<String>,
}

impl Dependencies {
    pub(crate) fn report(&self) -> Value {
        json!({"local": self.local, "icebergParticipants": self.iceberg, "ethereumPeers": self.ethereum,
            "rounds": self.rounds, "repins": self.repins,
            "discovered": {"shared": self.shared, "walletSpecific": self.wallet_specific, "unclassified": self.unclassified},
            "accountsFromParticipants": self.from_participants, "participantRefusals": self.refused})
    }
}

pub(crate) struct PreparedTransfer {
    view: Arc<StateView>,
    expires_at: tokio::time::Instant,
    review: TransferV1,
    plan: Plan,
    registry_version: u32,
    /// Accounts and slots the operation declared; validation requires all of them.
    required_accounts: Vec<Address>,
    required_slots: Vec<(Address, U256)>,
    db: PreparedState,
    dependencies: Dependencies,
}

impl std::fmt::Debug for PreparedTransfer {
    fn fmt(&self, format: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        format
            .debug_struct("PreparedTransfer")
            .field("key", &self.key())
            .finish_non_exhaustive()
    }
}

impl PreparedTransfer {
    pub(crate) fn block_hash(&self) -> B256 {
        self.review.pin.exec.head.hash
    }

    pub(crate) fn key(&self) -> (Address, B256) {
        (self.review.sender, self.review.tx.signature_hash())
    }

    #[cfg(test)]
    pub(crate) fn state(&self) -> &PreparedState {
        &self.db
    }

    /// The same review over different prepared facts (tests only).
    #[cfg(test)]
    pub(crate) fn with_state(&self, db: PreparedState) -> Self {
        Self {
            view: self.view.clone(),
            expires_at: self.expires_at,
            review: TransferV1 { sender: self.review.sender, tx: self.review.tx.clone(), pin: self.review.pin.clone() },
            plan: self.plan,
            registry_version: self.registry_version,
            required_accounts: self.required_accounts.clone(),
            required_slots: self.required_slots.clone(),
            db,
            dependencies: self.dependencies.clone(),
        }
    }

    pub(crate) fn dependencies(&self) -> &Dependencies {
        &self.dependencies
    }

    pub(crate) fn operation(&self) -> &'static str {
        self.plan.kind.name()
    }

    pub(crate) fn registry_version(&self) -> u32 {
        self.registry_version
    }

    pub(crate) fn matches(&self, sender: Address, tx: &TxEip1559) -> bool {
        self.review.sender == sender && self.review.tx == *tx
    }

    pub(crate) fn validate(&self) -> Result<(), TransferError> {
        if tokio::time::Instant::now() >= self.expires_at {
            return Err(TransferError::Pin("expired_review"));
        }
        let pin = &self.review.pin;
        self.view
            .check_verified_transfer_pin(pin)
            .map_err(TransferError::Pin)?;
        if self.required_accounts.iter().any(|address| !self.db.accounts.contains_key(address))
            || self.required_slots.iter().any(|slot| !self.db.storage.contains_key(slot))
        {
            return Err(TransferError::MissingCoverage);
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct ReviewedExecution {
    pub operation: &'static str,
    pub block_hash: B256,
    pub gas_used: u64,
    pub estimate: u64,
}

/// A plain ETH transfer, with no approved contract operations.
pub(crate) async fn prepare_transfer(
    evm: &LocalEvm,
    sender: Address,
    tx: TxEip1559,
) -> Result<PreparedTransfer, TransferError> {
    prepare_operation(evm, &Registry::transfers_only(SEPOLIA), sender, tx).await
}

/// A discovery pass's database: the prepared facts, with every other
/// account and slot recorded as missing and answered as empty so that the
/// pass finds as many keys as it can. Its result is never used.
struct Discovery<'a> {
    state: &'a PreparedState,
    missing: std::sync::Mutex<BTreeSet<Missing>>,
}

impl DatabaseRef for Discovery<'_> {
    type Error = DbError;

    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, DbError> {
        match self.state.accounts.get(&address) {
            Some(account) => Ok(account.clone()),
            None => {
                self.missing.lock().unwrap().insert(Missing::Account(address));
                Ok(None)
            }
        }
    }

    fn code_by_hash_ref(&self, hash: B256) -> Result<Bytecode, DbError> {
        self.state.code_by_hash_ref(hash)
    }

    fn storage_ref(&self, address: Address, slot: U256) -> Result<U256, DbError> {
        match self.state.storage.get(&(address, slot)) {
            Some(value) => Ok(*value),
            None => {
                self.missing.lock().unwrap().insert(Missing::Slot(address, slot));
                Ok(U256::ZERO)
            }
        }
    }

    fn block_hash_ref(&self, number: u64) -> Result<B256, DbError> {
        self.state.block_hash_ref(number)
    }
}

/// The environment and call of the exact transaction under review.
fn review_call(evm: &LocalEvm, pin: &Published, sender: Address, tx: &TxEip1559) -> (CfgEnv, BlockEnv, CallRequest) {
    let (mut cfg, block) = environment(&evm.chain_spec, SEPOLIA, &pin.exec.header);
    cfg.disable_nonce_check = false;
    cfg.disable_eip3607 = false;
    let request = CallRequest {
        from: Some(sender),
        to: tx.to.to().copied(),
        gas: Some(tx.gas_limit),
        max_fee: Some(tx.max_fee_per_gas),
        max_priority_fee: Some(tx.max_priority_fee_per_gas),
        value: tx.value,
        data: tx.input.clone(),
        nonce: Some(tx.nonce),
        access_list: tx.access_list.clone(),
        ..Default::default()
    };
    (cfg, block, request)
}

/// One pass of the exact transaction over `state`; the keys it found missing.
fn discovery_pass(evm: &LocalEvm, pin: &Published, sender: Address, tx: &TxEip1559, state: &PreparedState) -> BTreeSet<Missing> {
    let (cfg, block, request) = review_call(evm, pin, sender, tx);
    let nonce = state.accounts.get(&sender).cloned().flatten().map_or(tx.nonce, |account| account.nonce);
    let env = transaction(&request, nonce, SEPOLIA, tx.gas_limit);
    let discovery = Discovery { state, missing: Default::default() };
    {
        let mut overlay = build_evm(&discovery, cfg, block);
        // Only what it read matters: a pass over incomplete facts decides nothing.
        let _ = attempt(&mut overlay, &env);
    }
    discovery.missing.into_inner().unwrap()
}

/// Adds a proven account to the prepared facts. A registered contract whose
/// measured runtime is pinned must still have exactly that code.
fn admit(state: &mut PreparedState, registry: &SharedRegistry, address: Address, account: &Account, code: Bytes) -> Result<(), TransferError> {
    if let Some(pinned) = registry.contract(address).and_then(|contract| contract.code_hash) {
        if account.code_hash != pinned {
            return Err(TransferError::Unsupported);
        }
    }
    state.accounts.insert(address, info(account, code));
    Ok(())
}

/// Adds a proven slot to the prepared facts. A registered proxy must still
/// point at the implementation the registry measured.
fn admit_slot(state: &mut PreparedState, registry: &SharedRegistry, address: Address, slot: U256, value: U256) -> Result<(), TransferError> {
    if !registry.slot_allowed(address, slot, value) {
        return Err(TransferError::Unsupported);
    }
    state.storage.insert((address, slot), value);
    Ok(())
}

/// Preparation at one pinned block. A fact from any other block never enters `state`.
#[allow(clippy::too_many_arguments)]
async fn prepare_at(
    evm: &LocalEvm,
    shared: &SharedRegistry,
    sender: Address,
    tx: &TxEip1559,
    plan: Plan,
    pin: Arc<Published>,
    deadline: Instant,
    repins: u64,
) -> Result<PreparedTransfer, TransferError> {
    let check = || evm.view.check_verified_transfer_pin(&pin).map_err(TransferError::Pin);
    check()?;
    let spec = spec_at(&evm.chain_spec, pin.exec.header.timestamp);
    let precompiles =
        revm::precompile::Precompiles::new(revm::precompile::PrecompileSpecId::from_spec_id(spec));
    if precompiles.addresses().any(|address| *address == plan.recipient) {
        return Err(TransferError::Unsupported);
    }
    let beneficiary = pin.exec.header.beneficiary;
    let inputs = plan.accounts(sender, beneficiary);
    let tiered = evm.tiered_db(pin.clone(), deadline, inputs.clone());
    let mut state = PreparedState::default();
    let mut dependencies = Dependencies { repins, ..Default::default() };
    let mut missing = None;
    for address in &inputs {
        let address = *address;
        check()?;
        let local = tiered
            .local_account(address)
            .await
            .map_err(|_| TransferError::MissingCoverage)?;
        let acquired = match local {
            Some(value) => {
                dependencies.local += 1;
                Ok(value)
            }
            None => tiered.fetch_account(address, false).await.inspect(|_| dependencies.ethereum += 1),
        };
        check()?;
        let (account, code) = match acquired {
            Ok(result) => result,
            Err(error) => {
                missing.get_or_insert_with(|| TransferError::PeerData(address, format!("{error:#}")));
                continue;
            }
        };
        let delegated_or_contract = account.code_hash != KECCAK256_EMPTY;
        let unsupported = match address {
            _ if address == sender => delegated_or_contract || !account.exists(),
            _ if Some(address) == plan.wallet => !account.exists() || !approved_policy_wallet_code(account.code_hash),
            _ if address == plan.recipient => delegated_or_contract,
            _ => false,
        };
        if unsupported {
            return Err(TransferError::Unsupported);
        }
        state.accounts.insert(address, info(&account, code));
    }
    if let Some(error) = missing {
        return Err(error);
    }
    let required_slots = plan.slots();
    // The declared slots are the wallet's own: local state or Ethereum peers.
    let declared = futures_util::future::join_all(required_slots.iter().map(|(address, slot)| {
        let tiered = &tiered;
        async move {
            match tiered.local_slot(*address, *slot).await.map_err(|_| TransferError::MissingCoverage)? {
                Some(value) => Ok((value, true)),
                None => tiered
                    .fetch_slot(*address, *slot)
                    .await
                    .map(|value| (value, false))
                    .map_err(|error| TransferError::PeerData(*address, format!("slot {slot}: {error:#}"))),
            }
        }
    }))
    .await;
    for ((address, slot), fetched) in required_slots.iter().zip(declared) {
        let (value, local) = fetched?;
        if local { dependencies.local += 1 } else { dependencies.ethereum += 1 }
        state.storage.insert((*address, *slot), value);
    }
    check()?;
    let mut state = state.with_ancestors(pin.exec.head.number, |number| pin.snapshot.block_hash(number));
    if plan.kind.dynamic() {
        let private = shared.private([sender].into_iter().chain(plan.wallet).chain(crate::registry::calldata_addresses(&tx.input)));
        discover(evm, shared, &private, &tiered, &pin, sender, tx, deadline, &mut state, &mut dependencies).await?;
        check()?;
    }
    Ok(PreparedTransfer {
        view: evm.view.clone(),
        expires_at: tokio::time::Instant::now() + REVIEW_TTL,
        review: TransferV1 { sender, tx: tx.clone(), pin },
        registry_version: super::operations::REGISTRY_VERSION,
        required_accounts: inputs.into_iter().collect(),
        required_slots,
        plan,
        db: state,
        dependencies,
    })
}

/// The miss protocol of plan 5.3 at one pin: run, resolve what was missing,
/// restart from the beginning; a pass that misses nothing ends it.
#[allow(clippy::too_many_arguments)]
async fn discover(
    evm: &LocalEvm,
    shared: &SharedRegistry,
    private: &PrivateSet,
    tiered: &TieredDb,
    pin: &Arc<Published>,
    sender: Address,
    tx: &TxEip1559,
    deadline: Instant,
    state: &mut PreparedState,
    dependencies: &mut Dependencies,
) -> Result<(), TransferError> {
    let check = || evm.view.check_verified_transfer_pin(pin).map_err(TransferError::Pin);
    let split = |key: &Missing| match *key {
        Missing::Account(address) => (address, None),
        Missing::Slot(address, slot) => (address, Some(slot)),
    };
    loop {
        let missing = discovery_pass(evm, pin, sender, tx, state);
        if missing.is_empty() {
            return Ok(());
        }
        if dependencies.rounds == crate::bal::limits::MAX_DEPENDENCY_ROUNDS {
            return Err(TransferError::Budget("rounds"));
        }
        if Instant::now() >= deadline {
            return Err(TransferError::Budget("deadline"));
        }
        dependencies.rounds += 1;
        check()?;
        for key in &missing {
            let (address, slot) = split(key);
            match shared.classify(address, slot, private) {
                Class::Shared => dependencies.shared += 1,
                Class::WalletSpecific => dependencies.wallet_specific += 1,
                Class::Unclassified => dependencies.unclassified += 1,
            }
        }
        // 1. Verified local state at the pin. `true`: the key was found.
        let mut pending = Vec::new();
        for key in missing {
            if take_local(tiered, shared, state, key).await? {
                dependencies.local += 1;
            } else {
                pending.push(key);
            }
        }
        // 2. Another participant, for shared keys only: wallet-specific and
        // unclassified keys never leave for an Iceberg peer.
        if !pending.is_empty() && evm.view.has_shared_source() {
            let mut by_account: BTreeMap<Address, Vec<U256>> = BTreeMap::new();
            for key in &pending {
                let (address, slot) = split(key);
                if shared.classify(address, slot, private) == Class::Shared {
                    by_account.entry(address).or_default().extend(slot);
                }
            }
            let mut imported = BTreeSet::new();
            for (address, slots) in by_account {
                let whole = shared.contract(address).is_some_and(|contract| contract.coverage == Coverage::Whole);
                match evm.view.import_shared(address, whole, &slots).await {
                    Ok(_) => {
                        imported.insert(address);
                    }
                    Err(outcomes) => dependencies.refused.extend(
                        outcomes.iter().map(|outcome| format!("{}: {}", outcome["class"].as_str().unwrap_or("?"), outcome["error"].as_str().unwrap_or("")))),
                }
                check()?;
            }
            // Whatever the import established is read back at the pin, where
            // every update after the anchor applies. Nothing is taken from
            // the answer itself.
            let mut still = Vec::new();
            for key in pending {
                let (address, _) = split(&key);
                if imported.contains(&address) && take_local(tiered, shared, state, key).await? {
                    dependencies.iceberg += 1;
                    if !dependencies.from_participants.contains(&address) {
                        dependencies.from_participants.push(address);
                    }
                } else {
                    still.push(key);
                }
            }
            pending = still;
        }
        // 3. Ethereum peers, proven at the pin.
        let fetched = futures_util::future::join_all(pending.iter().map(|key| async move {
            match *key {
                Missing::Account(address) => tiered.fetch_account(address, true).await.map(|(account, code)| (Some((account, code)), None)),
                Missing::Slot(address, slot) => tiered.fetch_slot(address, slot).await.map(|value| (None, Some(value))),
            }
        }))
        .await;
        for (key, fetched) in pending.iter().zip(fetched) {
            let (address, slot) = split(key);
            match fetched.map_err(|error| TransferError::PeerData(address, format!("{error:#}")))? {
                (Some((account, code)), _) => admit(state, shared, address, &account, code)?,
                (_, Some(value)) => admit_slot(state, shared, address, slot.unwrap_or_default(), value)?,
                _ => {}
            }
            dependencies.ethereum += 1;
        }
    }
}

/// Moves `key` from the verified local state at the pin into the prepared
/// facts, if it is known there.
async fn take_local(tiered: &TieredDb, shared: &SharedRegistry, state: &mut PreparedState, key: Missing) -> Result<bool, TransferError> {
    Ok(match key {
        Missing::Account(address) => match tiered.local_account(address).await.map_err(|_| TransferError::MissingCoverage)? {
            Some((account, code)) => {
                admit(state, shared, address, &account, code)?;
                true
            }
            None => false,
        },
        Missing::Slot(address, slot) => match tiered.local_slot(address, slot).await.map_err(|_| TransferError::MissingCoverage)? {
            Some(value) => {
                admit_slot(state, shared, address, slot, value)?;
                true
            }
            None => false,
        },
    })
}

pub(crate) async fn prepare_operation(
    evm: &LocalEvm,
    registry: &Registry,
    sender: Address,
    tx: TxEip1559,
) -> Result<PreparedTransfer, TransferError> {
    if evm.chain_id != registry.chain() || registry.chain() != SEPOLIA || evm.view.proofs.has_endpoints() {
        return Err(TransferError::Unsupported);
    }
    let plan = registry.classify(&tx)?;
    let shared = evm.view.registry();
    // One deadline for every round and re-pin (plan 5.3 step 6).
    let deadline = Instant::now() + evm.budget;
    let mut repins = 0;
    loop {
        let pin = evm
            .view
            .fresh_for(LagClass::Estimate)
            .map_err(TransferError::Pin)?;
        let failed = pin.exec.head.hash;
        let error = match prepare_at(evm, &shared, sender, &tx, plan, pin, deadline, repins).await {
            Ok(prepared) => return Ok(prepared),
            Err(error) => error,
        };
        // Re-pinning (5.3 step 4): only to a newer authenticated block, with
        // everything prepared again there. The transaction itself is fixed.
        let stale = matches!(error, TransferError::Pin(_) | TransferError::PeerData(..));
        let newer = evm.view.fresh_for(LagClass::Estimate).is_ok_and(|latest| latest.exec.head.hash != failed);
        if !stale || !newer {
            return Err(error);
        }
        if repins == crate::bal::limits::MAX_REPINS {
            return Err(TransferError::Budget("repins"));
        }
        if Instant::now() >= deadline {
            return Err(TransferError::Budget("deadline"));
        }
        repins += 1;
    }
}

pub(crate) fn execute_transfer(
    evm: &LocalEvm,
    prepared: &PreparedTransfer,
) -> Result<ReviewedExecution, TransferError> {
    let TransferV1 { sender, tx, pin } = &prepared.review;
    prepared.validate()?;
    let (cfg, block, request) = review_call(evm, pin, *sender, tx);
    let caller = prepared
        .db
        .basic_ref(*sender)
        .ok()
        .flatten()
        .ok_or(TransferError::MissingCoverage)?;
    // Only a plain transfer to an existing account costs exactly the intrinsic gas.
    let present = prepared.plan.kind == OperationKind::EthTransferV1
        && prepared
            .db
            .basic_ref(prepared.plan.recipient)
            .map_err(|_| TransferError::MissingCoverage)?
            .is_some();
    let mut probe = |env: &TxEnv| {
        let mut overlay = build_evm(prepared.db.clone(), cfg.clone(), block.clone());
        attempt(&mut overlay, env)
    };
    let mut exact = transaction(&request, caller.nonce, SEPOLIA, tx.gas_limit);
    let simulation = probe(&exact);
    prepared.validate()?;
    let gas_used = match simulation.ok_or(TransferError::MissingCoverage)? {
        Attempt::Success { gas_used, .. } => gas_used,
        Attempt::Revert { output, .. } => return Err(TransferError::Execution(revert(output))),
        Attempt::Halt { reason, .. } => {
            return Err(TransferError::Execution(Outcome::Error {
                code: -32000,
                message: halt_message(&reason),
            }));
        }
        Attempt::Invalid { message, .. } => {
            return Err(TransferError::Execution(Outcome::Error {
                code: -32000,
                message,
            }));
        }
    };
    let cap = if cfg.spec.is_enabled_in(SpecId::OSAKA) {
        block.gas_limit.min(TX_GAS_LIMIT_CAP)
    } else {
        block.gas_limit
    };
    let estimated = estimate(&request, &caller, cap, 0, present, &mut exact, &mut probe);
    prepared.validate()?;
    let estimate = match estimated.ok_or(TransferError::MissingCoverage)? {
        Outcome::Ok(quantity) => quantity
            .as_str()
            .and_then(|hex| hex.strip_prefix("0x"))
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            .ok_or(TransferError::MissingCoverage)?,
        outcome => return Err(TransferError::Execution(outcome)),
    };
    Ok(ReviewedExecution {
        operation: prepared.plan.kind.name(),
        block_hash: pin.exec.head.hash,
        gas_used,
        estimate,
    })
}

/// Gas of a contract creation under the rules in force at `header`, over an
/// otherwise empty state (tests only: used to measure deployment cost, which
/// compilers' own estimates do not give for the current rules).
#[cfg(test)]
pub(crate) fn measure_creation(chain_spec: &ChainSpec, header: &Header, sender: Address, initcode: Bytes, gas_limit: u64) -> Result<u64, String> {
    let (mut cfg, block) = environment(chain_spec, SEPOLIA, header);
    cfg.disable_nonce_check = false;
    let request = CallRequest { from: Some(sender), gas: Some(gas_limit), max_fee: Some(1_000), max_priority_fee: Some(1), data: initcode, ..Default::default() };
    let env = transaction(&request, 0, SEPOLIA, gas_limit);
    let mut state = PreparedState::default();
    state.accounts.insert(sender, Some(AccountInfo::new(U256::from(10u64).pow(U256::from(21)), 0, KECCAK256_EMPTY, Bytecode::default())));
    // Everything else is absent or zero: found by the same discovery passes.
    for _ in 0..64 {
        let discovery = Discovery { state: &state, missing: Default::default() };
        {
            let mut overlay = build_evm(&discovery, cfg.clone(), block.clone());
            let _ = attempt(&mut overlay, &env);
        }
        let missing = discovery.missing.into_inner().unwrap();
        if missing.is_empty() {
            break;
        }
        for key in missing {
            match key {
                Missing::Account(address) => { state.accounts.insert(address, None); }
                Missing::Slot(address, slot) => { state.storage.insert((address, slot), U256::ZERO); }
            }
        }
    }
    let mut overlay = build_evm(state, cfg, block);
    match attempt(&mut overlay, &env) {
        Some(Attempt::Success { gas_used, .. }) => Ok(gas_used),
        Some(Attempt::Revert { gas_used, .. }) => Err(format!("reverted after {gas_used} gas")),
        Some(Attempt::Halt { gas_used, reason }) => Err(format!("halted after {gas_used} gas: {reason}")),
        Some(Attempt::Invalid { message, .. }) => Err(message),
        None => Err("state missing".into()),
    }
}

#[cfg(test)]
#[path = "strict_transfer_fixture.rs"]
mod fixture;
