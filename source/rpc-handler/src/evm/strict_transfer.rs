//! Preparation and cache-only execution for Sepolia EIP-1559 ETH transfers.
use super::operations::{OperationKind, Plan, POLICY_WALLET_CODE_HASH, PreparedState, Registry};
use super::*;
use crate::bal::Published;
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
        }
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
    let pin = evm
        .view
        .fresh_for(LagClass::Estimate)
        .map_err(TransferError::Pin)?;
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
    let tiered = evm.tiered_db(pin.clone(), Instant::now() + evm.budget, inputs.clone());
    let mut state = PreparedState::default();
    let mut missing = None;
    for address in &inputs {
        let address = *address;
        check()?;
        let local = tiered
            .local_account(address)
            .await
            .map_err(|_| TransferError::MissingCoverage)?;
        let acquired = match local {
            Some(value) => Ok(value),
            None => tiered.fetch_account(address, false).await,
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
            _ if Some(address) == plan.wallet => !account.exists() || account.code_hash != POLICY_WALLET_CODE_HASH,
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
    for (address, slot) in &required_slots {
        check()?;
        let local = tiered.local_slot(*address, *slot).await.map_err(|_| TransferError::MissingCoverage)?;
        let value = match local {
            Some(value) => value,
            None => tiered
                .fetch_slot(*address, *slot)
                .await
                .map_err(|error| TransferError::PeerData(*address, format!("slot {slot}: {error:#}")))?,
        };
        state.storage.insert((*address, *slot), value);
    }
    check()?;
    let state = state.with_ancestors(pin.exec.head.number, |number| pin.snapshot.block_hash(number));
    Ok(PreparedTransfer {
        view: evm.view.clone(),
        expires_at: tokio::time::Instant::now() + REVIEW_TTL,
        review: TransferV1 { sender, tx, pin },
        registry_version: registry.version(),
        required_accounts: inputs.into_iter().collect(),
        required_slots,
        plan,
        db: state,
    })
}

pub(crate) fn execute_transfer(
    evm: &LocalEvm,
    prepared: &PreparedTransfer,
) -> Result<ReviewedExecution, TransferError> {
    let TransferV1 { sender, tx, pin } = &prepared.review;
    prepared.validate()?;
    let (mut cfg, block) = environment(&evm.chain_spec, SEPOLIA, &pin.exec.header);
    cfg.disable_nonce_check = false;
    cfg.disable_eip3607 = false;
    let request = CallRequest {
        from: Some(*sender),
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
