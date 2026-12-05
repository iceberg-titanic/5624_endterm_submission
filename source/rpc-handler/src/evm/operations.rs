//! The operations the strict flow can review, and the state they execute against.
//!
//! An operation is approved by chain, deployment, runtime code hash and selector.
//! Anything else is unsupported. Each approved operation declares every account
//! and storage slot its execution reads, so preparation can prove them all before
//! the final phase starts.
use super::strict_transfer::TransferError;
use super::*;
use alloy_consensus::TxEip1559;
use alloy_primitives::{KECCAK256_EMPTY, b256, keccak256};
use std::collections::BTreeMap;

/// Bumped whenever an entry, its resolver, or its declared dependencies change.
pub(crate) const REGISTRY_VERSION: u32 = 1;
/// Runtime code of `contracts/artifacts/PolicyWallet.json` (solc 0.8.24).
pub(crate) const POLICY_WALLET_CODE_HASH: B256 =
    b256!("f14725951a3e67212d9bf5f18225ae40760f9cd1564cd64d3001cf2b62e85551");
/// `execute(address,uint256)`.
pub(crate) const POLICY_WALLET_EXECUTE: [u8; 4] = [0x3b, 0x89, 0xbb, 0x86];
/// Ancestor hashes `BLOCKHASH` may read.
const ANCESTORS: u64 = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OperationKind {
    EthTransferV1,
    PolicyWalletExecuteV1,
}

impl OperationKind {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::EthTransferV1 => "eth_transfer_v1",
            Self::PolicyWalletExecuteV1 => "policy_wallet_execute_v1",
        }
    }
}

/// What one draft resolved to in the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Plan {
    pub kind: OperationKind,
    pub recipient: Address,
    /// The approved PolicyWallet deployment, for wallet operations.
    pub wallet: Option<Address>,
}

#[derive(Clone, Debug)]
pub(crate) struct Registry {
    chain: u64,
    wallets: BTreeSet<Address>,
}

impl Registry {
    /// Plain ETH transfers only.
    #[cfg(test)]
    pub(crate) fn transfers_only(chain: u64) -> Self {
        Self { chain, wallets: BTreeSet::new() }
    }

    /// Plain transfers plus `execute` on each approved PolicyWallet deployment.
    pub(crate) fn with_policy_wallets(chain: u64, wallets: impl IntoIterator<Item = Address>) -> Self {
        Self { chain, wallets: wallets.into_iter().collect() }
    }

    pub(crate) fn version(&self) -> u32 {
        REGISTRY_VERSION
    }

    pub(crate) fn chain(&self) -> u64 {
        self.chain
    }

    /// Resolves a draft to an approved operation by its fields alone.
    /// Deployment code is checked later, against verified state.
    pub(crate) fn classify(&self, tx: &TxEip1559) -> Result<Plan, TransferError> {
        let TxKind::Call(to) = tx.to else {
            return Err(TransferError::Unsupported);
        };
        if tx.chain_id != self.chain
            || !tx.access_list.is_empty()
            || tx.max_fee_per_gas == 0
            || tx.max_priority_fee_per_gas > tx.max_fee_per_gas
        {
            return Err(TransferError::Unsupported);
        }
        if tx.input.is_empty() {
            if tx.value.is_zero() {
                return Err(TransferError::Unsupported);
            }
            return Ok(Plan { kind: OperationKind::EthTransferV1, recipient: to, wallet: None });
        }
        if self.wallets.contains(&to)
            && tx.value.is_zero()
            && tx.input.len() == 68
            && tx.input[..4] == POLICY_WALLET_EXECUTE
            && tx.input[4..16].iter().all(|byte| *byte == 0)
        {
            let recipient = Address::from_slice(&tx.input[16..36]);
            return Ok(Plan { kind: OperationKind::PolicyWalletExecuteV1, recipient, wallet: Some(to) });
        }
        Err(TransferError::Unsupported)
    }
}

/// A representative draft of a declared operation, used only to warm its dependencies
/// and report readiness. It is never signed or relayed.
pub(crate) fn watch_draft(chain: u64, to: Address, wallet_recipient: Option<Address>) -> TxEip1559 {
    let mut draft = TxEip1559 {
        chain_id: chain,
        gas_limit: 400_000,
        max_fee_per_gas: 1_000_000_000,
        max_priority_fee_per_gas: 1,
        to: TxKind::Call(to),
        value: U256::from(1),
        ..Default::default()
    };
    if let Some(recipient) = wallet_recipient {
        let mut input = POLICY_WALLET_EXECUTE.to_vec();
        input.extend(U256::from_be_slice(recipient.as_slice()).to_be_bytes::<32>());
        input.extend(U256::from(1).to_be_bytes::<32>());
        draft.input = input.into();
        draft.value = U256::ZERO;
    }
    draft
}

impl Plan {
    /// Every account execution can read.
    pub(crate) fn accounts(&self, sender: Address, beneficiary: Address) -> BTreeSet<Address> {
        [sender, self.recipient, beneficiary].into_iter().chain(self.wallet).collect()
    }

    /// Every storage slot execution can read.
    ///
    /// For `PolicyWallet.execute`: 0 owner, 1 session key and expiry, 2 payment
    /// and daily limits, `keccak256(recipient . 3)` the allowlist entry, 4 the
    /// day's spend and the reentrancy lock, 6 the paused flag.
    pub(crate) fn slots(&self) -> Vec<(Address, U256)> {
        let Some(wallet) = self.wallet else { return Vec::new() };
        let mut key = [0u8; 64];
        key[12..32].copy_from_slice(self.recipient.as_slice());
        key[63] = 3;
        let allowlist = U256::from_be_bytes(keccak256(key).0);
        [U256::ZERO, U256::from(1), U256::from(2), allowlist, U256::from(4), U256::from(6)]
            .into_iter()
            .map(|slot| (wallet, slot))
            .collect()
    }
}

/// Everything a reviewed execution can read, each fact proven at the pinned block.
///
/// An account mapped to `None` is verified absent. A missing key is a host error,
/// never an empty value, so a gap in coverage cannot be read as zero.
#[derive(Clone, Default)]
pub(crate) struct PreparedState {
    pub(crate) accounts: HashMap<Address, Option<AccountInfo>>,
    pub(crate) storage: HashMap<(Address, U256), U256>,
    pub(crate) block_hashes: BTreeMap<u64, B256>,
}

impl PreparedState {
    /// The ancestors `BLOCKHASH` can read, from the snapshot's own chain.
    pub(crate) fn with_ancestors(mut self, head: u64, hash_of: impl Fn(u64) -> Option<B256>) -> Self {
        for number in head.saturating_sub(ANCESTORS)..head {
            if let Some(hash) = hash_of(number) {
                self.block_hashes.insert(number, hash);
            }
        }
        self
    }
}

impl DatabaseRef for PreparedState {
    type Error = DbError;

    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, DbError> {
        self.accounts
            .get(&address)
            .cloned()
            .ok_or_else(|| DbError(format!("unprepared account {address}")))
    }

    fn code_by_hash_ref(&self, hash: B256) -> Result<Bytecode, DbError> {
        if hash == KECCAK256_EMPTY {
            return Ok(Bytecode::default());
        }
        self.accounts
            .values()
            .flatten()
            .find(|account| account.code_hash == hash)
            .and_then(|account| account.code.clone())
            .ok_or_else(|| DbError(format!("unprepared code {hash}")))
    }

    fn storage_ref(&self, address: Address, slot: U256) -> Result<U256, DbError> {
        self.storage
            .get(&(address, slot))
            .copied()
            .ok_or_else(|| DbError(format!("unprepared storage {address}:{slot}")))
    }

    fn block_hash_ref(&self, number: u64) -> Result<B256, DbError> {
        self.block_hashes
            .get(&number)
            .copied()
            .ok_or_else(|| DbError(format!("unprepared block hash {number}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WALLET: Address = Address::repeat_byte(0x90);
    const RECIPIENT: Address = Address::repeat_byte(0x91);

    fn draft(to: Address, value: u64, input: Vec<u8>) -> TxEip1559 {
        TxEip1559 {
            chain_id: 11_155_111,
            gas_limit: 100_000,
            max_fee_per_gas: 20,
            max_priority_fee_per_gas: 2,
            to: TxKind::Call(to),
            value: U256::from(value),
            input: input.into(),
            ..Default::default()
        }
    }

    fn execute(recipient: Address, wallet_word: bool) -> Vec<u8> {
        let mut input = POLICY_WALLET_EXECUTE.to_vec();
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(recipient.as_slice());
        if !wallet_word {
            word[0] = 1;
        }
        input.extend(word);
        input.extend(U256::from(5_000).to_be_bytes::<32>());
        input
    }

    #[test]
    fn only_approved_deployments_selectors_and_shapes_resolve() {
        let registry = Registry::with_policy_wallets(11_155_111, [WALLET]);
        let plan = registry.classify(&draft(RECIPIENT, 1, vec![])).unwrap();
        assert_eq!(plan.kind, OperationKind::EthTransferV1);
        let plan = registry.classify(&draft(WALLET, 0, execute(RECIPIENT, true))).unwrap();
        assert_eq!((plan.kind, plan.recipient, plan.wallet), (OperationKind::PolicyWalletExecuteV1, RECIPIENT, Some(WALLET)));
        // The same call to a deployment that is not approved, or with extra value, a dirty address word,
        // a wrong selector, the wrong chain, or an access list is unsupported.
        for unsupported in [
            draft(Address::repeat_byte(0x77), 0, execute(RECIPIENT, true)),
            draft(WALLET, 1, execute(RECIPIENT, true)),
            draft(WALLET, 0, execute(RECIPIENT, false)),
            draft(WALLET, 0, [vec![0xde, 0xad, 0xbe, 0xef], execute(RECIPIENT, true)[4..].to_vec()].concat()),
            draft(WALLET, 0, execute(RECIPIENT, true)[..67].to_vec()),
            draft(RECIPIENT, 0, vec![]),
            TxEip1559 { chain_id: 1, ..draft(RECIPIENT, 1, vec![]) },
            TxEip1559 { access_list: alloy_eips::eip2930::AccessList(vec![Default::default()]), ..draft(RECIPIENT, 1, vec![]) },
        ] {
            assert_eq!(registry.classify(&unsupported), Err(TransferError::Unsupported));
        }
        // Without the wallet approved, the wallet call is unsupported.
        assert_eq!(
            Registry::transfers_only(11_155_111).classify(&draft(WALLET, 0, execute(RECIPIENT, true))),
            Err(TransferError::Unsupported)
        );
    }

    #[test]
    fn declared_dependencies_cover_the_wallet_slots_and_every_account() {
        let registry = Registry::with_policy_wallets(11_155_111, [WALLET]);
        let plan = registry.classify(&draft(WALLET, 0, execute(RECIPIENT, true))).unwrap();
        let sender = Address::repeat_byte(0x11);
        let beneficiary = Address::repeat_byte(0xcb);
        assert_eq!(plan.accounts(sender, beneficiary), [sender, RECIPIENT, beneficiary, WALLET].into_iter().collect());
        let slots = plan.slots();
        assert_eq!(slots.len(), 6);
        assert!(slots.iter().all(|(address, _)| *address == WALLET));
        let transfer = registry.classify(&draft(RECIPIENT, 1, vec![])).unwrap();
        assert!(transfer.slots().is_empty());
        assert_eq!(transfer.accounts(sender, beneficiary).len(), 3);
    }

    #[test]
    fn prepared_state_never_turns_a_gap_into_zero() {
        let mut state = PreparedState::default();
        state.accounts.insert(WALLET, None);
        state.storage.insert((WALLET, U256::from(1)), U256::ZERO);
        assert_eq!(state.basic_ref(WALLET).unwrap(), None);
        assert_eq!(state.storage_ref(WALLET, U256::from(1)).unwrap(), U256::ZERO);
        assert!(state.basic_ref(RECIPIENT).is_err());
        assert!(state.storage_ref(WALLET, U256::from(2)).is_err());
        assert!(state.block_hash_ref(5).is_err());
        let state = state.with_ancestors(10, |number| (number >= 8).then(|| B256::with_last_byte(number as u8)));
        assert_eq!(state.block_hash_ref(9).unwrap(), B256::with_last_byte(9));
        assert!(state.block_hash_ref(7).is_err());
        assert!(state.block_hash_ref(10).is_err());
    }
}
