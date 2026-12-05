//! The operations the strict flow can review, and the state they execute against.
//!
//! An operation is approved by chain, deployment, runtime code hash and selector.
//! Anything else is unsupported. A transfer and `execute` declare every account
//! and storage slot their execution reads. The token, swap and lending
//! operations call other contracts, so their reads are discovered by execution
//! (plan 5.3): each missing key is proven at the pinned block before the final
//! pass, which reads prepared facts only.
use super::strict_transfer::TransferError;
use super::*;
use alloy_consensus::TxEip1559;
use alloy_primitives::{KECCAK256_EMPTY, b256, keccak256};
use std::collections::BTreeMap;

/// Bumped whenever an entry, its resolver, or its declared dependencies change.
/// 2: the W-1 (lending) and token/swap PolicyWallet runtimes were approved.
/// 3: token transfer, swap, supply, borrow, repay and withdraw; dynamic dependencies.
pub(crate) const REGISTRY_VERSION: u32 = 3;
/// The PolicyWallet's plain storage slots (0 to this), prefetched for the
/// operations with dynamic dependencies. The integrated W-1 layout ends at 17.
const WALLET_PLAIN_SLOTS: u64 = 17;
/// Approved PolicyWallet runtimes, each `contracts/artifacts/PolicyWallet.json`
/// of one Iceberg version built with the pinned solc 0.8.24. Every one keeps
/// the storage that `execute` reads in slots 0 to 6 (see [`Plan::slots`]), and
/// each is exercised by `policy_wallet_fixture`. An execution that reads any
/// undeclared slot fails as unprepared storage.
pub(crate) const POLICY_WALLET_CODE_HASHES: [(B256, &str); 3] = [
    (b256!("f14725951a3e67212d9bf5f18225ae40760f9cd1564cd64d3001cf2b62e85551"), "rpc 90d2687"),
    (b256!("9f3f7ebe807d1852fdf032b150c803ed1ed220d2420ab347b23310b76faf9783"), "tokens and swaps (ui_experimental)"),
    (b256!("5e18d6ed0ca2d34ce6a8691c7f103567a7bb55e5da87c74d5bcfd7498dd68414"), "W-1 lending"),
];

/// Whether `hash` is the runtime code of an approved PolicyWallet version.
pub(crate) fn approved_policy_wallet_code(hash: B256) -> bool {
    POLICY_WALLET_CODE_HASHES.iter().any(|(approved, _)| *approved == hash)
}
/// `execute(address,uint256)`.
pub(crate) const POLICY_WALLET_EXECUTE: [u8; 4] = [0x3b, 0x89, 0xbb, 0x86];
/// Ancestor hashes `BLOCKHASH` may read.
const ANCESTORS: u64 = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OperationKind {
    EthTransferV1,
    PolicyWalletExecuteV1,
    PolicyWalletTokenTransferV1,
    PolicyWalletSwapV1,
    PolicyWalletSupplyV1,
    PolicyWalletBorrowV1,
    PolicyWalletRepayV1,
    PolicyWalletWithdrawV1,
}

/// The PolicyWallet operations with dynamic dependencies: signature, how many
/// leading arguments are addresses, and the argument count.
const WALLET_OPERATIONS: [(OperationKind, &str, usize, usize); 6] = [
    (OperationKind::PolicyWalletTokenTransferV1, "transferToken(address,address,uint256)", 2, 3),
    (OperationKind::PolicyWalletSwapV1, "swap(address,address,uint256,uint256,uint256)", 2, 5),
    (OperationKind::PolicyWalletSupplyV1, "supply(address,uint256)", 1, 2),
    (OperationKind::PolicyWalletBorrowV1, "borrow(address,uint256,uint256)", 1, 3),
    (OperationKind::PolicyWalletRepayV1, "repay(address,uint256)", 1, 2),
    (OperationKind::PolicyWalletWithdrawV1, "withdraw(address,uint256,uint256)", 1, 3),
];

impl OperationKind {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::EthTransferV1 => "eth_transfer_v1",
            Self::PolicyWalletExecuteV1 => "policy_wallet_execute_v1",
            Self::PolicyWalletTokenTransferV1 => "policy_wallet_token_transfer_v1",
            Self::PolicyWalletSwapV1 => "policy_wallet_swap_v1",
            Self::PolicyWalletSupplyV1 => "policy_wallet_supply_v1",
            Self::PolicyWalletBorrowV1 => "policy_wallet_borrow_v1",
            Self::PolicyWalletRepayV1 => "policy_wallet_repay_v1",
            Self::PolicyWalletWithdrawV1 => "policy_wallet_withdraw_v1",
        }
    }

    /// Whether execution reads state the operation cannot declare in advance.
    pub(crate) fn dynamic(self) -> bool {
        !matches!(self, Self::EthTransferV1 | Self::PolicyWalletExecuteV1)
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
    file: Option<Arc<WalletFile>>,
}

/// Approved deployments kept in a file the wallet application writes.
#[derive(Debug)]
struct WalletFile {
    path: std::path::PathBuf,
    /// The file's bytes when last read (None: absent or unreadable), and its wallets.
    cache: std::sync::Mutex<(Option<Vec<u8>>, BTreeSet<Address>)>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WalletFileBody {
    chain_id: u64,
    wallets: Vec<Address>,
}

impl WalletFile {
    /// The wallets the file approves now. It is small and read on every check,
    /// so any change counts at once. Anything wrong with it approves nothing.
    fn current(&self, chain: u64) -> BTreeSet<Address> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                tracing::warn!(path = %self.path.display(), %error, "Approved wallet file cannot be read; ignored");
                None
            }
        };
        let mut cache = self.cache.lock().unwrap();
        if bytes != cache.0 {
            let wallets = match bytes.as_deref().map(serde_json::from_slice::<WalletFileBody>) {
                None => BTreeSet::new(),
                Some(Ok(body)) if body.chain_id == chain => body.wallets.into_iter().collect(),
                Some(Ok(body)) => {
                    tracing::warn!(path = %self.path.display(), file_chain = body.chain_id, chain, "Approved wallet file is for another chain; ignored");
                    BTreeSet::new()
                }
                Some(Err(error)) => {
                    tracing::warn!(path = %self.path.display(), %error, "Approved wallet file is invalid; ignored");
                    BTreeSet::new()
                }
            };
            *cache = (bytes, wallets);
        }
        cache.1.clone()
    }
}

impl Registry {
    /// Plain ETH transfers only.
    pub(crate) fn transfers_only(chain: u64) -> Self {
        Self { chain, wallets: BTreeSet::new(), file: None }
    }

    /// Plain transfers plus `execute` on each approved PolicyWallet deployment.
    pub(crate) fn with_policy_wallets(chain: u64, wallets: impl IntoIterator<Item = Address>) -> Self {
        Self { chain, wallets: wallets.into_iter().collect(), file: None }
    }

    /// Also approves the deployments listed in `path`, read again whenever it changes.
    pub(crate) fn with_wallet_file(mut self, path: std::path::PathBuf) -> Self {
        self.file = Some(Arc::new(WalletFile { path, cache: Default::default() }));
        self
    }

    /// Whether `address` is an approved PolicyWallet deployment.
    pub(crate) fn approves_wallet(&self, address: Address) -> bool {
        self.wallets.contains(&address) || self.file.as_ref().is_some_and(|file| file.current(self.chain).contains(&address))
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
        if tx.value.is_zero()
            && tx.input.len() == 68
            && tx.input[..4] == POLICY_WALLET_EXECUTE
            && tx.input[4..16].iter().all(|byte| *byte == 0)
            && self.approves_wallet(to)
        {
            let recipient = Address::from_slice(&tx.input[16..36]);
            return Ok(Plan { kind: OperationKind::PolicyWalletExecuteV1, recipient, wallet: Some(to) });
        }
        if tx.value.is_zero() && tx.input.len() >= 4 {
            for (kind, signature, addresses, arguments) in WALLET_OPERATIONS {
                if tx.input[..4] != keccak256(signature)[..4] {
                    continue;
                }
                let clean = (0..addresses).all(|index| {
                    tx.input.get(4 + 32 * index..16 + 32 * index).is_some_and(|pad| pad.iter().all(|byte| *byte == 0))
                });
                if tx.input.len() == 4 + 32 * arguments && clean && self.approves_wallet(to) {
                    // No single payee: the wallet stands in, so it is covered once.
                    return Ok(Plan { kind, recipient: to, wallet: Some(to) });
                }
                break;
            }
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
        if self.kind.dynamic() {
            // The plain slots; mapping entries are found by execution.
            return (0..=WALLET_PLAIN_SLOTS).map(|slot| (wallet, U256::from(slot))).collect();
        }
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
    fn wallet_operations_resolve_by_selector_shape_and_approved_deployment() {
        let registry = Registry::with_policy_wallets(11_155_111, [WALLET]);
        let call = |signature: &str, words: &[U256]| {
            let mut input = keccak256(signature)[..4].to_vec();
            for word in words {
                input.extend(word.to_be_bytes::<32>());
            }
            input
        };
        let address = |byte: u8| U256::from_be_slice(Address::repeat_byte(byte).as_slice());
        let amount = U256::from(5_000);
        for (kind, signature, words) in [
            (OperationKind::PolicyWalletTokenTransferV1, "transferToken(address,address,uint256)", vec![address(1), address(2), amount]),
            (OperationKind::PolicyWalletSwapV1, "swap(address,address,uint256,uint256,uint256)", vec![U256::ZERO, address(2), amount, amount, amount]),
            (OperationKind::PolicyWalletSupplyV1, "supply(address,uint256)", vec![address(1), amount]),
            (OperationKind::PolicyWalletBorrowV1, "borrow(address,uint256,uint256)", vec![address(1), amount, amount]),
            (OperationKind::PolicyWalletRepayV1, "repay(address,uint256)", vec![address(1), amount]),
            (OperationKind::PolicyWalletWithdrawV1, "withdraw(address,uint256,uint256)", vec![address(1), amount, amount]),
        ] {
            let plan = registry.classify(&draft(WALLET, 0, call(signature, &words))).unwrap();
            assert_eq!((plan.kind, plan.wallet, plan.recipient), (kind, Some(WALLET), WALLET), "{signature}");
            assert!(kind.dynamic());
            assert_eq!(plan.slots().len(), 18);
            // With value, on another deployment, with a missing or extra word, or a dirty address word: unsupported.
            let mut dirty = words.clone();
            dirty[0] |= U256::from(1) << 200;
            for unsupported in [
                draft(WALLET, 1, call(signature, &words)),
                draft(Address::repeat_byte(0x77), 0, call(signature, &words)),
                draft(WALLET, 0, call(signature, &words[1..])),
                draft(WALLET, 0, call(signature, &[words.clone(), vec![amount]].concat())),
                draft(WALLET, 0, call(signature, &dirty)),
            ] {
                assert_eq!(registry.classify(&unsupported), Err(TransferError::Unsupported), "{signature}");
            }
        }
        // Owner functions and anything else on the wallet stay unsupported.
        for signature in ["setSession(address,uint64,uint128,uint128)", "multicall(bytes[])", "pause()", "depositToVault(uint256,bytes)"] {
            assert_eq!(registry.classify(&draft(WALLET, 0, call(signature, &[address(1), amount, amount, amount]))), Err(TransferError::Unsupported));
        }
        assert!(!OperationKind::EthTransferV1.dynamic() && !OperationKind::PolicyWalletExecuteV1.dynamic());
    }

    #[test]
    fn deployments_approved_by_the_wallet_file_follow_its_changes_and_fail_closed() {
        let dir = std::env::temp_dir().join(format!("iceberg-approved-wallets-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("policy_wallets.json");
        let _ = std::fs::remove_file(&path);
        let registry = Registry::transfers_only(11_155_111).with_wallet_file(path.clone());
        let call = draft(WALLET, 0, execute(RECIPIENT, true));
        // No file yet: nothing approved.
        assert_eq!(registry.classify(&call), Err(TransferError::Unsupported));
        let write = |text: &str| std::fs::write(&path, text).unwrap();
        write(&format!(r#"{{"chainId": 11155111, "wallets": ["{WALLET:#x}"]}}"#));
        assert_eq!(registry.classify(&call).unwrap().wallet, Some(WALLET));
        // Another chain, an unknown field, or unreadable text approves nothing.
        for bad in [
            format!(r#"{{"chainId": 1, "wallets": ["{WALLET:#x}"]}}"#),
            format!(r#"{{"chainId": 11155111, "wallets": ["{WALLET:#x}"], "extra": true}}"#),
            "not json at all, but a longer line".to_owned(),
        ] {
            write(&bad);
            assert_eq!(registry.classify(&call), Err(TransferError::Unsupported), "{bad}");
        }
        write(&format!(r#"{{"chainId": 11155111, "wallets": ["{:#x}", "{WALLET:#x}"]}}"#, Address::repeat_byte(0x55)));
        assert!(registry.approves_wallet(WALLET) && registry.approves_wallet(Address::repeat_byte(0x55)));
        std::fs::remove_file(&path).unwrap();
        assert!(!registry.approves_wallet(WALLET));
        let _ = std::fs::remove_dir(&dir);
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
