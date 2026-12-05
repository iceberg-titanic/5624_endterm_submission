//! The shared registry (plan I-8a, I-8b) and the classification of state
//! keys (plan 5.3, D-2a).
//!
//! The registry names the contracts whose state participants may share, and
//! how: `whole` (the contract's whole storage, asked for by account only),
//! `points` (the listed slots) or `account` (the account and code, no slots).
//! It is initial coverage. It never claims to list everything an operation
//! reads, and a key it does not mark shared is never asked of an Iceberg
//! participant.
//!
//! A key is one of:
//! - wallet-specific: the account of a private address (the wallet, its
//!   session key, an address named in the operation), or a slot derived from
//!   one by the derivation rules below;
//! - shared: on a registered contract, within its coverage;
//! - unclassified: everything else.
//!
//! Privacy comes first: a wallet-specific slot stays wallet-specific on a
//! contract with shared coverage. Hashing a slot does not hide it, because
//! whoever receives the request can derive the same slot for known addresses.

// TUNABLE PARAMETERS
/// The registry every installation embeds. Its digest is part of the `icb/1`
/// handshake, so participants with different registries refuse each other.
const SEPOLIA: &str = include_str!("../registry/sepolia.json");
/// Upper bounds accepted from a registry file (a larger file is refused).
const MAX_MAPPING_INDEX: u64 = 256;
const MAX_STRUCT_OFFSETS: u64 = 8;

use alloy_primitives::{Address, B256, U256, keccak256};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, OnceLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Coverage {
    /// The whole storage, exchanged as form W: a request names only the account.
    Whole,
    /// Only the listed slots, exchanged as form P.
    Points,
    /// The account and its code; no storage.
    Account,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Contract {
    pub name: String,
    pub role: String,
    pub address: Address,
    pub coverage: Coverage,
    /// The deployed runtime's code hash, once measured. When set, any other
    /// code at this address refuses the operation.
    pub code_hash: Option<B256>,
    /// The shared slots of `points` coverage.
    #[serde(default)]
    pub slots: Vec<U256>,
    /// For a proxy: the slot that names its implementation, and the
    /// implementation measured there. Any other value in that slot (the proxy
    /// was upgraded) refuses the operation until the registry is updated.
    #[serde(default)]
    pub implementation: Option<Implementation>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Implementation {
    pub slot: U256,
    pub address: Address,
}

/// How slots derived from an address are recognized without knowing each
/// contract's layout: mappings at small indices and at the listed namespaced
/// bases, in both key orders, one level of nesting, and the first fields of a
/// struct value.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Derivation {
    pub max_mapping_index: u64,
    pub struct_offsets: u64,
    #[serde(default)]
    pub namespaced_bases: Vec<U256>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct File {
    version: u32,
    chain_id: u64,
    #[allow(dead_code)]
    #[serde(default)]
    note: String,
    contracts: Vec<Contract>,
    derivation: Derivation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    Shared,
    WalletSpecific,
    Unclassified,
}

impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::WalletSpecific => "wallet_specific",
            Self::Unclassified => "unclassified",
        }
    }
}

#[derive(Debug)]
pub struct SharedRegistry {
    pub version: u32,
    pub chain_id: u64,
    /// keccak256 of the registry file's bytes.
    pub digest: B256,
    contracts: BTreeMap<Address, Contract>,
    by_key: BTreeMap<B256, Address>,
    derivation: Derivation,
}

impl SharedRegistry {
    /// The embedded Sepolia registry.
    pub fn sepolia() -> Arc<Self> {
        static REGISTRY: OnceLock<Arc<SharedRegistry>> = OnceLock::new();
        REGISTRY.get_or_init(|| Arc::new(Self::parse(SEPOLIA).expect("the embedded registry is valid"))).clone()
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let file: File = serde_json::from_str(text)?;
        anyhow::ensure!(file.derivation.max_mapping_index <= MAX_MAPPING_INDEX, "maxMappingIndex above {MAX_MAPPING_INDEX}");
        anyhow::ensure!(file.derivation.struct_offsets <= MAX_STRUCT_OFFSETS, "structOffsets above {MAX_STRUCT_OFFSETS}");
        let mut contracts = BTreeMap::new();
        for contract in file.contracts {
            anyhow::ensure!(contract.address != Address::ZERO, "{}: zero address", contract.name);
            anyhow::ensure!(contract.slots.is_empty() || contract.coverage == Coverage::Points,
                "{}: slots are listed only for points coverage", contract.name);
            anyhow::ensure!(contracts.insert(contract.address, contract.clone()).is_none(), "{}: listed twice", contract.name);
        }
        let by_key = contracts.keys().map(|address| (keccak256(address), *address)).collect();
        Ok(Self {
            version: file.version,
            chain_id: file.chain_id,
            digest: keccak256(text.as_bytes()),
            contracts,
            by_key,
            derivation: file.derivation,
        })
    }

    pub fn contract(&self, address: Address) -> Option<&Contract> {
        self.contracts.get(&address)
    }

    /// The registered contract with this hashed account key, if any. Only
    /// these accounts are ever answered to another participant.
    pub fn shared_account(&self, key: B256) -> Option<&Contract> {
        self.by_key.get(&key).and_then(|address| self.contracts.get(address))
    }

    /// Whether `value` may stand in `slot` of `address`: false only for a
    /// registered proxy's implementation slot holding another implementation.
    pub fn slot_allowed(&self, address: Address, slot: U256, value: U256) -> bool {
        match self.contracts.get(&address).and_then(|contract| contract.implementation.as_ref()) {
            Some(pinned) if pinned.slot == slot => value == U256::from_be_slice(pinned.address.as_slice()),
            _ => true,
        }
    }

    pub fn contracts(&self) -> impl Iterator<Item = &Contract> {
        self.contracts.values()
    }

    /// The private addresses of one operation and every slot the derivation
    /// rules derive from them. Registered contracts are never private.
    pub fn private(&self, addresses: impl IntoIterator<Item = Address>) -> PrivateSet {
        let addresses: BTreeSet<Address> = addresses.into_iter()
            .filter(|address| *address != Address::ZERO && !self.contracts.contains_key(address))
            .collect();
        let bases: Vec<U256> = (0..=self.derivation.max_mapping_index).map(U256::from)
            .chain(self.derivation.namespaced_bases.iter().copied())
            .collect();
        // Addresses a private address can be paired with in a nested mapping
        // (allowances): the registered contracts and the private addresses.
        let partners: Vec<Address> = self.contracts.keys().chain(addresses.iter()).copied().collect();
        let mut slots = HashSet::new();
        for address in &addresses {
            for base in &bases {
                let solidity = mapping_slot(*address, *base);
                // Vyper orders the two words the other way round.
                let vyper = U256::from_be_bytes(keccak256([base.to_be_bytes::<32>(), word(*address)].concat()).0);
                for derived in [solidity, vyper] {
                    for offset in 0..=self.derivation.struct_offsets {
                        slots.insert(derived.wrapping_add(U256::from(offset)));
                    }
                }
                for partner in &partners {
                    // map[private][partner] and map[partner][private].
                    slots.insert(mapping_slot(*partner, solidity));
                    slots.insert(mapping_slot(*address, mapping_slot(*partner, *base)));
                }
            }
        }
        PrivateSet { addresses, slots }
    }

    /// Classifies an account (`slot` None) or one of its storage slots.
    pub fn classify(&self, address: Address, slot: Option<U256>, private: &PrivateSet) -> Class {
        if private.addresses.contains(&address) {
            return Class::WalletSpecific;
        }
        let Some(contract) = self.contracts.get(&address) else {
            return Class::Unclassified;
        };
        let Some(slot) = slot else {
            return Class::Shared;
        };
        if private.slots.contains(&slot) {
            return Class::WalletSpecific;
        }
        match contract.coverage {
            Coverage::Whole => Class::Shared,
            Coverage::Points if contract.slots.contains(&slot) => Class::Shared,
            Coverage::Points | Coverage::Account => Class::Unclassified,
        }
    }
}

fn word(address: Address) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(address.as_slice());
    word
}

/// Solidity's `mapping(address => ...)` slot for `key` in the mapping at `base`.
pub fn mapping_slot(key: Address, base: U256) -> U256 {
    U256::from_be_bytes(keccak256([word(key), base.to_be_bytes::<32>()].concat()).0)
}

/// The private addresses of one operation, with their derived slots.
#[derive(Debug, Clone, Default)]
pub struct PrivateSet {
    addresses: BTreeSet<Address>,
    slots: HashSet<U256>,
}

impl PrivateSet {
    pub fn contains(&self, address: Address) -> bool {
        self.addresses.contains(&address)
    }
}

/// Every address-shaped word of ABI-encoded call data after the selector.
/// Operation parameters are private: asking a participant for a recipient's
/// balance slot would reveal the payment before it is made.
pub fn calldata_addresses(input: &[u8]) -> Vec<Address> {
    input.get(4..).unwrap_or_default()
        .chunks_exact(32)
        .filter(|word| word[..12].iter().all(|byte| *byte == 0) && word[12..16].iter().any(|byte| *byte != 0))
        .map(|word| Address::from_slice(&word[12..]))
        .collect()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const POOL: Address = Address::repeat_byte(0xa1);
    pub const TOKEN: Address = Address::repeat_byte(0xa2);
    pub const POINTS: Address = Address::repeat_byte(0xa3);
    const WALLET: Address = Address::repeat_byte(0x90);
    const SESSION: Address = Address::repeat_byte(0x11);

    pub fn registry() -> SharedRegistry {
        SharedRegistry::parse(&format!(r#"{{"version": 1, "chainId": 11155111, "contracts": [
            {{"name": "pool", "role": "swap", "address": "{POOL:#x}", "coverage": "whole", "codeHash": null}},
            {{"name": "token", "role": "token", "address": "{TOKEN:#x}", "coverage": "account", "codeHash": null}},
            {{"name": "points", "role": "lending", "address": "{POINTS:#x}", "coverage": "points", "codeHash": null, "slots": ["0x7", "0x8"]}}
        ], "derivation": {{"maxMappingIndex": 16, "structOffsets": 1, "namespacedBases": []}}}}"#)).unwrap()
    }

    #[test]
    fn the_embedded_registry_parses_and_has_a_stable_digest() {
        let registry = SharedRegistry::sepolia();
        assert_eq!(registry.chain_id, 11_155_111);
        assert!(registry.contracts().count() >= 6);
        assert_eq!(registry.digest, keccak256(SEPOLIA.as_bytes()));
        let pool: Address = "0x6ce0896eae6d4bd668fde41bb784548fb8f59b50".parse().unwrap();
        assert_eq!(registry.contract(pool).unwrap().coverage, Coverage::Whole);
        assert_eq!(registry.shared_account(keccak256(pool)).unwrap().address, pool);
        assert!(registry.shared_account(keccak256(WALLET)).is_none());
        // Every contract's runtime is pinned, and every proxy's implementation is itself a pinned entry.
        for contract in registry.contracts() {
            assert!(contract.code_hash.is_some(), "{}", contract.name);
            if let Some(implementation) = &contract.implementation {
                assert!(registry.contract(implementation.address).is_some_and(|entry| entry.code_hash.is_some()), "{}", contract.name);
            }
        }
        // One proxy (USDC). The Aave pool proxy left with Aave's deferral (3 December 2026).
        assert_eq!(registry.contracts().filter(|contract| contract.implementation.is_some()).count(), 1);
    }

    #[test]
    fn keys_are_shared_only_within_registered_coverage() {
        let registry = registry();
        let private = registry.private([WALLET, SESSION]);
        let class = |address, slot: Option<u64>| registry.classify(address, slot.map(U256::from), &private);
        // Accounts: registered contracts are shared, private addresses are not, the rest is unclassified.
        assert_eq!(class(POOL, None), Class::Shared);
        assert_eq!(class(TOKEN, None), Class::Shared);
        assert_eq!(class(WALLET, None), Class::WalletSpecific);
        assert_eq!(class(SESSION, None), Class::WalletSpecific);
        assert_eq!(class(Address::repeat_byte(0x55), None), Class::Unclassified);
        // Slots: any slot of whole coverage, the listed slots of points coverage, none of account coverage.
        assert_eq!(class(POOL, Some(0)), Class::Shared);
        assert_eq!(class(POOL, Some(123_456)), Class::Shared);
        assert_eq!(class(POINTS, Some(7)), Class::Shared);
        assert_eq!(class(POINTS, Some(9)), Class::Unclassified);
        assert_eq!(class(TOKEN, Some(0)), Class::Unclassified);
        // The wallet's own storage is never shared, whatever the slot.
        assert_eq!(class(WALLET, Some(1)), Class::WalletSpecific);
        assert_eq!(class(Address::repeat_byte(0x55), Some(1)), Class::Unclassified);
    }

    #[test]
    fn slots_derived_from_a_private_address_stay_private_on_shared_contracts() {
        let registry = registry();
        let recipient = Address::repeat_byte(0x77);
        let private = registry.private([WALLET, SESSION, recipient]);
        let class = |address, slot| registry.classify(address, Some(slot), &private);
        // balanceOf[wallet] at mapping index 0, and a struct field after it.
        let balance = mapping_slot(WALLET, U256::ZERO);
        assert_eq!(class(POOL, balance), Class::WalletSpecific, "privacy comes before whole coverage");
        assert_eq!(class(POOL, balance + U256::from(1)), Class::WalletSpecific);
        assert_eq!(class(TOKEN, balance), Class::WalletSpecific);
        // allowance[wallet][pool] and allowance[pool][wallet] at index 1.
        assert_eq!(class(POOL, mapping_slot(POOL, mapping_slot(WALLET, U256::from(1)))), Class::WalletSpecific);
        assert_eq!(class(POOL, mapping_slot(WALLET, mapping_slot(POOL, U256::from(1)))), Class::WalletSpecific);
        // A recipient named by the operation is private too.
        assert_eq!(class(POOL, mapping_slot(recipient, U256::from(3))), Class::WalletSpecific);
        // The pool's own balance slot, and another party's, are not derived from a private address.
        assert_eq!(class(POOL, mapping_slot(POOL, U256::ZERO)), Class::Shared);
        assert_eq!(class(POOL, mapping_slot(Address::repeat_byte(0x55), U256::ZERO)), Class::Shared);
        // A listed slot of points coverage that is also derived from the wallet stays private.
        let listed = SharedRegistry::parse(&format!(r#"{{"version": 1, "chainId": 1, "contracts": [
            {{"name": "p", "role": "x", "address": "{POINTS:#x}", "coverage": "points", "codeHash": null, "slots": ["{balance:#x}"]}}
        ], "derivation": {{"maxMappingIndex": 4, "structOffsets": 0}}}}"#)).unwrap();
        assert_eq!(listed.classify(POINTS, Some(balance), &listed.private([WALLET])), Class::WalletSpecific);
        // A registered contract is never treated as a private address, even when the call data names it.
        assert!(!registry.private([POOL, WALLET]).contains(POOL));
    }

    #[test]
    fn call_data_addresses_are_found_and_plain_numbers_are_not() {
        let mut input = vec![0xaa, 0xbb, 0xcc, 0xdd];
        input.extend(word(TOKEN));
        input.extend(word(WALLET));
        input.extend(U256::from(5_000).to_be_bytes::<32>());
        input.extend(U256::MAX.to_be_bytes::<32>());
        assert_eq!(calldata_addresses(&input), vec![TOKEN, WALLET]);
        assert!(calldata_addresses(&[1, 2]).is_empty());
    }

    #[test]
    fn a_proxy_whose_implementation_changed_is_noticed() {
        let implementation = Address::repeat_byte(0xb1);
        let registry = SharedRegistry::parse(&format!(r#"{{"version": 1, "chainId": 1, "contracts": [
            {{"name": "proxy", "role": "token", "address": "{TOKEN:#x}", "coverage": "account", "codeHash": null,
              "implementation": {{"slot": "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc", "address": "{implementation:#x}"}}}}
        ], "derivation": {{"maxMappingIndex": 4, "structOffsets": 0}}}}"#)).unwrap();
        let slot: U256 = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc".parse().unwrap();
        let word = |address: Address| U256::from_be_slice(address.as_slice());
        assert!(registry.slot_allowed(TOKEN, slot, word(implementation)));
        assert!(!registry.slot_allowed(TOKEN, slot, word(Address::repeat_byte(0xb2))), "an upgraded proxy");
        assert!(!registry.slot_allowed(TOKEN, slot, U256::ZERO));
        // Other slots and other contracts are not constrained.
        assert!(registry.slot_allowed(TOKEN, U256::from(1), word(Address::repeat_byte(0xb2))));
        assert!(registry.slot_allowed(POOL, slot, U256::from(5)));
    }

    #[test]
    fn invalid_registries_are_refused() {
        let with = |contracts: &str, derivation: &str| SharedRegistry::parse(&format!(
            r#"{{"version": 1, "chainId": 1, "contracts": [{contracts}], "derivation": {derivation}}}"#));
        let ok = r#"{"maxMappingIndex": 4, "structOffsets": 0}"#;
        let entry = |coverage: &str, extra: &str| format!(
            r#"{{"name": "c", "role": "x", "address": "{POOL:#x}", "coverage": "{coverage}", "codeHash": null{extra}}}"#);
        assert!(with(&entry("whole", ""), ok).is_ok());
        assert!(with(&format!("{},{}", entry("whole", ""), entry("account", "")), ok).is_err(), "listed twice");
        assert!(with(&entry("whole", r#", "slots": ["0x1"]"#), ok).is_err(), "slots without points coverage");
        assert!(with(&entry("everything", ""), ok).is_err());
        assert!(with(&entry("whole", r#", "extra": 1"#), ok).is_err());
        assert!(with(&entry("whole", ""), r#"{"maxMappingIndex": 100000, "structOffsets": 0}"#).is_err());
    }
}
