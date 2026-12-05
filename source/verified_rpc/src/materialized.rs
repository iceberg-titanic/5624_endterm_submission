//! Startup integrity of materialized values (plan C-6).
//!
//! A stored proof can stay valid while the value materialized from it is
//! damaged: the flat tables hold values, not proofs. This module rebuilds an
//! account's current values from what is authenticated on its own and
//! compares them with the stored ones:
//!
//! 1. start from an evidence group, verified again against this
//!    participant's own header at the group's anchor;
//! 2. apply every block access list from the anchor to the stored block, each
//!    checked against its own header's commitment, with the lifecycle rules
//!    (plan 5.2) evaluated from the rebuilt account itself, so presence is
//!    never guessed;
//! 3. compare with the stored account and slots at that block.
//!
//! A difference is a mismatch (the caller quarantines). A value that is not
//! stored, an update that is not held, or an account whose presence a block
//! leaves indeterminate is not a mismatch: nothing false is stored, and the
//! check says how much it could not cover.
use crate::{
    layers::{Account, DiskState, StateDiff, account_key, prior_of},
    lifecycle::Presence,
};
use alloy_eip7928::AccountChanges;
use alloy_primitives::{B256, U256};
use std::collections::BTreeMap;

/// One account as evidence established it at its anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// `None`: verified absent.
    pub account: Option<Account>,
    /// Proven slots by hashed key, zero values included. With `complete`,
    /// every slot not listed is zero.
    pub slots: BTreeMap<B256, U256>,
    pub complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rolled {
    Known(Held),
    /// The block at this position of the update sequence leaves the account's
    /// presence indeterminate (LC9) or quarantined (LC10).
    Indeterminate(usize),
}

/// Applies `updates` (oldest first, one verified access list per block) to `start`.
pub fn roll(key: B256, start: Held, updates: &[Vec<AccountChanges>]) -> Rolled {
    let mut held = start;
    for (position, update) in updates.iter().enumerate() {
        let own: Vec<AccountChanges> = update.iter().filter(|change| account_key(change.address) == key).cloned().collect();
        if own.is_empty() {
            continue;
        }
        let mut diff = StateDiff::from_bal(&own);
        let marker = Some(if held.account.is_some() { Presence::Present } else { Presence::Absent });
        let prior = prior_of(Some(held.account.unwrap_or(Account::ABSENT)), marker);
        diff.resolve_lifecycle(|_| prior);
        if diff.unknown_accounts.contains(&key) {
            return Rolled::Indeterminate(position);
        }
        let mut account = held.account.unwrap_or(Account::ABSENT);
        if let Some(fields) = diff.accounts.get(&key) {
            if let Some(balance) = fields.balance { account.balance = balance; }
            if let Some(nonce) = fields.nonce { account.nonce = nonce; }
            if let Some(code_hash) = fields.code_hash { account.code_hash = code_hash; }
        }
        held.account = match diff.presence.get(&key) {
            Some(Presence::Absent) => None,
            Some(Presence::Present) => Some(account),
            // Not decided by this block: unchanged.
            _ => held.account,
        };
        if diff.wiped.contains(&key) {
            // A removal: every slot the account had is zero, and its storage is known in full.
            held.slots.clear();
            held.complete = true;
        }
        for (slot, value) in diff.storage.get(&key).into_iter().flatten() {
            if held.complete {
                if value.is_zero() { held.slots.remove(slot); } else { held.slots.insert(*slot, *value); }
            } else if let Some(known) = held.slots.get_mut(slot) {
                *known = *value;
            }
        }
    }
    Rolled::Known(held)
}

/// What a comparison covered.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Compared {
    pub accounts: u64,
    pub slots: u64,
    /// Values rebuilt but not stored: nothing to compare.
    pub not_stored: u64,
    pub mismatches: Vec<String>,
}

/// Compares the rebuilt account with the values stored at the disk block.
/// `stored_slots`: every stored slot row of the account, used when its
/// storage is known in full (a stored non-zero slot the rebuilt state does
/// not have is a mismatch too).
pub async fn compare(disk: &dyn DiskState, key: B256, held: &Held, stored_slots: &[(B256, U256)]) -> anyhow::Result<Compared> {
    let mut compared = Compared::default();
    match disk.account(key).await?.and_then(|fields| fields.complete()) {
        None => compared.not_stored += 1,
        Some(stored) => {
            compared.accounts += 1;
            let rebuilt = held.account.unwrap_or(Account::ABSENT);
            if stored != rebuilt {
                compared.mismatches.push(format!("account {key}: stored {stored:?}, rebuilt {rebuilt:?}"));
            }
        }
    }
    for (slot, rebuilt) in &held.slots {
        match disk.storage(key, *slot).await? {
            None => compared.not_stored += 1,
            Some(stored) => {
                compared.slots += 1;
                if stored != *rebuilt {
                    compared.mismatches.push(format!("account {key} slot {slot}: stored {stored}, rebuilt {rebuilt}"));
                }
            }
        }
    }
    if held.complete {
        for (slot, stored) in stored_slots.iter().filter(|(slot, _)| !held.slots.contains_key(slot)) {
            compared.slots += 1;
            if !stored.is_zero() {
                compared.mismatches.push(format!("account {key} slot {slot}: stored {stored}, rebuilt 0"));
            }
        }
    }
    Ok(compared)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{layers::{MemoryDisk, slot_key}, state_store::Head};
    use alloy_eip7928::{BalanceChange, BlockAccessIndex, NonceChange, SlotChanges, StorageChange};
    use alloy_primitives::{Address, KECCAK256_EMPTY};

    const CONTRACT: Address = Address::repeat_byte(0x51);
    fn index(i: u64) -> BlockAccessIndex { BlockAccessIndex::new(i) }
    fn slot(n: u64) -> B256 { slot_key(U256::from(n)) }
    fn contract() -> Account { Account { balance: U256::from(5), nonce: 1, code_hash: B256::repeat_byte(0xc0) } }
    /// One block's entry for the contract: slot writes as (slot, position, value), and a balance change.
    fn entry(writes: &[(u64, u64, u64)], balance: Option<(u64, u64)>) -> AccountChanges {
        let mut change = AccountChanges::new(CONTRACT);
        for (slot_number, at, value) in writes {
            change.storage_changes.push(SlotChanges::new(U256::from(*slot_number), vec![StorageChange::new(index(*at), U256::from(*value))]));
        }
        change.balance_changes = balance.iter().map(|(at, value)| BalanceChange::new(index(*at), U256::from(*value))).collect();
        change
    }
    fn held(slots: &[(u64, u64)], complete: bool) -> Held {
        Held { account: Some(contract()), slots: slots.iter().map(|(s, v)| (slot(*s), U256::from(*v))).collect(), complete }
    }

    #[test]
    fn updates_are_applied_to_proven_slots_only_unless_storage_is_known_in_full() {
        let key = account_key(CONTRACT);
        let updates = vec![vec![entry(&[(1, 1, 70), (2, 2, 80)], None)], vec![AccountChanges::new(Address::repeat_byte(9))],
            vec![entry(&[(1, 3, 0)], Some((1, 9)))]];
        // Points: slot 2 was never proven, so its write is not a held value.
        let Rolled::Known(points) = roll(key, held(&[(1, 7)], false), &updates) else { panic!() };
        assert_eq!(points.slots, [(slot(1), U256::ZERO)].into_iter().collect());
        assert_eq!(points.account.unwrap().balance, U256::from(9));
        // Whole storage: every write counts, and a zero write removes the slot.
        let Rolled::Known(whole) = roll(key, held(&[(1, 7), (3, 30)], true), &updates) else { panic!() };
        assert_eq!(whole.slots, [(slot(2), U256::from(80)), (slot(3), U256::from(30))].into_iter().collect());
    }

    #[test]
    fn removal_recreation_and_indeterminate_presence_follow_the_lifecycle_rules() {
        let funded = Address::repeat_byte(0x52);
        let key = account_key(funded);
        let start = Held { account: Some(Account { balance: U256::from(4), nonce: 0, code_hash: KECCAK256_EMPTY }), slots: BTreeMap::new(), complete: false };
        let change = |balances: &[(u64, u64)]| {
            let mut change = AccountChanges::new(funded);
            change.balance_changes = balances.iter().map(|(i, v)| BalanceChange::new(index(*i), U256::from(*v))).collect();
            change
        };
        // Drained: verified absent, storage known in full (and empty).
        let Rolled::Known(drained) = roll(key, start.clone(), &[vec![change(&[(1, 0)])]]) else { panic!() };
        assert_eq!((drained.account, drained.complete), (None, true));
        // A later block lists the absent account without a change: still absent.
        assert_eq!(roll(key, drained.clone(), &[vec![AccountChanges::new(funded)]]), Rolled::Known(drained.clone()));
        // Funded again, with a nonce: present with exactly those values.
        let mut again = change(&[(2, 6)]);
        again.nonce_changes = vec![NonceChange::new(index(2), 1)];
        let Rolled::Known(recreated) = roll(key, drained, &[vec![again]]) else { panic!() };
        assert_eq!(recreated.account, Some(Account { balance: U256::from(6), nonce: 1, code_hash: KECCAK256_EMPTY }));
        // Present and empty, then listed unchanged: indeterminate at that block (LC9).
        let empty = Held { account: Some(Account::ABSENT), slots: BTreeMap::new(), complete: false };
        assert_eq!(roll(key, empty, &[vec![], vec![AccountChanges::new(funded)]]), Rolled::Indeterminate(1));
    }

    #[tokio::test]
    async fn a_damaged_stored_value_is_a_mismatch_and_a_missing_one_is_not() {
        let key = account_key(CONTRACT);
        let disk = MemoryDisk::default();
        let anchor = Head { number: 10, hash: B256::repeat_byte(10), parent: B256::repeat_byte(9) };
        disk.reset(anchor).await.unwrap();
        let mut stored = StateDiff::default();
        stored.accounts.insert(key, contract().into());
        stored.storage.entry(key).or_default().extend([(slot(1), U256::from(70)), (slot(3), U256::from(30))]);
        disk.learn(anchor.hash, &stored).await.unwrap();
        let rows = vec![(slot(1), U256::from(70)), (slot(3), U256::from(30))];
        // Equal: slot 2 was rebuilt but is not stored.
        let rebuilt = held(&[(1, 70), (2, 80), (3, 30)], true);
        let equal = compare(&disk, key, &rebuilt, &rows).await.unwrap();
        assert_eq!((equal.accounts, equal.slots, equal.not_stored, equal.mismatches.len()), (1, 2, 1, 0));
        // A stored slot differs.
        let mut damaged = StateDiff::default();
        damaged.storage.entry(key).or_default().insert(slot(1), U256::from(71));
        disk.learn(anchor.hash, &damaged).await.unwrap();
        assert_eq!(compare(&disk, key, &rebuilt, &rows).await.unwrap().mismatches.len(), 1);
        // A stored slot the rebuilt full storage does not have.
        let extra = vec![(slot(1), U256::from(70)), (slot(3), U256::from(30)), (slot(8), U256::from(1))];
        let only_two = held(&[(1, 71), (3, 30)], true);
        assert_eq!(compare(&disk, key, &only_two, &extra).await.unwrap().mismatches, vec![format!("account {key} slot {}: stored 1, rebuilt 0", slot(8))]);
        // A stored balance differs.
        let mut richer = held(&[], false);
        richer.account.as_mut().unwrap().balance = U256::from(6);
        assert_eq!(compare(&disk, key, &richer, &[]).await.unwrap().mismatches.len(), 1);
    }
}
