//! BAL-based healing (EIP-8189 style, without requiring snap/2): values
//! proven at an older block are rolled forward with the verified block access
//! lists of every later block, and storage ranges downloaded at different
//! pivots are brought to one final pivot.
//!
//! The rules match `StateDiff::resolve_lifecycle`: a diff carries each
//! changed field's final value; an account whose storage the block reset (or
//! may have reset) is `wiped`, and only its writes after the reset are kept.
//! A wipe therefore makes the account's earlier storage unknown, and only
//! later writes are known again. An account the block hid (rule 6) cannot be
//! rolled forward at all.
//! Every complete storage set healed here is still checked against the final
//! pivot's storage root before coverage is granted, so a healing mistake can
//! only fail closed.
use crate::layers::{Account, StateDiff};
use alloy_primitives::{B256, U256};
use std::{collections::BTreeMap, sync::Arc};

/// The account after `diffs` (oldest first), from its value before them, or
/// `None` when a block hid it (its state after that block is not established).
pub fn roll_account(mut account: Account, key: B256, diffs: &[Arc<StateDiff>]) -> Option<Account> {
    for diff in diffs {
        if diff.unknown_accounts.contains(&key) {
            return None;
        }
        if let Some(changed) = diff.accounts.get(&key) {
            if let Some(balance) = changed.balance { account.balance = balance; }
            if let Some(nonce) = changed.nonce { account.nonce = nonce; }
            if let Some(code_hash) = changed.code_hash { account.code_hash = code_hash; }
        }
    }
    Some(account)
}

/// The slot after `diffs`, or `None` when a lifecycle wipe makes it unknown.
pub fn roll_slot(value: U256, account: B256, slot: B256, diffs: &[Arc<StateDiff>]) -> Option<U256> {
    let mut current = Some(value);
    for diff in diffs {
        if diff.wiped.contains(&account) {
            current = None;
        }
        if let Some(written) = diff.storage.get(&account).and_then(|slots| slots.get(&slot)) {
            current = Some(*written);
        }
    }
    current
}

/// Applies the storage writes of `diffs` for keys in `[start, end)` (`end`
/// `None`: to the end of the key space) to a range of nonzero slots. Fails
/// when the account was possibly destroyed meanwhile.
pub fn roll_range(slots: &mut BTreeMap<B256, U256>, account: B256, start: B256, end: Option<B256>,
    diffs: &[Arc<StateDiff>]) -> Result<(), &'static str> {
    let inside = |slot: &B256| *slot >= start && end.is_none_or(|end| *slot < end);
    for diff in diffs {
        if diff.wiped.contains(&account) {
            return Err("account lifecycle changed between pivots");
        }
        if let Some(writes) = diff.storage.get(&account) {
            for (slot, value) in writes.iter().filter(|(slot, _)| inside(slot)) {
                if value.is_zero() {
                    slots.remove(slot);
                } else {
                    slots.insert(*slot, *value);
                }
            }
        }
    }
    Ok(())
}

/// One downloaded range of a multi-pivot complete-storage acquisition.
#[derive(Debug, Clone)]
pub struct PivotRange {
    pub start: B256,
    pub end: Option<B256>,
    pub pivot: u64,
    pub slots: BTreeMap<B256, U256>,
}

/// Brings every range to the final pivot with `history(pivot)` (the diffs of
/// blocks `pivot + 1 ..= final`) and merges them into one slot set.
pub fn heal_ranges(account: B256, ranges: Vec<PivotRange>, final_pivot: u64,
    history: impl Fn(u64) -> Option<Vec<Arc<StateDiff>>>) -> Result<BTreeMap<B256, U256>, String> {
    let mut all = BTreeMap::new();
    for mut range in ranges {
        if range.pivot != final_pivot {
            let diffs = history(range.pivot)
                .ok_or_else(|| format!("no retained access lists from block {} to {final_pivot}", range.pivot))?;
            roll_range(&mut range.slots, account, range.start, range.end, &diffs)?;
        }
        for (slot, value) in range.slots {
            if all.insert(slot, value).is_some() {
                return Err("overlapping storage ranges".into());
            }
        }
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layers::AccountFields;
    use alloy_primitives::KECCAK256_EMPTY;

    fn k(n: u8) -> B256 { B256::repeat_byte(n) }

    fn diff(account: B256, writes: &[(u8, u64)], wiped: bool) -> Arc<StateDiff> {
        let mut diff = StateDiff::default();
        for (slot, value) in writes {
            diff.storage.entry(account).or_default().insert(k(*slot), U256::from(*value));
        }
        if wiped { diff.wiped.insert(account); }
        Arc::new(diff)
    }

    #[test]
    fn accounts_take_each_later_field_change() {
        let key = k(1);
        let mut first = StateDiff::default();
        first.accounts.insert(key, AccountFields { balance: Some(U256::from(9)), ..Default::default() });
        let mut second = StateDiff::default();
        second.accounts.insert(key, AccountFields { nonce: Some(4), ..Default::default() });
        let start = Account { balance: U256::from(1), nonce: 3, code_hash: KECCAK256_EMPTY };
        let rolled = roll_account(start, key, &[Arc::new(first.clone()), Arc::new(second), diff(k(2), &[], false)]).unwrap();
        assert_eq!((rolled.balance, rolled.nonce, rolled.code_hash), (U256::from(9), 4, KECCAK256_EMPTY));
        // A block that hid the account ends the roll: its later state is not established.
        let mut hidden = StateDiff::default();
        hidden.unknown_accounts.insert(key);
        assert_eq!(roll_account(start, key, &[Arc::new(first), Arc::new(hidden)]), None);
    }

    #[test]
    fn slots_follow_writes_and_a_wipe_makes_them_unknown_until_rewritten() {
        let account = k(1);
        assert_eq!(roll_slot(U256::from(5), account, k(7), &[diff(account, &[(8, 1)], false)]), Some(U256::from(5)));
        assert_eq!(roll_slot(U256::from(5), account, k(7), &[diff(account, &[(7, 0)], false)]), Some(U256::ZERO));
        assert_eq!(roll_slot(U256::from(5), account, k(7), &[diff(account, &[], true)]), None);
        assert_eq!(roll_slot(U256::from(5), account, k(7), &[diff(account, &[], true), diff(account, &[(7, 3)], false)]), Some(U256::from(3)));
    }

    #[test]
    fn ranges_heal_only_their_own_keys_and_refuse_lifecycle_changes() {
        let account = k(1);
        let early = PivotRange { start: B256::ZERO, end: Some(k(0x50)), pivot: 10,
            slots: [(k(0x10), U256::from(1)), (k(0x20), U256::from(2))].into_iter().collect() };
        let late = PivotRange { start: k(0x50), end: None, pivot: 12,
            slots: [(k(0x60), U256::from(6))].into_iter().collect() };
        // Block 11 deletes 0x20, adds 0x30, and writes 0x60 (already in the
        // late range, downloaded after block 11). Block 12 adds 0x40.
        let history = |pivot: u64| match pivot {
            10 => Some(vec![diff(account, &[(0x20, 0), (0x30, 3), (0x60, 7)], false), diff(account, &[(0x40, 4)], false)]),
            _ => None,
        };
        let all = heal_ranges(account, vec![early.clone(), late.clone()], 12, history).unwrap();
        let expected: BTreeMap<B256, U256> = [(k(0x10), 1u64), (k(0x30), 3), (k(0x40), 4), (k(0x60), 6)]
            .into_iter().map(|(slot, value)| (slot, U256::from(value))).collect();
        assert_eq!(all, expected);
        // Missing history, or a wipe in between: refused.
        assert!(heal_ranges(account, vec![early.clone()], 12, |_| None).is_err());
        assert!(heal_ranges(account, vec![early], 12, |_| Some(vec![diff(account, &[], true)])).is_err());
    }
}
