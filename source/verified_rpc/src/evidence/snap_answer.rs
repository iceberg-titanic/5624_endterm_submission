//! Turns snapshot-protocol replies into normalizer input (section 5.1).
//! Account entries arrive in the protocol's slim encoding and are expanded to
//! the full account encoding the trie stores, so that SN2 compares like with
//! like. Storage entries already carry the stored leaf value.
use super::normalize::{Answer, Rejected};
use alloy_primitives::B256;
use reth_eth_wire::snap::{AccountRangeMessage, StorageRangesMessage};

/// An account-range reply as a point answer.
pub fn account_answer(reply: AccountRangeMessage) -> Answer {
    let entries = reply
        .accounts
        .into_iter()
        .map(|account| {
            let (hash, account) = account.into_trie_entry();
            (hash, alloy_rlp::encode(account))
        })
        .collect();
    Answer { proof: reply.proof, entries }
}

/// A storage-ranges reply for a single account as a point answer. No list
/// at all is an empty answer (class E after normalization); more than one
/// list answers a different question and is rejected.
pub fn storage_answer(reply: StorageRangesMessage) -> Result<Answer, Rejected> {
    let mut lists = reply.slots.into_iter();
    let slots = match (lists.next(), lists.next()) {
        (None, _) => Vec::new(),
        (Some(slots), None) => slots,
        (Some(_), Some(_)) => return Err(Rejected("storage reply covers more than the one requested account".into())),
    };
    let entries: Vec<(B256, Vec<u8>)> = slots.into_iter().map(|slot| (slot.hash, slot.data.to_vec())).collect();
    Ok(Answer { proof: reply.proof, entries })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{HashedKey, normalize::{Class, normalize_point}, testing::{k, trie}, verify::{decode_account, decode_slot}};
    use alloy_primitives::U256;
    use alloy_trie::TrieAccount;
    use reth_eth_wire::snap::{AccountData, StorageData};

    #[test]
    fn slim_accounts_are_expanded_before_the_comparison() {
        let account = TrieAccount { nonce: 4, balance: U256::from(9), ..Default::default() };
        let (root, proofs) = trie(&[(k(0x20), alloy_rlp::encode(account)), (k(0x80), alloy_rlp::encode(account))], &[k(0x20)]);
        let reply = AccountRangeMessage { request_id: 1, accounts: vec![AccountData::from_trie_account(k(0x20), &account)], proof: proofs[&k(0x20)].clone() };
        let Class::A { value, .. } = normalize_point(root, HashedKey(k(0x20)), &account_answer(reply)).unwrap() else { panic!("not inclusion") };
        assert_eq!(decode_account(&value).unwrap(), account);
    }

    #[test]
    fn storage_replies_map_to_one_account() {
        let (root, proofs) = trie(&[(k(0x30), alloy_rlp::encode(U256::from(5)))], &[k(0x30)]);
        let one = StorageRangesMessage { request_id: 1, slots: vec![vec![StorageData::from_value(k(0x30), U256::from(5))]], proof: proofs[&k(0x30)].clone() };
        let Class::A { value, .. } = normalize_point(root, HashedKey(k(0x30)), &storage_answer(one).unwrap()).unwrap() else { panic!("not inclusion") };
        assert_eq!(decode_slot(&value).unwrap(), U256::from(5));
        let none = StorageRangesMessage { request_id: 1, slots: vec![], proof: vec![] };
        assert_eq!(normalize_point(root, HashedKey(k(0x30)), &storage_answer(none).unwrap()).unwrap().letter(), "E");
        let two = StorageRangesMessage { request_id: 1, slots: vec![vec![], vec![]], proof: vec![] };
        assert!(storage_answer(two).is_err());
    }
}
