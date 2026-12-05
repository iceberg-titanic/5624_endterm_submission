//! Account lifecycle (plan section 5.2, rules LC1 to LC10; packages I-4, C-2).
//!
//! A block update lists, per account, the values a field took at each
//! transaction position (block-access index). The rules are evaluated at
//! every position where the account has a change, in order, starting from the
//! account as held before the block:
//!
//! - LC3 creation: an absent account that gets a nonce change, a code change
//!   or a non-zero balance becomes present.
//! - LC4 removal: an account that is empty after a position (nonce zero,
//!   balance zero, no code) is absent from that position on, and every slot
//!   it had becomes zero. A later change can create it again.
//! - LC6, LC7: destroying a pre-existing contract, or clearing a delegation,
//!   removes nothing by itself: the account stays non-empty.
//! - LC9: an account held as empty and listed by a block without a change
//!   that makes it non-empty may have been touched (and removed) or only read.
//!   An update cannot tell, so its presence is indeterminate until fresh
//!   evidence resolves it.
//! - LC10: a storage change at a position after which the account is absent
//!   is impossible; the entry is quarantined. Conversely, a storage change at
//!   a position shows the account is present after it, even when its other
//!   fields are not held.
//!
//! When a decision needs a field that is not known (the account is not held),
//! the outcome is undecided and the account is hidden: unknown is never zero.
//! System phases (index zero and the index after the last transaction) follow
//! the same rules.
use alloy_primitives::{B256, KECCAK256_EMPTY, U256};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The account before the block, as held locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prior {
    /// Proven absent (exclusion evidence).
    Absent,
    /// Held with these values. A held account whose values are all empty is
    /// [`Prior::Empty`], not this.
    Present { balance: U256, nonce: u64, code_hash: B256 },
    /// Proven present with empty values (inclusion evidence of an empty account).
    PresentEmpty,
    /// Held as empty with no record of which: absent, or present and empty.
    Empty,
    /// Not held.
    Unknown,
}

/// The changes one account has at one block-access index.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub balance: Option<U256>,
    pub nonce: Option<u64>,
    pub code_hash: Option<B256>,
    pub storage_writes: bool,
}

/// One account's changes in one block, by block-access index.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trace {
    pub steps: BTreeMap<u64, Step>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Presence {
    Present,
    Absent,
    /// LC9: reads refused until fresh evidence resolves it.
    Indeterminate,
}

/// What the block did to the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Presence decided. `reset_after`: the account's storage was reset at
    /// this index (removal, LC4), so only writes at later indexes survive and
    /// every other slot is zero. `fields`: when the reset is certain, the
    /// account's complete fields after the block.
    Decided { presence: Presence, reset_after: Option<u64>, fields: Option<(U256, u64, B256)> },
    /// Storage may or may not have been reset at `reset_after`; the account's
    /// fields are known after the block, but older storage is not.
    StorageUncertain { reset_after: u64 },
    /// The account's state after the block is not established: hidden.
    Hidden { reason: Hide },
    /// Nothing held changes: not held and not changed, or held as empty
    /// and not listed.
    Untouched,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hide {
    /// LC9.
    Indeterminate,
    /// A field needed for the decision is not held.
    Undecided,
    /// LC10, with the index of the impossible write.
    Quarantine(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Emptiness {
    Empty,
    NonEmpty,
    Unknown,
}

#[derive(Debug, Clone, Copy)]
struct Fields {
    balance: Option<U256>,
    nonce: Option<u64>,
    code_hash: Option<B256>,
}

impl Fields {
    fn emptiness(&self) -> Emptiness {
        let nonzero = self.balance.is_some_and(|b| !b.is_zero())
            || self.nonce.is_some_and(|n| n != 0)
            || self.code_hash.is_some_and(|c| c != KECCAK256_EMPTY);
        if nonzero {
            Emptiness::NonEmpty
        } else if self.balance.is_some() && self.nonce.is_some() && self.code_hash.is_some() {
            Emptiness::Empty
        } else {
            Emptiness::Unknown
        }
    }
}

const EMPTY_FIELDS: Fields = Fields { balance: Some(U256::ZERO), nonce: Some(0), code_hash: Some(KECCAK256_EMPTY) };

/// Evaluates one account's block (`trace`) from what was held before it.
/// `listed`: the block's update lists the account at all (with or without
/// changes).
pub fn evaluate(prior: Prior, trace: &Trace, listed: bool) -> Outcome {
    #[derive(Clone, Copy, PartialEq)]
    enum State {
        Present,
        Absent,
        /// Absent, or present and empty.
        EmptyEither,
        Unknown,
    }
    let (mut fields, mut state) = match prior {
        Prior::Absent => (EMPTY_FIELDS, State::Absent),
        Prior::Present { balance, nonce, code_hash } => {
            let fields = Fields { balance: Some(balance), nonce: Some(nonce), code_hash: Some(code_hash) };
            // A held account with empty values is `Empty`; tolerate it here too.
            let state = if fields.emptiness() == Emptiness::Empty { State::EmptyEither } else { State::Present };
            (fields, state)
        }
        // A present and empty account that a block lists may have been touched and removed (LC9), so it is
        // evaluated like one of unknown presence; holding it apart matters to the store and to reports.
        Prior::PresentEmpty | Prior::Empty => (EMPTY_FIELDS, State::EmptyEither),
        Prior::Unknown => (Fields { balance: None, nonce: None, code_hash: None }, State::Unknown),
    };
    let mut removed_at: Option<u64> = None;
    let mut undecided_at: Option<u64> = None;
    for (index, step) in &trace.steps {
        if let Some(balance) = step.balance { fields.balance = Some(balance); }
        if let Some(nonce) = step.nonce { fields.nonce = Some(nonce); }
        if let Some(code_hash) = step.code_hash { fields.code_hash = Some(code_hash); }
        match fields.emptiness() {
            Emptiness::NonEmpty => state = State::Present,
            Emptiness::Empty => {
                if step.storage_writes {
                    return Outcome::Hidden { reason: Hide::Quarantine(*index) };
                }
                // Was it present (or possibly present) before this position?
                // Then it is removed here; an absent account stays absent.
                if state != State::Absent {
                    removed_at = Some(*index);
                }
                state = State::Absent;
            }
            // A verified block never writes storage of an account that ends
            // the position absent (LC10), so the write decides presence.
            Emptiness::Unknown if step.storage_writes => state = State::Present,
            Emptiness::Unknown => {
                undecided_at = Some(*index);
                state = State::Unknown;
            }
        }
    }
    match state {
        // Not held and not changed: nothing is held, nothing to decide.
        State::Unknown if trace.steps.is_empty() => Outcome::Untouched,
        State::Unknown => Outcome::Hidden { reason: Hide::Undecided },
        // LC9: held as empty, listed, nothing made it non-empty.
        State::EmptyEither if listed => Outcome::Hidden { reason: Hide::Indeterminate },
        State::EmptyEither => Outcome::Untouched,
        State::Present | State::Absent => {
            let presence = if state == State::Present { Presence::Present } else { Presence::Absent };
            match (removed_at, undecided_at) {
                // A possible removal after the last certain one: storage is uncertain.
                (removed, Some(undecided)) if removed.is_none_or(|removed| undecided > removed) => {
                    Outcome::StorageUncertain { reset_after: undecided }
                }
                (Some(removed), _) => {
                    // Certain reset at `removed`: fields restart from empty.
                    let mut after = EMPTY_FIELDS;
                    for step in trace.steps.range(removed + 1..).map(|(_, step)| step) {
                        if let Some(balance) = step.balance { after.balance = Some(balance); }
                        if let Some(nonce) = step.nonce { after.nonce = Some(nonce); }
                        if let Some(code_hash) = step.code_hash { after.code_hash = Some(code_hash); }
                    }
                    let fields = (after.balance.unwrap_or_default(), after.nonce.unwrap_or_default(), after.code_hash.unwrap_or(KECCAK256_EMPTY));
                    Outcome::Decided { presence, reset_after: Some(removed), fields: Some(fields) }
                }
                (None, _) => Outcome::Decided { presence, reset_after: None, fields: None },
            }
        }
    }
}

/// The test matrix of plan section 5.2, one test per row, constructed from
/// the rules (package I-4). Indexes: 0 and n+1 are system phases.
#[cfg(test)]
mod tests {
    use super::*;

    fn steps(list: &[(u64, Step)]) -> Trace {
        Trace { steps: list.iter().cloned().collect() }
    }
    fn balance(value: u64) -> Step { Step { balance: Some(U256::from(value)), ..Default::default() } }
    fn nonce(value: u64) -> Step { Step { nonce: Some(value), ..Default::default() } }
    fn code(hash: B256) -> Step { Step { code_hash: Some(hash), ..Default::default() } }
    fn writes(mut step: Step) -> Step { step.storage_writes = true; step }
    const CODE: B256 = B256::repeat_byte(0xc0);
    const DELEGATION: B256 = B256::repeat_byte(0xde);
    fn present(balance: u64, nonce: u64, code_hash: B256) -> Prior {
        Prior::Present { balance: U256::from(balance), nonce, code_hash }
    }
    fn decided(presence: Presence) -> Outcome {
        Outcome::Decided { presence, reset_after: None, fields: None }
    }

    #[test]
    fn creation_by_value_transfer() {
        assert_eq!(evaluate(Prior::Absent, &steps(&[(1, balance(5))]), true), decided(Presence::Present));
    }

    #[test]
    fn creation_by_deployment_with_storage() {
        let deploy = writes(Step { nonce: Some(1), code_hash: Some(CODE), ..Default::default() });
        assert_eq!(evaluate(Prior::Absent, &steps(&[(2, deploy)]), true), decided(Presence::Present));
    }

    #[test]
    fn removal_by_emptiness() {
        // A present account holding only a balance loses it all.
        let outcome = evaluate(present(9, 0, KECCAK256_EMPTY), &steps(&[(1, balance(0))]), true);
        assert_eq!(outcome, Outcome::Decided {
            presence: Presence::Absent, reset_after: Some(1), fields: Some((U256::ZERO, 0, KECCAK256_EMPTY)),
        });
    }

    #[test]
    fn removal_then_recreation_inside_one_block() {
        let outcome = evaluate(present(9, 0, KECCAK256_EMPTY), &steps(&[(1, balance(0)), (3, balance(4))]), true);
        assert_eq!(outcome, Outcome::Decided {
            presence: Presence::Present, reset_after: Some(1), fields: Some((U256::from(4), 0, KECCAK256_EMPTY)),
        });
    }

    #[test]
    fn creation_and_destruction_inside_one_transaction() {
        // No prior balance: no change at all is recorded; the account stays absent.
        assert_eq!(evaluate(Prior::Absent, &steps(&[]), true), decided(Presence::Absent));
        // With a prior balance: recorded as a change to zero; still absent.
        assert_eq!(evaluate(Prior::Absent, &steps(&[(2, balance(0))]), true), decided(Presence::Absent));
        // From a held, present balance-only account: removed.
        let outcome = evaluate(present(3, 0, KECCAK256_EMPTY), &steps(&[(2, balance(0))]), true);
        assert!(matches!(outcome, Outcome::Decided { presence: Presence::Absent, reset_after: Some(2), .. }));
    }

    #[test]
    fn destruction_of_a_pre_existing_contract_keeps_it() {
        // LC6: only the balance moves; code and storage stay.
        assert_eq!(evaluate(present(7, 1, CODE), &steps(&[(1, balance(0))]), true), decided(Presence::Present));
    }

    #[test]
    fn delegation_set_replaced_cleared_keeps_storage() {
        let prior = present(1, 1, KECCAK256_EMPTY);
        let trace = steps(&[(1, Step { nonce: Some(2), code_hash: Some(DELEGATION), ..Default::default() }),
            (2, code(B256::repeat_byte(0xdf))), (3, code(KECCAK256_EMPTY))]);
        // LC7: the nonce keeps it non-empty, so nothing is reset.
        assert_eq!(evaluate(prior, &trace, true), decided(Presence::Present));
    }

    #[test]
    fn slot_cleared_and_set_again_inside_one_block() {
        // Storage alone never decides presence; the final value is kept by the caller.
        let trace = steps(&[(1, writes(Step::default())), (2, writes(Step::default()))]);
        assert_eq!(evaluate(present(0, 1, CODE), &trace, true), decided(Presence::Present));
    }

    #[test]
    fn absent_account_read_without_change() {
        assert_eq!(evaluate(Prior::Absent, &steps(&[]), true), decided(Presence::Absent));
    }

    #[test]
    fn system_phase_credit_of_zero_to_an_absent_account() {
        assert_eq!(evaluate(Prior::Absent, &steps(&[(0, balance(0))]), true), decided(Presence::Absent));
    }

    #[test]
    fn present_and_empty_account_listed_without_change_is_indeterminate() {
        // LC9, for a store that knows the account is present and empty ...
        assert_eq!(evaluate(present(0, 0, KECCAK256_EMPTY), &steps(&[]), true), Outcome::Hidden { reason: Hide::Indeterminate });
        // ... and for one that holds it only as empty.
        assert_eq!(evaluate(Prior::Empty, &steps(&[]), true), Outcome::Hidden { reason: Hide::Indeterminate });
    }

    #[test]
    fn the_four_held_states_are_evaluated_apart() {
        // Verified absent, listed and unchanged: still absent, nothing to refetch.
        assert_eq!(evaluate(Prior::Absent, &steps(&[]), true), decided(Presence::Absent));
        // Present and empty, or empty with no record of which: an unchanged listing is indeterminate (LC9).
        for prior in [Prior::PresentEmpty, Prior::Empty] {
            assert_eq!(evaluate(prior, &steps(&[]), true), Outcome::Hidden { reason: Hide::Indeterminate });
            // A recorded change to zero removes it at that position; older storage is reset.
            assert!(matches!(evaluate(prior, &steps(&[(2, balance(0))]), true),
                Outcome::Decided { presence: Presence::Absent, reset_after: Some(2), .. }));
            // A change that makes it non-empty decides presence without a reset.
            assert_eq!(evaluate(prior, &steps(&[(1, balance(3))]), true), decided(Presence::Present));
        }
        // Verified absent with a zero credit: no removal is recorded, because nothing was there.
        assert_eq!(evaluate(Prior::Absent, &steps(&[(2, balance(0))]), true), decided(Presence::Absent));
        // Present and non-empty, listed and unchanged: present.
        assert_eq!(evaluate(present(1, 0, KECCAK256_EMPTY), &steps(&[]), true), decided(Presence::Present));
    }

    #[test]
    fn an_empty_account_touched_then_funded_at_a_later_position() {
        // Position 1 records a zero balance (touch and removal), position 3 funds it again.
        let outcome = evaluate(Prior::PresentEmpty, &steps(&[(1, balance(0)), (3, balance(8))]), true);
        assert_eq!(outcome, Outcome::Decided {
            presence: Presence::Present, reset_after: Some(1), fields: Some((U256::from(8), 0, KECCAK256_EMPTY)),
        });
    }

    #[test]
    fn a_cleared_delegation_and_cleared_storage_keep_the_account() {
        // Setting a delegation raises the nonce, so the account stays present after the delegation is cleared.
        let trace = steps(&[(1, Step { nonce: Some(1), code_hash: Some(DELEGATION), ..Default::default() }), (2, code(KECCAK256_EMPTY))]);
        assert_eq!(evaluate(Prior::Absent, &trace, true), decided(Presence::Present));
        // A contract whose storage is cleared slot by slot stays present: storage never decides presence.
        let cleared = steps(&[(1, writes(Step::default())), (4, writes(Step::default()))]);
        assert_eq!(evaluate(present(0, 1, CODE), &cleared, true), decided(Presence::Present));
    }

    #[test]
    fn storage_held_for_an_account_that_becomes_absent_is_reset() {
        // LC4: the reset index tells the caller that every older slot is zero.
        let outcome = evaluate(present(5, 0, KECCAK256_EMPTY), &steps(&[(4, balance(0))]), true);
        assert!(matches!(outcome, Outcome::Decided { reset_after: Some(4), .. }));
    }

    #[test]
    fn a_storage_write_where_the_account_ends_absent_is_quarantined() {
        // LC10.
        let outcome = evaluate(present(5, 0, KECCAK256_EMPTY), &steps(&[(4, writes(balance(0)))]), true);
        assert_eq!(outcome, Outcome::Hidden { reason: Hide::Quarantine(4) });
    }

    #[test]
    fn unknown_is_never_zero() {
        // Not held: a balance falling to zero cannot decide emptiness.
        assert_eq!(evaluate(Prior::Unknown, &steps(&[(1, balance(0))]), true), Outcome::Hidden { reason: Hide::Undecided });
        // Not held, but a non-zero change decides it at every position.
        assert_eq!(evaluate(Prior::Unknown, &steps(&[(1, nonce(3)), (2, balance(0))]), true), decided(Presence::Present));
        // A possible removal, then a certain re-creation: fields known, older storage not.
        assert_eq!(evaluate(Prior::Unknown, &steps(&[(1, balance(0)), (2, balance(1))]), true),
            Outcome::StorageUncertain { reset_after: 1 });
        // Not held and not changed: nothing to do.
        assert_eq!(evaluate(Prior::Unknown, &steps(&[]), true), Outcome::Untouched);
        // Not held, but its storage is written: present after the write (LC10).
        assert_eq!(evaluate(Prior::Unknown, &steps(&[(2, writes(Step::default()))]), true), decided(Presence::Present));
    }

    #[test]
    fn a_certain_removal_after_an_uncertain_one_resets_from_the_certain_one() {
        let trace = steps(&[(1, balance(0)), (2, Step { balance: Some(U256::ZERO), nonce: Some(0), code_hash: Some(KECCAK256_EMPTY), storage_writes: false })]);
        let outcome = evaluate(Prior::Unknown, &trace, true);
        assert!(matches!(outcome, Outcome::Decided { presence: Presence::Absent, reset_after: Some(2), .. }));
    }
}
