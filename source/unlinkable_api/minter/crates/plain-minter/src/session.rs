//! What the plain minter does for one session (spec sections 7.7 and 8.2).
//!
//! TEST-ONLY: one process plays two minters. It signs with several minter keys
//! and splits the create response into two XOR shares itself. The real minter
//! never sees the response in clear.

// --- TUNABLE PARAMETERS ---
/// A mint is not started when less than this many seconds remain before the
/// mint deadline, so that `attestMint` does not land after it.
const MINT_SAFETY_MARGIN_SECONDS: u64 = 10;
/// Process exit code of the test hook that stops after the create request (F3).
pub const EXIT_AFTER_CREATE_CODE: i32 = 3;

use alloy::primitives::{keccak256, Bytes, B256, U256};
use alloy::signers::local::PrivateKeySigner;
use alloy::sol_types::Eip712Domain;
use anyhow::{anyhow, ensure, Context, Result};
use chain::{Pool, PoolParams, Session, SessionState};
use rand::rngs::OsRng;
use rand::RngCore;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::client::OpenRouter;

/// What to do with a session at chain time `now`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// X1, X2, deliveries, `attestMint`.
    Mint,
    /// X3, `settle`.
    Settle,
    /// Nothing to do yet.
    Wait,
    /// Mint deadline passed: remove a leftover key, wait for `cancel`.
    DeleteKeyAndWait,
    /// Cancelled: remove a leftover key, stop tracking.
    DeleteKeyAndForget,
    /// Finished: stop tracking.
    Forget,
}

pub fn decide(session: &Session, now: u64, params: &PoolParams) -> Action {
    match session.state {
        SessionState::Requested => {
            let deadline = session.requested_at.saturating_add(params.mint_deadline_seconds);
            if now.saturating_add(MINT_SAFETY_MARGIN_SECONDS) <= deadline {
                Action::Mint
            } else {
                Action::DeleteKeyAndWait
            }
        }
        SessionState::Minted => {
            if now >= session.expires_at.saturating_add(params.settle_delay_seconds) {
                Action::Settle
            } else {
                Action::Wait
            }
        }
        SessionState::Cancelled => Action::DeleteKeyAndForget,
        SessionState::Settled | SessionState::None => Action::Forget,
    }
}

/// Name given to the OpenRouter key of a session: the session id in hex.
pub fn session_name(session_id: B256) -> String {
    hex::encode(session_id)
}

/// On-chain key hash for an OpenRouter key hash. OpenRouter returns 64 hex
/// characters, which map to the 32 bytes directly; any other form is hashed.
pub fn key_hash_bytes(openrouter_hash: &str) -> B256 {
    match hex::decode(openrouter_hash) {
        Ok(bytes) if bytes.len() == 32 => B256::from_slice(&bytes),
        _ => keccak256(openrouter_hash.as_bytes()),
    }
}

/// Splits `secret` into two shares whose XOR is `secret`.
pub fn split_shares(secret: &[u8]) -> (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>) {
    let mut pad = Zeroizing::new(vec![0u8; secret.len()]);
    OsRng.fill_bytes(&mut pad);
    let masked = Zeroizing::new(secret.iter().zip(pad.iter()).map(|(s, p)| s ^ p).collect());
    (pad, masked)
}

pub struct Minter {
    pub pool: Pool,
    pub openrouter: OpenRouter,
    pub params: PoolParams,
    pub domain: Eip712Domain,
    /// Signing keys of the emulated minters, at least `params.threshold`.
    pub signers: Vec<PrivateKeySigner>,
    /// Test hook for F3: exit right after a successful create request.
    pub exit_after_create: bool,
}

impl Minter {
    /// Advances one session. Returns `true` when it needs no more work.
    pub async fn process(&self, session_id: B256, now: u64) -> Result<bool> {
        let session = self.pool.session(session_id).await?;
        match decide(&session, now, &self.params) {
            Action::Mint => self.mint(session_id, &session, now).await.map(|()| false),
            Action::Settle => self.settle(session_id).await.map(|()| true),
            Action::Wait => Ok(false),
            Action::DeleteKeyAndWait => self.delete_key(session_id).await.map(|()| false),
            Action::DeleteKeyAndForget => self.delete_key(session_id).await.map(|()| true),
            Action::Forget => Ok(true),
        }
    }

    async fn mint(&self, session_id: B256, session: &Session, now: u64) -> Result<()> {
        let name = session_name(session_id);
        // Key limit = cap - session fee (minter + treasurer fees, paid out of the cap at settle).
        let cap = self.params.key_limit(session.cap).ok_or_else(|| anyhow!("cap leaves no budget after the fees"))?;

        // F3: a key without an attestation is left from an interrupted run.
        if let Some(stale) = self.openrouter.find_key(&name).await? {
            warn!(session = %session_id, "key exists without attestation, deleting it (F3)");
            self.openrouter.delete_key(&stale.hash).await?;
        }

        let expires_at = now + self.params.session_lifetime_seconds;
        let response = self.openrouter.create_key(&name, cap, expires_at).await?;
        if self.exit_after_create {
            warn!(session = %session_id, "test hook: exiting after the create request");
            std::process::exit(EXIT_AFTER_CREATE_CODE);
        }

        // X2: sign only what the opened list shows (spec section 8.5).
        let observed = self
            .openrouter
            .find_key(&name)
            .await?
            .ok_or_else(|| anyhow!("created key is not in the key list"))?;
        ensure!(observed.limit_micro_usd == Some(cap), "key limit differs from the session cap");
        ensure!(observed.expires_at == Some(expires_at), "key expiry differs from the request");
        let key_hash = key_hash_bytes(&observed.hash);

        let digest =
            attestation::mint_digest(&self.domain, session_id, key_hash, session.cap, expires_at);
        let signatures = self.sign(digest)?;

        let (share_a, share_b) = split_shares(&response);
        drop(response);
        let key = &session.delivery_public_key;
        let delivery_a = delivery::seal_share(key, 0, &session_id.0, &share_a)?;
        let delivery_b = delivery::seal_share(key, 1, &session_id.0, &share_b)?;

        let transaction = self
            .pool
            .attest_mint(
                session_id,
                key_hash,
                expires_at,
                signatures,
                delivery_a.into(),
                delivery_b.into(),
            )
            .await
            .context("attestMint")?;
        info!(session = %session_id, %transaction, expires_at, "minted");
        Ok(())
    }

    async fn settle(&self, session_id: B256) -> Result<()> {
        let listed = self
            .openrouter
            .find_key(&session_name(session_id))
            .await?
            .ok_or_else(|| anyhow!("no key found for a minted session"))?;
        // X3: usage in micro-USD, rounded up by the parser.
        let usage = U256::from(self.openrouter.get_key(&listed.hash).await?.usage_micro_usd);
        let digest = attestation::usage_digest(&self.domain, session_id, usage);
        let transaction =
            self.pool.settle(session_id, usage, self.sign(digest)?).await.context("settle")?;
        info!(session = %session_id, %transaction, %usage, "settled");
        Ok(())
    }

    async fn delete_key(&self, session_id: B256) -> Result<()> {
        if let Some(stale) = self.openrouter.find_key(&session_name(session_id)).await? {
            self.openrouter.delete_key(&stale.hash).await?;
            info!(session = %session_id, "deleted the key of an unminted session");
        }
        Ok(())
    }

    fn sign(&self, digest: B256) -> Result<Vec<Bytes>> {
        self.signers
            .iter()
            .map(|signer| Ok(Bytes::copy_from_slice(&attestation::sign(signer, digest)?)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::Address;

    fn params() -> PoolParams {
        PoolParams {
            chain_id: 31337,
            minters: [Address::ZERO; chain::MINTER_COUNT],
            threshold: 2,
            mint_deadline_seconds: 600,
            session_lifetime_seconds: 3600,
            settle_delay_seconds: 60,
            session_fee: U256::ZERO,
        }
    }

    fn session(state: SessionState) -> Session {
        Session {
            cap: U256::from(1_000_000u64),
            delivery_public_key: [0; 32],
            requested_at: 1_000,
            expires_at: 5_000,
            state,
        }
    }

    #[test]
    fn requested_sessions_are_minted_only_before_the_deadline_margin() {
        let requested = session(SessionState::Requested);
        assert_eq!(decide(&requested, 1_000, &params()), Action::Mint);
        assert_eq!(decide(&requested, 1_600 - MINT_SAFETY_MARGIN_SECONDS, &params()), Action::Mint);
        assert_eq!(
            decide(&requested, 1_601 - MINT_SAFETY_MARGIN_SECONDS, &params()),
            Action::DeleteKeyAndWait
        );
    }

    #[test]
    fn minted_sessions_settle_after_expiry_plus_delay() {
        let minted = session(SessionState::Minted);
        assert_eq!(decide(&minted, 5_059, &params()), Action::Wait);
        assert_eq!(decide(&minted, 5_060, &params()), Action::Settle);
    }

    #[test]
    fn closed_sessions_are_dropped() {
        assert_eq!(decide(&session(SessionState::Cancelled), 0, &params()), Action::DeleteKeyAndForget);
        assert_eq!(decide(&session(SessionState::Settled), 0, &params()), Action::Forget);
        assert_eq!(decide(&session(SessionState::None), 0, &params()), Action::Forget);
    }

    #[test]
    fn shares_recombine_and_differ_from_the_secret() {
        // Reconstruction happens only here, in test code.
        let secret = b"HTTP/1.1 201 Created\r\n\r\n{\"key\":\"sk-or-v1-test\"}";
        let (a, b) = split_shares(secret);
        let joined: Vec<u8> = a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect();
        assert_eq!(joined, secret);
        assert_eq!(a.len(), secret.len());
        assert_ne!(a.as_slice(), secret.as_slice());
        assert_ne!(b.as_slice(), secret.as_slice());
    }

    #[test]
    fn key_hash_uses_hex_directly_and_hashes_other_forms() {
        let hex_hash = "11".repeat(32);
        assert_eq!(key_hash_bytes(&hex_hash), B256::repeat_byte(0x11));
        assert_eq!(key_hash_bytes("not-hex"), keccak256(b"not-hex"));
        assert_eq!(key_hash_bytes("abcd"), keccak256(b"abcd"));
    }

    #[test]
    fn session_name_is_plain_hex() {
        assert_eq!(session_name(B256::repeat_byte(0xab)), "ab".repeat(32));
    }
}
