//! Minter-side access to one deployed `IcebergPool` contract.
//!
//! Only the parts a minter needs are bound: the `SessionRequested` event, the
//! session record, the timing parameters, `attestMint` and `settle`. The
//! declarations must match `contracts/src/IcebergPool.sol`.

// --- TUNABLE PARAMETERS ---
/// Number of minters registered in the contract (`MINTER_COUNT`).
pub const MINTER_COUNT: usize = 3;

use alloy::eips::BlockNumberOrTag;
use alloy::primitives::{Address, Bytes, B256, U256};
use alloy::providers::{DynProvider, Provider, ProviderBuilder};
use alloy::signers::local::PrivateKeySigner;
use alloy::sol;

sol! {
    #[sol(rpc)]
    contract IcebergPool {
        event SessionRequested(bytes32 indexed sessionId, uint256 cap, bytes32 deliveryPubKey);

        function sessions(bytes32 sessionId) external view returns (
            uint256 cap,
            uint256 refundKeyHash,
            bytes32 deliveryPubKey,
            bytes32 keyHash,
            uint64 requestedAt,
            uint64 expiresAt,
            uint8 state
        );
        function minters(uint256 index) external view returns (address);
        function threshold() external view returns (uint256);
        function sessionFee() external view returns (uint256);
        function mintDeadlineSeconds() external view returns (uint64);
        function sessionLifetimeSeconds() external view returns (uint64);
        function settleDelaySeconds() external view returns (uint64);
        function mintDigest(bytes32 sessionId, bytes32 keyHash, uint256 cap, uint64 expiresAt)
            external view returns (bytes32);
        function usageDigest(bytes32 sessionId, uint256 usage) external view returns (bytes32);

        function attestMint(
            bytes32 sessionId,
            bytes32 keyHash,
            uint64 expiresAt,
            bytes[] signatures,
            bytes deliveryA,
            bytes deliveryB
        ) external;
        function settle(bytes32 sessionId, uint256 usage, bytes[] signatures) external;
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    /// Transport, node or revert error. The text comes from the node; it never
    /// contains minter secrets because none are sent to the node.
    #[error("rpc: {0}")]
    Rpc(String),
    #[error("transaction {0} reverted")]
    Reverted(B256),
    #[error("unknown session state {0}")]
    UnknownState(u8),
    #[error("node returned no latest block")]
    NoBlock,
    #[error("invalid rpc url")]
    InvalidUrl,
}

fn rpc(error: impl std::fmt::Display) -> ChainError {
    ChainError::Rpc(error.to_string())
}

/// `IcebergPool.SessionState`, same order as the contract enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    None,
    Requested,
    Minted,
    Settled,
    Cancelled,
}

impl TryFrom<u8> for SessionState {
    type Error = ChainError;

    fn try_from(value: u8) -> Result<Self, ChainError> {
        Ok(match value {
            0 => SessionState::None,
            1 => SessionState::Requested,
            2 => SessionState::Minted,
            3 => SessionState::Settled,
            4 => SessionState::Cancelled,
            other => return Err(ChainError::UnknownState(other)),
        })
    }
}

/// The session record fields a minter acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// Spend limit in micro-USD.
    pub cap: U256,
    pub delivery_public_key: [u8; 32],
    pub requested_at: u64,
    pub expires_at: u64,
    pub state: SessionState,
}

/// Constructor parameters of the pool that never change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolParams {
    pub chain_id: u64,
    pub minters: [Address; MINTER_COUNT],
    pub threshold: usize,
    pub mint_deadline_seconds: u64,
    pub session_lifetime_seconds: u64,
    pub settle_delay_seconds: u64,
    /// Micro-USD of every cap paid as fees at settle (minter fee + treasurer fee); the key may spend cap - session_fee.
    pub session_fee: U256,
}

impl PoolParams {
    /// The OpenRouter spend limit to give a session's key: its cap minus the minters' fee, in micro-USD.
    /// None when the cap does not leave a positive budget or the limit does not fit in 64 bits.
    pub fn key_limit(&self, cap: U256) -> Option<u64> {
        cap.checked_sub(self.session_fee).filter(|b| !b.is_zero()).and_then(|b| u64::try_from(b).ok())
    }
}

/// Number and timestamp of the latest block. The timestamp is the minter's clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    pub number: u64,
    pub timestamp: u64,
}

pub struct Pool {
    contract: IcebergPool::IcebergPoolInstance<DynProvider>,
}

impl Pool {
    /// Connects over HTTP. `sender` pays for `attestMint` and `settle`; it
    /// needs no role in the contract.
    pub fn connect(rpc_url: &str, pool: Address, sender: PrivateKeySigner) -> Result<Self, ChainError> {
        let url = rpc_url.parse().map_err(|_| ChainError::InvalidUrl)?;
        let provider = ProviderBuilder::new().wallet(sender).connect_http(url).erased();
        Ok(Pool { contract: IcebergPool::new(pool, provider) })
    }

    pub fn address(&self) -> Address {
        *self.contract.address()
    }

    pub async fn params(&self) -> Result<PoolParams, ChainError> {
        let mut minters = [Address::ZERO; MINTER_COUNT];
        for (index, slot) in minters.iter_mut().enumerate() {
            *slot = self.contract.minters(U256::from(index)).call().await.map_err(rpc)?;
        }
        let threshold = self.contract.threshold().call().await.map_err(rpc)?;
        Ok(PoolParams {
            chain_id: self.contract.provider().get_chain_id().await.map_err(rpc)?,
            minters,
            threshold: usize::try_from(threshold).map_err(rpc)?,
            mint_deadline_seconds: self.contract.mintDeadlineSeconds().call().await.map_err(rpc)?,
            session_lifetime_seconds: self
                .contract
                .sessionLifetimeSeconds()
                .call()
                .await
                .map_err(rpc)?,
            settle_delay_seconds: self.contract.settleDelaySeconds().call().await.map_err(rpc)?,
            session_fee: self.contract.sessionFee().call().await.map_err(rpc)?,
        })
    }

    pub async fn head(&self) -> Result<Head, ChainError> {
        let block = self
            .contract
            .provider()
            .get_block_by_number(BlockNumberOrTag::Latest)
            .await
            .map_err(rpc)?
            .ok_or(ChainError::NoBlock)?;
        Ok(Head { number: block.header.number, timestamp: block.header.timestamp })
    }

    /// Session ids requested in blocks `from..=to`, in log order.
    pub async fn session_requests(&self, from: u64, to: u64) -> Result<Vec<B256>, ChainError> {
        let logs = self
            .contract
            .SessionRequested_filter()
            .from_block(from)
            .to_block(to)
            .query()
            .await
            .map_err(rpc)?;
        Ok(logs.into_iter().map(|(event, _)| event.sessionId).collect())
    }

    pub async fn session(&self, session_id: B256) -> Result<Session, ChainError> {
        let raw = self.contract.sessions(session_id).call().await.map_err(rpc)?;
        Ok(Session {
            cap: raw.cap,
            delivery_public_key: raw.deliveryPubKey.0,
            requested_at: raw.requestedAt,
            expires_at: raw.expiresAt,
            state: SessionState::try_from(raw.state)?,
        })
    }

    /// The contract's own Mint digest, for cross-checking the local EIP-712 code.
    pub async fn mint_digest(
        &self,
        session_id: B256,
        key_hash: B256,
        cap: U256,
        expires_at: u64,
    ) -> Result<B256, ChainError> {
        self.contract.mintDigest(session_id, key_hash, cap, expires_at).call().await.map_err(rpc)
    }

    /// The contract's own Usage digest, for cross-checking the local EIP-712 code.
    pub async fn usage_digest(&self, session_id: B256, usage: U256) -> Result<B256, ChainError> {
        self.contract.usageDigest(session_id, usage).call().await.map_err(rpc)
    }

    /// Submits `attestMint` and waits for the receipt.
    pub async fn attest_mint(
        &self,
        session_id: B256,
        key_hash: B256,
        expires_at: u64,
        signatures: Vec<Bytes>,
        delivery_a: Bytes,
        delivery_b: Bytes,
    ) -> Result<B256, ChainError> {
        let receipt = self
            .contract
            .attestMint(session_id, key_hash, expires_at, signatures, delivery_a, delivery_b)
            .send()
            .await
            .map_err(rpc)?
            .get_receipt()
            .await
            .map_err(rpc)?;
        confirmed(receipt.status(), receipt.transaction_hash)
    }

    /// Submits `settle` and waits for the receipt.
    pub async fn settle(
        &self,
        session_id: B256,
        usage: U256,
        signatures: Vec<Bytes>,
    ) -> Result<B256, ChainError> {
        let receipt = self
            .contract
            .settle(session_id, usage, signatures)
            .send()
            .await
            .map_err(rpc)?
            .get_receipt()
            .await
            .map_err(rpc)?;
        confirmed(receipt.status(), receipt.transaction_hash)
    }
}

fn confirmed(success: bool, transaction: B256) -> Result<B256, ChainError> {
    if success {
        Ok(transaction)
    } else {
        Err(ChainError::Reverted(transaction))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_state_follows_the_contract_enum_order() {
        assert_eq!(SessionState::try_from(0).unwrap(), SessionState::None);
        assert_eq!(SessionState::try_from(1).unwrap(), SessionState::Requested);
        assert_eq!(SessionState::try_from(2).unwrap(), SessionState::Minted);
        assert_eq!(SessionState::try_from(3).unwrap(), SessionState::Settled);
        assert_eq!(SessionState::try_from(4).unwrap(), SessionState::Cancelled);
        assert!(matches!(SessionState::try_from(5), Err(ChainError::UnknownState(5))));
    }

    #[test]
    fn failed_receipts_become_errors() {
        assert!(confirmed(true, B256::ZERO).is_ok());
        assert!(matches!(confirmed(false, B256::ZERO), Err(ChainError::Reverted(_))));
    }
}
