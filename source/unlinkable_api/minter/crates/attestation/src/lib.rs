//! EIP-712 digests and signatures for the two minter attestations.
//!
//! The domain and the struct types must match `MinterAttestations.sol` exactly.
//! The contract accepts 65-byte `r || s || v` signatures with v of 27 or 28 and
//! a low s value; [`sign`] produces that form.

// --- TUNABLE PARAMETERS ---
/// EIP-712 domain name. Must equal the contract constant.
const DOMAIN_NAME: &str = "IcebergPool";
/// EIP-712 domain version. Must equal the contract constant.
const DOMAIN_VERSION: &str = "1";

use alloy::primitives::{Address, B256, U256};
use alloy::signers::local::PrivateKeySigner;
use alloy::signers::SignerSync;
use alloy::sol;
use alloy::sol_types::{Eip712Domain, SolStruct};

sol! {
    struct Mint {
        bytes32 sessionId;
        bytes32 keyHash;
        uint256 cap;
        uint64 expiresAt;
    }

    struct Usage {
        bytes32 sessionId;
        uint256 usage;
    }
}

/// The signing domain of one deployed pool.
pub fn domain(chain_id: u64, pool: Address) -> Eip712Domain {
    Eip712Domain::new(
        Some(DOMAIN_NAME.into()),
        Some(DOMAIN_VERSION.into()),
        Some(U256::from(chain_id)),
        Some(pool),
        None,
    )
}

/// Digest the contract computes in `mintDigest`.
pub fn mint_digest(
    domain: &Eip712Domain,
    session_id: B256,
    key_hash: B256,
    cap: U256,
    expires_at: u64,
) -> B256 {
    Mint { sessionId: session_id, keyHash: key_hash, cap, expiresAt: expires_at }
        .eip712_signing_hash(domain)
}

/// Digest the contract computes in `usageDigest`.
pub fn usage_digest(domain: &Eip712Domain, session_id: B256, usage: U256) -> B256 {
    Usage { sessionId: session_id, usage }.eip712_signing_hash(domain)
}

/// Signs a digest and returns `r || s || v` with v of 27 or 28.
pub fn sign(signer: &PrivateKeySigner, digest: B256) -> Result<[u8; 65], alloy::signers::Error> {
    Ok(signer.sign_hash_sync(&digest)?.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{address, b256, keccak256, Signature};

    const POOL: Address = address!("5FbDB2315678afecb367f032d93F642f64180aa3");

    #[test]
    fn type_hashes_match_the_contract_type_strings() {
        let mint = Mint {
            sessionId: B256::ZERO,
            keyHash: B256::ZERO,
            cap: U256::ZERO,
            expiresAt: 0,
        };
        assert_eq!(
            mint.eip712_type_hash(),
            keccak256("Mint(bytes32 sessionId,bytes32 keyHash,uint256 cap,uint64 expiresAt)")
        );
        let usage = Usage { sessionId: B256::ZERO, usage: U256::ZERO };
        assert_eq!(
            usage.eip712_type_hash(),
            keccak256("Usage(bytes32 sessionId,uint256 usage)")
        );
    }

    #[test]
    fn domain_separator_follows_eip712() {
        let type_hash = keccak256(
            "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
        );
        let mut encoded = Vec::new();
        encoded.extend_from_slice(type_hash.as_slice());
        encoded.extend_from_slice(keccak256(DOMAIN_NAME).as_slice());
        encoded.extend_from_slice(keccak256(DOMAIN_VERSION).as_slice());
        encoded.extend_from_slice(&U256::from(31337u64).to_be_bytes::<32>());
        encoded.extend_from_slice(POOL.into_word().as_slice());
        assert_eq!(domain(31337, POOL).separator(), keccak256(&encoded));
    }

    #[test]
    fn signature_recovers_to_the_signer_and_has_contract_form() {
        let signer = PrivateKeySigner::random();
        let domain = domain(31337, POOL);
        let session =
            b256!("1111111111111111111111111111111111111111111111111111111111111111");
        let digest = mint_digest(&domain, session, B256::repeat_byte(2), U256::from(5), 99);
        let bytes = sign(&signer, digest).unwrap();
        assert!(bytes[64] == 27 || bytes[64] == 28);
        let signature = Signature::from_raw(&bytes).unwrap();
        assert_eq!(signature.recover_address_from_prehash(&digest).unwrap(), signer.address());
        // Low s: alloy normalizes, the contract rejects the high half.
        assert!(signature.normalize_s().is_none());
    }

    #[test]
    fn digests_bind_every_field() {
        let domain = domain(1, POOL);
        let base = usage_digest(&domain, B256::ZERO, U256::from(1));
        assert_ne!(base, usage_digest(&domain, B256::ZERO, U256::from(2)));
        assert_ne!(base, usage_digest(&domain, B256::repeat_byte(1), U256::from(1)));
        assert_ne!(base, usage_digest(&super::domain(2, POOL), B256::ZERO, U256::from(1)));
    }
}
