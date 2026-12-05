//! Delivery of one share to the member: a libsodium-compatible sealed box to
//! the session's delivery public key (spec section 8.4).
//!
//! Plaintext layout: `version(1) || minterIndex(1) || sessionId(32) || shareBytes`.

// --- TUNABLE PARAMETERS ---
/// Payload format version, first plaintext byte.
pub const VERSION: u8 = 1;
/// Bytes before the share in the plaintext.
pub const HEADER_LEN: usize = 34;

use crypto_box::aead::OsRng;
use crypto_box::PublicKey;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("sealing the delivery failed")]
pub struct SealError;

/// Encrypts one minter's share so that only the holder of the delivery secret
/// key can read it. The plaintext copy is wiped before returning.
pub fn seal_share(
    delivery_public_key: &[u8; 32],
    minter_index: u8,
    session_id: &[u8; 32],
    share: &[u8],
) -> Result<Vec<u8>, SealError> {
    let mut plaintext = Zeroizing::new(Vec::with_capacity(HEADER_LEN + share.len()));
    plaintext.push(VERSION);
    plaintext.push(minter_index);
    plaintext.extend_from_slice(session_id);
    plaintext.extend_from_slice(share);
    PublicKey::from(*delivery_public_key).seal(&mut OsRng, &plaintext).map_err(|_| SealError)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_box::SecretKey;

    #[test]
    fn member_can_open_and_sees_the_specified_layout() {
        let secret = SecretKey::generate(&mut OsRng);
        let session = [7u8; 32];
        let sealed =
            seal_share(secret.public_key().as_bytes(), 1, &session, b"share-bytes").unwrap();
        let opened = secret.unseal(&sealed).unwrap();
        assert_eq!(opened[0], VERSION);
        assert_eq!(opened[1], 1);
        assert_eq!(&opened[2..HEADER_LEN], &session);
        assert_eq!(&opened[HEADER_LEN..], b"share-bytes");
    }

    #[test]
    fn other_keys_cannot_open_and_ciphertexts_differ() {
        let secret = SecretKey::generate(&mut OsRng);
        let other = SecretKey::generate(&mut OsRng);
        let first = seal_share(secret.public_key().as_bytes(), 0, &[0; 32], b"x").unwrap();
        let second = seal_share(secret.public_key().as_bytes(), 0, &[0; 32], b"x").unwrap();
        assert_ne!(first, second);
        assert!(other.unseal(&first).is_err());
    }
}
