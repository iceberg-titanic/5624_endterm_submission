//! Semi-honest two-party computation building blocks for the joint-TLS minter
//! (spec section 7).
//!
//! All protocols assume semi-honest behaviour (spec section 7.9, assumption A9):
//! neither party deviates from the protocol, and at most one party is
//! compromised at rest.

// --- TUNABLE PARAMETERS ---
/// Channel capacity or frame sizing constants live in each submodule's
/// `TUNABLE PARAMETERS` block.
pub const PROTOCOL_VERSION: u8 = 1;

pub mod ctr;
pub mod ectf;
pub mod gcm;
pub mod http;
pub mod prf;
pub mod session;

/// Role of a party in the two-party protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Leader (garbler, OT sender for garbling, share-conversion sender).
    Leader,
    /// Follower (evaluator, OT receiver for garbling, share-conversion receiver).
    Follower,
}

/// Errors produced by two-party computation building blocks.
#[derive(Debug, thiserror::Error)]
pub enum TwoPcError {
    /// Two-party VM or garbled-circuit execution error.
    #[error("vm error: {0}")]
    Vm(#[from] mpz_vm_core::VmError),
    /// Circuit call construction error.
    #[error("call build error: {0}")]
    Call(#[from] mpz_vm_core::CallError),
    /// Circuit construction error.
    #[error("circuit error: {0}")]
    Circuit(#[from] mpz_circuits::BuilderError),
    /// Output decoding error.
    #[error("decode error: {0}")]
    Decode(#[from] mpz_memory_core::DecodeError),
    /// Underlying I/O channel error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// ECtF encountered a degenerate point pair (`Z_L == +- Z_F`, spec H4) or
    /// an invalid curve coordinate; caller must abort and restart with fresh scalars.
    #[error("degenerate or invalid ECtF input; restart handshake")]
    DegeneratePoints,
    /// Share conversion protocol error.
    #[error("share conversion error: {0}")]
    ShareConversion(String),
    /// Invalid input length or role mismatch.
    #[error("invalid argument: {0}")]
    InvalidArg(&'static str),
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::{Aes128Gcm, KeyInit, Nonce, aead::AeadInPlace};
    use hmac::{Hmac, Mac};
    use mpz_common::context::test_st_context;
    use mpz_memory_core::{Array, binary::U8};
    use p256::{
        ProjectivePoint, Scalar,
        elliptic_curve::{ops::Reduce, sec1::ToEncodedPoint},
    };
    use rand::{Rng, SeedableRng, rngs::StdRng};
    use sha2::Sha256;

    fn random_scalar(rng: &mut impl Rng) -> Scalar {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        let s = <Scalar as Reduce<p256::U256>>::reduce_bytes(&bytes.into());
        if s == Scalar::ZERO { Scalar::ONE } else { s }
    }

    fn plain_prf_sha256(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
        let mut combined = Vec::with_capacity(label.len() + seed.len());
        combined.extend_from_slice(label);
        combined.extend_from_slice(seed);

        let hmac = |msg: &[u8]| -> [u8; 32] {
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(secret).unwrap();
            m.update(msg);
            m.finalize().into_bytes().into()
        };

        let mut out = Vec::with_capacity(out_len);
        let mut a = hmac(&combined);
        while out.len() < out_len {
            let mut input = Vec::with_capacity(32 + combined.len());
            input.extend_from_slice(&a);
            input.extend_from_slice(&combined);
            let blk = hmac(&input);
            let take = (out_len - out.len()).min(32);
            out.extend_from_slice(&blk[..take]);
            a = hmac(&a);
        }
        out
    }

    #[test]
    fn debug_redacts_secret_shares() {
        let secret_bytes = [0xabu8; 32];
        let share = ectf::PmsShare::from_be_bytes(secret_bytes);
        let formatted = format!("{share:?}");
        assert!(!formatted.contains("ab"));
        assert!(!formatted.contains("171"));
        assert!(formatted.contains("REDACTED"));
    }

    #[tokio::test]
    async fn full_m2_pipeline_ectf_to_prf_ctr_and_gcm() {
        let mut rng_l = StdRng::seed_from_u64(301);
        let mut rng_f = StdRng::seed_from_u64(302);
        let mut rng_srv = StdRng::seed_from_u64(303);

        let a = random_scalar(&mut rng_l);
        let b = random_scalar(&mut rng_f);
        let s = random_scalar(&mut rng_srv);

        let s_pub = (ProjectivePoint::GENERATOR * s).to_affine();
        let z_l = (ProjectivePoint::from(s_pub) * a).to_affine();
        let z_f = (ProjectivePoint::from(s_pub) * b).to_affine();
        let zl_enc = z_l.to_encoded_point(false);
        let zf_enc = z_f.to_encoded_point(false);

        let xl: [u8; 32] = zl_enc.x().unwrap().as_slice().try_into().unwrap();
        let yl: [u8; 32] = zl_enc.y().unwrap().as_slice().try_into().unwrap();
        let xf: [u8; 32] = zf_enc.x().unwrap().as_slice().try_into().unwrap();
        let yf: [u8; 32] = zf_enc.y().unwrap().as_slice().try_into().unwrap();

        // Step 1: ECtF over real OT.
        let (mut ctx_l, mut ctx_f) = test_st_context(1024 * 1024);
        let (pms_l, pms_f) = futures::join!(
            ectf::ectf(&mut ctx_l, Role::Leader, &xl, &yl, &mut rng_l),
            ectf::ectf(&mut ctx_f, Role::Follower, &xf, &yf, &mut rng_f)
        );
        let (pms_l, pms_f) = (pms_l.unwrap(), pms_f.unwrap());

        let mut session_hash = [0u8; 32];
        let mut client_random = [0u8; 32];
        let mut server_random = [0u8; 32];
        let mut explicit_nonce = [0u8; 8];
        rng_srv.fill_bytes(&mut session_hash);
        rng_srv.fill_bytes(&mut client_random);
        rng_srv.fill_bytes(&mut server_random);
        rng_srv.fill_bytes(&mut explicit_nonce);

        let aad = b"\x00\x00\x00\x00\x00\x00\x00\x01\x17\x03\x03\x00\x14";
        let plaintext = b"GET /api/v1/keys\r\n\r\n";

        // Step 2: Run PRF -> key_block -> AES-CTR -> GCM tag in one 2PC session.
        let (mut ctx_l, mut ctx_f) = test_st_context(16 * 1024 * 1024);
        let mut leader = session::Session::new_leader(&mut rng_l);
        let mut follower = session::Session::new_follower(&mut rng_f);

        let (res_l, res_f) = futures::join!(
            async {
                let ms = prf::derive_extended_master_secret(&mut leader, &pms_l, &session_hash)
                    .unwrap();
                let kb = prf::derive_key_block(&mut leader, &ms, &client_random, &server_random)
                    .unwrap();
                let ks = ctr::aes_ctr_keystream(
                    &mut leader,
                    kb.client_write_key,
                    kb.client_write_iv,
                    &explicit_nonce,
                    2,
                    plaintext.len(),
                )
                .unwrap();
                let ks_fut = leader.output_shared_vec(ks, &mut rng_l).unwrap();
                leader.execute_all(&mut ctx_l).await.unwrap();
                let ks_l = ks_fut.resolve().unwrap();
                (leader, kb, ks_l)
            },
            async {
                let ms = prf::derive_extended_master_secret(&mut follower, &pms_f, &session_hash)
                    .unwrap();
                let kb = prf::derive_key_block(&mut follower, &ms, &client_random, &server_random)
                    .unwrap();
                let ks = ctr::aes_ctr_keystream(
                    &mut follower,
                    kb.client_write_key,
                    kb.client_write_iv,
                    &explicit_nonce,
                    2,
                    plaintext.len(),
                )
                .unwrap();
                let ks_fut = follower.output_shared_vec(ks, &mut rng_f).unwrap();
                follower.execute_all(&mut ctx_f).await.unwrap();
                let ks_f = ks_fut.resolve().unwrap();
                (follower, kb, ks_f)
            }
        );
        let (mut leader, kb_l, ks_l) = res_l;
        let (mut follower, kb_f, ks_f) = res_f;

        // Public ciphertext assembled from keystream shares (spec E3).
        let ciphertext: Vec<u8> = plaintext
            .iter()
            .zip(ks_l.iter().zip(ks_f.iter()))
            .map(|(p, (a, b))| p ^ a ^ b)
            .collect();

        // Step 3: Compute and verify GCM tag on the same VM reusing `kb` wires!
        let (tag_l, tag_f) = futures::join!(
            async {
                let tag_w: Array<U8, 16> = gcm::compute_gcm_tag(
                    &mut leader,
                    kb_l.client_write_key,
                    kb_l.client_write_iv,
                    &explicit_nonce,
                    aad,
                    &ciphertext,
                )
                .unwrap();
                let mut tag_fut = leader.output_public(tag_w).unwrap();
                leader.execute_all(&mut ctx_l).await.unwrap();
                tag_fut.try_recv().unwrap().unwrap()
            },
            async {
                let tag_w: Array<U8, 16> = gcm::compute_gcm_tag(
                    &mut follower,
                    kb_f.client_write_key,
                    kb_f.client_write_iv,
                    &explicit_nonce,
                    aad,
                    &ciphertext,
                )
                .unwrap();
                let mut tag_fut = follower.output_public(tag_w).unwrap();
                follower.execute_all(&mut ctx_f).await.unwrap();
                tag_fut.try_recv().unwrap().unwrap()
            }
        );
        assert_eq!(tag_l, tag_f);

        // Compare against plain ECDH + TLS 1.2 PRF + Aes128Gcm in test code only.
        let pms_expected_pt = ((ProjectivePoint::GENERATOR * (a + b)) * s).to_affine();
        let pms_expected: [u8; 32] = pms_expected_pt
            .to_encoded_point(false)
            .x()
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
        let ms_exp = plain_prf_sha256(&pms_expected, b"extended master secret", &session_hash, 48);
        let mut kb_seed = [0u8; 64];
        kb_seed[..32].copy_from_slice(&server_random);
        kb_seed[32..].copy_from_slice(&client_random);
        let kb_exp = plain_prf_sha256(&ms_exp, b"key expansion", &kb_seed, 40);

        let mut nonce12 = [0u8; 12];
        nonce12[..4].copy_from_slice(&kb_exp[32..36]);
        nonce12[4..12].copy_from_slice(&explicit_nonce);

        let cipher = Aes128Gcm::new_from_slice(&kb_exp[0..16]).unwrap();
        let mut decrypted = ciphertext.clone();
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce12),
                aad,
                &mut decrypted,
                &tag_l.into(),
            )
            .unwrap();
        assert_eq!(decrypted, plaintext);
    }
}
