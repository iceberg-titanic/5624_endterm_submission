//! Two-party AES-128-CTR keystream evaluation on shared key and shared
//! implicit IV (spec section 7.5 E1-E2 and 7.6 D3, Appendix A.8-A.9).

// --- TUNABLE PARAMETERS ---
/// AES-128 block length in bytes.
pub const AES_BLOCK_BYTES: usize = 16;
/// Implicit IV (salt) length in TLS 1.2 AES-GCM.
pub const IMPLICIT_IV_BYTES: usize = 4;
/// Explicit nonce length in TLS 1.2 AES-GCM.
pub const EXPLICIT_NONCE_BYTES: usize = 8;

use std::sync::Arc;

use mpz_circuits::{AES128, AES128_KS, AES128_POST_KS, Circuit, CircuitBuilder, circuits::xor};
use mpz_memory_core::{
    Array, Vector,
    binary::U8,
};
use mpz_vm_core::Call;

use crate::{TwoPcError, session::Session};

/// XORs two fixed-size byte arrays inside the VM via free XOR gates.
pub fn xor_bytes_in_vm<const N: usize>(
    session: &mut Session,
    a: Array<U8, N>,
    b: Array<U8, N>,
) -> Result<Array<U8, N>, TwoPcError> {
    let out: Array<U8, N> = session.call(
        Call::builder(Arc::new(xor(N * 8)))
            .arg(a)
            .arg(b)
            .build()?,
    )?;
    Ok(out)
}

/// XORs two variable-length byte vectors of identical length inside the VM via free XOR gates.
pub fn xor_vecs_in_vm(
    session: &mut Session,
    a: Vector<U8>,
    b: Vector<U8>,
) -> Result<Vector<U8>, TwoPcError> {
    if a.len() != b.len() {
        return Err(TwoPcError::InvalidArg("xor_vecs_in_vm length mismatch"));
    }
    let len = a.len();
    if len == 0 {
        return Err(TwoPcError::InvalidArg("xor_vecs_in_vm length must be non-zero"));
    }
    let out: Vector<U8> = session.call(
        Call::builder(Arc::new(xor(len * 8)))
            .arg(a)
            .arg(b)
            .build()?,
    )?;
    Ok(out)
}

/// Concatenates one or more variable-length byte vectors inside the VM with 0 AND gates.
pub fn concat_vecs(session: &mut Session, vecs: &[Vector<U8>]) -> Result<Vector<U8>, TwoPcError> {
    if vecs.is_empty() {
        return Err(TwoPcError::InvalidArg("concat_vecs requires at least one vector"));
    }
    if vecs.len() == 1 {
        return Ok(vecs[0]);
    }
    let total_bits: usize = vecs.iter().map(|v| v.len() * 8).sum();
    if total_bits == 0 {
        return Err(TwoPcError::InvalidArg("concat_vecs total length must be non-zero"));
    }
    let mut builder = CircuitBuilder::new();
    let inputs: Vec<_> = (0..total_bits).map(|_| builder.add_input()).collect();
    for w in inputs {
        let out = builder.add_id_gate(w);
        builder.add_output(out);
    }
    let circuit = Arc::new(builder.build().expect("concat_vecs circuit valid"));
    let mut call = Call::builder(circuit);
    for &v in vecs {
        call = call.arg(v);
    }
    Ok(session.call(call.build()?)?)
}

/// Computes a single 16-byte AES-128-CTR keystream block inside the VM:
/// `AES_K(iv || explicit_nonce || counter.to_be_bytes())`.
pub fn aes_ctr_block(
    session: &mut Session,
    key: Array<U8, 16>,
    iv: Array<U8, IMPLICIT_IV_BYTES>,
    explicit_nonce: &[u8; EXPLICIT_NONCE_BYTES],
    counter: u32,
) -> Result<Array<U8, AES_BLOCK_BYTES>, TwoPcError> {
    let mut tail = [0u8; 12];
    tail[..8].copy_from_slice(explicit_nonce);
    tail[8..12].copy_from_slice(&counter.to_be_bytes());
    let tail_wire = session.input_public::<Array<U8, 12>>(tail)?;

    let out: Array<U8, AES_BLOCK_BYTES> = session.call(
        Call::builder(AES128.clone())
            .arg(key)
            .arg(iv)
            .arg(tail_wire)
            .build()?,
    )?;
    Ok(out)
}

/// Variant of [`aes_ctr_block`] where `explicit_nonce` is a VM wire (e.g. deferred
/// public input reserved during offline preprocessing).
pub fn aes_ctr_block_wire(
    session: &mut Session,
    key: Array<U8, 16>,
    iv: Array<U8, IMPLICIT_IV_BYTES>,
    explicit_nonce: Array<U8, EXPLICIT_NONCE_BYTES>,
    counter: u32,
) -> Result<Array<U8, AES_BLOCK_BYTES>, TwoPcError> {
    let ctr_wire = session.input_public::<Array<U8, 4>>(counter.to_be_bytes())?;
    let out: Array<U8, AES_BLOCK_BYTES> = session.call(
        Call::builder(AES128.clone())
            .arg(key)
            .arg(iv)
            .arg(explicit_nonce)
            .arg(ctr_wire)
            .build()?,
    )?;
    Ok(out)
}

/// Computes `len_bytes` of AES-128-CTR keystream inside the VM starting at
/// `start_counter`, using `AES128_KS` + `AES128_POST_KS` when multiple blocks
/// are needed so the key schedule runs once.
pub fn aes_ctr_keystream(
    session: &mut Session,
    key: Array<U8, 16>,
    iv: Array<U8, IMPLICIT_IV_BYTES>,
    explicit_nonce: &[u8; EXPLICIT_NONCE_BYTES],
    start_counter: u32,
    len_bytes: usize,
) -> Result<Vector<U8>, TwoPcError> {
    if len_bytes == 0 {
        return Err(TwoPcError::InvalidArg("keystream length must be non-zero"));
    }

    let num_blocks = len_bytes.div_ceil(AES_BLOCK_BYTES);
    let mut blocks = Vec::with_capacity(num_blocks);

    if num_blocks == 1 {
        blocks.push(aes_ctr_block(session, key, iv, explicit_nonce, start_counter)?);
    } else {
        let ks: Array<U8, 176> = session.call(
            Call::builder(AES128_KS.clone())
                .arg(key)
                .build()?,
        )?;
        for idx in 0..num_blocks {
            let ctr = start_counter
                .checked_add(idx as u32)
                .ok_or(TwoPcError::InvalidArg("AES-CTR counter overflow"))?;
            let mut tail = [0u8; 12];
            tail[..8].copy_from_slice(explicit_nonce);
            tail[8..12].copy_from_slice(&ctr.to_be_bytes());
            let tail_wire = session.input_public::<Array<U8, 12>>(tail)?;
            let blk: Array<U8, AES_BLOCK_BYTES> = session.call(
                Call::builder(AES128_POST_KS.clone())
                    .arg(ks)
                    .arg(iv)
                    .arg(tail_wire)
                    .build()?,
            )?;
            blocks.push(blk);
        }
    }

    let mut builder = Call::builder(build_concat_truncate(num_blocks, len_bytes));
    for blk in blocks {
        builder = builder.arg(blk);
    }
    let stream: Vector<U8> = session.call(builder.build()?)?;
    Ok(stream)
}

fn build_concat_truncate(num_blocks: usize, out_bytes: usize) -> Arc<Circuit> {
    let total_bits = num_blocks * AES_BLOCK_BYTES * 8;
    let out_bits = out_bytes * 8;
    let mut builder = CircuitBuilder::new();
    let inputs: Vec<_> = (0..total_bits).map(|_| builder.add_input()).collect();
    for wire in inputs.into_iter().take(out_bits) {
        let out = builder.add_id_gate(wire);
        builder.add_output(out);
    }
    Arc::new(builder.build().expect("concat_truncate circuit valid"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::Aes128;
    use aes::cipher::{BlockEncrypt, KeyInit};
    use mpz_common::context::test_st_context;
    use rand::{Rng, SeedableRng, rngs::StdRng};

    fn plain_ctr_keystream(
        key: &[u8; 16],
        iv: &[u8; 4],
        explicit_nonce: &[u8; 8],
        start_counter: u32,
        len_bytes: usize,
    ) -> Vec<u8> {
        let cipher = Aes128::new_from_slice(key).unwrap();
        let num_blocks = len_bytes.div_ceil(16);
        let mut out = Vec::with_capacity(num_blocks * 16);
        for i in 0..num_blocks {
            let mut blk = [0u8; 16];
            blk[..4].copy_from_slice(iv);
            blk[4..12].copy_from_slice(explicit_nonce);
            blk[12..16].copy_from_slice(&(start_counter + i as u32).to_be_bytes());
            let mut b = aes::Block::from(blk);
            cipher.encrypt_block(&mut b);
            out.extend_from_slice(&b);
        }
        out.truncate(len_bytes);
        out
    }

    #[tokio::test]
    async fn aes_ctr_keystream_matches_plain_aes_on_partial_and_multi_block() {
        let mut rng_l = StdRng::seed_from_u64(41);
        let mut rng_f = StdRng::seed_from_u64(42);
        let mut rng_pub = StdRng::seed_from_u64(43);
        let (mut ctx_l, mut ctx_f) = test_st_context(4 * 1024 * 1024);

        let mut key_l = [0u8; 16];
        let mut key_f = [0u8; 16];
        let mut iv_l = [0u8; 4];
        let mut iv_f = [0u8; 4];
        let mut explicit_nonce = [0u8; 8];
        rng_l.fill_bytes(&mut key_l);
        rng_f.fill_bytes(&mut key_f);
        rng_l.fill_bytes(&mut iv_l);
        rng_f.fill_bytes(&mut iv_f);
        rng_pub.fill_bytes(&mut explicit_nonce);

        let key: [u8; 16] = std::array::from_fn(|i| key_l[i] ^ key_f[i]);
        let iv: [u8; 4] = std::array::from_fn(|i| iv_l[i] ^ iv_f[i]);

        const LEN: usize = 37; // 2 full blocks + 5 bytes partial block
        let mut leader = Session::new_leader(&mut rng_l);
        let mut follower = Session::new_follower(&mut rng_f);

        let (s_l, s_f) = futures::join!(
            async {
                let k = leader.input_shared_bytes(&key_l).unwrap();
                let iv_w = leader.input_shared_bytes(&iv_l).unwrap();
                let ks = aes_ctr_keystream(&mut leader, k, iv_w, &explicit_nonce, 2, LEN).unwrap();
                let fut = leader.output_shared_vec(ks, &mut rng_l).unwrap();
                leader.execute_all(&mut ctx_l).await.unwrap();
                fut.resolve().unwrap()
            },
            async {
                let k = follower.input_shared_bytes(&key_f).unwrap();
                let iv_w = follower.input_shared_bytes(&iv_f).unwrap();
                let ks =
                    aes_ctr_keystream(&mut follower, k, iv_w, &explicit_nonce, 2, LEN).unwrap();
                let fut = follower.output_shared_vec(ks, &mut rng_f).unwrap();
                follower.execute_all(&mut ctx_f).await.unwrap();
                fut.resolve().unwrap()
            }
        );

        let got: Vec<u8> = s_l.iter().zip(s_f.iter()).map(|(a, b)| a ^ b).collect();
        let expected = plain_ctr_keystream(&key, &iv, &explicit_nonce, 2, LEN);
        assert_eq!(got, expected);
    }
}
