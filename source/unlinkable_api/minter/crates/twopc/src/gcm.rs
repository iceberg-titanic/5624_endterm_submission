//! Two-party AES-128-GCM tag computation and verification with GHASH inside
//! a boolean circuit (spec section 7.5 E4 and 7.6 D2).

// --- TUNABLE PARAMETERS ---
/// AES-GCM block size in bytes.
pub const GCM_BLOCK_BYTES: usize = 16;
/// AES-GCM authentication tag size in bytes.
pub const GCM_TAG_BYTES: usize = 16;
/// Initial counter value for `J0` in NIST SP 800-38D (12-byte nonce).
pub const GCM_J0_COUNTER: u32 = 1;

use std::sync::{Arc, LazyLock};

use mpz_circuits::{AES128, Circuit, CircuitBuilder, circuits::xor};
use mpz_core::bitvec::BitVec;
use mpz_memory_core::{
    Array, DecodeFutureTyped,
    binary::U8,
};
use mpz_vm_core::Call;

use crate::{
    TwoPcError,
    ctr::{EXPLICIT_NONCE_BYTES, IMPLICIT_IV_BYTES, aes_ctr_block},
    session::Session,
};

static GHASH_STEP_CIRCUIT: LazyLock<Arc<Circuit>> = LazyLock::new(build_ghash_step_circuit);
static MUX_BLOCK_CIRCUIT: LazyLock<Arc<Circuit>> = LazyLock::new(build_mux_block_circuit);

/// Preprocesses `H = AES(key, 0^128)` inside the VM for reuse across GHASH blocks.
pub fn compute_gcm_h(session: &mut Session, key: Array<U8, 16>) -> Result<Array<U8, 16>, TwoPcError> {
    let zero_block = session.input_public::<Array<U8, 16>>([0u8; 16])?;
    session.call(
        Call::builder(AES128.clone())
            .arg(key)
            .arg(zero_block)
            .build()?,
    )
}

/// Deferred-input handles for an offline-preprocessed bounded-length AES-GCM tag
/// at a fixed `explicit_nonce` (`AAD` = 13 bytes zero-padded to 16B, up to `max_ct_blocks`).
pub struct ReservedGcmTag {
    pub aad_block: Array<U8, 16>,
    pub ct_blocks: Vec<Array<U8, 16>>,
    pub active_flags: Vec<U8>,
    pub len_block: Array<U8, 16>,
    pub tag_wire: Array<U8, GCM_TAG_BYTES>,
}

/// Reserves and builds an offline-preprocessed AES-128-GCM tag circuit for up to
/// `max_ct_blocks` 16-byte ciphertext blocks at a fixed `explicit_nonce`.
pub fn reserve_gcm_tag_padded(
    session: &mut Session,
    key: Array<U8, 16>,
    iv: Array<U8, IMPLICIT_IV_BYTES>,
    explicit_nonce: &[u8; EXPLICIT_NONCE_BYTES],
    max_ct_blocks: usize,
) -> Result<ReservedGcmTag, TwoPcError> {
    let h = compute_gcm_h(session, key)?;
    let e_k_j0 = aes_ctr_block(session, key, iv, explicit_nonce, GCM_J0_COUNTER)?;

    let aad_block = session.reserve_public::<Array<U8, 16>>()?;
    let zero_acc = session.input_public::<Array<U8, 16>>([0u8; 16])?;
    let mut acc = ghash_step(session, zero_acc, aad_block, h)?;

    let mut ct_blocks = Vec::with_capacity(max_ct_blocks);
    let mut active_flags = Vec::with_capacity(max_ct_blocks);
    for _ in 0..max_ct_blocks {
        let blk = session.reserve_public::<Array<U8, 16>>()?;
        let active = session.reserve_public::<U8>()?;
        let stepped = ghash_step(session, acc, blk, h)?;
        acc = session.call(
            Call::builder(MUX_BLOCK_CIRCUIT.clone())
                .arg(active)
                .arg(stepped)
                .arg(acc)
                .build()?,
        )?;
        ct_blocks.push(blk);
        active_flags.push(active);
    }

    let len_block = session.reserve_public::<Array<U8, 16>>()?;
    acc = ghash_step(session, acc, len_block, h)?;
    let tag_wire: Array<U8, GCM_TAG_BYTES> = session.call(
        Call::builder(Arc::new(xor(GCM_TAG_BYTES * 8)))
            .arg(acc)
            .arg(e_k_j0)
            .build()?,
    )?;

    Ok(ReservedGcmTag {
        aad_block,
        ct_blocks,
        active_flags,
        len_block,
        tag_wire,
    })
}

/// Fills the public `aad`, `ciphertext`, and length inputs of [`ReservedGcmTag`].
pub fn submit_gcm_tag_padded(
    session: &mut Session,
    reserved: &ReservedGcmTag,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<(), TwoPcError> {
    let mut aad_blk = [0u8; GCM_BLOCK_BYTES];
    let copy_aad = aad.len().min(GCM_BLOCK_BYTES);
    aad_blk[..copy_aad].copy_from_slice(&aad[..copy_aad]);
    session.submit_public(reserved.aad_block, aad_blk)?;

    let chunks: Vec<&[u8]> = ciphertext.chunks(GCM_BLOCK_BYTES).collect();
    if chunks.len() > reserved.ct_blocks.len() {
        return Err(TwoPcError::InvalidArg("ciphertext exceeds preprocessed GCM block budget"));
    }
    for (idx, (&blk_wire, &flag_wire)) in reserved
        .ct_blocks
        .iter()
        .zip(reserved.active_flags.iter())
        .enumerate()
    {
        if let Some(chunk) = chunks.get(idx) {
            let mut blk = [0u8; GCM_BLOCK_BYTES];
            blk[..chunk.len()].copy_from_slice(chunk);
            session.submit_public(blk_wire, blk)?;
            session.submit_public(flag_wire, 1u8)?;
        } else {
            session.submit_public(blk_wire, [0u8; GCM_BLOCK_BYTES])?;
            session.submit_public(flag_wire, 0u8)?;
        }
    }

    let mut len_blk = [0u8; GCM_BLOCK_BYTES];
    len_blk[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_blk[8..16].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    session.submit_public(reserved.len_block, len_blk)?;
    Ok(())
}

/// `fn(flag: u8, on_one: [u8; 16], on_zero: [u8; 16]) -> [u8; 16]` selecting via bit 0 of `flag`.
fn build_mux_block_circuit() -> Arc<Circuit> {
    let mut builder = CircuitBuilder::new();
    let flag: Vec<_> = (0..8).map(|_| builder.add_input()).collect();
    let a: Vec<_> = (0..128).map(|_| builder.add_input()).collect();
    let b: Vec<_> = (0..128).map(|_| builder.add_input()).collect();
    let cond = flag[0];
    for i in 0..128 {
        let diff = builder.add_xor_gate(a[i], b[i]);
        let masked = builder.add_and_gate(cond, diff);
        let out = builder.add_xor_gate(b[i], masked);
        builder.add_output(out);
    }
    Arc::new(builder.build().expect("mux_block circuit valid"))
}

/// Computes the 16-byte AES-128-GCM authentication tag inside the VM when the
/// single 16-byte ciphertext block is a VM wire (used for preprocessed `Finished`).
pub fn compute_gcm_tag_block_wire(
    session: &mut Session,
    key: Array<U8, 16>,
    iv: Array<U8, IMPLICIT_IV_BYTES>,
    explicit_nonce: &[u8; EXPLICIT_NONCE_BYTES],
    aad: &[u8],
    ct_block: Array<U8, GCM_BLOCK_BYTES>,
) -> Result<Array<U8, GCM_TAG_BYTES>, TwoPcError> {
    let e_k_j0 = aes_ctr_block(session, key, iv, explicit_nonce, GCM_J0_COUNTER)?;
    compute_gcm_tag_block_wire_inner(session, key, e_k_j0, aad, ct_block)
}

/// Variant of [`compute_gcm_tag_block_wire`] where `explicit_nonce` is a deferred VM wire.
pub fn compute_gcm_tag_block_wire_with_nonce(
    session: &mut Session,
    key: Array<U8, 16>,
    iv: Array<U8, IMPLICIT_IV_BYTES>,
    explicit_nonce: Array<U8, EXPLICIT_NONCE_BYTES>,
    aad: &[u8],
    ct_block: Array<U8, GCM_BLOCK_BYTES>,
) -> Result<Array<U8, GCM_TAG_BYTES>, TwoPcError> {
    let e_k_j0 = crate::ctr::aes_ctr_block_wire(session, key, iv, explicit_nonce, GCM_J0_COUNTER)?;
    compute_gcm_tag_block_wire_inner(session, key, e_k_j0, aad, ct_block)
}

fn compute_gcm_tag_block_wire_inner(
    session: &mut Session,
    key: Array<U8, 16>,
    e_k_j0: Array<U8, GCM_BLOCK_BYTES>,
    aad: &[u8],
    ct_block: Array<U8, GCM_BLOCK_BYTES>,
) -> Result<Array<U8, GCM_TAG_BYTES>, TwoPcError> {
    let h = compute_gcm_h(session, key)?;
    let mut acc = session.input_public::<Array<U8, 16>>([0u8; 16])?;
    let mut aad_blocks = Vec::new();
    push_padded_blocks(&mut aad_blocks, aad);
    for block in aad_blocks {
        let x_wire = session.input_public::<Array<U8, 16>>(block)?;
        acc = ghash_step(session, acc, x_wire, h)?;
    }
    acc = ghash_step(session, acc, ct_block, h)?;

    let mut len_block = [0u8; GCM_BLOCK_BYTES];
    len_block[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_block[8..16].copy_from_slice(&((GCM_BLOCK_BYTES as u64) * 8).to_be_bytes());
    let len_wire = session.input_public::<Array<U8, 16>>(len_block)?;
    acc = ghash_step(session, acc, len_wire, h)?;

    let tag: Array<U8, GCM_TAG_BYTES> = session.call(
        Call::builder(Arc::new(xor(GCM_TAG_BYTES * 8)))
            .arg(acc)
            .arg(e_k_j0)
            .build()?,
    )?;
    Ok(tag)
}

/// Computes the 16-byte AES-128-GCM authentication tag inside the VM from a
/// variable-length secret/shared ciphertext vector (`ct_wire`, e.g. pre-encrypted HTTP seq=1).
pub fn compute_gcm_tag_vec_wire(
    session: &mut Session,
    key: Array<U8, 16>,
    iv: Array<U8, IMPLICIT_IV_BYTES>,
    explicit_nonce: &[u8; EXPLICIT_NONCE_BYTES],
    aad: &[u8],
    ct_wire: mpz_memory_core::Vector<U8>,
) -> Result<Array<U8, GCM_TAG_BYTES>, TwoPcError> {
    let h = compute_gcm_h(session, key)?;
    let e_k_j0 = aes_ctr_block(session, key, iv, explicit_nonce, GCM_J0_COUNTER)?;

    let mut acc = session.input_public::<Array<U8, 16>>([0u8; 16])?;
    let mut aad_blocks = Vec::new();
    push_padded_blocks(&mut aad_blocks, aad);
    for block in aad_blocks {
        let x_wire = session.input_public::<Array<U8, 16>>(block)?;
        acc = ghash_step(session, acc, x_wire, h)?;
    }

    let ct_len = ct_wire.len();
    let full_blocks = ct_len / GCM_BLOCK_BYTES;
    for idx in 0..full_blocks {
        let off = idx * GCM_BLOCK_BYTES;
        let v = ct_wire
            .get(off..off + GCM_BLOCK_BYTES)
            .expect("valid full GCM block slice");
        let blk: Array<U8, GCM_BLOCK_BYTES> = v.try_into().expect("16 bytes");
        acc = ghash_step(session, acc, blk, h)?;
    }
    let rem = ct_len % GCM_BLOCK_BYTES;
    if rem > 0 {
        let off = full_blocks * GCM_BLOCK_BYTES;
        let v = ct_wire.get(off..ct_len).expect("valid tail slice");
        let blk: Array<U8, GCM_BLOCK_BYTES> = session.call(
            Call::builder(build_pad_to_16_circuit(rem))
                .arg(v)
                .build()?,
        )?;
        acc = ghash_step(session, acc, blk, h)?;
    }

    let mut len_block = [0u8; GCM_BLOCK_BYTES];
    len_block[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_block[8..16].copy_from_slice(&((ct_len as u64) * 8).to_be_bytes());
    let len_wire = session.input_public::<Array<U8, 16>>(len_block)?;
    acc = ghash_step(session, acc, len_wire, h)?;

    let tag: Array<U8, GCM_TAG_BYTES> = session.call(
        Call::builder(Arc::new(xor(GCM_TAG_BYTES * 8)))
            .arg(acc)
            .arg(e_k_j0)
            .build()?,
    )?;
    Ok(tag)
}

/// Zero-pads a non-empty `rem` (`1..16`) byte vector to `[u8; 16]` with 0 AND gates.
fn build_pad_to_16_circuit(rem: usize) -> Arc<Circuit> {
    debug_assert!(rem > 0 && rem < GCM_BLOCK_BYTES);
    let mut builder = CircuitBuilder::new();
    let inputs: Vec<_> = (0..rem * 8).map(|_| builder.add_input()).collect();
    let zero = builder.add_xor_gate(inputs[0], inputs[0]);
    for &w in &inputs {
        let out = builder.add_id_gate(w);
        builder.add_output(out);
    }
    for _ in inputs.len()..(GCM_BLOCK_BYTES * 8) {
        let out = builder.add_id_gate(zero);
        builder.add_output(out);
    }
    Arc::new(builder.build().expect("pad_to_16 circuit valid"))
}

fn ghash_step(
    session: &mut Session,
    acc: Array<U8, 16>,
    x_wire: Array<U8, 16>,
    h: Array<U8, 16>,
) -> Result<Array<U8, 16>, TwoPcError> {
    session.call(
        Call::builder(GHASH_STEP_CIRCUIT.clone())
            .arg(acc)
            .arg(x_wire)
            .arg(h)
            .build()?,
    )
}

/// Computes the 16-byte AES-128-GCM authentication tag inside the VM from
/// shared `key` and `iv`, public `explicit_nonce`, public `aad`, and public
/// `ciphertext`.
pub fn compute_gcm_tag(
    session: &mut Session,
    key: Array<U8, 16>,
    iv: Array<U8, IMPLICIT_IV_BYTES>,
    explicit_nonce: &[u8; EXPLICIT_NONCE_BYTES],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Array<U8, GCM_TAG_BYTES>, TwoPcError> {
    let zero_block = session.input_public::<Array<U8, 16>>([0u8; 16])?;
    let h: Array<U8, 16> = session.call(
        Call::builder(AES128.clone())
            .arg(key)
            .arg(zero_block)
            .build()?,
    )?;

    let e_k_j0 = aes_ctr_block(session, key, iv, explicit_nonce, GCM_J0_COUNTER)?;

    let blocks = ghash_blocks(aad, ciphertext);
    let mut acc = session.input_public::<Array<U8, 16>>([0u8; 16])?;
    for block in blocks {
        let x_wire = session.input_public::<Array<U8, 16>>(block)?;
        acc = ghash_step(session, acc, x_wire, h)?;
    }

    let tag: Array<U8, GCM_TAG_BYTES> = session.call(
        Call::builder(Arc::new(xor(GCM_TAG_BYTES * 8)))
            .arg(acc)
            .arg(e_k_j0)
            .build()?,
    )?;
    Ok(tag)
}

/// Computes the GCM tag inside the VM and compares it against `received_tag`
/// without revealing the computed tag, returning a 1-bit pass (`1u8`) / fail
/// (`0u8`) decode (spec section 7.6 D2).
pub fn verify_gcm_tag(
    session: &mut Session,
    key: Array<U8, 16>,
    iv: Array<U8, IMPLICIT_IV_BYTES>,
    explicit_nonce: &[u8; EXPLICIT_NONCE_BYTES],
    aad: &[u8],
    ciphertext: &[u8],
    received_tag: &[u8; GCM_TAG_BYTES],
) -> Result<DecodeFutureTyped<BitVec, u8>, TwoPcError> {
    let computed = compute_gcm_tag(session, key, iv, explicit_nonce, aad, ciphertext)?;
    let expected = session.input_public::<Array<U8, GCM_TAG_BYTES>>(*received_tag)?;
    session.output_bytes_equal(computed, expected)
}

/// Formats `aad` (zero-padded to 16B) || `ciphertext` (zero-padded to 16B) ||
/// `bit_len(aad) as u64_be || bit_len(ciphertext) as u64_be` into 16-byte GHASH blocks.
fn ghash_blocks(aad: &[u8], ciphertext: &[u8]) -> Vec<[u8; GCM_BLOCK_BYTES]> {
    let mut blocks = Vec::new();
    push_padded_blocks(&mut blocks, aad);
    push_padded_blocks(&mut blocks, ciphertext);

    let mut len_block = [0u8; GCM_BLOCK_BYTES];
    let aad_bits = (aad.len() as u64) * 8;
    let ct_bits = (ciphertext.len() as u64) * 8;
    len_block[..8].copy_from_slice(&aad_bits.to_be_bytes());
    len_block[8..16].copy_from_slice(&ct_bits.to_be_bytes());
    blocks.push(len_block);
    blocks
}

fn push_padded_blocks(out: &mut Vec<[u8; GCM_BLOCK_BYTES]>, data: &[u8]) {
    for chunk in data.chunks(GCM_BLOCK_BYTES) {
        let mut blk = [0u8; GCM_BLOCK_BYTES];
        blk[..chunk.len()].copy_from_slice(chunk);
        out.push(blk);
    }
}

/// Maps `[u8; 16]` LSB0 byte-wires into NIST SP 800-38D polynomial bit order:
/// `x^k` corresponds to byte `k / 8`, MSB-first bit `7 - (k % 8)`.
fn to_gcm_poly_order(wires: &[mpz_circuits::Node<mpz_circuits::Feed>]) -> Vec<mpz_circuits::Node<mpz_circuits::Feed>> {
    (0..128)
        .map(|k| wires[(k / 8) * 8 + (7 - (k % 8))])
        .collect()
}

/// Builds `fn(acc: [u8; 16], x: [u8; 16], h: [u8; 16]) -> [u8; 16]` computing
/// `(acc ^ x) * h` in `GF(2^128)` modulo `x^128 + x^7 + x^2 + x + 1`.
fn build_ghash_step_circuit() -> Arc<Circuit> {
    let mut builder = CircuitBuilder::new();
    let acc_wires: Vec<_> = (0..128).map(|_| builder.add_input()).collect();
    let x_wires: Vec<_> = (0..128).map(|_| builder.add_input()).collect();
    let h_wires: Vec<_> = (0..128).map(|_| builder.add_input()).collect();

    let acc_g = to_gcm_poly_order(&acc_wires);
    let x_g = to_gcm_poly_order(&x_wires);
    let h_g = to_gcm_poly_order(&h_wires);

    let a: Vec<_> = acc_g
        .into_iter()
        .zip(x_g)
        .map(|(u, v)| builder.add_xor_gate(u, v))
        .collect();

    // Karatsuba polynomial multiplication in GF(2)[x]: degree <= 254 (5,184 AND gates vs 16,384).
    let mut prod = poly_mul_karatsuba(&mut builder, &a, &h_g);

    // Reduce modulo x^128 + x^7 + x^2 + x + 1 from high degree down to 128.
    for k in (128..255).rev() {
        let hi = prod[k];
        prod[k - 128] = builder.add_xor_gate(prod[k - 128], hi);
        prod[k - 127] = builder.add_xor_gate(prod[k - 127], hi);
        prod[k - 126] = builder.add_xor_gate(prod[k - 126], hi);
        prod[k - 121] = builder.add_xor_gate(prod[k - 121], hi);
    }

    // Map polynomial coefficients back to `[u8; 16]` wire order.
    for byte in 0..16 {
        for bit in 0..8 {
            let k = byte * 8 + (7 - bit);
            let out = builder.add_id_gate(prod[k]);
            builder.add_output(out);
        }
    }
    Arc::new(builder.build().expect("ghash_step circuit valid"))
}

fn poly_mul_karatsuba(
    builder: &mut CircuitBuilder,
    a: &[mpz_circuits::Node<mpz_circuits::Feed>],
    b: &[mpz_circuits::Node<mpz_circuits::Feed>],
) -> Vec<mpz_circuits::Node<mpz_circuits::Feed>> {
    let n = a.len();
    debug_assert_eq!(n, b.len());
    if n <= 8 {
        let mut out = vec![builder.get_const_zero(); 2 * n - 1];
        for (i, &ai) in a.iter().enumerate() {
            for (j, &bj) in b.iter().enumerate() {
                let term = builder.add_and_gate(ai, bj);
                out[i + j] = builder.add_xor_gate(out[i + j], term);
            }
        }
        return out;
    }
    let m = n / 2;
    let (a0, a1) = a.split_at(m);
    let (b0, b1) = b.split_at(m);
    let z0 = poly_mul_karatsuba(builder, a0, b0);
    let z2 = poly_mul_karatsuba(builder, a1, b1);
    let a_sum: Vec<_> = a0.iter().zip(a1).map(|(&x, &y)| builder.add_xor_gate(x, y)).collect();
    let b_sum: Vec<_> = b0.iter().zip(b1).map(|(&x, &y)| builder.add_xor_gate(x, y)).collect();
    let z1_raw = poly_mul_karatsuba(builder, &a_sum, &b_sum);

    let mut out = vec![builder.get_const_zero(); 2 * n - 1];
    for i in 0..z0.len() {
        out[i] = builder.add_xor_gate(out[i], z0[i]);
        let mid = builder.add_xor_gate(z1_raw[i], z0[i]);
        let mid = builder.add_xor_gate(mid, z2[i]);
        out[m + i] = builder.add_xor_gate(out[m + i], mid);
        out[2 * m + i] = builder.add_xor_gate(out[2 * m + i], z2[i]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::{
        Aes128Gcm, KeyInit, Nonce,
        aead::{AeadInPlace, Payload},
    };
    use mpz_common::context::test_st_context;
    use rand::{Rng, SeedableRng, rngs::StdRng};

    #[tokio::test]
    async fn gcm_tag_and_verify_match_aes_gcm_reference() {
        let mut rng_l = StdRng::seed_from_u64(51);
        let mut rng_f = StdRng::seed_from_u64(52);
        let mut rng_pub = StdRng::seed_from_u64(53);
        let (mut ctx_l, mut ctx_f) = test_st_context(16 * 1024 * 1024);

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
        let mut nonce12 = [0u8; 12];
        nonce12[..4].copy_from_slice(&iv);
        nonce12[4..12].copy_from_slice(&explicit_nonce);

        // TLS 1.2 AAD is 13 bytes; test non-block-aligned AAD and ciphertext.
        let aad = b"\x00\x00\x00\x00\x00\x00\x00\x01\x17\x03\x03\x00\x1d";
        let mut ct_buf = b"secret-shared-tls-payload-29b".to_vec();

        let cipher = Aes128Gcm::new_from_slice(&key).unwrap();
        let expected_tag: [u8; 16] = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce12), aad, &mut ct_buf)
            .unwrap()
            .into();
        let mut bad_tag = expected_tag;
        bad_tag[15] ^= 0x80;

        // Also check the reference decrypts what we tagged.
        let mut check_pt = ct_buf.clone();
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce12),
                aad,
                &mut check_pt,
                &expected_tag.into(),
            )
            .unwrap();
        assert_eq!(check_pt, b"secret-shared-tls-payload-29b");

        // Keep Payload imported without dead-code warning.
        let _ = Payload { msg: &[], aad: &[] };

        let mut leader = Session::new_leader(&mut rng_l);
        let mut follower = Session::new_follower(&mut rng_f);

        let (out_l, out_f) = futures::join!(
            async {
                let k = leader.input_shared_bytes(&key_l).unwrap();
                let iv_w = leader.input_shared_bytes(&iv_l).unwrap();
                let tag_w =
                    compute_gcm_tag(&mut leader, k, iv_w, &explicit_nonce, aad, &ct_buf).unwrap();
                let mut tag_fut = leader.output_public(tag_w).unwrap();
                let mut ok_fut = verify_gcm_tag(
                    &mut leader,
                    k,
                    iv_w,
                    &explicit_nonce,
                    aad,
                    &ct_buf,
                    &expected_tag,
                )
                .unwrap();
                let mut bad_fut = verify_gcm_tag(
                    &mut leader,
                    k,
                    iv_w,
                    &explicit_nonce,
                    aad,
                    &ct_buf,
                    &bad_tag,
                )
                .unwrap();
                leader.execute_all(&mut ctx_l).await.unwrap();
                (
                    tag_fut.try_recv().unwrap().unwrap(),
                    ok_fut.try_recv().unwrap().unwrap(),
                    bad_fut.try_recv().unwrap().unwrap(),
                )
            },
            async {
                let k = follower.input_shared_bytes(&key_f).unwrap();
                let iv_w = follower.input_shared_bytes(&iv_f).unwrap();
                let tag_w =
                    compute_gcm_tag(&mut follower, k, iv_w, &explicit_nonce, aad, &ct_buf)
                        .unwrap();
                let mut tag_fut = follower.output_public(tag_w).unwrap();
                let mut ok_fut = verify_gcm_tag(
                    &mut follower,
                    k,
                    iv_w,
                    &explicit_nonce,
                    aad,
                    &ct_buf,
                    &expected_tag,
                )
                .unwrap();
                let mut bad_fut = verify_gcm_tag(
                    &mut follower,
                    k,
                    iv_w,
                    &explicit_nonce,
                    aad,
                    &ct_buf,
                    &bad_tag,
                )
                .unwrap();
                follower.execute_all(&mut ctx_f).await.unwrap();
                (
                    tag_fut.try_recv().unwrap().unwrap(),
                    ok_fut.try_recv().unwrap().unwrap(),
                    bad_fut.try_recv().unwrap().unwrap(),
                )
            }
        );

        assert_eq!(out_l.0, expected_tag);
        assert_eq!(out_f.0, expected_tag);
        assert_eq!(out_l.1, 1u8);
        assert_eq!(out_f.1, 1u8);
        assert_eq!(out_l.2, 0u8);
        assert_eq!(out_f.2, 0u8);
    }

    #[tokio::test]
    async fn preprocessed_gcm_tag_padded_matches_reference() {
        let mut rng_l = StdRng::seed_from_u64(901);
        let mut rng_f = StdRng::seed_from_u64(902);
        let mut rng_pub = StdRng::seed_from_u64(903);
        let (mut ctx_l, mut ctx_f) = test_st_context(4 * 1024 * 1024);

        let mut key_l = [0u8; 16];
        let mut key_f = [0u8; 16];
        let mut iv_l = [0u8; 4];
        let mut iv_f = [0u8; 4];
        rng_pub.fill_bytes(&mut key_l);
        rng_pub.fill_bytes(&mut key_f);
        rng_pub.fill_bytes(&mut iv_l);
        rng_pub.fill_bytes(&mut iv_f);

        let key_full: [u8; 16] = std::array::from_fn(|i| key_l[i] ^ key_f[i]);
        let iv_full: [u8; 4] = std::array::from_fn(|i| iv_l[i] ^ iv_f[i]);
        let explicit_nonce = 1u64.to_be_bytes();
        let aad = b"\x00\x00\x00\x00\x00\x00\x00\x01\x17\x03\x03\x00\x25";
        let mut ct_buf = b"secret-shared-padded-gcm-tag-test-37b".to_vec();
        let mut nonce12 = [0u8; 12];
        nonce12[..4].copy_from_slice(&iv_full);
        nonce12[4..].copy_from_slice(&explicit_nonce);

        let cipher = Aes128Gcm::new_from_slice(&key_full).unwrap();
        let expected_tag: [u8; 16] = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce12), aad, &mut ct_buf)
            .unwrap()
            .into();

        let mut leader = Session::new_leader(&mut rng_l);
        let mut follower = Session::new_follower(&mut rng_f);

        let build = |s: &mut Session| {
            let k = s.reserve_leader::<Array<U8, 16>>().unwrap();
            let k2 = s.reserve_follower::<Array<U8, 16>>().unwrap();
            let key_w = crate::ctr::xor_bytes_in_vm(s, k, k2).unwrap();
            let i1 = s.reserve_leader::<Array<U8, 4>>().unwrap();
            let i2 = s.reserve_follower::<Array<U8, 4>>().unwrap();
            let iv_w = crate::ctr::xor_bytes_in_vm(s, i1, i2).unwrap();
            let gcm = reserve_gcm_tag_padded(s, key_w, iv_w, &explicit_nonce, 5).unwrap();
            (k, k2, i1, i2, gcm)
        };
        let (lk1, lk2, li1, li2, lgcm) = build(&mut leader);
        let (fk1, fk2, fi1, fi2, fgcm) = build(&mut follower);

        futures::try_join!(leader.preprocess_all(&mut ctx_l), follower.preprocess_all(&mut ctx_f))
            .unwrap();

        let (tag_l, tag_f) = futures::join!(
            async {
                leader.submit_leader(lk1, Some(key_l)).unwrap();
                leader.submit_follower(lk2, None).unwrap();
                leader.submit_leader(li1, Some(iv_l)).unwrap();
                leader.submit_follower(li2, None).unwrap();
                submit_gcm_tag_padded(&mut leader, &lgcm, aad, &ct_buf).unwrap();
                let mut tf = leader.output_public(lgcm.tag_wire).unwrap();
                leader.execute_all(&mut ctx_l).await.unwrap();
                tf.try_recv().unwrap().unwrap()
            },
            async {
                follower.submit_leader(fk1, None).unwrap();
                follower.submit_follower(fk2, Some(key_f)).unwrap();
                follower.submit_leader(fi1, None).unwrap();
                follower.submit_follower(fi2, Some(iv_f)).unwrap();
                submit_gcm_tag_padded(&mut follower, &fgcm, aad, &ct_buf).unwrap();
                let mut tf = follower.output_public(fgcm.tag_wire).unwrap();
                follower.execute_all(&mut ctx_f).await.unwrap();
                tf.try_recv().unwrap().unwrap()
            }
        );

        assert_eq!(tag_l, expected_tag);
        assert_eq!(tag_f, expected_tag);
    }

    #[tokio::test]
    async fn compute_gcm_tag_vec_wire_matches_reference() {
        let mut rng_l = StdRng::seed_from_u64(911);
        let mut rng_f = StdRng::seed_from_u64(912);
        let (mut ctx_l, mut ctx_f) = test_st_context(4 * 1024 * 1024);

        let key_full = [0x42u8; 16];
        let iv_full = [0x11u8; 4];
        let explicit_nonce = 1u64.to_be_bytes();
        let aad = b"\x00\x00\x00\x00\x00\x00\x00\x01\x17\x03\x03\x00\x25";
        let mut ct_buf = b"secret-shared-exact-vec-gcm-tag-37byt".to_vec();
        let mut nonce12 = [0u8; 12];
        nonce12[..4].copy_from_slice(&iv_full);
        nonce12[4..].copy_from_slice(&explicit_nonce);

        let cipher = Aes128Gcm::new_from_slice(&key_full).unwrap();
        let expected_tag: [u8; 16] = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce12), aad, &mut ct_buf)
            .unwrap()
            .into();

        let mut leader = Session::new_leader(&mut rng_l);
        let mut follower = Session::new_follower(&mut rng_f);

        let (tag_l, tag_f) = futures::join!(
            async {
                let k = leader.input_shared_bytes(&key_full).unwrap();
                let i = leader.input_shared_bytes(&iv_full).unwrap();
                let ct_l: Vec<u8> = ct_buf.iter().map(|b| b ^ 0x55).collect();
                let ct_w = leader.input_shared_vec(&ct_l).unwrap();
                let tag_w =
                    compute_gcm_tag_vec_wire(&mut leader, k, i, &explicit_nonce, aad, ct_w)
                        .unwrap();
                let mut tf = leader.output_public(tag_w).unwrap();
                leader.execute_all(&mut ctx_l).await.unwrap();
                tf.try_recv().unwrap().unwrap()
            },
            async {
                let k = follower.input_shared_bytes(&[0u8; 16]).unwrap();
                let i = follower.input_shared_bytes(&[0u8; 4]).unwrap();
                let ct_f = vec![0x55u8; ct_buf.len()];
                let ct_w = follower.input_shared_vec(&ct_f).unwrap();
                let tag_w =
                    compute_gcm_tag_vec_wire(&mut follower, k, i, &explicit_nonce, aad, ct_w)
                        .unwrap();
                let mut tf = follower.output_public(tag_w).unwrap();
                follower.execute_all(&mut ctx_f).await.unwrap();
                tf.try_recv().unwrap().unwrap()
            }
        );

        assert_eq!(tag_l, expected_tag);
        assert_eq!(tag_f, expected_tag);
    }
}
