//! Two-party TLS 1.2 PRF and key-block derivation (spec section 7.4 H5-H7
//! and Appendix A.7), supporting the Extended Master Secret extension (RFC 7627,
//! confirmed in M0 V1) as well as standard master-secret derivation.

// --- TUNABLE PARAMETERS ---
/// TLS 1.2 master secret length in bytes (RFC 5246).
pub const MASTER_SECRET_LEN: usize = 48;
/// AES-128-GCM key length in bytes (RFC 5288).
pub const WRITE_KEY_LEN: usize = 16;
/// AES-128-GCM implicit IV (salt) length in bytes (RFC 5288).
pub const WRITE_IV_LEN: usize = 4;
/// Total key-block bytes needed for AES-128-GCM: 2 * 16B keys + 2 * 4B IVs.
pub const KEY_BLOCK_LEN: usize = 40;
/// TLS 1.2 Finished `verify_data` length in bytes.
pub const VERIFY_DATA_LEN: usize = 12;
/// SHA-256 block size in bytes.
const SHA256_BLOCK_LEN: usize = 64;
/// SHA-256 digest size in bytes.
const SHA256_DIGEST_LEN: usize = 32;
/// SHA-256 initial state words (FIPS 180-4).
const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
/// P-256 prime modulus `p = 2^256 - 2^224 + 2^192 + 2^96 - 1` in little-endian bytes.
const P256_MODULUS_LE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
];

use std::sync::{Arc, LazyLock};

use mpz_circuits::{Circuit, CircuitBuilder, SHA256_COMPRESS, circuits::xor, ops};
use mpz_core::bitvec::BitVec;
use mpz_memory_core::{
    Array, DecodeFutureTyped,
    binary::{U32, U8},
};
use mpz_vm_core::Call;

use crate::{Role, TwoPcError, ectf::PmsShare, session::Session};

static P256_ADD_MOD_BE: LazyLock<Arc<Circuit>> = LazyLock::new(build_p256_add_mod_be);
static HMAC_PAD_32_IPAD: LazyLock<Arc<Circuit>> = LazyLock::new(|| build_hmac_pad(32, 0x36));
static HMAC_PAD_32_OPAD: LazyLock<Arc<Circuit>> = LazyLock::new(|| build_hmac_pad(32, 0x5c));
static HMAC_PAD_48_IPAD: LazyLock<Arc<Circuit>> = LazyLock::new(|| build_hmac_pad(48, 0x36));
static HMAC_PAD_48_OPAD: LazyLock<Arc<Circuit>> = LazyLock::new(|| build_hmac_pad(48, 0x5c));
static SHA256_STATE_TO_BYTES: LazyLock<Arc<Circuit>> = LazyLock::new(build_state_to_bytes);
static SHA256_STATE_TO_OUTER_BLOCK: LazyLock<Arc<Circuit>> =
    LazyLock::new(build_state_to_outer_block);
static CONCAT_32_16_TO_48: LazyLock<Arc<Circuit>> = LazyLock::new(|| build_concat_prefix(32, 16));
static CONCAT_32_8_TO_40: LazyLock<Arc<Circuit>> = LazyLock::new(|| build_concat_prefix(32, 8));
static CONCAT_4_12_TO_16: LazyLock<Arc<Circuit>> = LazyLock::new(|| build_concat_prefix(4, 12));
static SHA256_TAIL_BLOCKS: LazyLock<Arc<Circuit>> = LazyLock::new(build_secret16_tail_blocks);
static SELECT_STATE256: LazyLock<Arc<Circuit>> = LazyLock::new(build_select_state256);

/// VM wire handle for the shared TLS 1.2 `master_secret` and its precomputed
/// HMAC inner/outer compression states (kept inside the VM for `key_block` and
/// `Finished` calls).
#[derive(Clone, Copy)]
pub struct MasterSecretWires {
    /// 48-byte master secret wire (never opened).
    pub secret: Array<U8, MASTER_SECRET_LEN>,
    hmac: HmacKeyState,
}

/// VM wire handles for the four TLS 1.2 AES-128-GCM traffic secrets (never opened).
#[derive(Clone, Copy)]
pub struct KeyBlockWires {
    pub client_write_key: Array<U8, WRITE_KEY_LEN>,
    pub server_write_key: Array<U8, WRITE_KEY_LEN>,
    pub client_write_iv: Array<U8, WRITE_IV_LEN>,
    pub server_write_iv: Array<U8, WRITE_IV_LEN>,
}

#[derive(Clone, Copy)]
struct HmacKeyState {
    ipad_state: Array<U32, 8>,
    opad_state: Array<U32, 8>,
}

/// Deferred-input handles returned by [`reserve_extended_master_secret`].
pub struct ReservedMasterSecret {
    pub pms_l: Array<U8, 32>,
    pub pms_f: Array<U8, 32>,
    pub session_hash: Array<U8, 32>,
    pub master: MasterSecretWires,
}

/// Allocates deferred wires (`pms_l`, `pms_f`, `session_hash`) and builds the
/// Extended Master Secret PRF circuit for offline preprocessing.
pub fn reserve_extended_master_secret(
    session: &mut Session,
) -> Result<ReservedMasterSecret, TwoPcError> {
    let pms_l = session.reserve_leader::<Array<U8, 32>>()?;
    let pms_f = session.reserve_follower::<Array<U8, 32>>()?;
    let session_hash = session.reserve_public::<Array<U8, 32>>()?;
    let parts = [
        MsgPart::Public(b"extended master secret"),
        MsgPart::Wire32(session_hash),
    ];
    let master = build_master_secret(session, pms_l, pms_f, &parts)?;
    Ok(ReservedMasterSecret {
        pms_l,
        pms_f,
        session_hash,
        master,
    })
}

/// Combines Leader's and Follower's additive P-256 pre-master secret shares
/// `(s_L + s_F) mod p` inside the circuit and derives the 48-byte TLS 1.2
/// `master_secret` using the Extended Master Secret label (`"extended master secret"`,
/// RFC 7627) and `session_hash` (SHA-256 of the handshake transcript).
pub fn derive_extended_master_secret(
    session: &mut Session,
    pms_share: &PmsShare,
    session_hash: &[u8; 32],
) -> Result<MasterSecretWires, TwoPcError> {
    let mut seed = Vec::with_capacity(22 + 32);
    seed.extend_from_slice(b"extended master secret");
    seed.extend_from_slice(session_hash);
    derive_master_secret_with_seed(session, pms_share, &seed)
}

/// Standard (non-EMS) TLS 1.2 `master_secret` derivation (`"master secret" ||
/// client_random || server_random`). Prefer [`derive_extended_master_secret`]
/// when the server negotiates RFC 7627.
pub fn derive_master_secret(
    session: &mut Session,
    pms_share: &PmsShare,
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> Result<MasterSecretWires, TwoPcError> {
    let mut seed = Vec::with_capacity(13 + 32 + 32);
    seed.extend_from_slice(b"master secret");
    seed.extend_from_slice(client_random);
    seed.extend_from_slice(server_random);
    derive_master_secret_with_seed(session, pms_share, &seed)
}

fn derive_master_secret_with_seed(
    session: &mut Session,
    pms_share: &PmsShare,
    seed: &[u8],
) -> Result<MasterSecretWires, TwoPcError> {
    let pms_le = pms_share.to_le_bytes();
    let (s_l, s_f): (Array<U8, 32>, Array<U8, 32>) = match session.role() {
        Role::Leader => (
            session.input_leader(Some(*pms_le))?,
            session.input_follower(None)?,
        ),
        Role::Follower => (
            session.input_leader(None)?,
            session.input_follower(Some(*pms_le))?,
        ),
    };
    build_master_secret(session, s_l, s_f, &[MsgPart::Public(seed)])
}

fn build_master_secret(
    session: &mut Session,
    s_l: Array<U8, 32>,
    s_f: Array<U8, 32>,
    seed_parts: &[MsgPart<'_>],
) -> Result<MasterSecretWires, TwoPcError> {
    let pms_be: Array<U8, 32> = session.call(
        Call::builder(P256_ADD_MOD_BE.clone())
            .arg(s_l)
            .arg(s_f)
            .build()?,
    )?;

    let ipad_block: Array<U8, SHA256_BLOCK_LEN> = session.call(
        Call::builder(HMAC_PAD_32_IPAD.clone())
            .arg(pms_be)
            .build()?,
    )?;
    let opad_block: Array<U8, SHA256_BLOCK_LEN> = session.call(
        Call::builder(HMAC_PAD_32_OPAD.clone())
            .arg(pms_be)
            .build()?,
    )?;
    let hmac = precompute_hmac_state(session, ipad_block, opad_block)?;

    let (b1, b2) = p_sha256_two_blocks_parts(session, &hmac, seed_parts)?;
    let b2_head: Array<U8, 16> = b2.get::<16>(0).expect("16 <= 32");
    let secret: Array<U8, MASTER_SECRET_LEN> = session.call(
        Call::builder(CONCAT_32_16_TO_48.clone())
            .arg(b1)
            .arg(b2_head)
            .build()?,
    )?;

    let ipad_ms: Array<U8, SHA256_BLOCK_LEN> = session.call(
        Call::builder(HMAC_PAD_48_IPAD.clone())
            .arg(secret)
            .build()?,
    )?;
    let opad_ms: Array<U8, SHA256_BLOCK_LEN> = session.call(
        Call::builder(HMAC_PAD_48_OPAD.clone())
            .arg(secret)
            .build()?,
    )?;
    let ms_hmac = precompute_hmac_state(session, ipad_ms, opad_ms)?;

    Ok(MasterSecretWires {
        secret,
        hmac: ms_hmac,
    })
}

/// Reserves `client_random` and `server_random` wires and queues the key-block PRF.
pub fn reserve_key_block(
    session: &mut Session,
    master: &MasterSecretWires,
) -> Result<(Array<U8, 32>, Array<U8, 32>, KeyBlockWires), TwoPcError> {
    let client_random = session.reserve_public::<Array<U8, 32>>()?;
    let server_random = session.reserve_public::<Array<U8, 32>>()?;
    let parts = [
        MsgPart::Public(b"key expansion"),
        MsgPart::Wire32(server_random),
        MsgPart::Wire32(client_random),
    ];
    let keys = derive_key_block_parts(session, master, &parts)?;
    Ok((client_random, server_random, keys))
}

/// Derives the 40-byte TLS 1.2 AES-128-GCM key block inside the VM from the
/// shared `master_secret`: `PRF(ms, "key expansion", server_random || client_random)`.
pub fn derive_key_block(
    session: &mut Session,
    master: &MasterSecretWires,
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> Result<KeyBlockWires, TwoPcError> {
    let mut seed = Vec::with_capacity(13 + 32 + 32);
    seed.extend_from_slice(b"key expansion");
    seed.extend_from_slice(server_random);
    seed.extend_from_slice(client_random);
    derive_key_block_parts(session, master, &[MsgPart::Public(&seed)])
}

fn derive_key_block_parts(
    session: &mut Session,
    master: &MasterSecretWires,
    seed_parts: &[MsgPart<'_>],
) -> Result<KeyBlockWires, TwoPcError> {
    let (b1, b2) = p_sha256_two_blocks_parts(session, &master.hmac, seed_parts)?;
    let b2_head: Array<U8, 8> = b2.get::<8>(0).expect("8 <= 32");
    let kb: Array<U8, KEY_BLOCK_LEN> = session.call(
        Call::builder(CONCAT_32_8_TO_40.clone())
            .arg(b1)
            .arg(b2_head)
            .build()?,
    )?;

    Ok(KeyBlockWires {
        client_write_key: kb.get::<16>(0).expect("0..16"),
        server_write_key: kb.get::<16>(16).expect("16..32"),
        client_write_iv: kb.get::<4>(32).expect("32..36"),
        server_write_iv: kb.get::<4>(36).expect("36..40"),
    })
}

/// Queues `PRF(ms, "client finished", session_hash)[..12]` using an already-reserved
/// `session_hash` wire so Client Finished can be preprocessed before connecting.
pub fn reserve_client_finished_verify_data(
    session: &mut Session,
    master: &MasterSecretWires,
    session_hash: Array<U8, 32>,
) -> Result<Array<U8, VERIFY_DATA_LEN>, TwoPcError> {
    let parts = [MsgPart::Public(b"client finished"), MsgPart::Wire32(session_hash)];
    finished_verify_data_parts(session, master, &parts)
}

/// Computes the 12-byte TLS 1.2 Finished `verify_data` inside the VM for
/// `label` (`b"client finished"` or `b"server finished"`).
pub fn finished_verify_data(
    session: &mut Session,
    master: &MasterSecretWires,
    label: &[u8],
    handshake_hash: &[u8; 32],
) -> Result<Array<U8, VERIFY_DATA_LEN>, TwoPcError> {
    let mut seed = Vec::with_capacity(label.len() + 32);
    seed.extend_from_slice(label);
    seed.extend_from_slice(handshake_hash);
    finished_verify_data_parts(session, master, &[MsgPart::Public(&seed)])
}

fn finished_verify_data_parts(
    session: &mut Session,
    master: &MasterSecretWires,
    seed_parts: &[MsgPart<'_>],
) -> Result<Array<U8, VERIFY_DATA_LEN>, TwoPcError> {
    let a1 = hmac_with_parts(session, &master.hmac, None, seed_parts)?;
    let block1 = hmac_with_parts(session, &master.hmac, Some(a1), seed_parts)?;
    Ok(block1.get::<VERIFY_DATA_LEN>(0).expect("12 <= 32"))
}

/// Prepends the 4-byte TLS 1.2 Finished handshake header `[0x14, 0x00, 0x00, 0x0c]`
/// to a 12-byte `verify_data` wire inside the VM.
pub fn encode_finished_message(
    session: &mut Session,
    verify_data: Array<U8, VERIFY_DATA_LEN>,
) -> Result<Array<U8, 16>, TwoPcError> {
    let hdr = session.input_public::<Array<U8, 4>>([0x14, 0x00, 0x00, 0x0c])?;
    let msg: Array<U8, 16> = session.call(
        Call::builder(CONCAT_4_12_TO_16.clone())
            .arg(hdr)
            .arg(verify_data)
            .build()?,
    )?;
    Ok(msg)
}

/// Compares `expected = PRF(ms, "server finished", handshake_hash)[..12]`
/// against the decrypted 12-byte `verify_data` wire inside the VM and queues a
/// 1-bit pass (`1u8`) / fail (`0u8`) decode (spec section 7.4 H7).
pub fn verify_server_finished(
    session: &mut Session,
    master: &MasterSecretWires,
    handshake_hash: &[u8; 32],
    decrypted_verify_data: Array<U8, VERIFY_DATA_LEN>,
) -> Result<DecodeFutureTyped<BitVec, u8>, TwoPcError> {
    let expected = finished_verify_data(session, master, b"server finished", handshake_hash)?;
    session.output_bytes_equal(expected, decrypted_verify_data)
}

/// Computes `SHA-256(public_prefix || secret16)` inside the VM by hashing all
/// complete 64-byte blocks of `public_prefix` on the host and completing the
/// remaining 1 or 2 blocks in-circuit. Used so `Client Finished` stays secret
/// when computing the `Server Finished` transcript hash.
pub fn sha256_with_secret16_tail(
    session: &mut Session,
    public_prefix: &[u8],
    secret16: Array<U8, 16>,
) -> Result<Array<U8, 32>, TwoPcError> {
    let full_blocks = public_prefix.len() / SHA256_BLOCK_LEN;
    let mut host_state = SHA256_IV;
    for chunk in public_prefix[..full_blocks * SHA256_BLOCK_LEN].chunks_exact(SHA256_BLOCK_LEN) {
        let mut block = [0u8; SHA256_BLOCK_LEN];
        block.copy_from_slice(chunk);
        sha2::compress256(&mut host_state, &[block.into()]);
    }
    let state_wire = session.input_public::<Array<U32, 8>>(host_state)?;

    let rem = &public_prefix[full_blocks * SHA256_BLOCK_LEN..];
    let total_bytes = public_prefix.len() + 16;
    let tail_total = rem.len() + 16;
    // Need 1 byte (0x80) + 8 bytes (bit length) = 9 bytes for padding.
    let padded_len = if tail_total + 9 <= SHA256_BLOCK_LEN {
        SHA256_BLOCK_LEN
    } else {
        2 * SHA256_BLOCK_LEN
    };
    let pad_len = padded_len - tail_total;
    let mut pad = vec![0u8; pad_len];
    pad[0] = 0x80;
    let total_bits = (total_bytes as u64) * 8;
    pad[pad_len - 8..].copy_from_slice(&total_bits.to_be_bytes());

    let mut builder = Call::builder(build_sha256_tail_layout(rem.len(), pad_len));
    if !rem.is_empty() {
        let rem_wire = session.alloc_vec::<U8>(rem.len())?;
        session.set_public_vec(rem_wire, rem)?;
        builder = builder.arg(rem_wire);
    }
    let pad_wire = session.alloc_vec::<U8>(pad_len)?;
    session.set_public_vec(pad_wire, &pad)?;
    let padded_wire: mpz_memory_core::Vector<U8> = session.call(
        builder.arg(secret16).arg(pad_wire).build()?,
    )?;

    let mut state = state_wire;
    for blk_idx in 0..(padded_len / SHA256_BLOCK_LEN) {
        let blk_vec = padded_wire
            .get(blk_idx * SHA256_BLOCK_LEN..(blk_idx + 1) * SHA256_BLOCK_LEN)
            .expect("valid block slice");
        let blk_arr: Array<U8, 64> = blk_vec.try_into().expect("64 bytes");
        state = session.call(
            Call::builder(SHA256_COMPRESS.clone())
                .arg(blk_arr)
                .arg(state)
                .build()?,
        )?;
    }

    let digest: Array<U8, SHA256_DIGEST_LEN> = session.call(
        Call::builder(SHA256_STATE_TO_BYTES.clone())
            .arg(state)
            .build()?,
    )?;
    Ok(digest)
}

/// Reserved VM handles for offline-preprocessed `SHA-256(public_prefix || secret16)`.
pub struct ReservedSha256Secret16Tail {
    pub host_state: Array<U32, 8>,
    pub blk0_pub: Array<U8, 64>,
    pub blk1_pub: Array<U8, 64>,
    pub offset: U8,
    pub use_two: U8,
    pub digest: Array<U8, 32>,
}

/// Reserves the 2-block `SHA-256(public_prefix || secret16)` tail circuit during
/// preprocessing so only the host-hashed prefix state and tail padding are bound online.
pub fn reserve_sha256_secret16_tail(
    session: &mut Session,
    secret16: Array<U8, 16>,
) -> Result<ReservedSha256Secret16Tail, TwoPcError> {
    let host_state = session.reserve_public::<Array<U32, 8>>()?;
    let blk0_pub = session.reserve_public::<Array<U8, 64>>()?;
    let blk1_pub = session.reserve_public::<Array<U8, 64>>()?;
    let offset = session.reserve_public::<U8>()?;
    let use_two = session.reserve_public::<U8>()?;

    let padded: Array<U8, 128> = session.call(
        Call::builder(SHA256_TAIL_BLOCKS.clone())
            .arg(secret16)
            .arg(offset)
            .arg(blk0_pub)
            .arg(blk1_pub)
            .build()?,
    )?;
    let blk0: Array<U8, 64> = padded.get::<64>(0).expect("64 <= 128");
    let blk1: Array<U8, 64> = padded.get::<64>(64).expect("64 <= 128");

    let s1: Array<U32, 8> = session.call(
        Call::builder(SHA256_COMPRESS.clone())
            .arg(blk0)
            .arg(host_state)
            .build()?,
    )?;
    let s2: Array<U32, 8> = session.call(
        Call::builder(SHA256_COMPRESS.clone())
            .arg(blk1)
            .arg(s1)
            .build()?,
    )?;
    let selected: Array<U32, 8> = session.call(
        Call::builder(SELECT_STATE256.clone())
            .arg(use_two)
            .arg(s2)
            .arg(s1)
            .build()?,
    )?;
    let digest: Array<U8, SHA256_DIGEST_LEN> = session.call(
        Call::builder(SHA256_STATE_TO_BYTES.clone())
            .arg(selected)
            .build()?,
    )?;

    Ok(ReservedSha256Secret16Tail {
        host_state,
        blk0_pub,
        blk1_pub,
        offset,
        use_two,
        digest,
    })
}

/// Fills public inputs of [`ReservedSha256Secret16Tail`] once `public_prefix` is known.
pub fn submit_sha256_secret16_tail(
    session: &mut Session,
    reserved: &ReservedSha256Secret16Tail,
    public_prefix: &[u8],
) -> Result<(), TwoPcError> {
    let full_blocks = public_prefix.len() / SHA256_BLOCK_LEN;
    let mut host_state = SHA256_IV;
    for chunk in public_prefix[..full_blocks * SHA256_BLOCK_LEN].chunks_exact(SHA256_BLOCK_LEN) {
        let mut block = [0u8; SHA256_BLOCK_LEN];
        block.copy_from_slice(chunk);
        sha2::compress256(&mut host_state, &[block.into()]);
    }

    let rem = &public_prefix[full_blocks * SHA256_BLOCK_LEN..];
    let rem_len = rem.len();
    let total_bytes = public_prefix.len() + 16;
    let tail_total = rem_len + 16;
    let use_two = u8::from(tail_total + 9 > SHA256_BLOCK_LEN);
    let padded_len = if use_two == 1 {
        2 * SHA256_BLOCK_LEN
    } else {
        SHA256_BLOCK_LEN
    };

    let mut pub_blocks = [0u8; 2 * SHA256_BLOCK_LEN];
    pub_blocks[..rem_len].copy_from_slice(rem);
    pub_blocks[rem_len + 16] = 0x80;
    pub_blocks[padded_len - 8..padded_len].copy_from_slice(&((total_bytes as u64) * 8).to_be_bytes());

    let blk0_arr: [u8; 64] = pub_blocks[..64].try_into().expect("64");
    let blk1_arr: [u8; 64] = pub_blocks[64..128].try_into().expect("64");
    session.submit_public(reserved.host_state, host_state)?;
    session.submit_public(reserved.blk0_pub, blk0_arr)?;
    session.submit_public(reserved.blk1_pub, blk1_arr)?;
    session.submit_public(reserved.offset, rem_len as u8)?;
    session.submit_public(reserved.use_two, use_two)?;
    Ok(())
}

/// Shifts `secret16` into `rem_len..rem_len+16` (via 6-stage barrel shift by `offset & 63`)
/// and XORs it into `blk0_pub || blk1_pub`.
fn build_secret16_tail_blocks() -> Arc<Circuit> {
    let mut builder = CircuitBuilder::new();
    let secret: Vec<_> = (0..16 * 8).map(|_| builder.add_input()).collect();
    let offset: Vec<_> = (0..8).map(|_| builder.add_input()).collect();
    let blk0_pub: Vec<_> = (0..64 * 8).map(|_| builder.add_input()).collect();
    let blk1_pub: Vec<_> = (0..64 * 8).map(|_| builder.add_input()).collect();
    let zero = builder.add_xor_gate(offset[0], offset[0]);

    let mut cur = secret;
    for stage in 0..6usize {
        let shift = 1usize << stage;
        let bit = offset[stage];
        let cur_bytes = cur.len() / 8;
        let next_bytes = cur_bytes + shift;
        let mut next = Vec::with_capacity(next_bytes * 8);
        for b in 0..next_bytes {
            for k in 0..8 {
                let a = if b < cur_bytes {
                    cur[b * 8 + k]
                } else {
                    zero
                };
                let shifted_src = if b >= shift && b - shift < cur_bytes {
                    cur[(b - shift) * 8 + k]
                } else {
                    zero
                };
                let diff = builder.add_xor_gate(shifted_src, a);
                let masked = builder.add_and_gate(bit, diff);
                next.push(builder.add_xor_gate(a, masked));
            }
        }
        cur = next;
    }
    debug_assert_eq!(cur.len(), 79 * 8);

    for i in 0..64 * 8 {
        let out = builder.add_xor_gate(blk0_pub[i], cur[i]);
        builder.add_output(out);
    }
    for i in 0..15 * 8 {
        let out = builder.add_xor_gate(blk1_pub[i], cur[64 * 8 + i]);
        builder.add_output(out);
    }
    for &b in &blk1_pub[15 * 8..] {
        let out = builder.add_id_gate(b);
        builder.add_output(out);
    }
    Arc::new(builder.build().expect("secret16_tail_blocks circuit valid"))
}

/// `fn(use_two: u8, s2: [u32; 8], s1: [u32; 8]) -> [u32; 8]` selecting via bit 0 of `use_two`.
fn build_select_state256() -> Arc<Circuit> {
    let mut builder = CircuitBuilder::new();
    let use_two: Vec<_> = (0..8).map(|_| builder.add_input()).collect();
    let s2: Vec<_> = (0..256).map(|_| builder.add_input()).collect();
    let s1: Vec<_> = (0..256).map(|_| builder.add_input()).collect();
    let cond = use_two[0];
    for i in 0..256 {
        let diff = builder.add_xor_gate(s2[i], s1[i]);
        let masked = builder.add_and_gate(cond, diff);
        let out = builder.add_xor_gate(s1[i], masked);
        builder.add_output(out);
    }
    Arc::new(builder.build().expect("select_state256 circuit valid"))
}

fn compute_server_finished_expected(
    session: &mut Session,
    master: &MasterSecretWires,
    handshake_hash: Array<U8, 32>,
) -> Result<Array<U8, VERIFY_DATA_LEN>, TwoPcError> {
    const LABEL: &[u8; 15] = b"server finished";
    // A(1) = HMAC(ms, label(15) || handshake_hash(32))
    let label_wire = session.input_public::<Array<U8, 15>>(*LABEL)?;
    // Inner len = 64 (ipad) + 15 + 32 = 111 bytes -> pad to 128 -> 17B padding in block 0.
    let mut pad17 = [0u8; 17];
    pad17[0] = 0x80;
    pad17[9..17].copy_from_slice(&((111u64 * 8).to_be_bytes()));
    let pad17_wire = session.input_public::<Array<U8, 17>>(pad17)?;
    let a1_inner: Array<U32, 8> = session.call(
        Call::builder(SHA256_COMPRESS.clone())
            .arg(label_wire)
            .arg(handshake_hash)
            .arg(pad17_wire)
            .arg(master.hmac.ipad_state)
            .build()?,
    )?;
    let a1_outer_blk: Array<U8, 64> = session.call(
        Call::builder(SHA256_STATE_TO_OUTER_BLOCK.clone())
            .arg(a1_inner)
            .build()?,
    )?;
    let a1_outer: Array<U32, 8> = session.call(
        Call::builder(SHA256_COMPRESS.clone())
            .arg(a1_outer_blk)
            .arg(master.hmac.opad_state)
            .build()?,
    )?;
    let a1: Array<U8, 32> = session.call(
        Call::builder(SHA256_STATE_TO_BYTES.clone())
            .arg(a1_outer)
            .build()?,
    )?;

    // block_1 = HMAC(ms, A(1)(32) || label(15) || handshake_hash(32))
    // Inner len = 64 (ipad) + 32 + 15 + 32 = 143 bytes -> 2 extra blocks (128B).
    let hh_head: Array<U8, 17> = handshake_hash.get::<17>(0).expect("17 <= 32");
    let hh_tail: Array<U8, 15> = handshake_hash.get::<15>(17).expect("15 <= 32");
    let mut pad49 = [0u8; 49];
    pad49[0] = 0x80;
    pad49[41..49].copy_from_slice(&((143u64 * 8).to_be_bytes()));
    let pad49_wire = session.input_public::<Array<U8, 49>>(pad49)?;

    let b1_s1: Array<U32, 8> = session.call(
        Call::builder(SHA256_COMPRESS.clone())
            .arg(a1)
            .arg(label_wire)
            .arg(hh_head)
            .arg(master.hmac.ipad_state)
            .build()?,
    )?;
    let b1_s2: Array<U32, 8> = session.call(
        Call::builder(SHA256_COMPRESS.clone())
            .arg(hh_tail)
            .arg(pad49_wire)
            .arg(b1_s1)
            .build()?,
    )?;
    let b1_outer_blk: Array<U8, 64> = session.call(
        Call::builder(SHA256_STATE_TO_OUTER_BLOCK.clone())
            .arg(b1_s2)
            .build()?,
    )?;
    let b1_outer: Array<U32, 8> = session.call(
        Call::builder(SHA256_COMPRESS.clone())
            .arg(b1_outer_blk)
            .arg(master.hmac.opad_state)
            .build()?,
    )?;
    let block1: Array<U8, 32> = session.call(
        Call::builder(SHA256_STATE_TO_BYTES.clone())
            .arg(b1_outer)
            .build()?,
    )?;
    Ok(block1.get::<VERIFY_DATA_LEN>(0).expect("12 <= 32"))
}

/// Computes `PRF(master_secret, "server finished", handshake_hash)[..12]` where
/// `handshake_hash` is a secret VM wire, compares it against `decrypted_verify_data`,
/// and queues a 1-bit pass (`1u8`) / fail (`0u8`) decode (spec section 7.4 H7).
pub fn verify_server_finished_wire(
    session: &mut Session,
    master: &MasterSecretWires,
    handshake_hash: Array<U8, 32>,
    decrypted_verify_data: Array<U8, VERIFY_DATA_LEN>,
) -> Result<DecodeFutureTyped<BitVec, u8>, TwoPcError> {
    let expected = compute_server_finished_expected(session, master, handshake_hash)?;
    session.output_bytes_equal(expected, decrypted_verify_data)
}

/// Reserves [`verify_server_finished_wire`] for offline preprocessing and returns
/// the un-decoded 1-bit pass (`1u8`) / fail (`0u8`) wire (`U8`).
pub fn reserve_verify_server_finished_wire(
    session: &mut Session,
    master: &MasterSecretWires,
    handshake_hash: Array<U8, 32>,
    decrypted_verify_data: Array<U8, VERIFY_DATA_LEN>,
) -> Result<U8, TwoPcError> {
    let expected = compute_server_finished_expected(session, master, handshake_hash)?;
    session.reserve_bytes_equal(expected, decrypted_verify_data)
}

fn precompute_hmac_state(
    session: &mut Session,
    ipad_block: Array<U8, SHA256_BLOCK_LEN>,
    opad_block: Array<U8, SHA256_BLOCK_LEN>,
) -> Result<HmacKeyState, TwoPcError> {
    let iv = session.input_public::<Array<U32, 8>>(SHA256_IV)?;
    let ipad_state: Array<U32, 8> = session.call(
        Call::builder(SHA256_COMPRESS.clone())
            .arg(ipad_block)
            .arg(iv)
            .build()?,
    )?;
    let opad_state: Array<U32, 8> = session.call(
        Call::builder(SHA256_COMPRESS.clone())
            .arg(opad_block)
            .arg(iv)
            .build()?,
    )?;
    Ok(HmacKeyState {
        ipad_state,
        opad_state,
    })
}

#[derive(Clone, Copy)]
enum MsgPart<'a> {
    Public(&'a [u8]),
    Wire32(Array<U8, 32>),
}

impl MsgPart<'_> {
    fn len(&self) -> usize {
        match self {
            MsgPart::Public(b) => b.len(),
            MsgPart::Wire32(_) => 32,
        }
    }
}

fn p_sha256_two_blocks_parts(
    session: &mut Session,
    hmac: &HmacKeyState,
    seed: &[MsgPart<'_>],
) -> Result<(Array<U8, 32>, Array<U8, 32>), TwoPcError> {
    let a1 = hmac_with_parts(session, hmac, None, seed)?;
    let a2 = hmac_with_parts(session, hmac, Some(a1), &[])?;
    let b1 = hmac_with_parts(session, hmac, Some(a1), seed)?;
    let b2 = hmac_with_parts(session, hmac, Some(a2), seed)?;
    Ok((b1, b2))
}

/// Builds a 0-AND-gate wiring circuit copying `src[src_off..src_off+copy_len]`
/// into `[dst_off..dst_off+copy_len]` of a `dst_len`-byte zero-padded array.
fn build_place_slice_circuit(
    dst_len: usize,
    dst_off: usize,
    src_off: usize,
    copy_len: usize,
) -> Arc<Circuit> {
    let mut builder = CircuitBuilder::new();
    let src: Vec<_> = (0..32 * 8).map(|_| builder.add_input()).collect();
    let zero = builder.add_xor_gate(src[0], src[0]);
    for byte_idx in 0..dst_len {
        for bit in 0..8 {
            let node = if byte_idx >= dst_off && byte_idx < dst_off + copy_len {
                let s_byte = src_off + (byte_idx - dst_off);
                builder.add_id_gate(src[s_byte * 8 + bit])
            } else {
                builder.add_id_gate(zero)
            };
            builder.add_output(node);
        }
    }
    Arc::new(builder.build().expect("place_slice circuit valid"))
}

fn pack_chunk_wire<const N: usize>(
    session: &mut Session,
    parts: &[MsgPart<'_>],
    chunk_start: usize,
) -> Result<Array<U8, N>, TwoPcError> {
    let chunk_end = chunk_start + N;
    let mut pub_bytes = [0u8; N];
    let mut wire_overlays: Vec<(usize, Array<U8, 32>, usize, usize)> = Vec::new();

    let mut pos = 0usize;
    for part in parts {
        let part_end = pos + part.len();
        let ov_start = pos.max(chunk_start);
        let ov_end = part_end.min(chunk_end);
        if ov_start < ov_end {
            match part {
                MsgPart::Public(bytes) => {
                    pub_bytes[ov_start - chunk_start..ov_end - chunk_start]
                        .copy_from_slice(&bytes[ov_start - pos..ov_end - pos]);
                }
                MsgPart::Wire32(w) => {
                    wire_overlays.push((
                        ov_start - chunk_start,
                        *w,
                        ov_start - pos,
                        ov_end - ov_start,
                    ));
                }
            }
        }
        pos = part_end;
    }

    let mut acc = session.input_public::<Array<U8, N>>(pub_bytes)?;
    for (dst_off, w, src_off, copy_len) in wire_overlays {
        let placed: Array<U8, N> = session.call(
            Call::builder(build_place_slice_circuit(N, dst_off, src_off, copy_len))
                .arg(w)
                .build()?,
        )?;
        acc = session.call(
            Call::builder(Arc::new(xor(N * 8)))
                .arg(acc)
                .arg(placed)
                .build()?,
        )?;
    }
    Ok(acc)
}

/// Evaluates `HMAC(K, prefix_32 || parts)` using precomputed `ipad_state` and `opad_state`.
fn hmac_with_parts(
    session: &mut Session,
    hmac: &HmacKeyState,
    secret_prefix: Option<Array<U8, 32>>,
    parts: &[MsgPart<'_>],
) -> Result<Array<U8, 32>, TwoPcError> {
    let prefix_len = if secret_prefix.is_some() { 32 } else { 0 };
    let msg_len: usize = parts.iter().map(MsgPart::len).sum();
    let total_msg_bytes = SHA256_BLOCK_LEN + prefix_len + msg_len;

    let tail_unpadded = prefix_len + msg_len;
    let rem = total_msg_bytes % SHA256_BLOCK_LEN;
    let pad_len = if rem + 9 <= SHA256_BLOCK_LEN {
        SHA256_BLOCK_LEN - rem
    } else {
        2 * SHA256_BLOCK_LEN - rem
    };
    let padded_len = tail_unpadded + pad_len;
    let mut pad_bytes = vec![0u8; pad_len];
    pad_bytes[0] = 0x80;
    pad_bytes[pad_len - 8..].copy_from_slice(&((total_msg_bytes as u64) * 8).to_be_bytes());

    let mut padded_parts = Vec::with_capacity(parts.len() + 1);
    padded_parts.extend_from_slice(parts);
    padded_parts.push(MsgPart::Public(&pad_bytes));

    let mut state = hmac.ipad_state;
    let mut offset = 0usize;

    if let Some(prefix) = secret_prefix {
        let head_wire = pack_chunk_wire::<32>(session, &padded_parts, 0)?;
        state = session.call(
            Call::builder(SHA256_COMPRESS.clone())
                .arg(prefix)
                .arg(head_wire)
                .arg(state)
                .build()?,
        )?;
        offset = 32;
    }

    let tail_total = padded_len - prefix_len;
    while offset < tail_total {
        let block_wire = pack_chunk_wire::<SHA256_BLOCK_LEN>(session, &padded_parts, offset)?;
        state = session.call(
            Call::builder(SHA256_COMPRESS.clone())
                .arg(block_wire)
                .arg(state)
                .build()?,
        )?;
        offset += SHA256_BLOCK_LEN;
    }

    let outer_block: Array<U8, SHA256_BLOCK_LEN> = session.call(
        Call::builder(SHA256_STATE_TO_OUTER_BLOCK.clone())
            .arg(state)
            .build()?,
    )?;
    let outer_state: Array<U32, 8> = session.call(
        Call::builder(SHA256_COMPRESS.clone())
            .arg(outer_block)
            .arg(hmac.opad_state)
            .build()?,
    )?;
    let digest: Array<U8, SHA256_DIGEST_LEN> = session.call(
        Call::builder(SHA256_STATE_TO_BYTES.clone())
            .arg(outer_state)
            .build()?,
    )?;
    Ok(digest)
}

fn build_p256_add_mod_be() -> Arc<Circuit> {
    let mut builder = CircuitBuilder::new();
    let a: Vec<_> = (0..256).map(|_| builder.add_input()).collect();
    let b: Vec<_> = (0..256).map(|_| builder.add_input()).collect();

    let mut modulus = Vec::with_capacity(256);
    for byte in P256_MODULUS_LE {
        for bit in 0..8 {
            if (byte >> bit) & 1 == 1 {
                modulus.push(builder.get_const_one());
            } else {
                modulus.push(builder.get_const_zero());
            }
        }
    }

    let sum_le = ops::add_mod(&mut builder, &a, &b, &modulus);
    // Convert little-endian 32 bytes to big-endian 32 bytes.
    for byte_idx in (0..32).rev() {
        let start = byte_idx * 8;
        for bit in 0..8 {
            let out = builder.add_id_gate(sum_le[start + bit]);
            builder.add_output(out);
        }
    }
    Arc::new(builder.build().expect("p256 add_mod circuit valid"))
}

fn build_hmac_pad(secret_len: usize, pad_byte: u8) -> Arc<Circuit> {
    let mut builder = CircuitBuilder::new();
    let inputs: Vec<_> = (0..secret_len * 8).map(|_| builder.add_input()).collect();
    let zero = builder.add_xor_gate(inputs[0], inputs[0]);
    let one = builder.add_inv_gate(zero);
    for byte_idx in 0..SHA256_BLOCK_LEN {
        for bit in 0..8 {
            let pad_bit = (pad_byte >> bit) & 1 == 1;
            let node = if byte_idx < secret_len {
                let wire = inputs[byte_idx * 8 + bit];
                if pad_bit {
                    builder.add_inv_gate(wire)
                } else {
                    builder.add_id_gate(wire)
                }
            } else if pad_bit {
                builder.add_id_gate(one)
            } else {
                builder.add_id_gate(zero)
            };
            builder.add_output(node);
        }
    }
    Arc::new(builder.build().expect("hmac pad circuit valid"))
}

fn push_state_be_bytes(builder: &mut CircuitBuilder, state_wires: &[mpz_circuits::Node<mpz_circuits::Feed>]) {
    for word in 0..8 {
        let base = word * 32;
        for byte_be in (0..4).rev() {
            let start = base + byte_be * 8;
            for bit in 0..8 {
                let out = builder.add_id_gate(state_wires[start + bit]);
                builder.add_output(out);
            }
        }
    }
}

fn push_const_bytes(
    builder: &mut CircuitBuilder,
    zero: mpz_circuits::Node<mpz_circuits::Feed>,
    one: mpz_circuits::Node<mpz_circuits::Feed>,
    bytes: &[u8],
) {
    for &b in bytes {
        for bit in 0..8 {
            let c = if (b >> bit) & 1 == 1 { one } else { zero };
            let out = builder.add_id_gate(c);
            builder.add_output(out);
        }
    }
}

fn build_state_to_bytes() -> Arc<Circuit> {
    let mut builder = CircuitBuilder::new();
    let state: Vec<_> = (0..256).map(|_| builder.add_input()).collect();
    push_state_be_bytes(&mut builder, &state);
    Arc::new(builder.build().expect("state_to_bytes circuit valid"))
}

fn build_state_to_outer_block() -> Arc<Circuit> {
    let mut builder = CircuitBuilder::new();
    let state: Vec<_> = (0..256).map(|_| builder.add_input()).collect();
    let zero = builder.add_xor_gate(state[0], state[0]);
    let one = builder.add_inv_gate(zero);
    push_state_be_bytes(&mut builder, &state);
    let mut pad = [0u8; 32];
    pad[0] = 0x80;
    // Outer message = 64B opad + 32B inner hash = 96B = 768 bits = 0x0300.
    pad[24..32].copy_from_slice(&((96u64 * 8).to_be_bytes()));
    push_const_bytes(&mut builder, zero, one, &pad);
    Arc::new(builder.build().expect("state_to_outer_block circuit valid"))
}

fn build_concat_prefix(first_bytes: usize, second_bytes: usize) -> Arc<Circuit> {
    let mut builder = CircuitBuilder::new();
    let total_bits = (first_bytes + second_bytes) * 8;
    let inputs: Vec<_> = (0..total_bits).map(|_| builder.add_input()).collect();
    for wire in inputs {
        let out = builder.add_id_gate(wire);
        builder.add_output(out);
    }
    Arc::new(builder.build().expect("concat circuit valid"))
}

fn build_sha256_tail_layout(rem_len: usize, pad_len: usize) -> Arc<Circuit> {
    build_concat_prefix(rem_len + 16, pad_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};
    use mpz_common::context::test_st_context;
    use mpz_fields::{Field, UniformRand, p256::P256};
    use rand::{Rng, SeedableRng, rngs::StdRng};
    use sha2::{Digest, Sha256};

    type HmacSha256 = Hmac<Sha256>;

    fn plain_hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(key).unwrap();
        mac.update(data);
        mac.finalize().into_bytes().into()
    }

    fn plain_prf_sha256(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
        let mut combined_seed = Vec::with_capacity(label.len() + seed.len());
        combined_seed.extend_from_slice(label);
        combined_seed.extend_from_slice(seed);

        let mut out = Vec::with_capacity(out_len);
        let mut a = plain_hmac_sha256(secret, &combined_seed);
        while out.len() < out_len {
            let mut input = Vec::with_capacity(32 + combined_seed.len());
            input.extend_from_slice(&a);
            input.extend_from_slice(&combined_seed);
            let block = plain_hmac_sha256(secret, &input);
            let take = (out_len - out.len()).min(32);
            out.extend_from_slice(&block[..take]);
            a = plain_hmac_sha256(secret, &a);
        }
        out
    }

    fn xor_shares<const N: usize>(a: &[u8; N], b: &[u8; N]) -> [u8; N] {
        std::array::from_fn(|i| a[i] ^ b[i])
    }

    #[tokio::test]
    async fn tls12_ems_prf_key_block_and_finished_match_plain_reference() {
        let mut rng_l = StdRng::seed_from_u64(11);
        let mut rng_f = StdRng::seed_from_u64(22);
        let mut rng_pub = StdRng::seed_from_u64(33);
        let (mut ctx_l, mut ctx_f) = test_st_context(4 * 1024 * 1024);

        let s_l_field = P256::rand(&mut rng_l);
        let s_f_field = P256::rand(&mut rng_f);
        let pms_expected: [u8; 32] = (s_l_field + s_f_field).to_be_bytes().try_into().unwrap();
        let s_l_share = PmsShare::from_be_bytes(s_l_field.to_be_bytes().try_into().unwrap());
        let s_f_share = PmsShare::from_be_bytes(s_f_field.to_be_bytes().try_into().unwrap());

        let mut session_hash = [0u8; 32];
        let mut client_random = [0u8; 32];
        let mut server_random = [0u8; 32];
        let mut handshake_hash = [0u8; 32];
        rng_pub.fill_bytes(&mut session_hash);
        rng_pub.fill_bytes(&mut client_random);
        rng_pub.fill_bytes(&mut server_random);
        rng_pub.fill_bytes(&mut handshake_hash);

        let mut leader = Session::new_leader(&mut rng_l);
        let mut follower = Session::new_follower(&mut rng_f);

        let (out_l, out_f) = futures::join!(
            async {
                let ms = derive_extended_master_secret(&mut leader, &s_l_share, &session_hash)
                    .unwrap();
                let kb = derive_key_block(&mut leader, &ms, &client_random, &server_random)
                    .unwrap();
                let cli_fin =
                    finished_verify_data(&mut leader, &ms, b"client finished", &handshake_hash)
                        .unwrap();

                let ms_fut = leader.output_shared_bytes(ms.secret, &mut rng_l).unwrap();
                let cw_key = leader
                    .output_shared_bytes(kb.client_write_key, &mut rng_l)
                    .unwrap();
                let sw_key = leader
                    .output_shared_bytes(kb.server_write_key, &mut rng_l)
                    .unwrap();
                let cw_iv = leader
                    .output_shared_bytes(kb.client_write_iv, &mut rng_l)
                    .unwrap();
                let sw_iv = leader
                    .output_shared_bytes(kb.server_write_iv, &mut rng_l)
                    .unwrap();
                let fin_fut = leader.output_shared_bytes(cli_fin, &mut rng_l).unwrap();

                // Verify server Finished check passes with expected bytes and fails on tamper.
                let expected_srv_fin_arr: [u8; 12] = plain_prf_sha256(
                    &plain_prf_sha256(&pms_expected, b"extended master secret", &session_hash, 48),
                    b"server finished",
                    &handshake_hash,
                    12,
                )
                .try_into()
                .unwrap();
                let srv_good = leader.input_public::<Array<U8, 12>>(expected_srv_fin_arr).unwrap();
                let mut tampered = expected_srv_fin_arr;
                tampered[0] ^= 0x01;
                let srv_bad = leader.input_public::<Array<U8, 12>>(tampered).unwrap();
                let mut ok_fut = verify_server_finished(&mut leader, &ms, &handshake_hash, srv_good)
                    .unwrap();
                let mut bad_fut = verify_server_finished(&mut leader, &ms, &handshake_hash, srv_bad)
                    .unwrap();

                leader.execute_all(&mut ctx_l).await.unwrap();
                (
                    ms_fut.resolve().unwrap(),
                    cw_key.resolve().unwrap(),
                    sw_key.resolve().unwrap(),
                    cw_iv.resolve().unwrap(),
                    sw_iv.resolve().unwrap(),
                    fin_fut.resolve().unwrap(),
                    ok_fut.try_recv().unwrap().unwrap(),
                    bad_fut.try_recv().unwrap().unwrap(),
                )
            },
            async {
                let ms = derive_extended_master_secret(&mut follower, &s_f_share, &session_hash)
                    .unwrap();
                let kb = derive_key_block(&mut follower, &ms, &client_random, &server_random)
                    .unwrap();
                let cli_fin =
                    finished_verify_data(&mut follower, &ms, b"client finished", &handshake_hash)
                        .unwrap();

                let ms_fut = follower.output_shared_bytes(ms.secret, &mut rng_f).unwrap();
                let cw_key = follower
                    .output_shared_bytes(kb.client_write_key, &mut rng_f)
                    .unwrap();
                let sw_key = follower
                    .output_shared_bytes(kb.server_write_key, &mut rng_f)
                    .unwrap();
                let cw_iv = follower
                    .output_shared_bytes(kb.client_write_iv, &mut rng_f)
                    .unwrap();
                let sw_iv = follower
                    .output_shared_bytes(kb.server_write_iv, &mut rng_f)
                    .unwrap();
                let fin_fut = follower.output_shared_bytes(cli_fin, &mut rng_f).unwrap();

                let expected_srv_fin_arr: [u8; 12] = plain_prf_sha256(
                    &plain_prf_sha256(&pms_expected, b"extended master secret", &session_hash, 48),
                    b"server finished",
                    &handshake_hash,
                    12,
                )
                .try_into()
                .unwrap();
                let srv_good = follower
                    .input_public::<Array<U8, 12>>(expected_srv_fin_arr)
                    .unwrap();
                let mut tampered = expected_srv_fin_arr;
                tampered[0] ^= 0x01;
                let srv_bad = follower.input_public::<Array<U8, 12>>(tampered).unwrap();
                let mut ok_fut =
                    verify_server_finished(&mut follower, &ms, &handshake_hash, srv_good).unwrap();
                let mut bad_fut =
                    verify_server_finished(&mut follower, &ms, &handshake_hash, srv_bad).unwrap();

                follower.execute_all(&mut ctx_f).await.unwrap();
                (
                    ms_fut.resolve().unwrap(),
                    cw_key.resolve().unwrap(),
                    sw_key.resolve().unwrap(),
                    cw_iv.resolve().unwrap(),
                    sw_iv.resolve().unwrap(),
                    fin_fut.resolve().unwrap(),
                    ok_fut.try_recv().unwrap().unwrap(),
                    bad_fut.try_recv().unwrap().unwrap(),
                )
            }
        );

        let ms_got = xor_shares(&out_l.0, &out_f.0);
        let cw_key_got = xor_shares(&out_l.1, &out_f.1);
        let sw_key_got = xor_shares(&out_l.2, &out_f.2);
        let cw_iv_got = xor_shares(&out_l.3, &out_f.3);
        let sw_iv_got = xor_shares(&out_l.4, &out_f.4);
        let fin_got = xor_shares(&out_l.5, &out_f.5);

        let ms_exp = plain_prf_sha256(&pms_expected, b"extended master secret", &session_hash, 48);
        let mut kb_seed = [0u8; 64];
        kb_seed[..32].copy_from_slice(&server_random);
        kb_seed[32..].copy_from_slice(&client_random);
        let kb_exp = plain_prf_sha256(&ms_exp, b"key expansion", &kb_seed, 40);
        let fin_exp = plain_prf_sha256(&ms_exp, b"client finished", &handshake_hash, 12);

        assert_eq!(ms_got.as_slice(), ms_exp.as_slice());
        assert_eq!(cw_key_got.as_slice(), &kb_exp[0..16]);
        assert_eq!(sw_key_got.as_slice(), &kb_exp[16..32]);
        assert_eq!(cw_iv_got.as_slice(), &kb_exp[32..36]);
        assert_eq!(sw_iv_got.as_slice(), &kb_exp[36..40]);
        assert_eq!(fin_got.as_slice(), fin_exp.as_slice());

        assert_eq!(out_l.6, 1u8);
        assert_eq!(out_f.6, 1u8);
        assert_eq!(out_l.7, 0u8);
        assert_eq!(out_f.7, 0u8);
    }

    #[tokio::test]
    async fn sha256_secret16_tail_and_wire_finished_match_across_block_boundaries() {
        // Test rem_len values spanning 1-block (0, 39) and 2-block (40, 63) padding paths.
        for prefix_len in [0usize, 39, 40, 63, 64, 103, 104, 127] {
            let mut rng_l = StdRng::seed_from_u64(70 + prefix_len as u64);
            let mut rng_f = StdRng::seed_from_u64(170 + prefix_len as u64);
            let mut rng_pub = StdRng::seed_from_u64(270 + prefix_len as u64);
            let (mut ctx_l, mut ctx_f) = test_st_context(4 * 1024 * 1024);

            let mut prefix = vec![0u8; prefix_len];
            let mut secret16 = [0u8; 16];
            rng_pub.fill_bytes(&mut prefix);
            rng_l.fill_bytes(&mut secret16);

            let mut leader = Session::new_leader(&mut rng_l);
            let mut follower = Session::new_follower(&mut rng_f);

            let (d_l, d_f) = futures::join!(
                async {
                    let s16 = leader.input_leader(Some(secret16)).unwrap();
                    let h = sha256_with_secret16_tail(&mut leader, &prefix, s16).unwrap();
                    let mut fut = leader.output_public(h).unwrap();
                    leader.execute_all(&mut ctx_l).await.unwrap();
                    fut.try_recv().unwrap().unwrap()
                },
                async {
                    let s16 = follower.input_leader::<Array<U8, 16>>(None).unwrap();
                    let h = sha256_with_secret16_tail(&mut follower, &prefix, s16).unwrap();
                    let mut fut = follower.output_public(h).unwrap();
                    follower.execute_all(&mut ctx_f).await.unwrap();
                    fut.try_recv().unwrap().unwrap()
                }
            );

            let mut full = prefix.clone();
            full.extend_from_slice(&secret16);
            let expected: [u8; 32] = Sha256::digest(&full).into();
            assert_eq!(d_l, expected, "prefix_len={prefix_len}");
            assert_eq!(d_f, expected, "prefix_len={prefix_len}");
        }
    }

    #[tokio::test]
    async fn preprocessed_tls12_ems_prf_matches_reference() {
        let mut rng_l = StdRng::seed_from_u64(41);
        let mut rng_f = StdRng::seed_from_u64(42);
        let mut rng_pub = StdRng::seed_from_u64(43);
        let (mut ctx_l, mut ctx_f) = test_st_context(8 * 1024 * 1024);

        let s_l_field = P256::rand(&mut rng_l);
        let s_f_field = P256::rand(&mut rng_f);
        let pms_expected: [u8; 32] = (s_l_field + s_f_field).to_be_bytes().try_into().unwrap();
        let s_l_le = PmsShare::from_be_bytes(s_l_field.to_be_bytes().try_into().unwrap()).to_le_bytes();
        let s_f_le = PmsShare::from_be_bytes(s_f_field.to_be_bytes().try_into().unwrap()).to_le_bytes();

        let mut session_hash = [0u8; 32];
        let mut client_random = [0u8; 32];
        let mut server_random = [0u8; 32];
        rng_pub.fill_bytes(&mut session_hash);
        rng_pub.fill_bytes(&mut client_random);
        rng_pub.fill_bytes(&mut server_random);

        let mut leader = Session::new_leader(&mut rng_l);
        let mut follower = Session::new_follower(&mut rng_f);

        let build = |s: &mut Session| {
            let ems = reserve_extended_master_secret(s).unwrap();
            let (cr, sr, kb) = reserve_key_block(s, &ems.master).unwrap();
            let fin = reserve_client_finished_verify_data(s, &ems.master, ems.session_hash).unwrap();
            (ems, cr, sr, kb, fin)
        };
        let (l_ems, l_cr, l_sr, l_kb, l_fin) = build(&mut leader);
        let (f_ems, f_cr, f_sr, f_kb, f_fin) = build(&mut follower);

        futures::try_join!(leader.preprocess_all(&mut ctx_l), follower.preprocess_all(&mut ctx_f))
            .unwrap();

        let (out_l, out_f) = futures::join!(
            async {
                leader.submit_leader(l_ems.pms_l, Some(*s_l_le)).unwrap();
                leader.submit_follower(l_ems.pms_f, None).unwrap();
                leader.submit_public(l_ems.session_hash, session_hash).unwrap();
                leader.submit_public(l_cr, client_random).unwrap();
                leader.submit_public(l_sr, server_random).unwrap();
                let cw = leader.output_shared_bytes(l_kb.client_write_key, &mut rng_l).unwrap();
                let fv = leader.output_shared_bytes(l_fin, &mut rng_l).unwrap();
                leader.execute_all(&mut ctx_l).await.unwrap();
                (cw.resolve().unwrap(), fv.resolve().unwrap())
            },
            async {
                follower.submit_leader(f_ems.pms_l, None).unwrap();
                follower.submit_follower(f_ems.pms_f, Some(*s_f_le)).unwrap();
                follower.submit_public(f_ems.session_hash, session_hash).unwrap();
                follower.submit_public(f_cr, client_random).unwrap();
                follower.submit_public(f_sr, server_random).unwrap();
                let cw = follower.output_shared_bytes(f_kb.client_write_key, &mut rng_f).unwrap();
                let fv = follower.output_shared_bytes(f_fin, &mut rng_f).unwrap();
                follower.execute_all(&mut ctx_f).await.unwrap();
                (cw.resolve().unwrap(), fv.resolve().unwrap())
            }
        );

        let ms_exp = plain_prf_sha256(&pms_expected, b"extended master secret", &session_hash, 48);
        let mut kb_seed = [0u8; 64];
        kb_seed[..32].copy_from_slice(&server_random);
        kb_seed[32..].copy_from_slice(&client_random);
        let kb_exp = plain_prf_sha256(&ms_exp, b"key expansion", &kb_seed, 40);
        let fin_exp = plain_prf_sha256(&ms_exp, b"client finished", &session_hash, 12);

        assert_eq!(xor_shares(&out_l.0, &out_f.0).as_slice(), &kb_exp[0..16]);
        assert_eq!(xor_shares(&out_l.1, &out_f.1).as_slice(), fin_exp.as_slice());
    }

    #[tokio::test]
    async fn preprocessed_sha256_secret16_tail_and_server_finished_match_reference() {
        use sha2::{Digest, Sha256};

        let secret_plain: [u8; 16] = *b"0123456789abcdef";
        // Test offsets spanning 1-block (0, 39) and 2-block (40, 48, 63) tails.
        for prefix_len in [64usize, 64 + 39, 64 + 40, 64 + 48, 64 + 63] {
            let prefix: Vec<u8> = (0..prefix_len).map(|i| (i * 7 + 3) as u8).collect();
            let mut full = prefix.clone();
            full.extend_from_slice(&secret_plain);
            let expected_digest: [u8; 32] = Sha256::digest(&full).into();

            let mut rng_l = StdRng::seed_from_u64(51);
            let mut rng_f = StdRng::seed_from_u64(52);
            let (mut ctx_l, mut ctx_f) = test_st_context(8 * 1024 * 1024);

            let s_l = P256::rand(&mut rng_l);
            let s_f = P256::rand(&mut rng_f);
            let pms_expected: [u8; 32] = (s_l + s_f).to_be_bytes().try_into().unwrap();
            let s_l_le = PmsShare::from_be_bytes(s_l.to_be_bytes().try_into().unwrap()).to_le_bytes();
            let s_f_le = PmsShare::from_be_bytes(s_f.to_be_bytes().try_into().unwrap()).to_le_bytes();
            let session_hash = [0x22u8; 32];

            let ms_exp = plain_prf_sha256(&pms_expected, b"extended master secret", &session_hash, 48);
            let srv_fin_exp: [u8; 12] =
                plain_prf_sha256(&ms_exp, b"server finished", &expected_digest, 12)
                    .try_into()
                    .unwrap();

            let mut leader = Session::new_leader(&mut rng_l);
            let mut follower = Session::new_follower(&mut rng_f);

            let build = |s: &mut Session| {
                let ems = reserve_extended_master_secret(s).unwrap();
                let secret_w = s.reserve_public::<Array<U8, 16>>().unwrap();
                let tail = reserve_sha256_secret16_tail(s, secret_w).unwrap();
                let srv_vd_w = s.reserve_public::<Array<U8, 12>>().unwrap();
                let ok_w =
                    reserve_verify_server_finished_wire(s, &ems.master, tail.digest, srv_vd_w)
                        .unwrap();
                (ems, secret_w, tail, srv_vd_w, ok_w)
            };
            let (l_ems, l_sec, l_tail, l_vd, l_ok) = build(&mut leader);
            let (f_ems, f_sec, f_tail, f_vd, f_ok) = build(&mut follower);

            futures::try_join!(leader.preprocess_all(&mut ctx_l), follower.preprocess_all(&mut ctx_f))
                .unwrap();

            let (ok_l, ok_f) = futures::join!(
                async {
                    leader.submit_leader(l_ems.pms_l, Some(*s_l_le)).unwrap();
                    leader.submit_follower(l_ems.pms_f, None).unwrap();
                    leader.submit_public(l_ems.session_hash, session_hash).unwrap();
                    leader.submit_public(l_sec, secret_plain).unwrap();
                    submit_sha256_secret16_tail(&mut leader, &l_tail, &prefix).unwrap();
                    leader.submit_public(l_vd, srv_fin_exp).unwrap();
                    let mut d_fut = leader.output_public(l_tail.digest).unwrap();
                    let mut ok_fut = leader.output_public(l_ok).unwrap();
                    leader.execute_all(&mut ctx_l).await.unwrap();
                    assert_eq!(d_fut.try_recv().unwrap().unwrap(), expected_digest);
                    ok_fut.try_recv().unwrap().unwrap()
                },
                async {
                    follower.submit_leader(f_ems.pms_l, None).unwrap();
                    follower.submit_follower(f_ems.pms_f, Some(*s_f_le)).unwrap();
                    follower.submit_public(f_ems.session_hash, session_hash).unwrap();
                    follower.submit_public(f_sec, secret_plain).unwrap();
                    submit_sha256_secret16_tail(&mut follower, &f_tail, &prefix).unwrap();
                    follower.submit_public(f_vd, srv_fin_exp).unwrap();
                    let mut d_fut = follower.output_public(f_tail.digest).unwrap();
                    let mut ok_fut = follower.output_public(f_ok).unwrap();
                    follower.execute_all(&mut ctx_f).await.unwrap();
                    assert_eq!(d_fut.try_recv().unwrap().unwrap(), expected_digest);
                    ok_fut.try_recv().unwrap().unwrap()
                }
            );
            assert_eq!(ok_l, 1u8, "prefix_len={prefix_len}");
            assert_eq!(ok_f, 1u8, "prefix_len={prefix_len}");
        }
    }
}
