//! TLS 1.2 AES-128-GCM two-party record encryption (spec section 7.5 E1-E5)
//! and decryption with tag-first verification and selective range opening
//! (spec section 7.6 D1-D5).

// --- TUNABLE PARAMETERS ---
/// Explicit nonce length in bytes (8-byte sequence number).
const EXPLICIT_NONCE_LEN: usize = 8;
/// GCM authentication tag length in bytes.
const GCM_TAG_LEN: usize = 16;
/// Initial AES-CTR counter for TLS 1.2 GCM payload blocks (`J0` uses 1).
const PAYLOAD_START_COUNTER: u32 = 2;
/// Maximum plaintext 16-byte blocks for an offline-preprocessed outbound record
/// (`seq = 1`: 26 * 16 = 416 bytes, covering GET and POST /api/v1/keys requests).
pub const MAX_PREPROCESSED_OUTBOUND_BLOCKS: usize = 26;

use std::ops::Range;

use mpz_common::Context;
use mpz_memory_core::{Array, Vector, binary::U8};
use rand::CryptoRng;
use serio::{SinkExt, stream::IoStreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use twopc::{
    Role,
    ctr::{
        aes_ctr_block, aes_ctr_block_wire, aes_ctr_keystream, concat_vecs, xor_bytes_in_vm,
        xor_vecs_in_vm,
    },
    gcm::{
        ReservedGcmTag, compute_gcm_tag, compute_gcm_tag_block_wire,
        compute_gcm_tag_block_wire_with_nonce, compute_gcm_tag_vec_wire, reserve_gcm_tag_padded,
        submit_gcm_tag_padded, verify_gcm_tag,
    },
    prf::KeyBlockWires,
    session::Session,
};
use zeroize::Zeroizing;

use crate::{
    JointTlsError, MAX_TLS_PLAINTEXT_LEN,
    wire::{ContentType, TLS_1_2, read_record, write_record},
};

/// A contiguous segment of outbound record plaintext (spec section 7.5).
#[derive(Debug, Clone, Copy)]
pub enum PlaintextRun<'a> {
    /// Bytes known identically to both Leader and Follower.
    Public(&'a [u8]),
    /// XOR share held by this party (`share_L ^ share_F == plaintext`).
    Shared(&'a [u8]),
}

/// Encrypted outbound record parts ready for wire framing.
struct EncryptedRecord {
    explicit_nonce: [u8; EXPLICIT_NONCE_LEN],
    ciphertext: Vec<u8>,
    tag: [u8; GCM_TAG_LEN],
}

/// A decrypted, tag-verified inbound record whose plaintext is held as XOR shares.
pub struct DecryptedRecord {
    pub content_type: ContentType,
    pub plaintext_share: Zeroizing<Vec<u8>>,
}

/// Tracks TLS 1.2 record sequence numbers (rule R4: never reuse a nonce).
pub struct RecordState {
    client_seq: u64,
    server_seq: u64,
}

impl RecordState {
    pub fn new() -> Self {
        Self {
            client_seq: 0,
            server_seq: 0,
        }
    }

    pub(crate) fn client_seq(&self) -> u64 {
        self.client_seq
    }

    fn next_client_seq(&mut self) -> Result<u64, JointTlsError> {
        let seq = self.client_seq;
        self.client_seq = self
            .client_seq
            .checked_add(1)
            .ok_or(JointTlsError::SequenceOverflow)?;
        Ok(seq)
    }

    fn next_server_seq(&mut self) -> Result<u64, JointTlsError> {
        let seq = self.server_seq;
        self.server_seq = self
            .server_seq
            .checked_add(1)
            .ok_or(JointTlsError::SequenceOverflow)?;
        Ok(seq)
    }
}

/// Builds the 13-byte TLS 1.2 AEAD additional authenticated data:
/// `seq_num(8) || content_type(1) || version(2) || plaintext_len(2)`.
pub(crate) fn tls12_aad(seq: u64, content_type: ContentType, plaintext_len: usize) -> [u8; 13] {
    let mut aad = [0u8; 13];
    aad[..8].copy_from_slice(&seq.to_be_bytes());
    aad[8] = content_type as u8;
    aad[9..11].copy_from_slice(&TLS_1_2);
    aad[11..13].copy_from_slice(&(plaintext_len as u16).to_be_bytes());
    aad
}

/// Pre-queued 16-byte record encryption (used for preprocessed `Client Finished`).
pub(crate) struct PreparedSecret16 {
    ct_wire: Array<U8, 16>,
    tag_wire: Array<U8, 16>,
}

/// Queues AES-CTR + GCM tag computation for a 16-byte secret wire at sequence `seq`.
pub(crate) fn reserve_encrypt_secret16(
    session: &mut Session,
    keys: &KeyBlockWires,
    seq: u64,
    content_type: ContentType,
    plaintext_wire: Array<U8, 16>,
) -> Result<PreparedSecret16, JointTlsError> {
    let explicit_nonce = seq.to_be_bytes();
    let ks_wire = aes_ctr_block(
        session,
        keys.client_write_key,
        keys.client_write_iv,
        &explicit_nonce,
        PAYLOAD_START_COUNTER,
    )?;
    let ct_wire = xor_bytes_in_vm(session, plaintext_wire, ks_wire)?;
    let aad = tls12_aad(seq, content_type, 16);
    let tag_wire = compute_gcm_tag_block_wire(
        session,
        keys.client_write_key,
        keys.client_write_iv,
        &explicit_nonce,
        &aad,
        ct_wire,
    )?;
    Ok(PreparedSecret16 { ct_wire, tag_wire })
}

/// Executes a preprocessed [`PreparedSecret16`] record encryption (plus optional exact
/// `seq = 1` outbound ciphertext+tag in the same `execute_all` round) and writes `ClientFinished`.
pub(crate) async fn execute_prepared_secret16<W: AsyncWrite + Unpin>(
    ctx: &mut Context,
    session: &mut Session,
    state: &mut RecordState,
    prepared: PreparedSecret16,
    seq1_exact: Option<PreparedSeq1Message>,
    server_stream: Option<&mut W>,
    content_type: ContentType,
) -> Result<Option<ReadyOutboundRecord>, JointTlsError> {
    let seq = state.next_client_seq()?;
    let explicit_nonce = seq.to_be_bytes();
    let mut ct_fut = session.output_public(prepared.ct_wire)?;
    let mut tag_fut = session.output_public(prepared.tag_wire)?;
    let seq1_futs = match seq1_exact {
        Some(m) => Some((
            m.seq,
            m.explicit_nonce,
            m.total_len,
            session.output_public(m.ct_wire)?,
            session.output_public(m.tag_wire)?,
        )),
        None => None,
    };
    session.execute_all(ctx).await?;
    let ciphertext = ct_fut
        .try_recv()
        .map_err(twopc::TwoPcError::from)?
        .ok_or(JointTlsError::Protocol("missing encrypted Finished ciphertext"))?
        .to_vec();
    let tag = tag_fut
        .try_recv()
        .map_err(twopc::TwoPcError::from)?
        .ok_or(JointTlsError::Protocol("missing Finished GCM tag"))?;
    let ready = match seq1_futs {
        Some((s, nonce, tlen, mut sct, mut stag)) => Some(ReadyOutboundRecord {
            seq: s,
            total_len: tlen,
            record: EncryptedRecord {
                explicit_nonce: nonce,
                ciphertext: sct
                    .try_recv()
                    .map_err(twopc::TwoPcError::from)?
                    .ok_or(JointTlsError::Protocol("missing prepared seq=1 ciphertext"))?,
                tag: stag
                    .try_recv()
                    .map_err(twopc::TwoPcError::from)?
                    .ok_or(JointTlsError::Protocol("missing prepared seq=1 GCM tag"))?,
            },
        }),
        None => None,
    };

    if let Some(stream) = server_stream {
        send_encrypted_parts(
            stream,
            content_type,
            EncryptedRecord {
                explicit_nonce,
                ciphertext,
                tag,
            },
        )
        .await?;
    }
    Ok(ready)
}

/// Encrypts and sends a 16-byte secret VM wire (used for `Client Finished`, spec H6)
/// without ever revealing its plaintext or keystream to either party.
pub(crate) async fn encrypt_and_send_secret16<W, R>(
    ctx: &mut Context,
    session: &mut Session,
    keys: &KeyBlockWires,
    state: &mut RecordState,
    server_stream: Option<&mut W>,
    content_type: ContentType,
    plaintext_wire: Array<U8, 16>,
    _rng: &mut R,
) -> Result<(), JointTlsError>
where
    W: AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
{
    let seq = state.next_client_seq()?;
    let explicit_nonce = seq.to_be_bytes();
    let ks_wire = aes_ctr_block(
        session,
        keys.client_write_key,
        keys.client_write_iv,
        &explicit_nonce,
        PAYLOAD_START_COUNTER,
    )?;
    let ct_wire = xor_bytes_in_vm(session, plaintext_wire, ks_wire)?;
    let mut ct_fut = session.output_public(ct_wire)?;
    session.execute_all(ctx).await?;
    let ciphertext = ct_fut
        .try_recv()
        .map_err(twopc::TwoPcError::from)?
        .ok_or(JointTlsError::Protocol("missing encrypted Finished ciphertext"))?
        .to_vec();

    let aad = tls12_aad(seq, content_type, 16);
    let tag_w = compute_gcm_tag(
        session,
        keys.client_write_key,
        keys.client_write_iv,
        &explicit_nonce,
        &aad,
        &ciphertext,
    )?;
    let mut tag_fut = session.output_public(tag_w)?;
    session.execute_all(ctx).await?;
    let tag = tag_fut
        .try_recv()
        .map_err(twopc::TwoPcError::from)?
        .ok_or(JointTlsError::Protocol("missing Finished GCM tag"))?;

    if let Some(stream) = server_stream {
        send_encrypted_parts(
            stream,
            content_type,
            EncryptedRecord {
                explicit_nonce,
                ciphertext,
                tag,
            },
        )
        .await?;
    }
    Ok(())
}

/// Offline-preprocessed keystream and padded GHASH tag for outbound record `seq`.
pub(crate) struct PreparedOutboundRecord {
    pub(crate) seq: u64,
    explicit_nonce: [u8; EXPLICIT_NONCE_LEN],
    ks_w: Vector<U8>,
    gcm: ReservedGcmTag,
    pub(crate) max_bytes: usize,
}

/// Reserves AES-CTR keystream and padded GCM tag circuits for an outbound record `seq`.
pub(crate) fn reserve_outbound_record(
    session: &mut Session,
    keys: &KeyBlockWires,
    seq: u64,
    max_blocks: usize,
) -> Result<PreparedOutboundRecord, JointTlsError> {
    let explicit_nonce = seq.to_be_bytes();
    let max_bytes = max_blocks * 16;
    let ks_w = aes_ctr_keystream(
        session,
        keys.client_write_key,
        keys.client_write_iv,
        &explicit_nonce,
        PAYLOAD_START_COUNTER,
        max_bytes,
    )?;
    let gcm = reserve_gcm_tag_padded(
        session,
        keys.client_write_key,
        keys.client_write_iv,
        &explicit_nonce,
        max_blocks,
    )?;
    Ok(PreparedOutboundRecord {
        seq,
        explicit_nonce,
        ks_w,
        gcm,
        max_bytes,
    })
}

/// Pre-queued exact encryption (ciphertext + GCM tag) for a known outbound `seq = 1` record.
pub(crate) struct PreparedSeq1Message {
    pub(crate) seq: u64,
    pub(crate) explicit_nonce: [u8; EXPLICIT_NONCE_LEN],
    pub(crate) total_len: usize,
    pub(crate) ct_wire: Vector<U8>,
    pub(crate) tag_wire: Array<U8, GCM_TAG_LEN>,
}

/// Fully encrypted outbound `seq = 1` record ready to write immediately after `H7`.
pub(crate) struct ReadyOutboundRecord {
    pub(crate) seq: u64,
    pub(crate) total_len: usize,
    record: EncryptedRecord,
}

/// Reserves AES-CTR encryption and exact GCM tag circuits during offline preprocessing
/// when the `seq = 1` outbound [`PlaintextRun`]s are already known before TCP connect.
pub(crate) fn reserve_seq1_message(
    session: &mut Session,
    keys: &KeyBlockWires,
    seq: u64,
    content_type: ContentType,
    runs: &[PlaintextRun<'_>],
) -> Result<PreparedSeq1Message, JointTlsError> {
    let total_len = runs_total_len(runs)?;
    let explicit_nonce = seq.to_be_bytes();
    let mut parts = Vec::with_capacity(runs.len());
    for run in runs {
        match run {
            PlaintextRun::Public(bytes) if bytes.is_empty() => {}
            PlaintextRun::Public(bytes) => {
                let w = session.alloc_vec::<U8>(bytes.len())?;
                session.set_public_vec(w, bytes)?;
                parts.push(w);
            }
            PlaintextRun::Shared(share) if share.is_empty() => {}
            PlaintextRun::Shared(share) => {
                parts.push(session.input_shared_vec(share)?);
            }
        }
    }
    let pt_wire = concat_vecs(session, &parts)?;
    let ks_w = aes_ctr_keystream(
        session,
        keys.client_write_key,
        keys.client_write_iv,
        &explicit_nonce,
        PAYLOAD_START_COUNTER,
        total_len,
    )?;
    let ct_wire = xor_vecs_in_vm(session, pt_wire, ks_w)?;
    let aad = tls12_aad(seq, content_type, total_len);
    let tag_wire = compute_gcm_tag_vec_wire(
        session,
        keys.client_write_key,
        keys.client_write_iv,
        &explicit_nonce,
        &aad,
        ct_wire,
    )?;
    Ok(PreparedSeq1Message {
        seq,
        explicit_nonce,
        total_len,
        ct_wire,
        tag_wire,
    })
}

/// Writes a precomputed [`ReadyOutboundRecord`] to `server_stream` with zero 2PC RTTs.
pub(crate) async fn send_ready_outbound<W: AsyncWrite + Unpin>(
    state: &mut RecordState,
    ready: ReadyOutboundRecord,
    server_stream: Option<&mut W>,
    content_type: ContentType,
) -> Result<(), JointTlsError> {
    let seq = state.next_client_seq()?;
    if seq != ready.seq {
        return Err(JointTlsError::Protocol("ready outbound sequence mismatch"));
    }
    if let Some(stream) = server_stream {
        send_encrypted_parts(stream, content_type, ready.record).await?;
    }
    Ok(())
}

pub(crate) fn runs_total_len(runs: &[PlaintextRun<'_>]) -> Result<usize, JointTlsError> {
    let total_len: usize = runs
        .iter()
        .map(|r| match r {
            PlaintextRun::Public(b) | PlaintextRun::Shared(b) => b.len(),
        })
        .sum();
    if total_len == 0 {
        return Err(JointTlsError::InvalidConfig("empty outbound TLS plaintext"));
    }
    if total_len > MAX_TLS_PLAINTEXT_LEN {
        return Err(JointTlsError::Protocol(
            "outbound plaintext exceeds 16 KiB single-record limit",
        ));
    }
    Ok(total_len)
}

async fn xor_runs_and_open_ciphertext(
    ctx: &mut Context,
    role: Role,
    runs: &[PlaintextRun<'_>],
    total_len: usize,
    ks_share: &[u8],
) -> Result<Vec<u8>, JointTlsError> {
    let mut local_ct = Vec::with_capacity(total_len);
    let mut offset = 0usize;
    for run in runs {
        match run {
            PlaintextRun::Public(bytes) => {
                for &b in *bytes {
                    let k = ks_share[offset];
                    local_ct.push(match role {
                        Role::Leader => b ^ k,
                        Role::Follower => k,
                    });
                    offset += 1;
                }
            }
            PlaintextRun::Shared(share) => {
                for &s in *share {
                    local_ct.push(s ^ ks_share[offset]);
                    offset += 1;
                }
            }
        }
    }

    let peer_ct = exchange_bytes(ctx, role, &local_ct).await?;
    if peer_ct.len() != local_ct.len() {
        return Err(JointTlsError::PeerMismatch("ciphertext share length mismatch"));
    }
    Ok(local_ct
        .into_iter()
        .zip(peer_ct)
        .map(|(a, b)| a ^ b)
        .collect())
}

/// Executes a preprocessed [`PreparedOutboundRecord`] encryption and writes it to `server_stream`.
pub(crate) async fn execute_prepared_outbound<W, R>(
    ctx: &mut Context,
    session: &mut Session,
    state: &mut RecordState,
    prepared: PreparedOutboundRecord,
    mut server_stream: Option<&mut W>,
    content_type: ContentType,
    runs: &[PlaintextRun<'_>],
    rng: &mut R,
) -> Result<(), JointTlsError>
where
    W: AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
{
    let total_len = runs_total_len(runs)?;
    if total_len > prepared.max_bytes {
        return Err(JointTlsError::InvalidConfig(
            "outbound plaintext exceeds prepared block budget",
        ));
    }
    let role = session.role();
    let seq = state.next_client_seq()?;
    if seq != prepared.seq {
        return Err(JointTlsError::Protocol(
            "prepared outbound sequence number mismatch",
        ));
    }

    let ks_slice = prepared
        .ks_w
        .get(0..total_len)
        .ok_or(JointTlsError::InvalidConfig("prepared keystream slice out of bounds"))?;
    let ks_fut = session.output_shared_vec(ks_slice, rng)?;
    session.execute_all(ctx).await?;
    let ks_share = ks_fut.resolve()?;

    let ciphertext = xor_runs_and_open_ciphertext(ctx, role, runs, total_len, &ks_share).await?;
    drop(ks_share);

    let aad = tls12_aad(seq, content_type, total_len);
    submit_gcm_tag_padded(session, &prepared.gcm, &aad, &ciphertext)?;
    let mut tag_fut = session.output_public(prepared.gcm.tag_wire)?;
    session.execute_all(ctx).await?;
    let tag = tag_fut
        .try_recv()
        .map_err(twopc::TwoPcError::from)?
        .ok_or(JointTlsError::Protocol("missing prepared GCM tag"))?;

    if let Some(stream) = server_stream.as_deref_mut() {
        send_encrypted_parts(
            stream,
            content_type,
            EncryptedRecord {
                explicit_nonce: prepared.explicit_nonce,
                ciphertext,
                tag,
            },
        )
        .await?;
    }
    Ok(())
}

/// Jointly encrypts `runs` (public and/or XOR-shared segments) and sends the
/// resulting TLS record(s) from Leader to the server (spec section 7.5 E1-E5).
pub async fn encrypt_and_send<W, R>(
    ctx: &mut Context,
    session: &mut Session,
    keys: &KeyBlockWires,
    state: &mut RecordState,
    mut server_stream: Option<&mut W>,
    content_type: ContentType,
    runs: &[PlaintextRun<'_>],
    rng: &mut R,
) -> Result<(), JointTlsError>
where
    W: AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
{
    let total_len = runs_total_len(runs)?;

    let role = session.role();
    let seq = state.next_client_seq()?;
    let explicit_nonce = seq.to_be_bytes();

    // E1-E2: keystream shares on shared client_write_key + client_write_iv.
    let ks_w = aes_ctr_keystream(
        session,
        keys.client_write_key,
        keys.client_write_iv,
        &explicit_nonce,
        PAYLOAD_START_COUNTER,
        total_len,
    )?;
    let ks_fut = session.output_shared_vec(ks_w, rng)?;
    session.execute_all(ctx).await?;
    let ks_share = ks_fut.resolve()?;

    // E3: each party XORs its keystream share with its plaintext share (Leader
    // also XORs public positions); exchanging the two results yields ciphertext.
    let ciphertext = xor_runs_and_open_ciphertext(ctx, role, runs, total_len, &ks_share).await?;
    drop(ks_share);

    // E4: compute authentication tag inside 2PC and open tag to both.
    let aad = tls12_aad(seq, content_type, total_len);
    let tag_w = compute_gcm_tag(
        session,
        keys.client_write_key,
        keys.client_write_iv,
        &explicit_nonce,
        &aad,
        &ciphertext,
    )?;
    let mut tag_fut = session.output_public(tag_w)?;
    session.execute_all(ctx).await?;
    let tag = tag_fut
        .try_recv()
        .map_err(twopc::TwoPcError::from)?
        .ok_or(JointTlsError::Protocol("missing GCM tag"))?;

    // E5: Leader writes the TLS record on the TCP socket.
    if let Some(stream) = server_stream.as_deref_mut() {
        send_encrypted_parts(
            stream,
            content_type,
            EncryptedRecord {
                explicit_nonce,
                ciphertext,
                tag,
            },
        )
        .await?;
    }
    Ok(())
}

/// Reads an encrypted TLS record on Leader, forwards it to Follower (`D1`),
/// verifies the GCM tag inside 2PC FIRST (`D2`), and decrypts into XOR shares
/// (`D3`–`D4`) only if the tag check passes.
pub async fn receive_and_decrypt<S, R>(
    ctx: &mut Context,
    session: &mut Session,
    keys: &KeyBlockWires,
    state: &mut RecordState,
    server_stream: Option<&mut S>,
    rng: &mut R,
) -> Result<DecryptedRecord, JointTlsError>
where
    S: AsyncRead + Unpin,
    R: CryptoRng + ?Sized,
{
    let role = session.role();
    let seq = state.next_server_seq()?;
    let (content_type, explicit_nonce, ciphertext, tag) =
        recv_and_forward_encrypted(ctx, role, server_stream).await?;

    // D2: verify the tag FIRST before producing any keystream or plaintext share.
    let aad = tls12_aad(seq, content_type, ciphertext.len());
    let mut verify_fut = verify_gcm_tag(
        session,
        keys.server_write_key,
        keys.server_write_iv,
        &explicit_nonce,
        &aad,
        &ciphertext,
        &tag,
    )?;
    session.execute_all(ctx).await?;
    let ok = verify_fut
        .try_recv()
        .map_err(twopc::TwoPcError::from)?
        .ok_or(JointTlsError::Protocol("missing GCM verification result"))?;
    if ok != 1u8 {
        return Err(JointTlsError::BadRecordMac);
    }

    if ciphertext.is_empty() {
        return Ok(DecryptedRecord {
            content_type,
            plaintext_share: Zeroizing::new(Vec::new()),
        });
    }

    // D3-D4: keystream shares; Leader keeps ks_L, Follower computes ct ^ ks_F.
    let ks_w = aes_ctr_keystream(
        session,
        keys.server_write_key,
        keys.server_write_iv,
        &explicit_nonce,
        PAYLOAD_START_COUNTER,
        ciphertext.len(),
    )?;
    let ks_fut = session.output_shared_vec(ks_w, rng)?;
    session.execute_all(ctx).await?;
    let mut share = ks_fut.resolve()?;
    if role == Role::Follower {
        for (s, c) in share.iter_mut().zip(ciphertext.iter()) {
            *s ^= *c;
        }
    }

    Ok(DecryptedRecord {
        content_type,
        plaintext_share: share,
    })
}

/// Pre-queued `Server Finished` (`seq = 0`) record authentication + in-VM
/// decryption + handshake header verification with deferred explicit nonce.
pub(crate) struct PreparedServerFinishedVerify {
    pub(crate) explicit_nonce_wire: Array<U8, 8>,
    pub(crate) ct_wire: Array<U8, 16>,
    pub(crate) tag_wire: Array<U8, 16>,
    pub(crate) tag_ok_wire: U8,
    pub(crate) hdr_ok_wire: U8,
    pub(crate) verify_data_wire: Array<U8, 12>,
}

/// Reserves `Server Finished` record verification and decryption circuits for `seq = 0`,
/// binding any server-chosen 8-byte explicit nonce online.
pub(crate) fn reserve_verify_server_finished_record(
    session: &mut Session,
    keys: &KeyBlockWires,
) -> Result<PreparedServerFinishedVerify, JointTlsError> {
    let aad = tls12_aad(0, ContentType::Handshake, 16);
    let explicit_nonce_wire = session.reserve_public::<Array<U8, 8>>()?;
    let ct_wire = session.reserve_public::<Array<U8, 16>>()?;
    let tag_wire = session.reserve_public::<Array<U8, 16>>()?;
    let expected_tag = compute_gcm_tag_block_wire_with_nonce(
        session,
        keys.server_write_key,
        keys.server_write_iv,
        explicit_nonce_wire,
        &aad,
        ct_wire,
    )?;
    let tag_ok_wire = session.reserve_bytes_equal(expected_tag, tag_wire)?;

    let ks_wire = aes_ctr_block_wire(
        session,
        keys.server_write_key,
        keys.server_write_iv,
        explicit_nonce_wire,
        PAYLOAD_START_COUNTER,
    )?;
    let plain_wire = xor_bytes_in_vm(session, ct_wire, ks_wire)?;
    let hdr_wire: Array<U8, 4> = plain_wire.get::<4>(0).expect("0..4");
    let expected_hdr = session.input_public::<Array<U8, 4>>([0x14, 0x00, 0x00, 0x0c])?;
    let hdr_ok_wire = session.reserve_bytes_equal(hdr_wire, expected_hdr)?;
    let verify_data_wire: Array<U8, 12> = plain_wire.get::<12>(4).expect("4..16");

    Ok(PreparedServerFinishedVerify {
        explicit_nonce_wire,
        ct_wire,
        tag_wire,
        tag_ok_wire,
        hdr_ok_wire,
        verify_data_wire,
    })
}

/// Reads and validates the wire framing of `Server Finished` (`seq = 0`) without
/// running any 2PC circuits yet.
pub(crate) async fn recv_server_finished_parts<S>(
    ctx: &mut Context,
    role: Role,
    state: &mut RecordState,
    server_stream: Option<&mut S>,
) -> Result<(u64, [u8; EXPLICIT_NONCE_LEN], [u8; 16], [u8; 16]), JointTlsError>
where
    S: AsyncRead + Unpin,
{
    let seq = state.next_server_seq()?;
    let (content_type, explicit_nonce, ciphertext, tag) =
        recv_and_forward_encrypted(ctx, role, server_stream).await?;
    if content_type != ContentType::Handshake || ciphertext.len() != 16 {
        return Err(JointTlsError::Protocol("invalid Server Finished record"));
    }
    let ct_arr: [u8; 16] = ciphertext
        .try_into()
        .map_err(|_| JointTlsError::Protocol("Server Finished length != 16"))?;
    Ok((seq, explicit_nonce, ct_arr, tag))
}

/// Verifies `Server Finished` (`H7`) on-the-fly when `explicit_nonce != [0; 8]` or
/// no offline [`PreparedServerFinishedVerify`] state is present.
pub(crate) async fn verify_server_finished_parts_online(
    ctx: &mut Context,
    session: &mut Session,
    keys: &KeyBlockWires,
    seq: u64,
    explicit_nonce: &[u8; EXPLICIT_NONCE_LEN],
    ct_arr: &[u8; 16],
    tag: &[u8; 16],
) -> Result<Array<U8, 12>, JointTlsError> {
    let aad = tls12_aad(seq, ContentType::Handshake, 16);
    let mut verify_fut = verify_gcm_tag(
        session,
        keys.server_write_key,
        keys.server_write_iv,
        explicit_nonce,
        &aad,
        ct_arr,
        tag,
    )?;
    session.execute_all(ctx).await?;
    let ok = verify_fut
        .try_recv()
        .map_err(twopc::TwoPcError::from)?
        .ok_or(JointTlsError::Protocol("missing Server Finished tag check"))?;
    if ok != 1u8 {
        return Err(JointTlsError::BadRecordMac);
    }

    let ct_wire = session.input_public::<Array<U8, 16>>(*ct_arr)?;
    let ks_wire = aes_ctr_block(
        session,
        keys.server_write_key,
        keys.server_write_iv,
        explicit_nonce,
        PAYLOAD_START_COUNTER,
    )?;
    let plain_wire = xor_bytes_in_vm(session, ct_wire, ks_wire)?;
    let hdr_wire: Array<U8, 4> = plain_wire.get::<4>(0).expect("0..4");
    let expected_hdr = session.input_public::<Array<U8, 4>>([0x14, 0x00, 0x00, 0x0c])?;
    let mut hdr_ok_fut = session.output_bytes_equal(hdr_wire, expected_hdr)?;
    session.execute_all(ctx).await?;
    let hdr_ok = hdr_ok_fut
        .try_recv()
        .map_err(twopc::TwoPcError::from)?
        .ok_or(JointTlsError::Protocol("missing Server Finished header check"))?;
    if hdr_ok != 1u8 {
        return Err(JointTlsError::Protocol("bad Server Finished handshake header"));
    }

    Ok(plain_wire.get::<12>(4).expect("4..16"))
}

/// Helper for `receive_and_decrypt` specialized to `Server Finished` (`H7`):
/// verifies the GCM tag first, then decrypts the 16-byte record inside the VM
/// without revealing the plaintext or keystream, returning `verify_data_wire`.
#[allow(dead_code)]
pub(crate) async fn receive_and_verify_server_finished_record<S>(
    ctx: &mut Context,
    session: &mut Session,
    keys: &KeyBlockWires,
    state: &mut RecordState,
    server_stream: Option<&mut S>,
) -> Result<Array<U8, 12>, JointTlsError>
where
    S: AsyncRead + Unpin,
{
    let role = session.role();
    let (seq, explicit_nonce, ct_arr, tag) =
        recv_server_finished_parts(ctx, role, state, server_stream).await?;
    verify_server_finished_parts_online(ctx, session, keys, seq, &explicit_nonce, &ct_arr, &tag)
        .await
}

/// Opens (reveals) ONLY `range` from both parties' plaintext shares (spec section
/// 7.6 D5, rule R2). No other bytes are exchanged or disclosed.
pub async fn open_range(
    ctx: &mut Context,
    role: Role,
    plaintext_share: &[u8],
    range: Range<usize>,
) -> Result<Vec<u8>, JointTlsError> {
    if range.start > range.end || range.end > plaintext_share.len() {
        return Err(JointTlsError::InvalidConfig("open range out of bounds"));
    }
    let local = &plaintext_share[range];
    let peer = exchange_bytes(ctx, role, local).await?;
    if peer.len() != local.len() {
        return Err(JointTlsError::PeerMismatch("opened range length mismatch"));
    }
    Ok(local.iter().zip(peer).map(|(a, b)| a ^ b).collect())
}

/// Convenience reader that buffers decrypted plaintext shares across multiple
/// TLS records so callers can read and selectively open byte ranges cleanly.
#[derive(Default)]
pub struct RecordReader {
    buf: Zeroizing<Vec<u8>>,
}

impl RecordReader {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads and decrypts one `ApplicationData` record, appending its plaintext
    /// share. Returns `Ok(false)` if the server sent encrypted `close_notify`.
    pub async fn read_next<S, R>(
        &mut self,
        ctx: &mut Context,
        session: &mut Session,
        keys: &KeyBlockWires,
        state: &mut RecordState,
        server_stream: Option<&mut S>,
        rng: &mut R,
    ) -> Result<bool, JointTlsError>
    where
        S: AsyncRead + Unpin,
        R: CryptoRng + ?Sized,
    {
        let rec = receive_and_decrypt(ctx, session, keys, state, server_stream, rng).await?;
        match rec.content_type {
            ContentType::ApplicationData => {
                self.buf.extend_from_slice(&rec.plaintext_share);
                Ok(true)
            }
            ContentType::Alert => {
                // Decrypting an alert requires opening its 2 alert bytes to inspect level/desc.
                if rec.plaintext_share.len() != 2 {
                    return Err(JointTlsError::Protocol("malformed encrypted TLS alert"));
                }
                let alert = open_range(ctx, session.role(), &rec.plaintext_share, 0..2).await?;
                if alert == [1, 0] {
                    Ok(false)
                } else {
                    Err(JointTlsError::Alert {
                        level: alert[0],
                        description: alert[1],
                    })
                }
            }
            _ => Err(JointTlsError::Protocol("unexpected TLS record type after handshake")),
        }
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Returns this party's full plaintext share buffer (`Zeroizing`).
    pub fn into_share(self) -> Zeroizing<Vec<u8>> {
        self.buf
    }

    /// Borrows this party's plaintext share buffer.
    pub fn share(&self) -> &[u8] {
        &self.buf
    }
}

async fn send_encrypted_parts<W: AsyncWrite + Unpin>(
    stream: &mut W,
    content_type: ContentType,
    rec: EncryptedRecord,
) -> Result<(), JointTlsError> {
    let mut frag = Vec::with_capacity(EXPLICIT_NONCE_LEN + rec.ciphertext.len() + GCM_TAG_LEN);
    frag.extend_from_slice(&rec.explicit_nonce);
    frag.extend_from_slice(&rec.ciphertext);
    frag.extend_from_slice(&rec.tag);
    write_record(stream, content_type, &frag).await
}

async fn recv_and_forward_encrypted<S: AsyncRead + Unpin>(
    ctx: &mut Context,
    role: Role,
    server_stream: Option<&mut S>,
) -> Result<(ContentType, [u8; EXPLICIT_NONCE_LEN], Vec<u8>, [u8; GCM_TAG_LEN]), JointTlsError> {
    match role {
        Role::Leader => {
            let stream = server_stream
                .ok_or(JointTlsError::InvalidConfig("Leader requires server stream"))?;
            let rec = read_record(stream).await?;
            if rec.fragment.len() < EXPLICIT_NONCE_LEN + GCM_TAG_LEN {
                return Err(JointTlsError::Protocol("encrypted TLS record too short"));
            }
            let explicit_nonce: [u8; EXPLICIT_NONCE_LEN] = rec.fragment[..EXPLICIT_NONCE_LEN]
                .try_into()
                .expect("8 bytes");
            let ct_end = rec.fragment.len() - GCM_TAG_LEN;
            let ciphertext = rec.fragment[EXPLICIT_NONCE_LEN..ct_end].to_vec();
            if ciphertext.len() > MAX_TLS_PLAINTEXT_LEN {
                return Err(JointTlsError::Protocol("ciphertext exceeds 16 KiB limit"));
            }
            let tag: [u8; GCM_TAG_LEN] = rec.fragment[ct_end..].try_into().expect("16 bytes");

            ctx.io_mut()
                .send((rec.content_type as u8, explicit_nonce, ciphertext.clone(), tag))
                .await?;
            Ok((rec.content_type, explicit_nonce, ciphertext, tag))
        }
        Role::Follower => {
            let (ct_byte, explicit_nonce, ciphertext, tag): (
                u8,
                [u8; EXPLICIT_NONCE_LEN],
                Vec<u8>,
                [u8; GCM_TAG_LEN],
            ) = ctx.io_mut().expect_next().await?;
            let content_type = ContentType::try_from(ct_byte)?;
            if ciphertext.len() > MAX_TLS_PLAINTEXT_LEN {
                return Err(JointTlsError::Protocol("ciphertext exceeds 16 KiB limit"));
            }
            Ok((content_type, explicit_nonce, ciphertext, tag))
        }
    }
}

pub(crate) async fn exchange_bytes(
    ctx: &mut Context,
    role: Role,
    local: &[u8],
) -> Result<Vec<u8>, JointTlsError> {
    match role {
        Role::Leader => {
            ctx.io_mut().send(local.to_vec()).await?;
            Ok(ctx.io_mut().expect_next().await?)
        }
        Role::Follower => {
            let peer: Vec<u8> = ctx.io_mut().expect_next().await?;
            ctx.io_mut().send(local.to_vec()).await?;
            Ok(peer)
        }
    }
}
