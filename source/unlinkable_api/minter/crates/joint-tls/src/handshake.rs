//! Two-party TLS 1.2 handshake (spec section 7.4 H1-H7).

// --- TUNABLE PARAMETERS ---
/// Domain separator for Leader's ephemeral ECDHE point commitment (H3).
const COMMIT_PREFIX_LEADER: &[u8] = b"iceberg-tls12-commit-L";
/// Domain separator for Follower's ephemeral ECDHE point commitment (H3).
const COMMIT_PREFIX_FOLLOWER: &[u8] = b"iceberg-tls12-commit-F";

use mpz_common::Context;
use p256::{
    AffinePoint, ProjectivePoint, Scalar,
    elliptic_curve::{
        Group,
        ops::Reduce,
        sec1::{FromEncodedPoint, ToEncodedPoint},
    },
};
use rand::CryptoRng;
use serio::{SinkExt, stream::IoStreamExt};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use mpz_memory_core::{Array, binary::U8};
use twopc::{
    Role,
    ectf::{PmsShare, PreparedEctf, ectf, finish_ectf, prepare_ectf},
    prf::{
        KeyBlockWires, MasterSecretWires, ReservedMasterSecret, ReservedSha256Secret16Tail,
        derive_extended_master_secret, derive_key_block, derive_master_secret,
        encode_finished_message, finished_verify_data, reserve_client_finished_verify_data,
        reserve_extended_master_secret, reserve_key_block, reserve_sha256_secret16_tail,
        reserve_verify_server_finished_wire, sha256_with_secret16_tail,
        submit_sha256_secret16_tail, verify_server_finished_wire,
    },
    session::Session,
};
use zeroize::Zeroizing;

use crate::{
    JointTlsError, TlsConfig,
    record::{
        DecryptedRecord, MAX_PREPROCESSED_OUTBOUND_BLOCKS, PlaintextRun, PreparedOutboundRecord,
        PreparedSecret16, PreparedSeq1Message, PreparedServerFinishedVerify, ReadyOutboundRecord,
        RecordReader, RecordState, encrypt_and_send, encrypt_and_send_secret16,
        execute_prepared_outbound, execute_prepared_secret16, open_range, receive_and_decrypt,
        recv_server_finished_parts, reserve_encrypt_secret16, reserve_outbound_record,
        reserve_seq1_message, reserve_verify_server_finished_record, runs_total_len,
        send_ready_outbound, verify_server_finished_parts_online,
    },
    wire::{
        ContentType, build_client_hello, build_client_key_exchange, inspect_client_hello,
        parse_certificate_msg, parse_server_hello, parse_server_hello_done,
        parse_server_key_exchange, pop_handshake_message, read_record, verify_server_cert_and_sig,
        write_record,
    },
};

/// An established two-party TLS 1.2 connection.
///
/// Leader holds `Some(server_stream)`; Follower holds `None`.
pub struct JointTlsConnection<S> {
    role: Role,
    session: Session,
    keys: KeyBlockWires,
    state: RecordState,
    server_stream: Option<S>,
    outbound_seq1: Option<PreparedOutboundRecord>,
    ready_seq1: Option<ReadyOutboundRecord>,
}

impl<S> JointTlsConnection<S> {
    /// Returns this party's role (`Leader` or `Follower`).
    pub fn role(&self) -> Role {
        self.role
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> JointTlsConnection<S> {
    /// Jointly encrypts and sends an outbound `ApplicationData` record (spec E1-E5).
    pub async fn send_application_data<R: CryptoRng + ?Sized>(
        &mut self,
        ctx: &mut Context,
        runs: &[PlaintextRun<'_>],
        rng: &mut R,
    ) -> Result<(), JointTlsError> {
        let t0 = std::time::Instant::now();
        let total_len = runs_total_len(runs)?;
        let use_ready = self
            .ready_seq1
            .as_ref()
            .is_some_and(|r| r.seq == self.state.client_seq() && r.total_len == total_len);
        if use_ready {
            let ready = self.ready_seq1.take().expect("checked");
            self.outbound_seq1 = None;
            send_ready_outbound(
                &mut self.state,
                ready,
                self.server_stream.as_mut(),
                ContentType::ApplicationData,
            )
            .await?;
            eprintln!(
                "[joint-tls {:?}] send_application_data precomputed ({}ms, {}B)",
                self.role,
                t0.elapsed().as_millis(),
                total_len
            );
            return Ok(());
        }
        let use_prepared = self
            .outbound_seq1
            .as_ref()
            .is_some_and(|p| p.seq == self.state.client_seq() && total_len <= p.max_bytes);
        if use_prepared {
            let prep = self.outbound_seq1.take().expect("checked");
            self.ready_seq1 = None;
            execute_prepared_outbound(
                ctx,
                &mut self.session,
                &mut self.state,
                prep,
                self.server_stream.as_mut(),
                ContentType::ApplicationData,
                runs,
                rng,
            )
            .await?;
            eprintln!(
                "[joint-tls {:?}] send_application_data prepared ({}ms, {}B)",
                self.role,
                t0.elapsed().as_millis(),
                total_len
            );
            return Ok(());
        }
        self.outbound_seq1 = None;
        self.ready_seq1 = None;
        encrypt_and_send(
            ctx,
            &mut self.session,
            &self.keys,
            &mut self.state,
            self.server_stream.as_mut(),
            ContentType::ApplicationData,
            runs,
            rng,
        )
        .await?;
        eprintln!(
            "[joint-tls {:?}] send_application_data online ({}ms, {}B)",
            self.role,
            t0.elapsed().as_millis(),
            total_len
        );
        Ok(())
    }

    /// Reads, tag-verifies, and decrypts the next inbound TLS record into XOR shares
    /// (spec D1-D4).
    pub async fn recv_record<R: CryptoRng + ?Sized>(
        &mut self,
        ctx: &mut Context,
        rng: &mut R,
    ) -> Result<DecryptedRecord, JointTlsError> {
        receive_and_decrypt(
            ctx,
            &mut self.session,
            &self.keys,
            &mut self.state,
            self.server_stream.as_mut(),
            rng,
        )
        .await
    }

    /// Reads and decrypts one `ApplicationData` record into `reader` (returning
    /// `Ok(false)` on encrypted `close_notify`).
    pub async fn read_application_data<R: CryptoRng + ?Sized>(
        &mut self,
        ctx: &mut Context,
        reader: &mut RecordReader,
        rng: &mut R,
    ) -> Result<bool, JointTlsError> {
        reader
            .read_next(
                ctx,
                &mut self.session,
                &self.keys,
                &mut self.state,
                self.server_stream.as_mut(),
                rng,
            )
            .await
    }

    /// Selectively opens `range` from a decrypted plaintext share (spec D5, rule R2).
    pub async fn open_range(
        &self,
        ctx: &mut Context,
        plaintext_share: &[u8],
        range: std::ops::Range<usize>,
    ) -> Result<Vec<u8>, JointTlsError> {
        open_range(ctx, self.role, plaintext_share, range).await
    }

    /// Evaluates the 1-bit HTTP/1.1 response completeness check over the current
    /// plaintext share buffer without revealing any bytes past the opened prefix.
    pub async fn is_http_response_complete(
        &mut self,
        ctx: &mut Context,
        reader: &RecordReader,
    ) -> Result<bool, JointTlsError> {
        Ok(twopc::http::is_http_response_complete(&mut self.session, ctx, reader.share()).await?)
    }

    /// Jointly encrypts and sends TLS `close_notify` (`[1, 0]`, spec section 7.7).
    pub async fn close<R: CryptoRng + ?Sized>(
        &mut self,
        ctx: &mut Context,
        rng: &mut R,
    ) -> Result<(), JointTlsError> {
        encrypt_and_send(
            ctx,
            &mut self.session,
            &self.keys,
            &mut self.state,
            self.server_stream.as_mut(),
            ContentType::Alert,
            &[PlaintextRun::Public(&[1, 0])],
            rng,
        )
        .await
    }
}

/// Preprocessed TLS 1.2 EMS handshake state (H1 ClientHello, H3 ECDHE share,
/// ECtF OT/OLE setup, and garbled circuits) computed offline before TCP connect.
pub struct PreprocessedTls12 {
    client_random: [u8; 32],
    client_hello: Vec<u8>,
    cke: Vec<u8>,
    scalar: Zeroizing<Scalar>,
    ectf: PreparedEctf,
    session_state: PreparedSessionState,
}

struct PreparedH7 {
    tail: ReservedSha256Secret16Tail,
    fin: PreparedServerFinishedVerify,
    fin_ok: U8,
}

enum PreparedSeq1 {
    Exact(PreparedSeq1Message),
    Padded(PreparedOutboundRecord),
}

struct PreparedSessionState {
    session: Session,
    ems: ReservedMasterSecret,
    client_random: Array<U8, 32>,
    server_random: Array<U8, 32>,
    keys: KeyBlockWires,
    cli_fin_16: Array<U8, 16>,
    fin_enc: PreparedSecret16,
    h7: PreparedH7,
    seq1: PreparedSeq1,
}

async fn exchange_h1_leader<R: CryptoRng + ?Sized>(
    ctx: &mut Context,
    server_name: &str,
    rng: &mut R,
) -> Result<([u8; 32], Vec<u8>), JointTlsError> {
    let mut client_random = [0u8; 32];
    rng.fill_bytes(&mut client_random);
    let client_hello = build_client_hello(&client_random, server_name)?;
    ctx.io_mut().send(client_hello.clone()).await?;
    let ack: bool = ctx.io_mut().expect_next().await?;
    if !ack {
        return Err(JointTlsError::PeerMismatch("Follower rejected ClientHello"));
    }
    Ok((client_random, client_hello))
}

async fn exchange_h1_follower(
    ctx: &mut Context,
    server_name: &str,
) -> Result<([u8; 32], Vec<u8>), JointTlsError> {
    let client_hello: Vec<u8> = ctx.io_mut().expect_next().await?;
    let client_random = match inspect_client_hello(&client_hello, server_name) {
        Ok(rnd) => {
            ctx.io_mut().send(true).await?;
            rnd
        }
        Err(err) => {
            let _ = ctx.io_mut().send(false).await;
            return Err(err);
        }
    };
    Ok((client_random, client_hello))
}

async fn exchange_h3_leader<R: CryptoRng + ?Sized>(
    ctx: &mut Context,
    rng: &mut R,
) -> Result<(Zeroizing<Scalar>, Vec<u8>), JointTlsError> {
    let scalar_a = random_nonzero_scalar(rng);
    let q_l = (ProjectivePoint::GENERATOR * *scalar_a).to_affine();
    let q_l_bytes = affine_sec1_bytes(&q_l)?;
    let commit_l = commit_point(COMMIT_PREFIX_LEADER, &q_l_bytes);

    ctx.io_mut().send(commit_l).await?;
    let commit_f: [u8; 32] = ctx.io_mut().expect_next().await?;
    ctx.io_mut().send(q_l_bytes.to_vec()).await?;
    let q_f_vec: Vec<u8> = ctx.io_mut().expect_next().await?;
    let q_f_bytes: [u8; 65] = q_f_vec
        .try_into()
        .map_err(|_| JointTlsError::PeerMismatch("Follower point length != 65"))?;
    if commit_point(COMMIT_PREFIX_FOLLOWER, &q_f_bytes) != commit_f {
        return Err(JointTlsError::PeerMismatch("Follower point commitment mismatch"));
    }
    let q_f = parse_p256_point(&q_f_bytes)?;
    let q_client_proj = ProjectivePoint::from(q_l) + ProjectivePoint::from(q_f);
    if bool::from(q_client_proj.is_identity()) {
        return Err(JointTlsError::DegenerateHandshake);
    }
    let q_client_bytes = affine_sec1_bytes(&q_client_proj.to_affine())?;
    let cke = build_client_key_exchange(&q_client_bytes)?;
    Ok((scalar_a, cke))
}

async fn exchange_h3_follower<R: CryptoRng + ?Sized>(
    ctx: &mut Context,
    rng: &mut R,
) -> Result<(Zeroizing<Scalar>, Vec<u8>), JointTlsError> {
    let scalar_b = random_nonzero_scalar(rng);
    let q_f = (ProjectivePoint::GENERATOR * *scalar_b).to_affine();
    let q_f_bytes = affine_sec1_bytes(&q_f)?;
    let commit_f = commit_point(COMMIT_PREFIX_FOLLOWER, &q_f_bytes);

    let commit_l: [u8; 32] = ctx.io_mut().expect_next().await?;
    ctx.io_mut().send(commit_f).await?;
    let q_l_vec: Vec<u8> = ctx.io_mut().expect_next().await?;
    ctx.io_mut().send(q_f_bytes.to_vec()).await?;

    let q_l_bytes: [u8; 65] = q_l_vec
        .try_into()
        .map_err(|_| JointTlsError::PeerMismatch("Leader point length != 65"))?;
    if commit_point(COMMIT_PREFIX_LEADER, &q_l_bytes) != commit_l {
        return Err(JointTlsError::PeerMismatch("Leader point commitment mismatch"));
    }
    let q_l = parse_p256_point(&q_l_bytes)?;
    let q_client_proj = ProjectivePoint::from(q_l) + ProjectivePoint::from(q_f);
    if bool::from(q_client_proj.is_identity()) {
        return Err(JointTlsError::DegenerateHandshake);
    }
    let q_client_bytes = affine_sec1_bytes(&q_client_proj.to_affine())?;
    let cke = build_client_key_exchange(&q_client_bytes)?;
    Ok((scalar_b, cke))
}

/// Runs offline H1/H3 exchange, ECtF OT/OLE setup, and TLS 1.2 garbled-circuit
/// preprocessing over `ctx` before opening a TCP socket to the target server.
pub async fn prepare_tls12<R: CryptoRng + ?Sized>(
    role: Role,
    ctx: &mut Context,
    config: &TlsConfig,
    rng: &mut R,
) -> Result<PreprocessedTls12, JointTlsError> {
    prepare_tls12_with_outbound(role, ctx, config, None, rng).await
}

/// Variant of [`prepare_tls12`] that also pre-queues exact `seq = 1` outbound
/// encryption (`first_outbound`) when the first HTTP request runs are known upfront,
/// allowing immediate TCP send right after `ServerFinished` (`0` extra 2PC RTTs).
pub async fn prepare_tls12_with_outbound<R: CryptoRng + ?Sized>(
    role: Role,
    ctx: &mut Context,
    config: &TlsConfig,
    first_outbound: Option<&[PlaintextRun<'_>]>,
    rng: &mut R,
) -> Result<PreprocessedTls12, JointTlsError> {
    let t0 = std::time::Instant::now();
    let (client_random, client_hello) = match role {
        Role::Leader => exchange_h1_leader(ctx, &config.server_name, rng).await?,
        Role::Follower => exchange_h1_follower(ctx, &config.server_name).await?,
    };
    let (scalar, cke) = match role {
        Role::Leader => exchange_h3_leader(ctx, rng).await?,
        Role::Follower => exchange_h3_follower(ctx, rng).await?,
    };
    let ectf = prepare_ectf(ctx, role, rng)
        .await
        .map_err(JointTlsError::TwoPc)?;

    let mut session = match role {
        Role::Leader => Session::new_leader(rng),
        Role::Follower => Session::new_follower(rng),
    };
    let ems = reserve_extended_master_secret(&mut session)?;
    let (client_random_wire, server_random_wire, keys) = reserve_key_block(&mut session, &ems.master)?;
    let cli_vd = reserve_client_finished_verify_data(&mut session, &ems.master, ems.session_hash)?;
    let cli_fin_16 = encode_finished_message(&mut session, cli_vd)?;
    let fin_enc = reserve_encrypt_secret16(
        &mut session,
        &keys,
        0,
        ContentType::Handshake,
        cli_fin_16,
    )?;
    let srv_tail = reserve_sha256_secret16_tail(&mut session, cli_fin_16)?;
    let srv_fin = reserve_verify_server_finished_record(&mut session, &keys)?;
    let srv_fin_ok = reserve_verify_server_finished_wire(
        &mut session,
        &ems.master,
        srv_tail.digest,
        srv_fin.verify_data_wire,
    )?;
    let seq1 = match first_outbound {
        Some(runs) => PreparedSeq1::Exact(reserve_seq1_message(
            &mut session,
            &keys,
            1,
            ContentType::ApplicationData,
            runs,
        )?),
        None => PreparedSeq1::Padded(reserve_outbound_record(
            &mut session,
            &keys,
            1,
            MAX_PREPROCESSED_OUTBOUND_BLOCKS,
        )?),
    };
    session.preprocess_all(ctx).await?;
    // Synchronize so Leader never opens a server TCP socket while Follower is still draining Tor buffers.
    match role {
        Role::Follower => ctx.io_mut().send(true).await?,
        Role::Leader => {
            let _: bool = ctx.io_mut().expect_next().await?;
        }
    }
    eprintln!(
        "[joint-tls {:?}] offline preprocess_all done in {}ms",
        role,
        t0.elapsed().as_millis()
    );
    Ok(PreprocessedTls12 {
        client_random,
        client_hello,
        cke,
        scalar,
        ectf,
        session_state: PreparedSessionState {
            session,
            ems,
            client_random: client_random_wire,
            server_random: server_random_wire,
            keys,
            cli_fin_16,
            fin_enc,
            h7: PreparedH7 {
                tail: srv_tail,
                fin: srv_fin,
                fin_ok: srv_fin_ok,
            },
            seq1,
        },
    })
}

/// Runs the Leader side of the joint TLS 1.2 handshake (H1-H7) over `server_stream`
/// and the minter-to-minter `ctx`.
pub async fn connect_leader<S, R>(
    ctx: &mut Context,
    server_stream: S,
    config: &TlsConfig,
    rng: &mut R,
) -> Result<JointTlsConnection<S>, JointTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
{
    connect_leader_prepared(ctx, server_stream, config, None, rng).await
}

/// Runs the Leader handshake reusing offline [`PreprocessedTls12`] state when available.
pub async fn connect_leader_prepared<S, R>(
    ctx: &mut Context,
    mut server_stream: S,
    config: &TlsConfig,
    prepared: Option<PreprocessedTls12>,
    rng: &mut R,
) -> Result<JointTlsConnection<S>, JointTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
{
    let (client_random, client_hello, pre_h3) = match prepared {
        Some(p) => (
            p.client_random,
            p.client_hello,
            Some((p.scalar, p.cke, p.ectf, p.session_state)),
        ),
        None => {
            let (cr, ch) = exchange_h1_leader(ctx, &config.server_name, rng).await?;
            (cr, ch, None)
        }
    };
    write_record(&mut server_stream, ContentType::Handshake, &client_hello).await?;

    // H2: read ServerHello, Certificate, ServerKeyExchange, ServerHelloDone and forward raw bytes.
    let mut hs_buf = Vec::new();
    let server_hello = read_next_handshake_msg(&mut server_stream, &mut hs_buf).await?;
    let cert_msg = read_next_handshake_msg(&mut server_stream, &mut hs_buf).await?;
    let ske_msg = read_next_handshake_msg(&mut server_stream, &mut hs_buf).await?;
    let shd_msg = read_next_handshake_msg(&mut server_stream, &mut hs_buf).await?;
    if !hs_buf.is_empty() {
        return Err(JointTlsError::Protocol(
            "unexpected trailing handshake bytes after ServerHelloDone",
        ));
    }

    ctx.io_mut()
        .send((
            server_hello.clone(),
            cert_msg.clone(),
            ske_msg.clone(),
            shd_msg.clone(),
        ))
        .await?;

    let (server_ems, server_random, server_point) = verify_server_flight(
        config,
        &client_random,
        &server_hello,
        &cert_msg,
        &ske_msg,
        &shd_msg,
    )?;

    // H3: use pre-committed client ECDHE point & ClientKeyExchange when prepared.
    let (scalar_a, cke, ectf_prep, session_prep) = match pre_h3 {
        Some((s, c, e, st)) => (s, c, Some(e), Some(st)),
        None => {
            let (s, c) = exchange_h3_leader(ctx, rng).await?;
            (s, c, None, None)
        }
    };
    write_record(&mut server_stream, ContentType::Handshake, &cke).await?;

    let mut transcript = Vec::with_capacity(
        client_hello.len()
            + server_hello.len()
            + cert_msg.len()
            + ske_msg.len()
            + shd_msg.len()
            + cke.len(),
    );
    transcript.extend_from_slice(&client_hello);
    transcript.extend_from_slice(&server_hello);
    transcript.extend_from_slice(&cert_msg);
    transcript.extend_from_slice(&ske_msg);
    transcript.extend_from_slice(&shd_msg);
    transcript.extend_from_slice(&cke);

    // H4: Z_L = a * S -> ECtF.
    let z_l_proj = ProjectivePoint::from(server_point) * *scalar_a;
    drop(scalar_a);
    if bool::from(z_l_proj.is_identity()) {
        return Err(JointTlsError::DegenerateHandshake);
    }
    let (zl_x, zl_y) = affine_xy_be(&z_l_proj.to_affine())?;
    let t_hs = std::time::Instant::now();
    eprintln!("[joint-tls L] starting H4 ectf");
    let pms_res = match ectf_prep {
        Some(e) => finish_ectf(ctx, e, &zl_x, &zl_y).await,
        None => ectf(ctx, Role::Leader, &zl_x, &zl_y, rng).await,
    };
    let pms_share = pms_res.map_err(|e| match e {
        twopc::TwoPcError::DegeneratePoints => JointTlsError::DegenerateHandshake,
        other => JointTlsError::TwoPc(other),
    })?;
    eprintln!("[joint-tls L] H4 ectf done in {}ms", t_hs.elapsed().as_millis());

    // H5-H7: finish 2PC handshake (using preprocessed circuits when EMS matches).
    finish_tls_handshake(
        Role::Leader,
        ctx,
        Some(server_stream),
        server_ems,
        &pms_share,
        client_random,
        server_random,
        &transcript,
        session_prep,
        rng,
    )
    .await
}

/// Runs the Follower side of the joint TLS 1.2 handshake (H1-H7) over `ctx`
/// (no direct socket to the server).
pub async fn connect_follower<S, R>(
    ctx: &mut Context,
    config: &TlsConfig,
    rng: &mut R,
) -> Result<JointTlsConnection<S>, JointTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
{
    connect_follower_prepared(ctx, config, None, rng).await
}

/// Runs the Follower handshake reusing offline [`PreprocessedTls12`] state when available.
pub async fn connect_follower_prepared<S, R>(
    ctx: &mut Context,
    config: &TlsConfig,
    prepared: Option<PreprocessedTls12>,
    rng: &mut R,
) -> Result<JointTlsConnection<S>, JointTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
{
    let (client_random, client_hello, pre_h3) = match prepared {
        Some(p) => (
            p.client_random,
            p.client_hello,
            Some((p.scalar, p.cke, p.ectf, p.session_state)),
        ),
        None => exchange_h1_follower(ctx, &config.server_name)
            .await
            .map(|(cr, ch)| (cr, ch, None))?,
    };

    // H2: receive and independently verify server handshake messages.
    let (server_hello, cert_msg, ske_msg, shd_msg): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) =
        ctx.io_mut().expect_next().await?;
    let (server_ems, server_random, server_point) = verify_server_flight(
        config,
        &client_random,
        &server_hello,
        &cert_msg,
        &ske_msg,
        &shd_msg,
    )?;

    // H3: use pre-committed ECDHE point & ClientKeyExchange when prepared.
    let (scalar_b, cke, ectf_prep, session_prep) = match pre_h3 {
        Some((s, c, e, st)) => (s, c, Some(e), Some(st)),
        None => {
            let (s, c) = exchange_h3_follower(ctx, rng).await?;
            (s, c, None, None)
        }
    };

    let mut transcript = Vec::with_capacity(
        client_hello.len()
            + server_hello.len()
            + cert_msg.len()
            + ske_msg.len()
            + shd_msg.len()
            + cke.len(),
    );
    transcript.extend_from_slice(&client_hello);
    transcript.extend_from_slice(&server_hello);
    transcript.extend_from_slice(&cert_msg);
    transcript.extend_from_slice(&ske_msg);
    transcript.extend_from_slice(&shd_msg);
    transcript.extend_from_slice(&cke);

    // H4: Z_F = b * S -> ECtF.
    let z_f_proj = ProjectivePoint::from(server_point) * *scalar_b;
    drop(scalar_b);
    if bool::from(z_f_proj.is_identity()) {
        return Err(JointTlsError::DegenerateHandshake);
    }
    let (zf_x, zf_y) = affine_xy_be(&z_f_proj.to_affine())?;
    let t_hs = std::time::Instant::now();
    eprintln!("[joint-tls F] starting H4 ectf");
    let pms_res = match ectf_prep {
        Some(e) => finish_ectf(ctx, e, &zf_x, &zf_y).await,
        None => ectf(ctx, Role::Follower, &zf_x, &zf_y, rng).await,
    };
    let pms_share = pms_res.map_err(|e| match e {
        twopc::TwoPcError::DegeneratePoints => JointTlsError::DegenerateHandshake,
        other => JointTlsError::TwoPc(other),
    })?;
    eprintln!("[joint-tls F] H4 ectf done in {}ms", t_hs.elapsed().as_millis());

    // H5-H7: finish 2PC handshake (using preprocessed circuits when EMS matches).
    finish_tls_handshake(
        Role::Follower,
        ctx,
        None,
        server_ems,
        &pms_share,
        client_random,
        server_random,
        &transcript,
        session_prep,
        rng,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finish_tls_handshake<S, R>(
    role: Role,
    ctx: &mut Context,
    mut server_stream: Option<S>,
    server_ems: bool,
    pms_share: &PmsShare,
    client_random: [u8; 32],
    server_random: [u8; 32],
    transcript: &[u8],
    prepared: Option<PreparedSessionState>,
    rng: &mut R,
) -> Result<JointTlsConnection<S>, JointTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
{
    let t_fin = std::time::Instant::now();
    let session_hash: [u8; 32] = Sha256::digest(transcript).into();
    let mut state = RecordState::new();

    if let Some(stream) = server_stream.as_mut() {
        write_record(stream, ContentType::ChangeCipherSpec, &[1u8]).await?;
    }

    let (mut session, ms, keys, cli_fin_16, prep_h7, outbound_seq1, ready_seq1): (
        Session,
        MasterSecretWires,
        KeyBlockWires,
        Array<U8, 16>,
        Option<PreparedH7>,
        Option<PreparedOutboundRecord>,
        Option<ReadyOutboundRecord>,
    ) = match (prepared, server_ems) {
        (Some(p), true) => {
            let mut session = p.session;
            let pms_le = pms_share.to_le_bytes();
            match role {
                Role::Leader => {
                    session.submit_leader(p.ems.pms_l, Some(*pms_le))?;
                    session.submit_follower(p.ems.pms_f, None)?;
                }
                Role::Follower => {
                    session.submit_leader(p.ems.pms_l, None)?;
                    session.submit_follower(p.ems.pms_f, Some(*pms_le))?;
                }
            }
            session.submit_public(p.ems.session_hash, session_hash)?;
            session.submit_public(p.client_random, client_random)?;
            session.submit_public(p.server_random, server_random)?;
            let (seq1_exact, outbound_seq1) = match p.seq1 {
                PreparedSeq1::Exact(m) => (Some(m), None),
                PreparedSeq1::Padded(pad) => (None, Some(pad)),
            };
            let ready_seq1 = execute_prepared_secret16(
                ctx,
                &mut session,
                &mut state,
                p.fin_enc,
                seq1_exact,
                server_stream.as_mut(),
                ContentType::Handshake,
            )
            .await?;
            (
                session,
                p.ems.master,
                p.keys,
                p.cli_fin_16,
                Some(p.h7),
                outbound_seq1,
                ready_seq1,
            )
        }
        (other, _) => {
            let mut session = match other {
                Some(p) => p.session,
                None => match role {
                    Role::Leader => Session::new_leader(rng),
                    Role::Follower => Session::new_follower(rng),
                },
            };
            let ms = if server_ems {
                derive_extended_master_secret(&mut session, pms_share, &session_hash)?
            } else {
                derive_master_secret(&mut session, pms_share, &client_random, &server_random)?
            };
            let keys = derive_key_block(&mut session, &ms, &client_random, &server_random)?;
            let cli_vd = finished_verify_data(&mut session, &ms, b"client finished", &session_hash)?;
            let cli_fin_16 = encode_finished_message(&mut session, cli_vd)?;
            encrypt_and_send_secret16(
                ctx,
                &mut session,
                &keys,
                &mut state,
                server_stream.as_mut(),
                ContentType::Handshake,
                cli_fin_16,
                rng,
            )
            .await?;
            (session, ms, keys, cli_fin_16, None, None, None)
        }
    };
    eprintln!(
        "[joint-tls {:?}] ClientFinished sent ({}ms)",
        role,
        t_fin.elapsed().as_millis()
    );

    if let Some(stream) = server_stream.as_mut() {
        let ccs = read_record(stream).await?;
        if ccs.content_type != ContentType::ChangeCipherSpec || ccs.fragment != [1u8] {
            return Err(JointTlsError::Protocol("expected server ChangeCipherSpec"));
        }
    }

    let t_h7 = std::time::Instant::now();
    let (seq, explicit_nonce, ct_arr, tag) =
        recv_server_finished_parts(ctx, role, &mut state, server_stream.as_mut()).await?;
    match (prep_h7, seq == 0) {
        (Some(h7), true) => {
            submit_sha256_secret16_tail(&mut session, &h7.tail, transcript)?;
            session.submit_public(h7.fin.explicit_nonce_wire, explicit_nonce)?;
            session.submit_public(h7.fin.ct_wire, ct_arr)?;
            session.submit_public(h7.fin.tag_wire, tag)?;
            let mut tag_ok_fut = session.output_public(h7.fin.tag_ok_wire)?;
            let mut hdr_ok_fut = session.output_public(h7.fin.hdr_ok_wire)?;
            let mut fin_ok_fut = session.output_public(h7.fin_ok)?;
            session.execute_all(ctx).await?;

            let tag_ok = tag_ok_fut
                .try_recv()
                .map_err(twopc::TwoPcError::from)?
                .ok_or(JointTlsError::Protocol("missing Server Finished tag check"))?;
            if tag_ok != 1u8 {
                return Err(JointTlsError::BadRecordMac);
            }
            let hdr_ok = hdr_ok_fut
                .try_recv()
                .map_err(twopc::TwoPcError::from)?
                .ok_or(JointTlsError::Protocol("missing Server Finished header check"))?;
            if hdr_ok != 1u8 {
                return Err(JointTlsError::Protocol("bad Server Finished handshake header"));
            }
            let fin_ok = fin_ok_fut
                .try_recv()
                .map_err(twopc::TwoPcError::from)?
                .ok_or(JointTlsError::Protocol("missing Server Finished check"))?;
            if fin_ok != 1u8 {
                return Err(JointTlsError::BadServerFinished);
            }
            eprintln!(
                "[joint-tls {:?}] ServerFinished verified prepared ({}ms)",
                role,
                t_h7.elapsed().as_millis()
            );
        }
        _ => {
            let srv_hh = sha256_with_secret16_tail(&mut session, transcript, cli_fin_16)?;
            let srv_vd = verify_server_finished_parts_online(
                ctx,
                &mut session,
                &keys,
                seq,
                &explicit_nonce,
                &ct_arr,
                &tag,
            )
            .await?;
            let mut fin_ok_fut = verify_server_finished_wire(&mut session, &ms, srv_hh, srv_vd)?;
            session.execute_all(ctx).await?;
            let fin_ok = fin_ok_fut
                .try_recv()
                .map_err(twopc::TwoPcError::from)?
                .ok_or(JointTlsError::Protocol("missing Server Finished check"))?;
            if fin_ok != 1u8 {
                return Err(JointTlsError::BadServerFinished);
            }
            eprintln!(
                "[joint-tls {:?}] ServerFinished verified online ({}ms)",
                role,
                t_h7.elapsed().as_millis()
            );
        }
    }

    Ok(JointTlsConnection {
        role,
        session,
        keys,
        state,
        server_stream,
        outbound_seq1,
        ready_seq1,
    })
}

async fn read_next_handshake_msg<R: AsyncRead + Unpin>(
    stream: &mut R,
    hs_buf: &mut Vec<u8>,
) -> Result<Vec<u8>, JointTlsError> {
    loop {
        if let Some(msg) = pop_handshake_message(hs_buf)? {
            return Ok(msg);
        }
        let rec = read_record(stream).await?;
        match rec.content_type {
            ContentType::Handshake => hs_buf.extend_from_slice(&rec.fragment),
            ContentType::Alert if rec.fragment.len() == 2 => {
                return Err(JointTlsError::Alert {
                    level: rec.fragment[0],
                    description: rec.fragment[1],
                });
            }
            _ => {
                return Err(JointTlsError::Protocol(
                    "unexpected non-handshake TLS record during handshake",
                ));
            }
        }
    }
}

fn verify_server_flight(
    config: &TlsConfig,
    client_random: &[u8; 32],
    server_hello: &[u8],
    cert_msg: &[u8],
    ske_msg: &[u8],
    shd_msg: &[u8],
) -> Result<(bool, [u8; 32], AffinePoint), JointTlsError> {
    let sh = parse_server_hello(server_hello)?;
    let certs = parse_certificate_msg(cert_msg)?;
    let ske = parse_server_key_exchange(ske_msg)?;
    parse_server_hello_done(shd_msg)?;

    let verifier = config.build_verifier()?;
    let server_name = config.parsed_server_name()?;
    verify_server_cert_and_sig(
        &verifier,
        &server_name,
        &certs,
        client_random,
        &sh.server_random,
        ske.ecdh_params,
        &ske.dss,
    )?;

    let server_point = parse_p256_point(&ske.server_point_sec1)?;
    Ok((sh.extended_master_secret, sh.server_random, server_point))
}

fn random_nonzero_scalar<R: CryptoRng + ?Sized>(rng: &mut R) -> Zeroizing<Scalar> {
    loop {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *bytes);
        let s = <Scalar as Reduce<p256::U256>>::reduce_bytes(&(*bytes).into());
        if s != Scalar::ZERO {
            return Zeroizing::new(s);
        }
    }
}

fn parse_p256_point(sec1: &[u8; 65]) -> Result<AffinePoint, JointTlsError> {
    let ep = p256::EncodedPoint::from_bytes(sec1)
        .map_err(|_| JointTlsError::Protocol("invalid P-256 point encoding"))?;
    let opt = AffinePoint::from_encoded_point(&ep);
    if bool::from(opt.is_none()) {
        return Err(JointTlsError::Protocol("point not on P-256 curve"));
    }
    let pt = opt.unwrap();
    if bool::from(ProjectivePoint::from(pt).is_identity()) {
        return Err(JointTlsError::Protocol("point at infinity"));
    }
    Ok(pt)
}

fn affine_sec1_bytes(pt: &AffinePoint) -> Result<[u8; 65], JointTlsError> {
    let enc = pt.to_encoded_point(false);
    enc.as_bytes()
        .try_into()
        .map_err(|_| JointTlsError::Protocol("uncompressed point not 65 bytes"))
}

fn affine_xy_be(pt: &AffinePoint) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), JointTlsError> {
    let enc = pt.to_encoded_point(false);
    let mut x = Zeroizing::new([0u8; 32]);
    let mut y = Zeroizing::new([0u8; 32]);
    x.copy_from_slice(
        enc.x()
            .ok_or(JointTlsError::DegenerateHandshake)?
            .as_slice(),
    );
    y.copy_from_slice(
        enc.y()
            .ok_or(JointTlsError::DegenerateHandshake)?
            .as_slice(),
    );
    Ok((x, y))
}

fn commit_point(prefix: &[u8], point: &[u8; 65]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prefix);
    h.update(point);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpz_common::context::test_st_context;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use rustls::ServerConfig;
    use rustls::crypto::ring;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    #[tokio::test]
    async fn duplex_multi_record_keepalive_handshake_and_echo() {
        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = certified.cert.pem();
        let cert_der = CertificateDer::from(certified.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.key_pair.serialize_der(),
        ));

        let mut provider = ring::default_provider();
        provider.cipher_suites = vec![
            ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ];
        provider.kx_groups = vec![ring::kx_group::SECP256R1];

        let mut srv_cfg = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        let (srv_io, cli_io) = tokio::io::duplex(64 * 1024);
        let srv_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(srv_io).await.unwrap();
            for expected_msg in [b"REQ1:secret1\n".as_slice(), b"REQ2:secret2\n".as_slice()] {
                let mut buf = vec![0u8; 64];
                let mut read = 0usize;
                while !buf[..read].ends_with(b"\n") {
                    let n = tls.read(&mut buf[read..]).await.unwrap();
                    assert!(n > 0);
                    read += n;
                }
                assert_eq!(&buf[..read], expected_msg);
                tls.write_all(b"HTTP/1.1 200").await.unwrap();
                tls.write_all(b":BODY_SECRET\n").await.unwrap();
                tls.flush().await.unwrap();
            }
            tls.shutdown().await.unwrap();
            let mut tail = [0u8; 16];
            let _ = tls.read(&mut tail).await;
        });

        let config = TlsConfig::new("localhost")
            .with_extra_root_pem_bytes(cert_pem.as_bytes())
            .unwrap();
        let (mut ctx_l, mut ctx_f) = test_st_context(16 * 1024 * 1024);
        let mut rng_l = StdRng::seed_from_u64(501);
        let mut rng_f = StdRng::seed_from_u64(502);

        let (mut conn_l, mut conn_f) = futures::join!(
            async {
                connect_leader(&mut ctx_l, cli_io, &config, &mut rng_l)
                    .await
                    .unwrap()
            },
            async {
                connect_follower::<tokio::io::DuplexStream, _>(&mut ctx_f, &config, &mut rng_f)
                    .await
                    .unwrap()
            }
        );

        let s1_l = b"1111111";
        let s1_f: Vec<u8> = b"secret1".iter().zip(s1_l).map(|(a, b)| a ^ b).collect();
        let s2_l = b"2222222";
        let s2_f: Vec<u8> = b"secret2".iter().zip(s2_l).map(|(a, b)| a ^ b).collect();

        for (sl, sf, prefix) in [
            (s1_l.as_slice(), s1_f.as_slice(), b"REQ1:".as_slice()),
            (s2_l.as_slice(), s2_f.as_slice(), b"REQ2:".as_slice()),
        ] {
            futures::join!(
                async {
                    conn_l
                        .send_application_data(
                            &mut ctx_l,
                            &[
                                PlaintextRun::Public(prefix),
                                PlaintextRun::Shared(sl),
                                PlaintextRun::Public(b"\n"),
                            ],
                            &mut rng_l,
                        )
                        .await
                        .unwrap();
                },
                async {
                    conn_f
                        .send_application_data(
                            &mut ctx_f,
                            &[
                                PlaintextRun::Public(prefix),
                                PlaintextRun::Shared(sf),
                                PlaintextRun::Public(b"\n"),
                            ],
                            &mut rng_f,
                        )
                        .await
                        .unwrap();
                }
            );

            let mut reader_l = RecordReader::new();
            let mut reader_f = RecordReader::new();
            while reader_l.len() < b"HTTP/1.1 200:BODY_SECRET\n".len() {
                let (a, b) = futures::join!(
                    conn_l.read_application_data(&mut ctx_l, &mut reader_l, &mut rng_l),
                    conn_f.read_application_data(&mut ctx_f, &mut reader_f, &mut rng_f)
                );
                assert!(a.unwrap() && b.unwrap());
            }

            let (open_l, open_f) = futures::join!(
                conn_l.open_range(&mut ctx_l, reader_l.share(), 0..12),
                conn_f.open_range(&mut ctx_f, reader_f.share(), 0..12)
            );
            assert_eq!(open_l.unwrap(), b"HTTP/1.1 200");
            assert_eq!(open_f.unwrap(), b"HTTP/1.1 200");

            let full: Vec<u8> = reader_l
                .share()
                .iter()
                .zip(reader_f.share())
                .map(|(x, y)| x ^ y)
                .collect();
            assert_eq!(full, b"HTTP/1.1 200:BODY_SECRET\n");
        }

        let (c_l, c_f) = futures::join!(
            conn_l.close(&mut ctx_l, &mut rng_l),
            conn_f.close(&mut ctx_f, &mut rng_f)
        );
        c_l.unwrap();
        c_f.unwrap();
        drop(conn_l);
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn prepared_handshake_h7_and_seq1_outbound_echo_over_rustls() {
        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = certified.cert.pem();
        let cert_der = CertificateDer::from(certified.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.key_pair.serialize_der(),
        ));

        let mut provider = ring::default_provider();
        provider.cipher_suites = vec![
            ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ];
        provider.kx_groups = vec![ring::kx_group::SECP256R1];

        let mut srv_cfg = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        let (srv_io, cli_io) = tokio::io::duplex(64 * 1024);
        let srv_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(srv_io).await.unwrap();
            for expected_msg in [b"SEQ1:secret1\n".as_slice(), b"SEQ2:secret2\n".as_slice()] {
                let mut buf = vec![0u8; 64];
                let mut read = 0usize;
                while !buf[..read].ends_with(b"\n") {
                    let n = tls.read(&mut buf[read..]).await.unwrap();
                    assert!(n > 0);
                    read += n;
                }
                assert_eq!(&buf[..read], expected_msg);
                tls.write_all(b"HTTP/1.1 200 OK\n").await.unwrap();
                tls.flush().await.unwrap();
            }
            tls.shutdown().await.unwrap();
            let mut tail = [0u8; 16];
            let _ = tls.read(&mut tail).await;
        });

        let config = TlsConfig::new("localhost")
            .with_extra_root_pem_bytes(cert_pem.as_bytes())
            .unwrap();
        let (mut ctx_l, mut ctx_f) = test_st_context(48 * 1024 * 1024);
        let mut rng_l = StdRng::seed_from_u64(601);
        let mut rng_f = StdRng::seed_from_u64(602);

        let (prep_l, prep_f) = futures::join!(
            prepare_tls12(Role::Leader, &mut ctx_l, &config, &mut rng_l),
            prepare_tls12(Role::Follower, &mut ctx_f, &config, &mut rng_f),
        );
        let (prep_l, prep_f) = (prep_l.unwrap(), prep_f.unwrap());

        let (conn_l, conn_f) = futures::join!(
            connect_leader_prepared(&mut ctx_l, cli_io, &config, Some(prep_l), &mut rng_l),
            connect_follower_prepared::<tokio::io::DuplexStream, _>(
                &mut ctx_f,
                &config,
                Some(prep_f),
                &mut rng_f
            ),
        );
        let (mut conn_l, mut conn_f) = (conn_l.unwrap(), conn_f.unwrap());

        let s1_l = b"aaaaaaa";
        let s1_f: Vec<u8> = b"secret1".iter().zip(s1_l).map(|(a, b)| a ^ b).collect();
        let s2_l = b"bbbbbbb";
        let s2_f: Vec<u8> = b"secret2".iter().zip(s2_l).map(|(a, b)| a ^ b).collect();

        for (sl, sf, prefix) in [
            (s1_l.as_slice(), s1_f.as_slice(), b"SEQ1:".as_slice()),
            (s2_l.as_slice(), s2_f.as_slice(), b"SEQ2:".as_slice()),
        ] {
            futures::join!(
                async {
                    conn_l
                        .send_application_data(
                            &mut ctx_l,
                            &[
                                PlaintextRun::Public(prefix),
                                PlaintextRun::Shared(sl),
                                PlaintextRun::Public(b"\n"),
                            ],
                            &mut rng_l,
                        )
                        .await
                        .unwrap();
                },
                async {
                    conn_f
                        .send_application_data(
                            &mut ctx_f,
                            &[
                                PlaintextRun::Public(prefix),
                                PlaintextRun::Shared(sf),
                                PlaintextRun::Public(b"\n"),
                            ],
                            &mut rng_f,
                        )
                        .await
                        .unwrap();
                }
            );

            let mut reader_l = RecordReader::new();
            let mut reader_f = RecordReader::new();
            while reader_l.len() < b"HTTP/1.1 200 OK\n".len() {
                let (a, b) = futures::join!(
                    conn_l.read_application_data(&mut ctx_l, &mut reader_l, &mut rng_l),
                    conn_f.read_application_data(&mut ctx_f, &mut reader_f, &mut rng_f)
                );
                assert!(a.unwrap() && b.unwrap());
            }
            let full: Vec<u8> = reader_l
                .share()
                .iter()
                .zip(reader_f.share())
                .map(|(x, y)| x ^ y)
                .collect();
            assert_eq!(full, b"HTTP/1.1 200 OK\n");
        }

        let (c_l, c_f) = futures::join!(
            conn_l.close(&mut ctx_l, &mut rng_l),
            conn_f.close(&mut ctx_f, &mut rng_f)
        );
        c_l.unwrap();
        c_f.unwrap();
        drop(conn_l);
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn prepared_seq1_message_with_h7_sends_immediately() {
        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = certified.cert.pem();
        let cert_der = CertificateDer::from(certified.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.key_pair.serialize_der(),
        ));

        let mut provider = ring::default_provider();
        provider.cipher_suites = vec![
            ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ];
        provider.kx_groups = vec![ring::kx_group::SECP256R1];

        let mut srv_cfg = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        let (srv_io, cli_io) = tokio::io::duplex(64 * 1024);
        let srv_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(srv_io).await.unwrap();
            let mut buf = vec![0u8; 64];
            let mut read = 0usize;
            while !buf[..read].ends_with(b"\n") {
                let n = tls.read(&mut buf[read..]).await.unwrap();
                assert!(n > 0);
                read += n;
            }
            assert_eq!(&buf[..read], b"FAST:secret1\n");
            tls.write_all(b"HTTP/1.1 200 OK\n").await.unwrap();
            tls.flush().await.unwrap();
            tls.shutdown().await.unwrap();
            let mut tail = [0u8; 16];
            let _ = tls.read(&mut tail).await;
        });

        let config = TlsConfig::new("localhost")
            .with_extra_root_pem_bytes(cert_pem.as_bytes())
            .unwrap();
        let (mut ctx_l, mut ctx_f) = test_st_context(48 * 1024 * 1024);
        let mut rng_l = StdRng::seed_from_u64(701);
        let mut rng_f = StdRng::seed_from_u64(702);

        let s_l = b"xxxxxxx";
        let s_f: Vec<u8> = b"secret1".iter().zip(s_l).map(|(a, b)| a ^ b).collect();
        let runs_l = [
            PlaintextRun::Public(b"FAST:"),
            PlaintextRun::Shared(s_l),
            PlaintextRun::Public(b"\n"),
        ];
        let runs_f = [
            PlaintextRun::Public(b"FAST:"),
            PlaintextRun::Shared(&s_f),
            PlaintextRun::Public(b"\n"),
        ];

        let (prep_l, prep_f) = futures::join!(
            prepare_tls12_with_outbound(Role::Leader, &mut ctx_l, &config, Some(&runs_l), &mut rng_l),
            prepare_tls12_with_outbound(
                Role::Follower,
                &mut ctx_f,
                &config,
                Some(&runs_f),
                &mut rng_f
            ),
        );
        let (prep_l, prep_f) = (prep_l.unwrap(), prep_f.unwrap());

        let (conn_l, conn_f) = futures::join!(
            connect_leader_prepared(&mut ctx_l, cli_io, &config, Some(prep_l), &mut rng_l),
            connect_follower_prepared::<tokio::io::DuplexStream, _>(
                &mut ctx_f,
                &config,
                Some(prep_f),
                &mut rng_f
            ),
        );
        let (mut conn_l, mut conn_f) = (conn_l.unwrap(), conn_f.unwrap());

        futures::join!(
            async {
                conn_l
                    .send_application_data(&mut ctx_l, &runs_l, &mut rng_l)
                    .await
                    .unwrap();
            },
            async {
                conn_f
                    .send_application_data(&mut ctx_f, &runs_f, &mut rng_f)
                    .await
                    .unwrap();
            }
        );

        let mut reader_l = RecordReader::new();
        let mut reader_f = RecordReader::new();
        while reader_l.len() < b"HTTP/1.1 200 OK\n".len() {
            let (a, b) = futures::join!(
                conn_l.read_application_data(&mut ctx_l, &mut reader_l, &mut rng_l),
                conn_f.read_application_data(&mut ctx_f, &mut reader_f, &mut rng_f)
            );
            assert!(a.unwrap() && b.unwrap());
        }
        let full: Vec<u8> = reader_l
            .share()
            .iter()
            .zip(reader_f.share())
            .map(|(x, y)| x ^ y)
            .collect();
        assert_eq!(full, b"HTTP/1.1 200 OK\n");

        let (c_l, c_f) = futures::join!(
            conn_l.close(&mut ctx_l, &mut rng_l),
            conn_f.close(&mut ctx_f, &mut rng_f)
        );
        c_l.unwrap();
        c_f.unwrap();
        drop(conn_l);
        srv_task.await.unwrap();
    }
}
