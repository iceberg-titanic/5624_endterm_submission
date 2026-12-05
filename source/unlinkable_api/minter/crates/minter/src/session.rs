//! Lockstep two-party session execution (`Mint`, `Settle`, `Delete`, and
//! section 10.2 key-list monitoring) for the real minter (spec section 8).

// --- TUNABLE PARAMETERS ---
/// Mint is skipped within this safety window before `mintDeadline` (seconds).
const MINT_SAFETY_MARGIN_SECONDS: u64 = 10;
/// Maximum clock skew accepted by Follower on Leader's proposed `expiresAt`.
const MAX_EXPIRY_DRIFT_SECONDS: u64 = 30;
/// Process exit code for the F3 test hook (`--exit-after-create`).
pub const EXIT_AFTER_CREATE_CODE: i32 = 3;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use alloy::primitives::{keccak256, Bytes, Signature, B256, U256};
use alloy::sol_types::Eip712Domain;
use anyhow::{anyhow, bail, ensure, Context as AnyhowContext, Result};
use chain::{Pool, PoolParams, Session, SessionState};
use crypto_box::aead::rand_core::RngCore;
use crypto_box::aead::OsRng;
use joint_tls::Role;
use mpz_common::Context;
use openrouter_mpc::{
    connect_openrouter_for_template, create_key_on_conn, delete_key_on_conn, find_key_on_conn,
    get_key_on_conn, list_all_keys_on_conn,
};
use rand::rngs::StdRng;
use rand::SeedableRng;
use serde::{Deserialize, Serialize};
use tokio_util::compat::TokioAsyncReadCompatExt;
use tracing::{error, info, warn};

use crate::keystore::UnlockedStore;
use crate::peer::{PeerIdentity, PeerMux};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Mint,
    Settle,
    Wait,
    DeleteKeyAndWait,
    DeleteKeyAndForget,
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

pub fn session_name(session_id: B256) -> String {
    hex::encode(session_id)
}

pub fn key_hash_bytes(openrouter_hash: &str) -> B256 {
    match hex::decode(openrouter_hash) {
        Ok(bytes) if bytes.len() == 32 => B256::from_slice(&bytes),
        _ => keccak256(openrouter_hash.as_bytes()),
    }
}

fn fresh_send_rng() -> StdRng {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    StdRng::from_seed(seed)
}

#[derive(Debug, Serialize, Deserialize)]
pub enum LeaderMsg {
    ProposeMint {
        session_id: B256,
        stream_id: u32,
        expires_at: u64,
    },
    ProposeSettle {
        session_id: B256,
        stream_id: u32,
    },
    ProposeDelete {
        session_id: B256,
        stream_id: u32,
    },
    ProposeMonitor {
        stream_id: u32,
    },
    EndPass,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum FollowerMsg {
    AcceptStream {
        stream_id: u32,
    },
    Reject {
        reason: String,
    },
    MintSigned {
        key_hash: B256,
        delivery_b: Vec<u8>,
        signature: Vec<u8>,
    },
    SettleSigned {
        usage: U256,
        signature: Vec<u8>,
    },
    MonitorDone,
    EndPassAck,
}

pub struct RuntimeConfig {
    pub openrouter_host: String,
    pub extra_root_ca_pem: Option<Vec<u8>>,
    pub exit_after_create: bool,
    pub timings_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PhaseTimings {
    pub event: &'static str,
    pub role: &'static str,
    pub session_id: String,
    pub handshake_ms: u64,
    pub x1_ms: Option<u64>,
    pub x2_ms: Option<u64>,
    pub x3_ms: Option<u64>,
    pub tx_ms: Option<u64>,
    pub total_ms: u64,
}

fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

fn append_timing(path: Option<&Path>, record: &PhaseTimings) {
    let Some(path) = path else { return };
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(line) = serde_json::to_string(record) {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{line}");
        }
    }
}

pub struct Runner {
    pub role: Role,
    pub store: Arc<UnlockedStore>,
    pub peer: PeerIdentity,
    pub mux: PeerMux,
    pub pool: Arc<Pool>,
    pub params: PoolParams,
    pub domain: Eip712Domain,
    pub cfg: RuntimeConfig,
    next_stream_id: u32,
}

impl Runner {
    pub fn new(
        role: Role,
        store: Arc<UnlockedStore>,
        peer: PeerIdentity,
        mux: PeerMux,
        pool: Arc<Pool>,
        params: PoolParams,
        cfg: RuntimeConfig,
    ) -> Result<Self> {
        ensure!(
            params.minters.get(store.index as usize) == Some(&store.eth_address()),
            "local minter {} address {} does not match IcebergPool minters[{}]",
            store.index,
            store.eth_address(),
            store.index
        );
        ensure!(
            params.minters.get(peer.index as usize) == Some(&peer.eth_address),
            "peer minter {} address {} does not match IcebergPool minters[{}]",
            peer.index,
            peer.eth_address,
            peer.index
        );
        // Verify share exists for this peer before doing any chain work.
        let _ = store.share_for_peer(peer.index)?;

        let domain = attestation::domain(params.chain_id, pool.address());
        Ok(Self {
            role,
            store,
            peer,
            mux,
            pool,
            params,
            domain,
            cfg,
            next_stream_id: 1,
        })
    }

    fn alloc_stream_id(&mut self) -> u32 {
        let id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.wrapping_add(1).max(1);
        id
    }

    async fn context_for_stream(&self, stream_id: u32) -> Result<Context> {
        let duplex = self.mux.open_stream(stream_id).await?;
        Ok(Context::new_single_threaded(duplex.compat()))
    }

    async fn connect_for_template(
        &self,
        ctx: &mut Context,
        template: &openrouter_http::RequestTemplate,
        m_share: &[u8],
        rng: &mut StdRng,
    ) -> Result<joint_tls::JointTlsConnection<tokio::net::TcpStream>> {
        connect_openrouter_for_template(
            self.role,
            ctx,
            &self.cfg.openrouter_host,
            self.cfg.extra_root_ca_pem.as_deref(),
            template,
            m_share,
            rng,
        )
        .await
    }

    async fn mint_shared(
        &self,
        stream_id: u32,
        session_id: B256,
        cap: u64,
        expires_at: u64,
    ) -> Result<(zeroize::Zeroizing<Vec<u8>>, openrouter_http::KeyInfo, PhaseTimings)> {
        let total_t0 = Instant::now();
        let mut ctx = self.context_for_stream(stream_id).await?;
        let mut rng = fresh_send_rng();
        let m_share = self.store.share_for_peer(self.peer.index)?;
        let name = session_name(session_id);

        let f3_tmpl = openrouter_http::list_keys(&self.cfg.openrouter_host, 0)?;
        let hs_t0 = Instant::now();
        info!(session = %session_id, role = ?self.role, "connecting OpenRouter joint-TLS");
        let mut conn = self.connect_for_template(&mut ctx, &f3_tmpl, m_share, &mut rng).await?;
        let mut handshake_ms = elapsed_ms(hs_t0);
        info!(session = %session_id, handshake_ms, "OpenRouter joint-TLS handshake complete");

        // F3 check: remove an unattested leftover key for this session before creating a new one.
        let (stale, _closed0) =
            find_key_on_conn(&mut conn, &mut ctx, &self.cfg.openrouter_host, m_share, &name, &mut rng)
                .await?;
        drop(conn);
        if let Some(stale) = stale {
            warn!(session = %session_id, "key exists without attestation, deleting it (F3)");
            let del_tmpl = openrouter_http::delete_key(&self.cfg.openrouter_host, &stale.hash)?;
            let hs_del_t0 = Instant::now();
            let mut del_conn = self.connect_for_template(&mut ctx, &del_tmpl, m_share, &mut rng).await?;
            handshake_ms = handshake_ms.saturating_add(elapsed_ms(hs_del_t0));
            delete_key_on_conn(
                &mut del_conn,
                &mut ctx,
                &self.cfg.openrouter_host,
                m_share,
                &stale.hash,
                &mut rng,
            )
            .await?;
            drop(del_conn);
        }

        // Fresh connection per HTTP call so H7 + precomputed seq=1 fit comfortably under Cloudflare limits.
        let x1_tmpl = openrouter_http::create_key(&self.cfg.openrouter_host, &name, cap, expires_at)?;
        let hs2_t0 = Instant::now();
        let mut active_conn = self.connect_for_template(&mut ctx, &x1_tmpl, m_share, &mut rng).await?;
        handshake_ms = handshake_ms.saturating_add(elapsed_ms(hs2_t0));

        let x1_t0 = Instant::now();
        let (resp_share, _closed1) = create_key_on_conn(
            &mut active_conn,
            &mut ctx,
            &self.cfg.openrouter_host,
            m_share,
            &name,
            cap,
            expires_at,
            &mut rng,
        )
        .await?;
        let x1_ms = elapsed_ms(x1_t0);
        drop(active_conn);

        if self.cfg.exit_after_create && self.role == Role::Leader {
            warn!(session = %session_id, "test hook: exiting after create request (F3)");
            std::process::exit(EXIT_AFTER_CREATE_CODE);
        }

        let x2_t0 = Instant::now();
        let observed = {
            let x2_tmpl = openrouter_http::list_keys(&self.cfg.openrouter_host, 0)?;
            let hs3_t0 = Instant::now();
            let mut conn2 = self.connect_for_template(&mut ctx, &x2_tmpl, m_share, &mut rng).await?;
            handshake_ms = handshake_ms.saturating_add(elapsed_ms(hs3_t0));
            let (found, closed2) = find_key_on_conn(
                &mut conn2,
                &mut ctx,
                &self.cfg.openrouter_host,
                m_share,
                &name,
                &mut rng,
            )
            .await?;
            if !closed2 {
                let _ = conn2.close(&mut ctx, &mut rng).await;
            }
            found
        }
        .ok_or_else(|| anyhow!("created key not present in X2 list"))?;
        let x2_ms = elapsed_ms(x2_t0);

        ensure!(
            observed.limit_micro_usd == Some(cap),
            "key limit {:?} differs from session cap {}",
            observed.limit_micro_usd,
            cap
        );
        ensure!(
            observed.expires_at == Some(expires_at),
            "key expiry {:?} differs from requested {}",
            observed.expires_at,
            expires_at
        );
        let timings = PhaseTimings {
            event: "mint",
            role: match self.role {
                Role::Leader => "leader",
                Role::Follower => "follower",
            },
            session_id: format!("{session_id:#x}"),
            handshake_ms,
            x1_ms: Some(x1_ms),
            x2_ms: Some(x2_ms),
            x3_ms: None,
            tx_ms: None,
            total_ms: elapsed_ms(total_t0),
        };
        Ok((resp_share, observed, timings))
    }

    async fn settle_shared(&self, stream_id: u32, session_id: B256) -> Result<(U256, PhaseTimings)> {
        let total_t0 = Instant::now();
        let mut ctx = self.context_for_stream(stream_id).await?;
        let mut rng = fresh_send_rng();
        let m_share = self.store.share_for_peer(self.peer.index)?;
        let name = session_name(session_id);

        let x2_tmpl = openrouter_http::list_keys(&self.cfg.openrouter_host, 0)?;
        let hs_t0 = Instant::now();
        info!(session = %session_id, role = ?self.role, "connecting OpenRouter joint-TLS");
        let mut conn = self.connect_for_template(&mut ctx, &x2_tmpl, m_share, &mut rng).await?;
        let mut handshake_ms = elapsed_ms(hs_t0);
        info!(session = %session_id, handshake_ms, "OpenRouter joint-TLS handshake complete");

        let x2_t0 = Instant::now();
        let (listed, _closed) =
            find_key_on_conn(&mut conn, &mut ctx, &self.cfg.openrouter_host, m_share, &name, &mut rng)
                .await?;
        let x2_ms = elapsed_ms(x2_t0);
        let listed = listed.ok_or_else(|| anyhow!("no key found on OpenRouter for minted session"))?;
        drop(conn);
        let x3_tmpl = openrouter_http::get_key(&self.cfg.openrouter_host, &listed.hash)?;
        let hs2_t0 = Instant::now();
        let mut conn = self.connect_for_template(&mut ctx, &x3_tmpl, m_share, &mut rng).await?;
        handshake_ms = handshake_ms.saturating_add(elapsed_ms(hs2_t0));
        let x3_t0 = Instant::now();
        let info = get_key_on_conn(
            &mut conn,
            &mut ctx,
            &self.cfg.openrouter_host,
            m_share,
            &listed.hash,
            &mut rng,
        )
        .await?;
        let x3_ms = elapsed_ms(x3_t0);
        let _ = conn.close(&mut ctx, &mut rng).await;
        let timings = PhaseTimings {
            event: "settle",
            role: match self.role {
                Role::Leader => "leader",
                Role::Follower => "follower",
            },
            session_id: format!("{session_id:#x}"),
            handshake_ms,
            x1_ms: None,
            x2_ms: Some(x2_ms),
            x3_ms: Some(x3_ms),
            tx_ms: None,
            total_ms: elapsed_ms(total_t0),
        };
        Ok((U256::from(info.usage_micro_usd), timings))
    }

    async fn delete_shared(&self, stream_id: u32, session_id: B256) -> Result<()> {
        let mut ctx = self.context_for_stream(stream_id).await?;
        let mut rng = fresh_send_rng();
        let m_share = self.store.share_for_peer(self.peer.index)?;
        let name = session_name(session_id);

        let list_tmpl = openrouter_http::list_keys(&self.cfg.openrouter_host, 0)?;
        info!(role = ?self.role, stream_id, "monitor connecting OpenRouter joint-TLS");
        let mut conn = self.connect_for_template(&mut ctx, &list_tmpl, m_share, &mut rng).await?;
        info!(role = ?self.role, stream_id, "monitor joint-TLS handshake complete");
        let (stale, _closed) =
            find_key_on_conn(&mut conn, &mut ctx, &self.cfg.openrouter_host, m_share, &name, &mut rng)
                .await?;
        drop(conn);
        if let Some(stale) = stale {
            let del_tmpl = openrouter_http::delete_key(&self.cfg.openrouter_host, &stale.hash)?;
            let mut del_conn = self.connect_for_template(&mut ctx, &del_tmpl, m_share, &mut rng).await?;
            delete_key_on_conn(
                &mut del_conn,
                &mut ctx,
                &self.cfg.openrouter_host,
                m_share,
                &stale.hash,
                &mut rng,
            )
            .await?;
            let _ = del_conn.close(&mut ctx, &mut rng).await;
            info!(session = %session_id, "deleted key of unminted session");
        }
        Ok(())
    }

    async fn monitor_shared(&self, stream_id: u32) -> Result<()> {
        let mut ctx = self.context_for_stream(stream_id).await?;
        let mut rng = fresh_send_rng();
        let m_share = self.store.share_for_peer(self.peer.index)?;

        let list_tmpl = openrouter_http::list_keys(&self.cfg.openrouter_host, 0)?;
        info!(role = ?self.role, stream_id, "monitor connecting OpenRouter joint-TLS");
        let mut conn = self.connect_for_template(&mut ctx, &list_tmpl, m_share, &mut rng).await?;
        info!(role = ?self.role, stream_id, "monitor joint-TLS handshake complete");
        let keys =
            list_all_keys_on_conn(&mut conn, &mut ctx, &self.cfg.openrouter_host, m_share, &mut rng)
                .await?;
        let _ = conn.close(&mut ctx, &mut rng).await;

        let head = self.pool.head().await?;
        let mint_window = self.params.mint_deadline_seconds;
        for key in keys {
            let parsed_id = hex::decode(&key.name)
                .ok()
                .filter(|b| b.len() == 32)
                .map(|b| B256::from_slice(&b));
            let Some(session_id) = parsed_id else {
                error!(
                    key_hash = %key.hash,
                    key_name = %key.name,
                    "SECURITY ALERT (spec 10.2): OpenRouter key does not correspond to a protocol session"
                );
                continue;
            };
            let sess = self.pool.session(session_id).await?;
            if sess.state == SessionState::None {
                error!(
                    session = %session_id,
                    key_hash = %key.hash,
                    "SECURITY ALERT (spec 10.2): OpenRouter key exists for unknown on-chain session"
                );
                continue;
            }
            if sess.state == SessionState::Requested
                && head.timestamp <= sess.requested_at.saturating_add(mint_window)
            {
                // Might be mid-mint F3; still check cap bound below.
            }
            match key.limit_micro_usd {
                Some(lim) if U256::from(lim) <= sess.cap => {}
                other => {
                    error!(
                        session = %session_id,
                        key_hash = %key.hash,
                        limit = ?other,
                        cap = %sess.cap,
                        "SECURITY ALERT (spec 10.2): OpenRouter key limit violates on-chain cap"
                    );
                }
            }
        }
        Ok(())
    }

    pub async fn leader_process_session(
        &mut self,
        session_id: B256,
        now: u64,
    ) -> Result<bool> {
        ensure!(self.role == Role::Leader, "only Leader initiates session RPC");
        let session = self.pool.session(session_id).await?;
        match decide(&session, now, &self.params) {
            Action::Wait => Ok(false),
            Action::Forget => Ok(true),
            Action::Mint => {
                // The key may spend only what is left after the minters' fee (paid out of the cap at settle).
                let cap = self.params.key_limit(session.cap).ok_or_else(|| anyhow!("cap leaves no budget after the fees"))?;
                let expires_at = now + self.params.session_lifetime_seconds;
                let stream_id = self.alloc_stream_id();
                self.mux
                    .send_control(&LeaderMsg::ProposeMint {
                        session_id,
                        stream_id,
                        expires_at,
                    })
                    .await?;
                match self.mux.recv_control::<FollowerMsg>().await? {
                    FollowerMsg::AcceptStream { stream_id: ack } if ack == stream_id => {}
                    FollowerMsg::Reject { reason } => bail!("follower rejected mint: {reason}"),
                    _ => bail!("unexpected follower response to ProposeMint"),
                }

                let op_t0 = Instant::now();
                let (resp_share, observed, mut timings) =
                    self.mint_shared(stream_id, session_id, cap, expires_at).await?;
                let key_hash = key_hash_bytes(&observed.hash);
                let digest = attestation::mint_digest(
                    &self.domain,
                    session_id,
                    key_hash,
                    session.cap,
                    expires_at,
                );

                let (f_key_hash, delivery_b, sig_f) =
                    match self.mux.recv_control::<FollowerMsg>().await? {
                        FollowerMsg::MintSigned {
                            key_hash,
                            delivery_b,
                            signature,
                        } => (key_hash, delivery_b, signature),
                        FollowerMsg::Reject { reason } => {
                            bail!("follower aborted mint sign: {reason}")
                        }
                        _ => bail!("expected MintSigned from follower"),
                    };
                ensure!(f_key_hash == key_hash, "follower key_hash mismatch");
                verify_peer_sig(digest, &sig_f, self.peer.eth_address)?;

                let delivery_a = delivery::seal_share(
                    &session.delivery_public_key,
                    0,
                    &session_id.0,
                    &resp_share,
                )?;
                let sig_l = attestation::sign(&self.store.eth_signer, digest)?;
                let tx_t0 = Instant::now();
                let tx = self
                    .pool
                    .attest_mint(
                        session_id,
                        key_hash,
                        expires_at,
                        vec![Bytes::copy_from_slice(&sig_l), Bytes::copy_from_slice(&sig_f)],
                        delivery_a.into(),
                        delivery_b.into(),
                    )
                    .await
                    .context("attestMint")?;
                let tx_ms = elapsed_ms(tx_t0);
                timings.tx_ms = Some(tx_ms);
                timings.total_ms = elapsed_ms(op_t0);
                append_timing(self.cfg.timings_file.as_deref(), &timings);
                info!(
                    session = %session_id,
                    %tx,
                    expires_at,
                    handshake_ms = timings.handshake_ms,
                    x1_ms = ?timings.x1_ms,
                    x2_ms = ?timings.x2_ms,
                    tx_ms,
                    total_ms = timings.total_ms,
                    "minted (2PC)"
                );
                Ok(false)
            }
            Action::Settle => {
                let op_t0 = Instant::now();
                let stream_id = self.alloc_stream_id();
                self.mux
                    .send_control(&LeaderMsg::ProposeSettle {
                        session_id,
                        stream_id,
                    })
                    .await?;
                match self.mux.recv_control::<FollowerMsg>().await? {
                    FollowerMsg::AcceptStream { stream_id: ack } if ack == stream_id => {}
                    FollowerMsg::Reject { reason } => bail!("follower rejected settle: {reason}"),
                    _ => bail!("unexpected follower response to ProposeSettle"),
                }

                let (usage, mut timings) = self.settle_shared(stream_id, session_id).await?;
                let digest = attestation::usage_digest(&self.domain, session_id, usage);

                let (f_usage, sig_f) = match self.mux.recv_control::<FollowerMsg>().await? {
                    FollowerMsg::SettleSigned { usage, signature } => (usage, signature),
                    FollowerMsg::Reject { reason } => {
                        bail!("follower aborted settle sign: {reason}")
                    }
                    _ => bail!("expected SettleSigned from follower"),
                };
                ensure!(f_usage == usage, "follower usage mismatch");
                verify_peer_sig(digest, &sig_f, self.peer.eth_address)?;

                let sig_l = attestation::sign(&self.store.eth_signer, digest)?;
                let tx_t0 = Instant::now();
                let tx = self
                    .pool
                    .settle(
                        session_id,
                        usage,
                        vec![Bytes::copy_from_slice(&sig_l), Bytes::copy_from_slice(&sig_f)],
                    )
                    .await
                    .context("settle")?;
                let tx_ms = elapsed_ms(tx_t0);
                timings.tx_ms = Some(tx_ms);
                timings.total_ms = elapsed_ms(op_t0);
                append_timing(self.cfg.timings_file.as_deref(), &timings);
                info!(
                    session = %session_id,
                    %tx,
                    %usage,
                    handshake_ms = timings.handshake_ms,
                    x2_ms = ?timings.x2_ms,
                    x3_ms = ?timings.x3_ms,
                    tx_ms,
                    total_ms = timings.total_ms,
                    "settled (2PC)"
                );
                Ok(true)
            }
            act @ (Action::DeleteKeyAndWait | Action::DeleteKeyAndForget) => {
                let stream_id = self.alloc_stream_id();
                self.mux
                    .send_control(&LeaderMsg::ProposeDelete {
                        session_id,
                        stream_id,
                    })
                    .await?;
                match self.mux.recv_control::<FollowerMsg>().await? {
                    FollowerMsg::AcceptStream { stream_id: ack } if ack == stream_id => {}
                    FollowerMsg::Reject { reason } => bail!("follower rejected delete: {reason}"),
                    _ => bail!("unexpected follower response to ProposeDelete"),
                }
                self.delete_shared(stream_id, session_id).await?;
                Ok(act == Action::DeleteKeyAndForget)
            }
        }
    }

    pub async fn leader_monitor(&mut self) -> Result<()> {
        ensure!(self.role == Role::Leader, "only Leader initiates monitor");
        let stream_id = self.alloc_stream_id();
        self.mux
            .send_control(&LeaderMsg::ProposeMonitor { stream_id })
            .await?;
        match self.mux.recv_control::<FollowerMsg>().await? {
            FollowerMsg::AcceptStream { stream_id: ack } if ack == stream_id => {}
            FollowerMsg::Reject { reason } => bail!("follower rejected monitor: {reason}"),
            _ => bail!("unexpected response to ProposeMonitor"),
        }
        self.monitor_shared(stream_id).await?;
        match self.mux.recv_control::<FollowerMsg>().await? {
            FollowerMsg::MonitorDone => Ok(()),
            _ => bail!("expected MonitorDone from follower"),
        }
    }

    pub async fn leader_end_pass(&self) -> Result<()> {
        self.mux.send_control(&LeaderMsg::EndPass).await?;
        match self.mux.recv_control::<FollowerMsg>().await? {
            FollowerMsg::EndPassAck => Ok(()),
            _ => bail!("expected EndPassAck from follower"),
        }
    }

    /// Runs the Follower event loop until `EndPass` (`stop_on_end_pass = true`)
    /// or disconnect/error.
    pub async fn follower_loop(&self, stop_on_end_pass: bool) -> Result<()> {
        ensure!(self.role == Role::Follower, "expected Follower role");
        loop {
            match self.mux.recv_control::<LeaderMsg>().await? {
                LeaderMsg::EndPass => {
                    self.mux.send_control(&FollowerMsg::EndPassAck).await?;
                    if stop_on_end_pass {
                        return Ok(());
                    }
                }
                LeaderMsg::ProposeMint {
                    session_id,
                    stream_id,
                    expires_at,
                } => {
                    let head = self.pool.head().await?;
                    let session = self.pool.session(session_id).await?;
                    if decide(&session, head.timestamp, &self.params) != Action::Mint {
                        let _ = self
                            .mux
                            .send_control(&FollowerMsg::Reject {
                                reason: "on-chain session not in Mint state".into(),
                            })
                            .await;
                        continue;
                    }
                    let expected_exp = head.timestamp.saturating_add(self.params.session_lifetime_seconds);
                    if expires_at.abs_diff(expected_exp) > MAX_EXPIRY_DRIFT_SECONDS {
                        let _ = self
                            .mux
                            .send_control(&FollowerMsg::Reject {
                                reason: "proposed expiresAt drifts too far from local clock".into(),
                            })
                            .await;
                        continue;
                    }
                    let cap = match self.params.key_limit(session.cap) {
                        Some(c) => c,
                        None => {
                            let _ = self
                                .mux
                                .send_control(&FollowerMsg::Reject {
                                    reason: "cap leaves no budget after the fees".into(),
                                })
                                .await;
                            continue;
                        }
                    };
                    self.mux
                        .send_control(&FollowerMsg::AcceptStream { stream_id })
                        .await?;
                    let (resp_share, observed, timings) =
                        self.mint_shared(stream_id, session_id, cap, expires_at).await?;
                    append_timing(self.cfg.timings_file.as_deref(), &timings);
                    let key_hash = key_hash_bytes(&observed.hash);
                    let digest = attestation::mint_digest(
                        &self.domain,
                        session_id,
                        key_hash,
                        session.cap,
                        expires_at,
                    );
                    let delivery_b = delivery::seal_share(
                        &session.delivery_public_key,
                        1,
                        &session_id.0,
                        &resp_share,
                    )?;
                    let sig = attestation::sign(&self.store.eth_signer, digest)?;
                    self.mux
                        .send_control(&FollowerMsg::MintSigned {
                            key_hash,
                            delivery_b,
                            signature: sig.to_vec(),
                        })
                        .await?;
                }
                LeaderMsg::ProposeSettle {
                    session_id,
                    stream_id,
                } => {
                    let head = self.pool.head().await?;
                    let session = self.pool.session(session_id).await?;
                    if decide(&session, head.timestamp, &self.params) != Action::Settle {
                        let _ = self
                            .mux
                            .send_control(&FollowerMsg::Reject {
                                reason: "on-chain session not in Settle state".into(),
                            })
                            .await;
                        continue;
                    }
                    self.mux
                        .send_control(&FollowerMsg::AcceptStream { stream_id })
                        .await?;
                    let (usage, timings) = self.settle_shared(stream_id, session_id).await?;
                    append_timing(self.cfg.timings_file.as_deref(), &timings);
                    let digest = attestation::usage_digest(&self.domain, session_id, usage);
                    let sig = attestation::sign(&self.store.eth_signer, digest)?;
                    self.mux
                        .send_control(&FollowerMsg::SettleSigned {
                            usage,
                            signature: sig.to_vec(),
                        })
                        .await?;
                }
                LeaderMsg::ProposeDelete {
                    session_id,
                    stream_id,
                } => {
                    let head = self.pool.head().await?;
                    let session = self.pool.session(session_id).await?;
                    let act = decide(&session, head.timestamp, &self.params);
                    if act != Action::DeleteKeyAndWait && act != Action::DeleteKeyAndForget {
                        let _ = self
                            .mux
                            .send_control(&FollowerMsg::Reject {
                                reason: "on-chain session not eligible for key delete".into(),
                            })
                            .await;
                        continue;
                    }
                    self.mux
                        .send_control(&FollowerMsg::AcceptStream { stream_id })
                        .await?;
                    self.delete_shared(stream_id, session_id).await?;
                }
                LeaderMsg::ProposeMonitor { stream_id } => {
                    self.mux
                        .send_control(&FollowerMsg::AcceptStream { stream_id })
                        .await?;
                    self.monitor_shared(stream_id).await?;
                    self.mux.send_control(&FollowerMsg::MonitorDone).await?;
                }
            }
        }
    }
}

fn verify_peer_sig(digest: B256, raw_sig: &[u8], expected_addr: alloy::primitives::Address) -> Result<()> {
    let sig = Signature::try_from(raw_sig).map_err(|_| anyhow!("invalid peer EIP-712 signature length"))?;
    let recovered = sig
        .recover_address_from_prehash(&digest)
        .map_err(|_| anyhow!("peer EIP-712 signature recovery failed"))?;
    ensure!(
        recovered == expected_addr,
        "peer signature signer {recovered} != expected {expected_addr}"
    );
    Ok(())
}
