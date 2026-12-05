//! Two-party OpenRouter HTTP client over joint TLS 1.2 (milestone M4,
//! spec section 7.7).
//!
//! Sends requests split around the secret-shared management key (`m_L ^ m_F`)
//! without ever assembling the management key, enforces rule R2 on `X1`
//! (opening only the 12-byte `HTTP/1.1 2xx` status prefix and returning each
//! minter's XOR share of the full response), and opens `X2`, `X3`, and `DELETE`
//! responses for metadata and cleanup.

// --- TUNABLE PARAMETERS ---
/// Default TLS port when `host` omits an explicit `:port`.
const DEFAULT_PORT: u16 = 443;
/// Entries per page of `GET /api/v1/keys` (OpenRouter and the mock both use 100).
const LIST_PAGE_SIZE: usize = 100;
/// Upper bound on pages scanned while searching for a session key.
const MAX_LIST_PAGES: usize = 1_000;
/// Maximum wall-clock time allowed for one HTTP request/response exchange over 2PC.
const EXCHANGE_TIMEOUT_SECONDS: u64 = 900;
/// Maximum wall-clock time allowed for offline TLS preprocessing before TCP connect.
const PREPROCESS_TIMEOUT_SECONDS: u64 = 1200;

use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context as AnyhowContext, Result};
use joint_tls::{
    connect_follower_prepared, connect_leader_prepared, prepare_tls12_with_outbound,
    JointTlsConnection, PlaintextRun, RecordReader, Role, TlsConfig, MAX_TLS_PLAINTEXT_LEN,
};
use mpz_common::Context;
use openrouter_http::{
    check_status_prefix, parse_deleted, parse_key, parse_key_list, parse_response, KeyInfo,
    RequestTemplate, Response, STATUS_PREFIX_LEN,
};
use rand::CryptoRng;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use zeroize::Zeroizing;

/// Splits `host[:port]` into `(server_name, host_port)` suitable for `TlsConfig`
/// and TCP connect.
pub fn split_host_port(host: &str) -> (&str, String) {
    match host.rsplit_once(':') {
        Some((name, port)) if port.parse::<u16>().is_ok() => (name, host.to_string()),
        _ => (host, format!("{host}:{DEFAULT_PORT}")),
    }
}

/// Establishes a joint TLS 1.2 connection to `openrouter_host` as `role`.
/// Leader dials `openrouter_host` over TCP; Follower passes `None` for the
/// server address.
pub async fn connect_openrouter<R: CryptoRng + ?Sized>(
    role: Role,
    ctx: &mut Context,
    openrouter_host: &str,
    extra_root_ca_pem: Option<&[u8]>,
    rng: &mut R,
) -> Result<JointTlsConnection<TcpStream>> {
    connect_openrouter_inner(role, ctx, openrouter_host, extra_root_ca_pem, None, rng).await
}

/// Variant of [`connect_openrouter`] that precomputes the first outbound HTTP request
/// (`template`) alongside `ClientFinished` so Leader writes it immediately after `H7`.
pub async fn connect_openrouter_for_template<R: CryptoRng + ?Sized>(
    role: Role,
    ctx: &mut Context,
    openrouter_host: &str,
    extra_root_ca_pem: Option<&[u8]>,
    template: &RequestTemplate,
    management_key_share: &[u8],
    rng: &mut R,
) -> Result<JointTlsConnection<TcpStream>> {
    let total = template.before_key().len() + management_key_share.len() + template.after_key().len();
    ensure!(
        total <= MAX_TLS_PLAINTEXT_LEN,
        "HTTP request exceeds single 16 KiB TLS plaintext record ({total} bytes)"
    );
    let runs = [
        PlaintextRun::Public(template.before_key()),
        PlaintextRun::Shared(management_key_share),
        PlaintextRun::Public(template.after_key()),
    ];
    connect_openrouter_inner(role, ctx, openrouter_host, extra_root_ca_pem, Some(&runs), rng).await
}

async fn connect_openrouter_inner<R: CryptoRng + ?Sized>(
    role: Role,
    ctx: &mut Context,
    openrouter_host: &str,
    extra_root_ca_pem: Option<&[u8]>,
    first_outbound: Option<&[PlaintextRun<'_>]>,
    rng: &mut R,
) -> Result<JointTlsConnection<TcpStream>> {
    let (server_name, addr) = split_host_port(openrouter_host);
    let mut cfg = TlsConfig::new(server_name);
    if let Some(pem) = extra_root_ca_pem {
        cfg = cfg.with_extra_root_pem_bytes(pem)?;
    }
    let prepared = timeout(
        Duration::from_secs(PREPROCESS_TIMEOUT_SECONDS),
        prepare_tls12_with_outbound(role, ctx, &cfg, first_outbound, rng),
    )
    .await
    .context("offline joint-TLS preprocessing timed out")??;
    let conn = match role {
        Role::Leader => {
            let stream = timeout(
                Duration::from_secs(EXCHANGE_TIMEOUT_SECONDS),
                TcpStream::connect(&addr),
            )
            .await
            .context("TCP connect to OpenRouter timed out")?
            .with_context(|| format!("TCP connect to {addr}"))?;
            timeout(
                Duration::from_secs(EXCHANGE_TIMEOUT_SECONDS),
                connect_leader_prepared(ctx, stream, &cfg, Some(prepared), rng),
            )
            .await
            .context("joint-TLS leader handshake timed out")??
        }
        Role::Follower => timeout(
            Duration::from_secs(EXCHANGE_TIMEOUT_SECONDS),
            connect_follower_prepared(ctx, &cfg, Some(prepared), rng),
        )
        .await
        .context("joint-TLS follower handshake timed out")??,
    };
    Ok(conn)
}

async fn send_template<S, R>(
    conn: &mut JointTlsConnection<S>,
    ctx: &mut Context,
    template: &RequestTemplate,
    management_key_share: &[u8],
    rng: &mut R,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
{
    let total = template.before_key().len() + management_key_share.len() + template.after_key().len();
    ensure!(
        total <= MAX_TLS_PLAINTEXT_LEN,
        "HTTP request exceeds single 16 KiB TLS plaintext record ({total} bytes)"
    );
    let runs = [
        PlaintextRun::Public(template.before_key()),
        PlaintextRun::Shared(management_key_share),
        PlaintextRun::Public(template.after_key()),
    ];
    timeout(
        Duration::from_secs(EXCHANGE_TIMEOUT_SECONDS),
        conn.send_application_data(ctx, &runs, rng),
    )
    .await
    .context("sending joint-TLS HTTP request timed out")??;
    Ok(())
}

/// X1 (`POST /api/v1/keys`) over an existing `JointTlsConnection`.
///
/// Rule R2: opens ONLY the first 12 bytes (`HTTP/1.1 2xx`), verifies status
/// `200` or `201`, and returns this minter's XOR share of the entire raw HTTP
/// response (never the assembled response).
pub async fn create_key_on_conn<S, R>(
    conn: &mut JointTlsConnection<S>,
    ctx: &mut Context,
    host: &str,
    management_key_share: &[u8],
    name: &str,
    limit_micro_usd: u64,
    expires_at_unix: u64,
    rng: &mut R,
) -> Result<(Zeroizing<Vec<u8>>, bool /* server_closed */)>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
{
    let template = openrouter_http::create_key(host, name, limit_micro_usd, expires_at_unix)?;
    send_template(conn, ctx, &template, management_key_share, rng).await?;

    let mut reader = RecordReader::new();
    let mut checked_status = false;
    let mut server_closed = false;

    loop {
        let more = timeout(
            Duration::from_secs(EXCHANGE_TIMEOUT_SECONDS),
            conn.read_application_data(ctx, &mut reader, rng),
        )
        .await
        .context("reading X1 response timed out")??;

        if !more {
            server_closed = true;
            break;
        }

        if !checked_status && reader.len() >= STATUS_PREFIX_LEN {
            let prefix = conn
                .open_range(ctx, reader.share(), 0..STATUS_PREFIX_LEN)
                .await?;
            check_status_prefix(&prefix).context("X1 create request rejected by OpenRouter")?;
            checked_status = true;
        }

        if checked_status && conn.is_http_response_complete(ctx, &reader).await? {
            break;
        }
    }

    ensure!(
        checked_status,
        "X1 response ended before 12-byte status prefix ({} bytes)",
        reader.len()
    );
    Ok((reader.into_share(), server_closed))
}

async fn exchange_opened<S, R>(
    conn: &mut JointTlsConnection<S>,
    ctx: &mut Context,
    template: &RequestTemplate,
    management_key_share: &[u8],
    rng: &mut R,
) -> Result<(Response, bool /* server_closed */)>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
{
    send_template(conn, ctx, template, management_key_share, rng).await?;

    let mut reader = RecordReader::new();
    let mut opened = Vec::new();
    let mut opened_len = 0usize;

    loop {
        let more = timeout(
            Duration::from_secs(EXCHANGE_TIMEOUT_SECONDS),
            conn.read_application_data(ctx, &mut reader, rng),
        )
        .await
        .context("reading HTTP response timed out")??;

        if !more {
            let parsed = parse_response(&opened)?
                .ok_or_else(|| anyhow!("server closed connection mid-HTTP response"))?;
            return Ok((parsed, true));
        }

        let new_len = reader.len();
        if new_len > opened_len {
            let chunk = conn
                .open_range(ctx, reader.share(), opened_len..new_len)
                .await?;
            opened.extend_from_slice(&chunk);
            opened_len = new_len;
        }

        if let Some(parsed) = parse_response(&opened)? {
            return Ok((parsed, false));
        }
    }
}

fn require_ok(response: &Response, action: &str) -> Result<()> {
    if response.status != 200 {
        bail!("{action}: HTTP status {}", response.status);
    }
    Ok(())
}

/// Lists up to `MAX_LIST_PAGES` pages (`X2`) on `conn`, returning the key named
/// `name` (expired keys included) if present.
pub async fn find_key_on_conn<S, R>(
    conn: &mut JointTlsConnection<S>,
    ctx: &mut Context,
    host: &str,
    management_key_share: &[u8],
    name: &str,
    rng: &mut R,
) -> Result<(Option<KeyInfo>, bool /* server_closed */)>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
{
    for page in 0..MAX_LIST_PAGES {
        let template = openrouter_http::list_keys(host, page * LIST_PAGE_SIZE)?;
        let (response, closed) =
            exchange_opened(conn, ctx, &template, management_key_share, rng).await?;
        require_ok(&response, "X2 list keys")?;
        let entries = parse_key_list(&response.body)?;
        let count = entries.len();
        if let Some(found) = entries.into_iter().find(|entry| entry.name == name) {
            return Ok((Some(found), closed));
        }
        if count < LIST_PAGE_SIZE {
            return Ok((None, closed));
        }
        if closed {
            bail!("server closed connection after partial X2 key list page {page}");
        }
    }
    bail!("key list did not end after {MAX_LIST_PAGES} pages")
}

/// Lists all keys across pages (`X2`) on `conn` (used by §10.2 monitoring).
pub async fn list_all_keys_on_conn<S, R>(
    conn: &mut JointTlsConnection<S>,
    ctx: &mut Context,
    host: &str,
    management_key_share: &[u8],
    rng: &mut R,
) -> Result<Vec<KeyInfo>>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
{
    let mut all = Vec::new();
    for page in 0..MAX_LIST_PAGES {
        let template = openrouter_http::list_keys(host, page * LIST_PAGE_SIZE)?;
        let (response, closed) =
            exchange_opened(conn, ctx, &template, management_key_share, rng).await?;
        require_ok(&response, "list keys")?;
        let entries = parse_key_list(&response.body)?;
        let count = entries.len();
        all.extend(entries);
        if count < LIST_PAGE_SIZE {
            return Ok(all);
        }
        if closed {
            bail!("server closed connection after partial key list page {page}");
        }
    }
    bail!("key list did not end after {MAX_LIST_PAGES} pages")
}

/// X3 (`GET /api/v1/keys/{hash}`) on `conn`.
pub async fn get_key_on_conn<S, R>(
    conn: &mut JointTlsConnection<S>,
    ctx: &mut Context,
    host: &str,
    management_key_share: &[u8],
    hash: &str,
    rng: &mut R,
) -> Result<KeyInfo>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
{
    let template = openrouter_http::get_key(host, hash)?;
    let (response, _) = exchange_opened(conn, ctx, &template, management_key_share, rng).await?;
    require_ok(&response, "X3 get key")?;
    Ok(parse_key(&response.body)?)
}

/// Deletes a key by hash (`DELETE /api/v1/keys/{hash}`, F3 recovery and
/// cancelled sessions) on `conn`.
pub async fn delete_key_on_conn<S, R>(
    conn: &mut JointTlsConnection<S>,
    ctx: &mut Context,
    host: &str,
    management_key_share: &[u8],
    hash: &str,
    rng: &mut R,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
{
    let template = openrouter_http::delete_key(host, hash)?;
    let (response, _) = exchange_opened(conn, ctx, &template, management_key_share, rng).await?;
    require_ok(&response, "delete key")?;
    ensure!(parse_deleted(&response.body)?, "OpenRouter did not delete the key");
    Ok(())
}

/// Runs `X1` (`create_key`) followed by `X2` (`find_key`) on the SAME joint TLS
/// connection (spec section 7.7). Opens only `0..12` on `X1`.
pub async fn mint_and_find_key<R: CryptoRng + ?Sized>(
    role: Role,
    ctx: &mut Context,
    openrouter_host: &str,
    extra_root_ca_pem: Option<&[u8]>,
    management_key_share: &[u8],
    name: &str,
    limit_micro_usd: u64,
    expires_at_unix: u64,
    rng: &mut R,
) -> Result<(Zeroizing<Vec<u8>>, KeyInfo)> {
    let tmpl = openrouter_http::create_key(openrouter_host, name, limit_micro_usd, expires_at_unix)?;
    let mut conn = connect_openrouter_for_template(
        role,
        ctx,
        openrouter_host,
        extra_root_ca_pem,
        &tmpl,
        management_key_share,
        rng,
    )
    .await?;
    let (resp_share, closed) = create_key_on_conn(
        &mut conn,
        ctx,
        openrouter_host,
        management_key_share,
        name,
        limit_micro_usd,
        expires_at_unix,
        rng,
    )
    .await?;

    let info = if !closed {
        let (found, closed2) =
            find_key_on_conn(&mut conn, ctx, openrouter_host, management_key_share, name, rng)
                .await?;
        if !closed2 {
            let _ = conn.close(ctx, rng).await;
        }
        found
    } else {
        // Server requested connection close after X1; reconnect for X2.
        let mut conn2 =
            connect_openrouter(role, ctx, openrouter_host, extra_root_ca_pem, rng).await?;
        let (found, closed2) =
            find_key_on_conn(&mut conn2, ctx, openrouter_host, management_key_share, name, rng)
                .await?;
        if !closed2 {
            let _ = conn2.close(ctx, rng).await;
        }
        found
    };

    let info = info.ok_or_else(|| anyhow!("created key {name} not found in X2 list"))?;
    Ok((resp_share, info))
}
