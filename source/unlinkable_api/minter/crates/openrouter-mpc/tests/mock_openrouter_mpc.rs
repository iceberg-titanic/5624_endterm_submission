//! M4 acceptance tests against `mock-openrouter` (both standard
//! `Content-Length` responses and `--chunked-responses`).

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crypto_box::SecretKey;
use joint_tls::Role;
use mpz_common::Context;
use openrouter_http::parse_response;
use openrouter_mpc::{
    connect_openrouter, delete_key_on_conn, find_key_on_conn, get_key_on_conn, mint_and_find_key,
};
use rand::SeedableRng;
use rand::rngs::StdRng;
use rand_08::rngs::OsRng;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_util::compat::TokioAsyncReadCompatExt;
use zeroize::Zeroizing;

const MGMT_KEY: &str = "sk-or-v1-test-mgmt-m4-0123456789abcdef0123456789abcdef";

struct MockProcess {
    child: Child,
    addr: String,
    cert_pem: Vec<u8>,
    temp_dir: PathBuf,
}

impl Drop for MockProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.temp_dir);
    }
}

fn mock_bin_path() -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    let dir = exe.parent().and_then(|p| p.parent()).expect("target debug dir");
    let name = format!("mock-openrouter{}", std::env::consts::EXE_SUFFIX);
    let candidate = dir.join(&name);
    assert!(
        candidate.exists(),
        "build mock-openrouter first ({} not found)",
        candidate.display()
    );
    candidate
}

fn spawn_mock(chunked: bool) -> MockProcess {
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let temp_dir = std::env::temp_dir().join(format!(
        "iceberg_m4_{}_{}_{}",
        std::process::id(),
        chunked,
        uniq
    ));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let cert_path = temp_dir.join("cert.pem");

    let mut cmd = Command::new(mock_bin_path());
    cmd.args([
        "--listen",
        "127.0.0.1:0",
        "--cert-out",
        cert_path.to_str().unwrap(),
    ])
    .env("MOCK_MANAGEMENT_KEY", MGMT_KEY)
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit());
    if chunked {
        cmd.arg("--chunked-responses");
    }

    let mut child = cmd.spawn().expect("spawn mock-openrouter");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read listening line");
    let addr = line
        .trim()
        .rsplit("https://")
        .next()
        .expect("listening url")
        .to_string();
    let cert_pem = std::fs::read(&cert_path).expect("read cert.pem");

    MockProcess {
        child,
        addr,
        cert_pem,
        temp_dir,
    }
}

fn split_mgmt_shares(seed: u64) -> (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>) {
    use rand::Rng;
    let raw = MGMT_KEY.as_bytes();
    let mut rng = StdRng::seed_from_u64(seed);
    let mut share_l = Zeroizing::new(vec![0u8; raw.len()]);
    rng.fill_bytes(&mut share_l);
    let share_f = Zeroizing::new(
        raw.iter()
            .zip(share_l.iter())
            .map(|(a, b)| a ^ b)
            .collect(),
    );
    (share_l, share_f)
}

async fn tcp_pair() -> (Context, Context) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (a, b) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let s_l = a.unwrap();
    let (s_f, _) = b.unwrap();
    (
        Context::new_single_threaded(s_l.compat()),
        Context::new_single_threaded(s_f.compat()),
    )
}

async fn set_mock_usage(addr: &str, cert_pem: &[u8], hash: &str, usd: f64) {
    let mut roots = RootCertStore::empty();
    let mut rd = cert_pem;
    for cert in rustls_pemfile::certs(&mut rd) {
        roots.add(cert.unwrap()).unwrap();
    }
    let cfg = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = TlsConnector::from(cfg);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let sni = ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(sni, tcp).await.unwrap();
    let body = format!("{{\"usage\":{usd}}}");
    let req = format!(
        "POST /__mock/keys/{hash}/usage HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    let mut resp = Vec::new();
    tls.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 200"), "usage hook failed: {text}");
}

fn unseal_and_reconstruct(
    dpk_sk: &SecretKey,
    session_id: &[u8; 32],
    sealed_a: &[u8],
    sealed_b: &[u8],
) -> String {
    let p_a = dpk_sk.unseal(sealed_a).expect("unseal A");
    let p_b = dpk_sk.unseal(sealed_b).expect("unseal B");
    assert_eq!(p_a[0], delivery::VERSION);
    assert_eq!(p_a[1], 0);
    assert_eq!(&p_a[2..34], session_id);
    assert_eq!(p_b[0], delivery::VERSION);
    assert_eq!(p_b[1], 1);
    assert_eq!(&p_b[2..34], session_id);
    let share_a = &p_a[delivery::HEADER_LEN..];
    let share_b = &p_b[delivery::HEADER_LEN..];
    assert_eq!(share_a.len(), share_b.len());
    let plain: Vec<u8> = share_a.iter().zip(share_b.iter()).map(|(x, y)| x ^ y).collect();
    let parsed = parse_response(&plain)
        .expect("parse_response")
        .expect("complete HTTP response");
    assert!(parsed.status == 200 || parsed.status == 201);
    let json: serde_json::Value = serde_json::from_slice(&parsed.body).unwrap();
    json["key"].as_str().expect("top-level key").to_string()
}

async fn run_full_flow(chunked: bool) {
    let mock = spawn_mock(chunked);
    let (share_l, share_f) = split_mgmt_shares(42 + chunked as u64);

    let mut rng_l = StdRng::seed_from_u64(101);
    let mut rng_f = StdRng::seed_from_u64(202);
    let key_name = format!("0x{:064x}", if chunked { 2u64 } else { 1u64 });
    let expires_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;

    // 1. X1 (POST /api/v1/keys) + X2 (GET /api/v1/keys) on one joint-TLS connection.
    let (mut ctx_l, mut ctx_f) = tcp_pair().await;
    let (res_l, res_f) = tokio::join!(
        mint_and_find_key(
            Role::Leader,
            &mut ctx_l,
            &mock.addr,
            Some(&mock.cert_pem),
            &share_l,
            &key_name,
            2_500_000,
            expires_at,
            &mut rng_l,
        ),
        mint_and_find_key(
            Role::Follower,
            &mut ctx_f,
            &mock.addr,
            Some(&mock.cert_pem),
            &share_f,
            &key_name,
            2_500_000,
            expires_at,
            &mut rng_f,
        ),
    );
    let (resp_share_l, info_l) = res_l.unwrap();
    let (resp_share_f, info_f) = res_f.unwrap();
    assert_eq!(info_l.hash, info_f.hash);
    assert_eq!(info_l.name, key_name);
    assert_eq!(info_l.usage_micro_usd, 0);

    // Individual response shares must look random and never contain JSON or key prefix.
    assert!(!resp_share_l.windows(5).any(|w| w == b"sk-or"));
    assert!(!resp_share_f.windows(5).any(|w| w == b"sk-or"));

    // Seal + member reconstruction via crypto_box_seal.
    let dpk_sk = SecretKey::generate(&mut OsRng);
    let dpk_pk: [u8; 32] = *dpk_sk.public_key().as_bytes();
    let session_id = [0xABu8; 32];
    let sealed_a = delivery::seal_share(&dpk_pk, 0, &session_id, &resp_share_l).unwrap();
    let sealed_b = delivery::seal_share(&dpk_pk, 1, &session_id, &resp_share_f).unwrap();
    let api_key = unseal_and_reconstruct(&dpk_sk, &session_id, &sealed_a, &sealed_b);
    assert!(api_key.starts_with("sk-or-"));

    // 2. Record $1.25 usage and read it via X3 (GET /api/v1/keys/{hash}).
    set_mock_usage(&mock.addr, &mock.cert_pem, &info_l.hash, 1.25).await;
    let (mut ctx_l, mut ctx_f) = tcp_pair().await;
    let (c_l, c_f) = tokio::join!(
        connect_openrouter(
            Role::Leader,
            &mut ctx_l,
            &mock.addr,
            Some(&mock.cert_pem),
            &mut rng_l,
        ),
        connect_openrouter(
            Role::Follower,
            &mut ctx_f,
            &mock.addr,
            Some(&mock.cert_pem),
            &mut rng_f,
        ),
    );
    let mut c_l = c_l.unwrap();
    let mut c_f = c_f.unwrap();
    let (k_l, k_f) = tokio::join!(
        get_key_on_conn(
            &mut c_l,
            &mut ctx_l,
            &mock.addr,
            &share_l,
            &info_l.hash,
            &mut rng_l,
        ),
        get_key_on_conn(
            &mut c_f,
            &mut ctx_f,
            &mock.addr,
            &share_f,
            &info_l.hash,
            &mut rng_f,
        ),
    );
    let k_l = k_l.unwrap();
    let k_f = k_f.unwrap();
    assert_eq!(k_l.usage_micro_usd, 1_250_000);
    assert_eq!(k_f.usage_micro_usd, 1_250_000);

    // 3. Delete the key via DELETE on the same connection (F3 cleanup) and verify X2 returns None.
    let (d_l, d_f) = tokio::join!(
        delete_key_on_conn(
            &mut c_l,
            &mut ctx_l,
            &mock.addr,
            &share_l,
            &info_l.hash,
            &mut rng_l,
        ),
        delete_key_on_conn(
            &mut c_f,
            &mut ctx_f,
            &mock.addr,
            &share_f,
            &info_l.hash,
            &mut rng_f,
        ),
    );
    d_l.unwrap();
    d_f.unwrap();

    let (f_l, f_f) = tokio::join!(
        find_key_on_conn(
            &mut c_l,
            &mut ctx_l,
            &mock.addr,
            &share_l,
            &key_name,
            &mut rng_l,
        ),
        find_key_on_conn(
            &mut c_f,
            &mut ctx_f,
            &mock.addr,
            &share_f,
            &key_name,
            &mut rng_f,
        ),
    );
    assert!(f_l.unwrap().0.is_none());
    assert!(f_f.unwrap().0.is_none());
    let _ = tokio::join!(c_l.close(&mut ctx_l, &mut rng_l), c_f.close(&mut ctx_f, &mut rng_f));
}

#[tokio::test]
async fn m4_x1_x2_x3_delete_content_length() {
    run_full_flow(false).await;
}

#[tokio::test]
async fn m4_x1_x2_x3_delete_chunked_responses() {
    run_full_flow(true).await;
}
