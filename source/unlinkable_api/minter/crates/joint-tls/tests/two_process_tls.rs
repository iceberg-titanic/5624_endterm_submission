//! M3 acceptance tests: two separate OS processes complete a TLS 1.2 handshake
//! against a local TLS 1.2 server locked to the section 7.2 profile, exchange
//! a secret-shared request and response over real TCP, verify cert/tag/MAC
//! rejections, and scan child process output for secrets.

use std::process::Command;
use std::sync::Arc;

use joint_tls::{
    JointTlsError, PlaintextRun, RecordReader, TlsConfig, connect_follower, connect_leader,
    wire::build_client_hello,
};
use mpz_common::{Context, context::test_st_context};
use rand::{SeedableRng, rngs::StdRng};
use rustls::ServerConfig;
use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serio::{SinkExt, stream::IoStreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::compat::TokioAsyncReadCompatExt;

const SECRET_REQ_TOKEN: &[u8] = b"secret-bearer-token-42";
const REQ_SHARE_L: &[u8] = b"LLLLLLLLLLLLLLLLLLLLLL";
const SERVER_RESP_PREFIX: &[u8] = b"ECHO_OK_1234";
const SERVER_RESP_SECRET: &[u8] = b":SECRET_API_KEY=sk-or-v1-test123456";

fn req_share_f() -> Vec<u8> {
    SECRET_REQ_TOKEN
        .iter()
        .zip(REQ_SHARE_L.iter())
        .map(|(a, b)| a ^ b)
        .collect()
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn generate_tls12_server() -> (Arc<ServerConfig>, String) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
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

    let mut cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    (Arc::new(cfg), cert_pem)
}

/// Child-process entrypoint invoked by `two_processes_complete_tls12_handshake_and_echo_over_tcp`.
#[test]
fn child_follower_entrypoint() {
    let Ok(minter_addr) = std::env::var("JOINT_TLS_MINTER_ADDR") else {
        return;
    };
    let cert_pem = std::env::var("JOINT_TLS_CERT_PEM").expect("cert pem env");
    let config = TlsConfig::new("localhost")
        .with_extra_root_pem_bytes(cert_pem.as_bytes())
        .unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let peer_stream = TcpStream::connect(&minter_addr).await.unwrap();
        let mut ctx = Context::new_single_threaded(peer_stream.compat());
        let mut rng = StdRng::seed_from_u64(9002);

        let mut conn: joint_tls::JointTlsConnection<TcpStream> =
            connect_follower(&mut ctx, &config, &mut rng).await.unwrap();

        let f_share = req_share_f();
        conn.send_application_data(
            &mut ctx,
            &[
                PlaintextRun::Public(b"AUTH "),
                PlaintextRun::Shared(&f_share),
                PlaintextRun::Public(b"\r\n"),
            ],
            &mut rng,
        )
        .await
        .unwrap();

        let mut reader = RecordReader::new();
        while conn
            .read_application_data(&mut ctx, &mut reader, &mut rng)
            .await
            .unwrap()
        {}

        // Open ONLY the first 12 bytes (spec section 7.7 / rule R2).
        let opened_prefix = conn
            .open_range(&mut ctx, reader.share(), 0..SERVER_RESP_PREFIX.len())
            .await
            .unwrap();
        assert_eq!(opened_prefix, SERVER_RESP_PREFIX);

        conn.close(&mut ctx, &mut rng).await.unwrap();

        // Emit Follower's share ONLY in this test child process so the parent test
        // can verify XOR reconstruction and scan for secret leaks.
        let hex_share: String = reader
            .share()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        println!("FOLLOWER_SHARE_HEX={hex_share}");
    });
}

#[tokio::test]
async fn two_processes_complete_tls12_handshake_and_echo_over_tcp() {
    let (server_cfg, cert_pem) = generate_tls12_server();
    let acceptor = TlsAcceptor::from(server_cfg);

    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();

    let minter_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let minter_addr = minter_listener.local_addr().unwrap();

    // Local TLS 1.2 echo server task.
    let server_task = tokio::spawn(async move {
        let (tcp, _) = tls_listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let (_, conn) = tls.get_ref();
        assert_eq!(conn.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_2));
        assert_eq!(conn.alpn_protocol(), Some(b"http/1.1".as_slice()));

        let mut buf = vec![0u8; 256];
        let mut read = 0usize;
        while !buf[..read].ends_with(b"\r\n") {
            let n = tls.read(&mut buf[read..]).await.unwrap();
            assert!(n > 0, "unexpected EOF before request end");
            read += n;
        }
        let expected_req = [b"AUTH ", SECRET_REQ_TOKEN, b"\r\n"].concat();
        assert_eq!(&buf[..read], expected_req.as_slice());

        let resp = [SERVER_RESP_PREFIX, SERVER_RESP_SECRET].concat();
        tls.write_all(&resp).await.unwrap();
        tls.shutdown().await.unwrap();

        let mut tail = [0u8; 16];
        let _ = tls.read(&mut tail).await;
    });

    // Spawn a separate OS process for Follower.
    let exe = std::env::current_exe().unwrap();
    let child_cert_pem = cert_pem.clone();
    let child_handle = std::thread::spawn(move || {
        Command::new(exe)
            .arg("--exact")
            .arg("child_follower_entrypoint")
            .arg("--nocapture")
            .env("JOINT_TLS_MINTER_ADDR", minter_addr.to_string())
            .env("JOINT_TLS_CERT_PEM", child_cert_pem)
            .output()
            .expect("spawn follower process")
    });

    let (peer_stream, _) = minter_listener.accept().await.unwrap();
    let server_stream = TcpStream::connect(tls_addr).await.unwrap();

    let config = TlsConfig::new("localhost")
        .with_extra_root_pem_bytes(cert_pem.as_bytes())
        .unwrap();
    let mut ctx = Context::new_single_threaded(peer_stream.compat());
    let mut rng = StdRng::seed_from_u64(9001);

    let mut conn = connect_leader(&mut ctx, server_stream, &config, &mut rng)
        .await
        .unwrap();

    conn.send_application_data(
        &mut ctx,
        &[
            PlaintextRun::Public(b"AUTH "),
            PlaintextRun::Shared(REQ_SHARE_L),
            PlaintextRun::Public(b"\r\n"),
        ],
        &mut rng,
    )
    .await
    .unwrap();

    let mut reader = RecordReader::new();
    while conn
        .read_application_data(&mut ctx, &mut reader, &mut rng)
        .await
        .unwrap()
    {}

    let opened_prefix = conn
        .open_range(&mut ctx, reader.share(), 0..SERVER_RESP_PREFIX.len())
        .await
        .unwrap();
    assert_eq!(opened_prefix, SERVER_RESP_PREFIX);

    conn.close(&mut ctx, &mut rng).await.unwrap();
    drop(conn);
    server_task.await.unwrap();

    let output = child_handle.join().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "follower child failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // Log scan: neither the request token nor the response secret may appear in output.
    assert!(!stdout.contains("secret-bearer-token-42"));
    assert!(!stderr.contains("secret-bearer-token-42"));
    assert!(!stdout.contains("sk-or-v1-test123456"));
    assert!(!stderr.contains("sk-or-v1-test123456"));

    // Verify XOR reconstruction in test code only.
    let follower_hex = stdout
        .lines()
        .find_map(|l| l.strip_prefix("FOLLOWER_SHARE_HEX="))
        .expect("follower share line");
    let share_f = decode_hex(follower_hex.trim());
    let share_l = reader.share();
    assert_eq!(share_l.len(), share_f.len());
    let full_resp: Vec<u8> = share_l.iter().zip(&share_f).map(|(a, b)| a ^ b).collect();
    let expected_resp = [SERVER_RESP_PREFIX, SERVER_RESP_SECRET].concat();
    assert_eq!(full_resp, expected_resp);
    // Individual shares must differ from the secret response.
    assert_ne!(share_l, expected_resp.as_slice());
    assert_ne!(share_f.as_slice(), expected_resp.as_slice());
}

#[tokio::test]
async fn untrusted_cert_and_wrong_hostname_are_rejected() {
    let (server_cfg, cert_pem) = generate_tls12_server();
    let acceptor = TlsAcceptor::from(server_cfg);

    for (cfg_l, cfg_f) in [
        // Missing self-signed extra root.
        (TlsConfig::new("localhost"), TlsConfig::new("localhost")),
        // Wrong hostname even with trusted self-signed root.
        (
            TlsConfig::new("wrong.example")
                .with_extra_root_pem_bytes(cert_pem.as_bytes())
                .unwrap(),
            TlsConfig::new("wrong.example")
                .with_extra_root_pem_bytes(cert_pem.as_bytes())
                .unwrap(),
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acc = acceptor.clone();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ = acc.accept(tcp).await;
        });

        let server_stream = TcpStream::connect(addr).await.unwrap();
        let (mut ctx_l, mut ctx_f) = test_st_context(4 * 1024 * 1024);
        let mut rng_l = StdRng::seed_from_u64(1);
        let mut rng_f = StdRng::seed_from_u64(2);

        let (res_l, res_f) = futures::join!(
            connect_leader(&mut ctx_l, server_stream, &cfg_l, &mut rng_l),
            connect_follower::<TcpStream, _>(&mut ctx_f, &cfg_f, &mut rng_f)
        );
        assert!(matches!(res_l, Err(JointTlsError::CertificateRejected(_))));
        assert!(matches!(res_f, Err(JointTlsError::CertificateRejected(_))));
        srv.await.unwrap();
    }
}

#[tokio::test]
async fn tampered_server_record_fails_tag_verification_first() {
    let (server_cfg, cert_pem) = generate_tls12_server();
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Proxy between Leader and TLS server that flips 1 byte in the first ApplicationData record.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut buf = [0u8; 64];
        let _ = tls.read(&mut buf).await.unwrap();
        tls.write_all(b"HELLO_AUTH_TAG").await.unwrap();
        tls.flush().await.unwrap();
    });

    let proxy = tokio::spawn(async move {
        let (mut client_tcp, _) = proxy_listener.accept().await.unwrap();
        let mut server_tcp = TcpStream::connect(addr).await.unwrap();
        let (mut cr, mut cw) = client_tcp.split();
        let (mut sr, mut sw) = server_tcp.split();

        let c2s = tokio::io::copy(&mut cr, &mut sw);
        let s2c = async {
            let mut buf = vec![0u8; 4096];
            loop {
                let n = sr.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                // Flip the last byte if this packet carries an ApplicationData record (type 23).
                let mut pos = 0usize;
                while pos + 5 <= n {
                    let rtype = buf[pos];
                    let rlen = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
                    if rtype == 23 && pos + 5 + rlen <= n && rlen > 0 {
                        buf[pos + 5 + rlen - 1] ^= 0x01;
                    }
                    pos += 5 + rlen;
                }
                cw.write_all(&buf[..n]).await.unwrap();
            }
            Ok::<_, std::io::Error>(())
        };
        let _ = tokio::join!(c2s, s2c);
    });

    let config = TlsConfig::new("localhost")
        .with_extra_root_pem_bytes(cert_pem.as_bytes())
        .unwrap();
    let server_stream = TcpStream::connect(proxy_addr).await.unwrap();
    let (mut ctx_l, mut ctx_f) = test_st_context(8 * 1024 * 1024);
    let mut rng_l = StdRng::seed_from_u64(11);
    let mut rng_f = StdRng::seed_from_u64(22);

    let (mut conn_l, mut conn_f) = futures::join!(
        async {
            connect_leader(&mut ctx_l, server_stream, &config, &mut rng_l)
                .await
                .unwrap()
        },
        async {
            connect_follower::<TcpStream, _>(&mut ctx_f, &config, &mut rng_f)
                .await
                .unwrap()
        }
    );

    futures::join!(
        async {
            conn_l
                .send_application_data(&mut ctx_l, &[PlaintextRun::Public(b"PING\r\n")], &mut rng_l)
                .await
                .unwrap();
        },
        async {
            conn_f
                .send_application_data(&mut ctx_f, &[PlaintextRun::Public(b"PING\r\n")], &mut rng_f)
                .await
                .unwrap();
        }
    );

    let (res_l, res_f) = futures::join!(
        conn_l.recv_record(&mut ctx_l, &mut rng_l),
        conn_f.recv_record(&mut ctx_f, &mut rng_f)
    );
    assert!(matches!(res_l, Err(JointTlsError::BadRecordMac)));
    assert!(matches!(res_f, Err(JointTlsError::BadRecordMac)));

    drop(conn_l);
    srv.await.unwrap();
    proxy.abort();
}

#[tokio::test]
async fn follower_rejects_tampered_client_hello() {
    let config = TlsConfig::new("openrouter.ai");
    let (mut ctx_l, mut ctx_f) = test_st_context(1024 * 1024);
    let mut rng_f = StdRng::seed_from_u64(77);

    let bad_ch = build_client_hello(&[1u8; 32], "evil.attacker.test").unwrap();

    let (_, res_f) = futures::join!(
        async {
            ctx_l.io_mut().send(bad_ch).await.unwrap();
            let ack: bool = ctx_l.io_mut().expect_next().await.unwrap();
            assert!(!ack);
        },
        connect_follower::<TcpStream, _>(&mut ctx_f, &config, &mut rng_f)
    );
    assert!(matches!(res_f, Err(JointTlsError::PeerMismatch(_))));
}
