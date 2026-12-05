//! Tests of the outbound layer against a fake SOCKS proxy, control port and
//! HTTP server on this computer. No real Tor and no external network.
//!
//! Direct requests must reach a local server under an address that is not
//! loopback (loopback always bypasses Tor); `0.0.0.0` does that on Linux.

// TUNABLE PARAMETERS
/// Timeout of one attempt: ample for local servers, short for the slow path.
const ATTEMPT: Duration = Duration::from_millis(600);
/// How long the fake server delays its slow path.
const SLOW: Duration = Duration::from_secs(5);
/// Delay of its late path, and when hedged test requests get a second attempt.
const LATE: Duration = Duration::from_millis(400);
const HEDGE: Duration = Duration::from_millis(150);

use super::*;
use std::sync::atomic::{AtomicU8, AtomicUsize};
use tokio::{
    io::{AsyncReadExt, copy_bidirectional},
    net::TcpListener,
};

/// An HTTP/1.1 server with keep-alive: `/slow` answers after SLOW, `/late`
/// after LATE, `/stream` sends one chunk and stays open, `/limited-once` answers
/// 429 the first time, `/forbidden` and `/broken` always 403 and 500, and
/// `/refused` a 403 whose body, like the 429's, is a JSON-RPC error.
struct Server {
    port: u16,
    connections: Arc<AtomicUsize>,
}

impl Server {
    async fn start() -> Self {
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = connections.clone();
        let limited = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(serve(stream, limited.clone()));
            }
        });
        Self { port, connections }
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// Reached directly, under an address that counts as remote.
    fn direct(&self, path: &str) -> String {
        format!("http://0.0.0.0:{}{path}", self.port)
    }
}

async fn serve(mut stream: TcpStream, limited: Arc<AtomicUsize>) {
    let mut buffer = Vec::new();
    loop {
        while !buffer.windows(4).any(|end| end == b"\r\n\r\n") {
            let mut chunk = [0; 1024];
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            }
        }
        let request = String::from_utf8_lossy(&buffer).into_owned();
        buffer.clear();
        if request.starts_with("GET /stream") {
            let head = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nfirst\r\n";
            let _ = stream.write_all(head.as_bytes()).await;
            tokio::time::sleep(SLOW).await;
            return;
        }
        if request.starts_with("GET /slow") {
            tokio::time::sleep(SLOW).await;
        }
        if request.starts_with("GET /late") {
            tokio::time::sleep(LATE).await;
        }
        let status = if request.starts_with("GET /limited-once") && limited.fetch_add(1, Ordering::SeqCst) == 0 {
            "429 Too Many Requests"
        } else if request.starts_with("GET /forbidden") || request.starts_with("GET /refused") {
            "403 Forbidden"
        } else if request.starts_with("GET /broken") {
            "500 Internal Server Error"
        } else {
            "200 OK"
        };
        // The service's own refusals are JSON-RPC; a blocked address gets text.
        let body = if request.starts_with("GET /refused") || status.starts_with("429") {
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"refused"}}"#
        } else {
            "ok"
        };
        let reply = format!("HTTP/1.1 {status}\r\ncontent-length: {}\r\n\r\n{body}", body.len());
        if stream.write_all(reply.as_bytes()).await.is_err() {
            return;
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Connect {
    /// SOCKS address type: 3 is a name left for the proxy to resolve.
    address_type: u8,
    host: String,
    pub(crate) user: String,
    password: String,
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Behaviour {
    Forward,
    /// The first connection is never answered; later ones are forwarded.
    HangOnce,
    /// Every connection is refused, as when an exit cannot reach the host.
    Refuse,
}

/// A SOCKS5 proxy that records every CONNECT and forwards it to `server`.
pub(crate) struct Proxy {
    address: SocketAddr,
    seen: Arc<Mutex<Vec<Connect>>>,
    listener: JoinHandle<()>,
}

impl Proxy {
    async fn start(server: u16, behaviour: Behaviour) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = seen.clone();
        let listener = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(socks(stream, server, behaviour, record.clone()));
            }
        });
        Self { address, seen, listener }
    }

    pub(crate) fn seen(&self) -> Vec<Connect> {
        self.seen.lock().unwrap().clone()
    }

    /// Closes the SOCKS port, as when Tor stops.
    async fn stop(self) {
        self.listener.abort();
        let _ = self.listener.await;
    }
}

async fn socks(mut client: TcpStream, server: u16, behaviour: Behaviour, seen: Arc<Mutex<Vec<Connect>>>) -> Option<()> {
    async fn text(stream: &mut TcpStream) -> Option<String> {
        let length = stream.read_u8().await.ok()?;
        let mut bytes = vec![0; length.into()];
        stream.read_exact(&mut bytes).await.ok()?;
        String::from_utf8(bytes).ok()
    }
    client.read_u8().await.ok()?; // version
    let methods = client.read_u8().await.ok()?;
    let mut offered = vec![0; methods.into()];
    client.read_exact(&mut offered).await.ok()?;
    assert!(offered.contains(&2), "the client must authenticate, or Tor cannot isolate it");
    client.write_all(&[5, 2]).await.ok()?;
    client.read_u8().await.ok()?; // authentication version
    let user = text(&mut client).await?;
    let password = text(&mut client).await?;
    client.write_all(&[1, 0]).await.ok()?;
    let mut head = [0; 4];
    client.read_exact(&mut head).await.ok()?;
    let host = match head[3] {
        3 => text(&mut client).await?,
        _ => "an address resolved locally".into(),
    };
    let first = {
        let mut seen = seen.lock().unwrap();
        seen.push(Connect { address_type: head[3], host, user, password });
        seen.len() == 1
    };
    client.read_u16().await.ok()?; // port
    if behaviour == Behaviour::HangOnce && first {
        tokio::time::sleep(SLOW).await;
        return None;
    }
    if behaviour == Behaviour::Refuse {
        client.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
        return None;
    }
    let mut upstream = TcpStream::connect(("127.0.0.1", server)).await.ok()?;
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
    let _ = copy_bidirectional(&mut client, &mut upstream).await;
    Some(())
}

/// A control port reporting the given bootstrap progress, with cookie auth.
pub(crate) struct Control {
    address: SocketAddr,
    progress: Arc<AtomicU8>,
}

impl Control {
    async fn start() -> Self {
        let cookie = [7u8; 32];
        let path = std::env::temp_dir().join(format!("tor-cookie-{:x}", rand::random::<u64>()));
        std::fs::write(&path, cookie).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let progress = Arc::new(AtomicU8::new(100));
        let reported = progress.clone();
        let path = path.display().to_string().replace('\\', "\\\\");   // Tor escapes backslashes in the reply
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (path, reported) = (path.clone(), reported.clone());
                tokio::spawn(async move {
                    let mut stream = BufReader::new(stream);
                    let mut line = String::new();
                    while stream.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let command = line.trim_end();
                        let reply = if command.starts_with("PROTOCOLINFO") {
                            format!("250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE COOKIEFILE=\"{path}\"\r\n250 OK\r\n")
                        } else if command == format!("AUTHENTICATE {}", hex::encode(cookie)) {
                            "250 OK\r\n".into()
                        } else if command.starts_with("GETINFO") {
                            format!(
                                "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS={} TAG=x\r\n250 OK\r\n",
                                reported.load(Ordering::SeqCst)
                            )
                        } else {
                            "515 Authentication failed\r\n".into()
                        };
                        let _ = stream.get_mut().write_all(reply.as_bytes()).await;
                        line.clear();
                    }
                });
            }
        });
        Self { address, progress }
    }

    fn set(&self, progress: u8) {
        self.progress.store(progress, Ordering::SeqCst);
    }
}

fn settings(socks: SocketAddr, control: SocketAddr) -> TorSettings {
    TorSettings {
        socks,
        control,
        fallback_direct: true,
        startup_wait: Duration::ZERO,
        connect_timeout: ATTEMPT,
        keepalive: Duration::from_secs(60),
        beacon: true,
        discovery: true,
        prewarm: true,
    }
}

async fn get(egress: &Arc<Egress>, purpose: Purpose, url: &str) -> Result<Vec<u8>, SendError> {
    egress.client(purpose, ATTEMPT).fetch(url, |http| http.get(url)).await
}

/// A running Tor (fake), already checked, whose circuits all end at the local
/// server on `port`.
pub(crate) async fn tor(port: u16, behaviour: Behaviour) -> (Proxy, Control, Arc<Egress>) {
    let proxy = Proxy::start(port, behaviour).await;
    let control = Control::start().await;
    let egress = Egress::new(Some(settings(proxy.address, control.address)));
    egress.check().await;
    assert_eq!(egress.mode(), Mode::Tor);
    (proxy, control, egress)
}

/// The same, with its own HTTP server behind it.
async fn served(behaviour: Behaviour) -> (Server, Proxy, Control, Arc<Egress>) {
    let server = Server::start().await;
    let (proxy, control, egress) = tor(server.port, behaviour).await;
    (server, proxy, control, egress)
}

fn direct_requests(egress: &Egress) -> u64 {
    egress.status()["direct_requests"].as_u64().unwrap()
}

#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn names_are_resolved_by_the_proxy_and_every_key_gets_its_own_circuit() {
    let (_server, proxy, _control, egress) = served(Behaviour::Forward).await;
    let provider = Purpose::Provider;
    get(&egress, provider, "http://a.onion/").await.unwrap();
    for (wallet, url) in [("w1", "http://a.onion/"), ("w2", "http://a.onion/"), ("w1", "http://b.onion/")] {
        with_wallet(wallet_key(Some(wallet)), get(&egress, provider, url)).await.unwrap();
    }
    // The same key again: its warm connection is reused.
    with_wallet(wallet_key(Some("w1")), get(&egress, provider, "http://a.onion/")).await.unwrap();
    get(&egress, Purpose::Beacon, "http://a.onion/").await.unwrap();
    get(&egress, Purpose::Discovery, "http://a.onion/").await.unwrap();
    let seen = proxy.seen();
    let users: Vec<&str> = seen.iter().map(|c| c.user.as_str()).collect();
    assert_eq!(
        users,
        ["node/a.onion", "wallet:w1/a.onion", "wallet:w2/a.onion", "wallet:w1/b.onion", "beacon", "dns"]
    );
    assert!(seen.iter().all(|c| c.address_type == 3 && c.host.ends_with(".onion")), "{seen:?}");
    assert_eq!(direct_requests(&egress), 0);
}

#[tokio::test]
async fn the_wallet_key_follows_spawned_tasks_and_blocking_threads() {
    with_wallet(wallet_key(Some("w1")), async {
        let spawned = spawn(async { current_wallet() }).await.unwrap();
        assert_eq!(spawned.as_deref(), Some("w1"));
        // As local execution does: lookups driven from a blocking thread.
        let handle = tokio::runtime::Handle::current();
        let blocking = tokio::task::spawn_blocking(carry_wallet(move || handle.block_on(async { current_wallet() })))
            .await
            .unwrap();
        assert_eq!(blocking.as_deref(), Some("w1"));
        // What the helpers are for.
        assert_eq!(tokio::spawn(async { current_wallet() }).await.unwrap(), None);
    })
    .await;
    assert_eq!(current_wallet(), None);
}

#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn a_shared_proof_lookup_uses_the_requesting_wallets_circuit() {
    use crate::proof_rpc::{EndpointConfig, ProofRpc, StateBlock};
    let (_server, proxy, _control, egress) = served(Behaviour::Forward).await;
    let endpoints = vec![EndpointConfig { url: "http://proofs.onion/".into() }];
    let client = egress.client(Purpose::Provider, ATTEMPT);
    let proofs = Arc::new(ProofRpc::new(endpoints, client, 11155111, (0, 0)).unwrap());
    let block = StateBlock { number: 1, hash: Default::default(), state_root: Default::default() };
    // The answer is not a proof; only the circuit it was asked on matters.
    // The lookup runs on a task of its own.
    let session = proofs.session();
    let _ = with_wallet(wallet_key(Some("w7")), session.account(Default::default(), &block)).await;
    assert_eq!(proxy.seen()[0].user, "wallet:w7/proofs.onion");
}

#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn a_timeout_is_retried_once_on_a_new_circuit_and_never_goes_direct() {
    let (_server, proxy, _control, egress) = served(Behaviour::Forward).await;
    let error = get(&egress, Purpose::Provider, "http://a.onion/slow").await.unwrap_err();
    assert!(matches!(&error, SendError::Http(e) if e.is_timeout()), "{error:?}");
    let seen = proxy.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[0].user, seen[1].user);
    assert_ne!(seen[0].password, seen[1].password);
    assert_eq!((egress.mode(), direct_requests(&egress)), (Mode::Tor, 0));
    assert_eq!(egress.status()["circuit_rotations"], 2);
}

#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn the_retry_succeeds_when_only_the_first_circuit_hangs() {
    let (_server, proxy, _control, egress) = served(Behaviour::HangOnce).await;
    assert_eq!(get(&egress, Purpose::Provider, "http://a.onion/").await.unwrap(), b"ok");
    assert_eq!(proxy.seen().len(), 2);
    assert_eq!((egress.mode(), direct_requests(&egress)), (Mode::Tor, 0));
}

#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn a_rate_limited_or_blocked_exit_is_left_once_for_another() {
    let (_server, proxy, _control, egress) = served(Behaviour::Forward).await;
    assert_eq!(get(&egress, Purpose::Provider, "http://a.onion/limited-once").await.unwrap(), b"ok");
    let seen = proxy.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_ne!(seen[0].password, seen[1].password);
    assert_eq!(egress.status()["circuit_rotations"], 1);
    // Refused on both: one more circuit, then the status is returned.
    let error = get(&egress, Purpose::Provider, "http://b.onion/forbidden").await.unwrap_err();
    assert!(error.is_status(), "{error:?}");
    assert_eq!((proxy.seen().len(), egress.status()["circuit_rotations"].as_u64()), (4, Some(2)));
    // A server error says nothing about the exit.
    assert!(get(&egress, Purpose::Provider, "http://c.onion/broken").await.unwrap_err().is_status());
    assert_eq!((proxy.seen().len(), direct_requests(&egress)), (5, 0));
}

#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn a_403_with_a_json_rpc_error_keeps_the_circuit() {
    let (_server, proxy, _control, egress) = served(Behaviour::Forward).await;
    for _ in 0..2 {
        let error = get(&egress, Purpose::Provider, "http://a.onion/refused").await.unwrap_err();
        assert!(error.is_status(), "{error:?}");
    }
    // Not retried, and the same connection served both requests.
    assert_eq!((proxy.seen().len(), egress.status()["circuit_rotations"].as_u64()), (1, Some(0)));
}

#[test]
fn only_json_rpc_errors_count_as_the_services_answer() {
    assert!(is_rpc_error(br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"no"}}"#));
    for body in ["<html><h1>403 Forbidden</h1></html>", "Forbidden", "", r#"{"error":"blocked"}"#,
                 r#"{"error":{"code":1}}"#, r#"{"jsonrpc":"2.0","result":"0x1"}"#, "[]"] {
        assert!(!is_rpc_error(body.as_bytes()), "{body}");
    }
}

#[cfg(target_os = "linux")]
#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn a_direct_rate_limit_is_not_retried() {
    let (server, _proxy, control, egress) = served(Behaviour::Forward).await;
    control.set(10);
    egress.check().await;
    assert!(get(&egress, Purpose::Provider, &server.direct("/limited-once")).await.unwrap_err().is_status());
    assert_eq!((direct_requests(&egress), egress.status()["circuit_rotations"].as_u64()), (1, Some(0)));
}

fn hedging(egress: &Arc<Egress>, limit: Duration) -> Outbound {
    egress.client(Purpose::Provider, SLOW).hedged(HEDGE, limit)
}

#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn a_slow_first_circuit_is_overtaken_and_the_faster_one_is_kept() {
    let (_server, proxy, _control, egress) = served(Behaviour::HangOnce).await;
    let client = hedging(&egress, ATTEMPT * 3);
    let url = "http://a.onion/";
    let started = Instant::now();
    assert_eq!(client.fetch(url, |http| http.get(url)).await.unwrap(), b"ok");
    assert!(started.elapsed() < ATTEMPT, "it did not wait for the first attempt to fail");
    // The next request uses the circuit that answered.
    client.fetch(url, |http| http.get(url)).await.unwrap();
    let seen = proxy.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_ne!(seen[0].password, seen[1].password);
    assert_eq!(egress.status()["hedges"], 1);
}

#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn the_first_attempt_is_not_abandoned_when_a_second_starts() {
    let (_server, proxy, _control, egress) = served(Behaviour::Forward).await;
    // Slower than the hedge delay on both circuits, and past an attempt's
    // share of the time had the first one been cut off.
    let url = "http://a.onion/late";
    let client = hedging(&egress, LATE + HEDGE);
    let started = Instant::now();
    assert_eq!(client.fetch(url, |http| http.get(url)).await.unwrap(), b"ok");
    assert!(started.elapsed() < LATE + HEDGE);
    assert_eq!((proxy.seen().len(), egress.status()["hedges"].as_u64()), (2, Some(1)));
}

#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn hedged_attempts_end_at_the_limit_and_are_only_two() {
    let (_server, proxy, _control, egress) = served(Behaviour::Forward).await;
    let url = "http://a.onion/slow";
    let started = Instant::now();
    let error = hedging(&egress, ATTEMPT).fetch(url, |http| http.get(url)).await.unwrap_err();
    assert!(matches!(&error, SendError::Http(e) if e.is_timeout()), "{error:?}");
    assert!(started.elapsed() < ATTEMPT * 2);
    assert_eq!((proxy.seen().len(), direct_requests(&egress)), (2, 0));
}

#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn retries_and_later_requests_share_one_deadline() {
    let (_server, proxy, _control, egress) = served(Behaviour::Forward).await;
    let url = "http://a.onion/slow";
    // Two attempts would take twice ATTEMPT; the limit cuts the second short.
    let limit = ATTEMPT + ATTEMPT / 2;
    let client = egress.client(Purpose::Provider, ATTEMPT).within(limit);
    let started = Instant::now();
    assert!(client.fetch(url, |http| http.get(url)).await.is_err());
    assert!(started.elapsed() < ATTEMPT * 2, "{:?}", started.elapsed());
    assert_eq!(proxy.seen().len(), 2);
    // A deadline around several requests: nothing is sent once it has passed.
    let sent = proxy.seen().len();
    with_deadline(Instant::now() + ATTEMPT / 2, async {
        let started = Instant::now();
        assert!(client.fetch(url, |http| http.get(url)).await.is_err());
        assert!(started.elapsed() < ATTEMPT);
        let error = client.fetch(url, |http| http.get(url)).await.unwrap_err();
        assert!(matches!(error, SendError::Refused(_)), "{error:?}");
    })
    .await;
    assert_eq!(proxy.seen().len(), sent + 1);
}

#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn a_failure_that_is_not_a_timeout_is_neither_retried_nor_sent_directly() {
    let (_server, proxy, _control, egress) = served(Behaviour::Refuse).await;
    assert!(get(&egress, Purpose::Provider, "http://a.onion/").await.is_err());
    assert_eq!(proxy.seen().len(), 1);
    assert_eq!((egress.mode(), direct_requests(&egress)), (Mode::Tor, 0));
}

#[cfg(target_os = "linux")]
#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn an_unbootstrapped_or_stopped_tor_means_direct_and_no_warm_connection_survives() {
    let (server, proxy, control, egress) = served(Behaviour::Forward).await;
    let url = server.direct("/");
    control.set(40);
    egress.check().await;
    assert_eq!(egress.mode(), Mode::Direct);
    assert!(egress.status()["reason"].as_str().unwrap().contains("40%"));
    get(&egress, Purpose::Provider, &url).await.unwrap();
    get(&egress, Purpose::Provider, &url).await.unwrap();
    // Only execution-endpoint requests count as provider requests.
    get(&egress, Purpose::Discovery, &url).await.unwrap();
    assert_eq!(egress.status()["direct_provider_requests"], 2);
    // Direct requests keep their connection warm.
    // Discovery has its own connection.
    assert_eq!((server.connections(), direct_requests(&egress), proxy.seen().len()), (2, 3, 0));

    control.set(100);
    egress.check().await;
    assert_eq!(egress.mode(), Mode::Tor);
    assert!(egress.cache.lock().unwrap().clients.is_empty(), "direct clients are dropped");
    get(&egress, Purpose::Provider, &url).await.unwrap();
    assert_eq!((proxy.seen().len(), direct_requests(&egress)), (1, 3));

    // Direct again: the earlier direct connection must not come back.
    let before = server.connections();
    control.set(0);
    egress.check().await;
    get(&egress, Purpose::Provider, &url).await.unwrap();
    assert_eq!(server.connections(), before + 1);

    control.set(100);
    proxy.stop().await;
    egress.check().await;
    assert_eq!(egress.mode(), Mode::Direct);
    assert!(egress.status()["reason"].as_str().unwrap().contains("unreachable"));
}

#[cfg(target_os = "linux")]
#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn a_request_that_finds_tor_gone_switches_at_once() {
    let (server, proxy, _control, egress) = served(Behaviour::Forward).await;
    proxy.stop().await;
    assert_eq!(get(&egress, Purpose::Provider, &server.direct("/")).await.unwrap(), b"ok");
    assert_eq!((egress.mode(), direct_requests(&egress)), (Mode::Direct, 1));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn without_a_fallback_requests_fail_while_tor_is_unavailable() {
    let server = Server::start().await;
    let control = Control::start().await;
    control.set(10);
    let proxy = Proxy::start(server.port, Behaviour::Forward).await;
    let egress = Egress::new(Some(TorSettings { fallback_direct: false, ..settings(proxy.address, control.address) }));
    egress.check().await;
    assert_eq!(egress.mode(), Mode::Blocked);
    let error = get(&egress, Purpose::Provider, &server.direct("/")).await.unwrap_err();
    assert!(matches!(error, SendError::Refused(_)));
    assert_eq!((server.connections(), direct_requests(&egress)), (0, 0));
}

#[cfg(target_os = "linux")]
#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn requests_wait_for_tor_at_startup_before_going_direct() {
    let server = Server::start().await;
    // Nothing listens on these: Tor never comes up.
    let closed: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let egress = Egress::new(Some(TorSettings { startup_wait: Duration::from_secs(2), ..settings(closed, closed) }));
    tokio::spawn(egress.clone().monitor());
    let url = server.direct("/");
    let request = get(&egress, Purpose::Provider, &url);
    tokio::pin!(request);
    assert!(tokio::time::timeout(Duration::from_secs(1), &mut request).await.is_err());
    assert_eq!((server.connections(), egress.mode()), (0, Mode::Starting));
    assert_eq!(request.await.unwrap(), b"ok");
    assert_eq!((egress.mode(), direct_requests(&egress)), (Mode::Direct, 1));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_direct_stream_ends_when_tor_returns() {
    let (server, _proxy, control, egress) = served(Behaviour::Forward).await;
    control.set(50);
    egress.check().await;
    let url = server.direct("/stream");
    let mut stream = egress.client(Purpose::Beacon, ATTEMPT).stream(&url, SLOW, |http| http.get(&url)).await.unwrap();
    assert_eq!(stream.chunk().await.unwrap().as_deref(), Some(b"first".as_slice()));
    control.set(100);
    egress.check().await;
    let ended = tokio::time::timeout(ATTEMPT, stream.chunk()).await.expect("the stream must end");
    assert_eq!(ended.unwrap(), None);
}

#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn this_computer_is_reached_directly_and_onion_names_only_over_tor() {
    let server = Server::start().await;
    let closed: SocketAddr = "127.0.0.1:1".parse().unwrap();
    // Still waiting for Tor: a local node is not held up.
    let waiting = Egress::new(Some(TorSettings { startup_wait: SLOW, ..settings(closed, closed) }));
    let local = format!("http://127.0.0.1:{}/", server.port);
    assert_eq!(get(&waiting, Purpose::Provider, &local).await.unwrap(), b"ok");
    assert_eq!(direct_requests(&waiting), 0);
    let direct = Egress::new(Some(settings(closed, closed)));
    direct.check().await;
    assert_eq!(direct.mode(), Mode::Direct);
    let error = get(&direct, Purpose::Provider, "http://a.onion/").await.unwrap_err();
    assert!(matches!(error, SendError::Refused(_)));
    assert_eq!(direct_requests(&direct), 0);
}

#[cfg_attr(not(feature = "legacy-provider"), ignore = "legacy provider path (plan AB7): runs with --features legacy-provider")]
#[tokio::test]
async fn a_cold_connection_is_opened_ahead_once_per_wallet_and_then_reused() {
    let (_server, proxy, _control, egress) = served(Behaviour::Forward).await;
    let client = egress.client(Purpose::Provider, ATTEMPT);
    let url = "http://a.onion/";
    let warm = |wallet: &str| {
        let client = client.clone();
        with_wallet(wallet_key(Some(wallet)), async move { client.prewarm(url, move |http| http.get(url)) })
    };
    let first = warm("w1").await.expect("cold");
    // Lookups arriving together do not open it twice.
    assert!(warm("w1").await.is_none());
    first.await.unwrap();
    with_wallet(wallet_key(Some("w1")), get(&egress, Purpose::Provider, url)).await.unwrap();
    assert_eq!(proxy.seen().len(), 1, "the lookup reuses the opened connection");
    assert!(warm("w1").await.is_none(), "still warm");
    warm("w2").await.expect("another wallet is cold").await.unwrap();
    let users: Vec<String> = proxy.seen().into_iter().map(|c| c.user).collect();
    assert_eq!(users, ["wallet:w1/a.onion", "wallet:w2/a.onion"]);
    assert_eq!(egress.status()["prewarms"], 2);
    // Nothing on this computer is warmed.
    assert!(client.prewarm("http://127.0.0.1:1/", |http| http.get("http://127.0.0.1:1/")).is_none());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn nothing_is_opened_ahead_while_tor_is_unavailable() {
    let (server, proxy, control, egress) = served(Behaviour::Forward).await;
    control.set(20);
    egress.check().await;
    let url = server.direct("/");
    let target = url.clone();
    assert!(egress.client(Purpose::Provider, ATTEMPT).prewarm(&url, move |http| http.get(&target)).is_none());
    assert_eq!((server.connections(), proxy.seen().len(), direct_requests(&egress)), (0, 0, 0));
}

#[tokio::test]
async fn the_return_of_tor_is_reported() {
    let (_server, _proxy, control, egress) = served(Behaviour::Forward).await;
    let mut watch = egress.tor_watch();
    assert!(tokio::time::timeout(ATTEMPT, watch.returned()).await.is_err(), "no change yet");
    control.set(30);
    egress.check().await;
    control.set(100);
    egress.check().await;
    tokio::time::timeout(ATTEMPT, watch.returned()).await.expect("Tor came back");
}

#[test]
fn background_work_uses_the_wallets_key_or_the_addresss_own() {
    let address = alloy_primitives::Address::repeat_byte(0x11);
    assert_eq!(&*background_key(Some("w1"), address), "w1");
    assert_eq!(&*background_key(None, address), format!("address-{}", "11".repeat(20)));
}

#[test]
fn wallet_keys_and_cookie_paths_are_parsed_strictly() {
    assert_eq!(&*wallet_key(Some("trading-1_a")), "trading-1_a");
    let long = "a".repeat(MAX_WALLET_KEY_LEN + 1);
    for refused in [None, Some(""), Some("a/b"), Some("a b"), Some(long.as_str())] {
        assert_eq!(&*wallet_key(refused), DEFAULT_WALLET);
    }
    let reply = [r#"250-AUTH METHODS=COOKIE COOKIEFILE="C:\\Tor Data\\cookie""#.to_owned()];
    assert_eq!(cookie_path(&reply).as_deref(), Some(r"C:\Tor Data\cookie"));
    assert_eq!(cookie_path(&["250 OK".to_owned()]), None);
}

/// Guards the two ways a new call site could leak: building its own client
/// (bypassing Tor) or spawning a task that loses the wallet key.
#[test]
fn only_this_module_builds_clients_or_spawns_raw_tasks() {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    // Every source file, including submodules (src/evm, src/evidence, ...).
    let mut files = Vec::new();
    let mut directories = vec![source];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() { directories.push(path) } else { files.push(path) }
        }
    }
    let mut checked = 0;
    for path in files {
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        // Test-only fixtures may build loopback clients and raw tasks.
        if name.ends_with("_fixture.rs") {
            continue;
        }
        if !name.ends_with(".rs") || name.starts_with("net") && name != "network.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for banned in ["Client::builder", "Client::new(", "Client::default(", "ClientBuilder::new(", "reqwest::get("] {
            // `NetworkConfigBuilder` and friends are not HTTP clients.
            let found = text.match_indices(banned).any(|(at, _)| !text[..at].ends_with("Config"));
            assert!(!found, "{name} uses {banned}: build clients in net.rs (crate::net::Egress)");
        }
        let code = text.split("#[cfg(test)]\n").next().unwrap();
        assert!(!code.contains("tokio::spawn("), "{name}: use crate::net::spawn, which keeps the wallet key");
        for (at, _) in code.match_indices("spawn_blocking(") {
            // Blocking work that runs async lookups must carry the key too.
            if name == "evm.rs" {
                assert!(code[at..].starts_with("spawn_blocking(work)"), "{name}: wrap with crate::net::carry_wallet");
            }
        }
        checked += 1;
    }
    assert!(checked > 20, "source files were not found");
}

/// Plan R5 and AB7: in the Iceberg build an execution-provider request is
/// refused before any connection opens; other purposes still go out.
#[cfg(not(feature = "legacy-provider"))]
#[tokio::test]
async fn the_iceberg_build_refuses_provider_requests_before_connecting() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = accepted.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut request = Vec::new();
            let mut buffer = [0u8; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => request.extend_from_slice(&buffer[..n]),
                }
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await;
        }
    });
    let egress = Egress::direct();
    let provider = egress.client(Purpose::Provider, Duration::from_secs(2));
    let refused = provider.fetch(&url, |http| http.post(&url).body("{}")).await;
    assert!(matches!(refused, Err(SendError::Refused(_))), "provider request was not refused");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0, "a provider connection was opened");
    let beacon = egress.client(Purpose::Beacon, Duration::from_secs(2));
    assert_eq!(beacon.fetch(&url, |http| http.get(&url)).await.unwrap(), b"{}".to_vec());
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
}
