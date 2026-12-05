//! The broadcaster against a fake Ethereum peer behind a fake Tor proxy, on
//! this computer only.

// TUNABLE PARAMETERS
/// Pull timeout used by the tests.
const PULL: Duration = Duration::from_millis(1500);

use super::*;
use alloy_primitives::B256;
use futures_util::{SinkExt, StreamExt};
use crate::net::tests::{Behaviour, tor};
use alloy_eips::eip2718::Decodable2718;
use reth_ecies::stream::ECIESStream;
use reth_eth_wire::{
    EthNetworkPrimitives, GetPooledTransactions, HelloMessageWithProtocols, UnauthedEthStream, UnauthedP2PStream,
    UnifiedStatus, snap::GetAccountRangeMessage,
};
use secp256k1::{SECP256K1, SecretKey};
use tokio::net::TcpListener;

// A historical mainnet transaction (also in rpc.rs's tests). Its chain does
// not matter on the wire.
const TX: &str = "0x02f872018307910d808507204d2cb1827d0094388c818ca8b9251b393131c08a736a67ccb19297880320d04823e2701c80c001a0cf024f4815304df2867a1a74e9d2707b6abda0337d2d54a4438d453f4160f190a07ac0e6b3bc9395b5b9c8b9e6d77204a236577a5b18467b9175c01de4faa208d9";

fn transaction() -> Arc<TransactionSigned> {
    let bytes = hex::decode(TX.trim_start_matches("0x")).unwrap();
    Arc::new(TransactionSigned::decode_2718(&mut bytes.as_slice()).unwrap())
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Asks for every announced transaction.
    Pull,
    /// Never asks.
    Silent,
    /// Says it is a discovery crawler.
    Crawler,
}

/// What the fake peer received.
#[derive(Debug, Clone, PartialEq)]
enum Seen {
    Announced { hash: B256, size: Option<usize>, kind: Option<u8> },
    Body(Vec<u8>),
    Pushed(B256),
    Session,
}

async fn fake_peer(mode: Mode) -> (u16, PeerId, mpsc::UnboundedReceiver<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let secret = SecretKey::new(&mut secp256k1::rand::thread_rng());
    let id = reth_network_peers::pk2id(&secret.public_key(SECP256K1));
    let (seen, events) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let Ok(ecies) = ECIESStream::incoming(stream, secret).await else { return };
                let client = if mode == Mode::Crawler { "enrscout/1.0" } else { "Geth/v1.17.7-stable" };
                let hello = HelloMessageWithProtocols::builder(id).client_version(client).build();
                let Ok((p2p, _)) = UnauthedP2PStream::new(ecies).handshake(hello).await else { return };
                let version = p2p.shared_capabilities().eth_version().unwrap();
                let spec = crate::chain::sepolia_spec();
                let head = fallback_head(&spec);
                let mut status = UnifiedStatus::spec_builder(&spec, &head);
                status.set_eth_version(version);
                status.earliest_block = Some(0);
                status.latest_block = Some(0);
                let Ok((mut eth, _)) =
                    UnauthedEthStream::new(p2p).handshake::<EthNetworkPrimitives>(status, spec.fork_filter(head)).await
                else {
                    return;
                };
                let _ = seen.send(Seen::Session);
                while let Some(Ok(message)) = eth.next().await {
                    let announced: Vec<(B256, Option<usize>, Option<u8>)> = match message {
                        EthMessage::NewPooledTransactionHashes66(msg) => msg.0.into_iter().map(|h| (h, None, None)).collect(),
                        EthMessage::NewPooledTransactionHashes68(msg) => msg.hashes.into_iter().zip(msg.sizes)
                            .zip(msg.types).map(|((h, s), t)| (h, Some(s), Some(t))).collect(),
                        EthMessage::NewPooledTransactionHashes72(msg) => msg.hashes.into_iter().zip(msg.sizes)
                            .zip(msg.types).map(|((h, s), t)| (h, Some(s), Some(t))).collect(),
                        EthMessage::PooledTransactions(pair) => {
                            for tx in pair.message.0 {
                                let _ = seen.send(Seen::Body(tx.encoded_2718()));
                            }
                            continue;
                        }
                        EthMessage::Transactions(txs) => {
                            for tx in txs.0 {
                                let _ = seen.send(Seen::Pushed(*tx.tx_hash()));
                            }
                            continue;
                        }
                        _ => continue,
                    };
                    for (hash, size, kind) in announced {
                        let _ = seen.send(Seen::Announced { hash, size, kind });
                        if mode == Mode::Pull {
                            let ask = EthMessage::GetPooledTransactions(RequestPair {
                                request_id: 7,
                                message: GetPooledTransactions(vec![hash]),
                            });
                            let _ = eth.send(ask).await;
                        }
                    }
                }
            });
        }
    });
    (port, id, events)
}

/// A broadcaster whose only candidate is the fake peer, reached through the fake Tor.
async fn broadcaster(mode: Mode) -> (Arc<Broadcaster>, crate::net::tests::Proxy, crate::net::tests::Control,
    mpsc::UnboundedReceiver<Seen>) {
    let (port, id, seen) = fake_peer(mode).await;
    let (proxy, control, egress) = tor(port, Behaviour::Forward).await;
    // Any address: the fake proxy forwards every circuit to the fake peer.
    let address: SocketAddr = "192.0.2.10:30303".parse().unwrap();
    let candidates: Candidates = Arc::new(move || vec![(id, address)]);
    let none: HeadSource = Arc::new(|| Box::pin(async { None }));
    let broadcaster = Broadcaster::new(egress, crate::chain::sepolia_spec(), none, candidates, Default::default(), 2);
    tokio::spawn(broadcaster.clone().maintain());
    (broadcaster, proxy, control, seen)
}

async fn until_ready(broadcaster: &Broadcaster) {
    tokio::time::timeout(SETTLE + Duration::from_secs(5), async {
        while broadcaster.ready() == 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("a session became ready");
}

#[tokio::test]
async fn an_announced_transaction_is_pulled_with_its_exact_bytes_over_tor() {
    let (broadcaster, proxy, _control, mut seen) = broadcaster(Mode::Pull).await;
    until_ready(&broadcaster).await;
    let tx = transaction();
    let mut broadcast = broadcaster.announce(tx.clone(), PULL).await.unwrap().expect("announced");
    let started = Instant::now();
    assert_eq!(broadcast.first().await, Outcome::Pulled);
    assert!(started.elapsed() < PULL, "it did not wait for the pull timeout");
    let mut events = Vec::new();
    while let Ok(event) = seen.try_recv() {
        events.push(event);
    }
    let size = tx.encode_2718_len();
    assert!(events.contains(&Seen::Announced { hash: *tx.tx_hash(), size: Some(size), kind: Some(2) }), "{events:?}");
    assert!(events.contains(&Seen::Body(tx.encoded_2718())), "{events:?}");
    assert!(!events.iter().any(|event| matches!(event, Seen::Pushed(_))));
    // Dialed through the proxy, under a broadcast identity, by address.
    let connects = proxy.seen();
    assert!(!connects.is_empty() && connects.iter().all(|c| c.user.starts_with("broadcast/")), "{connects:?}");
    // One transaction per session: it is gone from the pool.
    assert_eq!(broadcaster.ready(), 0);
    assert_eq!(broadcaster.status()["bodies_pulled"], 1);
}

#[tokio::test]
async fn a_peer_that_does_not_ask_is_sent_the_body_after_the_timeout() {
    let (broadcaster, _proxy, _control, mut seen) = broadcaster(Mode::Silent).await;
    until_ready(&broadcaster).await;
    let tx = transaction();
    let started = Instant::now();
    let mut broadcast = broadcaster.announce(tx.clone(), PULL).await.unwrap().expect("announced");
    assert_eq!(broadcast.first().await, Outcome::Pushed);
    assert!(started.elapsed() >= PULL);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut events = Vec::new();
    while let Ok(event) = seen.try_recv() {
        events.push(event);
    }
    assert!(events.contains(&Seen::Pushed(*tx.tx_hash())), "{events:?}");
    assert_eq!(broadcaster.status()["bodies_pushed_unasked"], 1);
}

#[tokio::test]
async fn crawlers_are_never_used_and_nothing_is_announced_without_a_session() {
    let (broadcaster, proxy, _control, mut seen) = broadcaster(Mode::Crawler).await;
    tokio::time::sleep(SETTLE + Duration::from_millis(500)).await;
    assert!(!proxy.seen().is_empty(), "it was dialed");
    assert_eq!(broadcaster.ready(), 0);
    assert!(broadcaster.announce(transaction(), PULL).await.unwrap().is_none());
    assert!(!std::iter::from_fn(|| seen.try_recv().ok()).any(|event| matches!(event, Seen::Announced { .. })));
}

#[tokio::test]
async fn nothing_is_dialed_or_sent_while_tor_is_not_in_use() {
    let (port, id, _seen) = fake_peer(Mode::Pull).await;
    let (proxy, control, egress) = tor(port, Behaviour::Forward).await;
    control.set(20);
    egress.check().await;
    let address: SocketAddr = "192.0.2.10:30303".parse().unwrap();
    let none: HeadSource = Arc::new(|| Box::pin(async { None }));
    let broadcaster = Broadcaster::new(egress, crate::chain::sepolia_spec(), none,
        Arc::new(move || vec![(id, address)]), Default::default(), 2);
    tokio::spawn(broadcaster.clone().maintain());
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(proxy.seen().is_empty());
    assert!(broadcaster.announce(transaction(), PULL).await.unwrap().is_none());
}

#[test]
fn the_fallback_head_states_the_current_forks() {
    // Against the head the main node starts from, which peers accept.
    let spec = crate::chain::sepolia_spec();
    let fallback = fallback_head(&spec);
    let main = Head { number: 23_290_350, timestamp: fallback.timestamp, ..fallback };
    assert_eq!(spec.fork_id(&fallback), spec.fork_id(&main));
}

#[test]
fn the_prepared_bytes_are_the_signed_transaction() {
    let tx = transaction();
    let prepared = prepare(tx.clone()).unwrap();
    assert_eq!(prepared.pooled.encoded_2718(), tx.encoded_2718());
}

/// A peer that shares snap and answers GetAccountRange with an empty range
/// (recording each request). Several can run: the fake proxy reaches a
/// 127.0.0.1 target at its own port.
async fn fake_snap_peer() -> ((PeerId, SocketAddr), mpsc::UnboundedReceiver<GetAccountRangeMessage>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let secret = SecretKey::new(&mut secp256k1::rand::thread_rng());
    let id = reth_network_peers::pk2id(&secret.public_key(SECP256K1));
    let (seen, requests) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let spec = crate::chain::sepolia_spec();
                let head = fallback_head(&spec);
                let Ok(mut session) = crate::tor_wire::Session::accept(stream, secret, &spec, &head).await else { return };
                while let Some(Ok(message)) = session.next().await {
                    if let Incoming::Snap(SnapProtocolMessage::GetAccountRange(request)) = message {
                        let request_id = request.request_id;
                        let _ = seen.send(request);
                        let reply = SnapProtocolMessage::AccountRange(AccountRangeMessage { request_id, accounts: vec![], proof: vec![] });
                        if session.send_snap(&reply).await.is_err() || session.flush().await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    ((id, address), requests)
}

/// A broadcaster over `peers` snap peers, keeping that many sessions.
async fn snap_broadcaster(peers: usize, behaviour: Behaviour)
    -> (Arc<Broadcaster>, crate::net::tests::Proxy, crate::net::tests::Control, Vec<mpsc::UnboundedReceiver<GetAccountRangeMessage>>) {
    let mut books = Vec::new();
    let mut requests = Vec::new();
    for _ in 0..peers {
        let (entry, seen) = fake_snap_peer().await;
        books.push(entry);
        requests.push(seen);
    }
    // The proxy's default target is unused: every candidate is on loopback.
    let (proxy, control, egress) = tor(1, behaviour).await;
    let none: HeadSource = Arc::new(|| Box::pin(async { None }));
    let broadcaster = Broadcaster::new(egress, crate::chain::sepolia_spec(), none, Arc::new(move || books.clone()),
        Default::default(), peers);
    tokio::spawn(broadcaster.clone().maintain());
    (broadcaster, proxy, control, requests)
}

async fn until_ready_count(broadcaster: &Broadcaster, count: usize) {
    tokio::time::timeout(SETTLE + Duration::from_secs(8), async {
        while broadcaster.ready() < count {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the sessions became ready");
}

fn account_range(request_id: u64) -> SnapProtocolMessage {
    SnapProtocolMessage::GetAccountRange(GetAccountRangeMessage {
        request_id, root_hash: B256::repeat_byte(1), starting_hash: B256::ZERO,
        limit_hash: B256::repeat_byte(0xff), response_bytes: 1024,
    })
}

#[tokio::test]
async fn a_leased_session_carries_snap_requests_and_the_broadcast_reserve_is_kept() {
    let (broadcaster, proxy, _control, mut requests) = snap_broadcaster(BROADCAST_RESERVE + 1, Behaviour::Forward).await;
    until_ready_count(&broadcaster, BROADCAST_RESERVE + 1).await;
    assert_eq!(broadcaster.status()["ready_with_snap"], BROADCAST_RESERVE + 1);
    let lease = broadcaster.lease_snap(Instant::now() + Duration::from_secs(30)).expect("a session is leased");
    assert_eq!(lease.version, 2);
    // Only the reserve is left: the next lease is refused.
    assert!(broadcaster.lease_snap(Instant::now() + Duration::from_secs(30)).is_none());
    assert_eq!(broadcaster.status()["snap_leases_refused_for_reserve"], 1);
    assert_eq!(broadcaster.ready(), BROADCAST_RESERVE);
    // A request and its answer, matched by id, on the leased session.
    let (response, answer) = oneshot::channel();
    lease.commands.send(Command { request: account_range(41), response, deadline: Instant::now() + Duration::from_secs(5) })
        .await.unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(5), answer).await.unwrap().unwrap();
    assert!(matches!(answer, Ok(SnapProtocolMessage::AccountRange(AccountRangeMessage { request_id: 41, .. }))), "{answer:?}");
    let asked: Vec<_> = requests.iter_mut().filter_map(|seen| seen.try_recv().ok()).collect();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].request_id, 41);
    // Every session was dialed through Tor under a broadcast identity.
    assert!(proxy.seen().iter().all(|c| c.user.starts_with("broadcast/")));
    // Dropping the lease closes the session; it is not returned to the pool.
    drop(lease);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(broadcaster.ready(), BROADCAST_RESERVE);
}

#[tokio::test]
async fn a_request_the_peer_does_not_answer_times_out_without_ending_the_lease() {
    let (broadcaster, _proxy, _control, _requests) = snap_broadcaster(BROADCAST_RESERVE + 1, Behaviour::Forward).await;
    until_ready_count(&broadcaster, BROADCAST_RESERVE + 1).await;
    let lease = broadcaster.lease_snap(Instant::now() + Duration::from_secs(30)).unwrap();
    // The fake peer answers account ranges only: a bytecode request goes unanswered.
    let (response, answer) = oneshot::channel();
    let codes = SnapProtocolMessage::GetByteCodes(reth_eth_wire::snap::GetByteCodesMessage {
        request_id: 5, hashes: vec![B256::repeat_byte(2)], response_bytes: 1024,
    });
    lease.commands.send(Command { request: codes, response, deadline: Instant::now() + Duration::from_millis(500) })
        .await.unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(3), answer).await.unwrap().unwrap();
    assert!(matches!(answer, Err(Failure::Timeout)), "{answer:?}");
    // The session still serves the lease.
    let (response, answer) = oneshot::channel();
    lease.commands.send(Command { request: account_range(6), response, deadline: Instant::now() + Duration::from_secs(5) })
        .await.unwrap();
    assert!(matches!(tokio::time::timeout(Duration::from_secs(5), answer).await.unwrap().unwrap(), Ok(_)));
}

#[tokio::test]
async fn a_connect_that_hangs_is_retried_on_a_second_circuit() {
    let (broadcaster, proxy, _control, _requests) = snap_broadcaster(1, Behaviour::HangOnce).await;
    until_ready_count(&broadcaster, 1).await;
    let status = broadcaster.status();
    assert_eq!(status["second_circuits"], 1, "{status}");
    assert_eq!(status["opened_on_second_circuit"], 1, "{status}");
    // Two CONNECTs on different circuits (SOCKS passwords).
    let connects = proxy.seen();
    assert_eq!(connects.len(), 2);
    assert_ne!(connects[0].password, connects[1].password);
}

/// A guard that allows the announcement and refuses every later release.
fn expires_after_announcement() -> ReleaseGuard {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Arc::new(move || calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0)
}

#[tokio::test]
async fn a_guard_that_refuses_stops_the_announcement() {
    let (broadcaster, _proxy, _control, mut seen) = broadcaster(Mode::Pull).await;
    until_ready(&broadcaster).await;
    let refuse: ReleaseGuard = Arc::new(|| false);
    assert!(broadcaster.announce_guarded(transaction(), PULL, Some(refuse)).await.unwrap().is_none());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!std::iter::from_fn(|| seen.try_recv().ok()).any(|event| matches!(event, Seen::Announced { .. })));
    // The session was not used up.
    assert_eq!(broadcaster.ready(), 1);
}

#[tokio::test]
async fn a_guard_that_expires_after_announcement_keeps_the_body_from_a_pulling_peer() {
    let (broadcaster, _proxy, _control, mut seen) = broadcaster(Mode::Pull).await;
    until_ready(&broadcaster).await;
    let tx = transaction();
    let mut broadcast = broadcaster.announce_guarded(tx.clone(), PULL, Some(expires_after_announcement()))
        .await.unwrap().expect("announced");
    assert_eq!(broadcast.first().await, Outcome::Failed);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let events: Vec<_> = std::iter::from_fn(|| seen.try_recv().ok()).collect();
    assert!(events.iter().any(|event| matches!(event, Seen::Announced { .. })), "{events:?}");
    assert!(!events.iter().any(|event| matches!(event, Seen::Body(_) | Seen::Pushed(_))), "{events:?}");
}

#[tokio::test]
async fn a_guard_that_expires_after_announcement_keeps_the_body_from_a_silent_peer() {
    let (broadcaster, _proxy, _control, mut seen) = broadcaster(Mode::Silent).await;
    until_ready(&broadcaster).await;
    let mut broadcast = broadcaster.announce_guarded(transaction(), PULL, Some(expires_after_announcement()))
        .await.unwrap().expect("announced");
    assert_eq!(broadcast.first().await, Outcome::Failed);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!std::iter::from_fn(|| seen.try_recv().ok()).any(|event| matches!(event, Seen::Body(_) | Seen::Pushed(_))));
}

#[test]
fn candidates_are_snap_servers_only_saved_ones_first_each_once() {
    use alloy_primitives::B512;
    use crate::good_peers::GoodPeers;
    let dir = std::env::temp_dir().join(format!("tor-candidates-{}", rand::random::<u64>()));
    let good = dir.join("good_peers.json");
    let at = |a: u8| std::net::SocketAddr::from(([198, 51, a, 7], 30303));
    let (eth_only, both, snap_only, dns_only) =
        (B512::repeat_byte(1), B512::repeat_byte(2), B512::repeat_byte(3), B512::repeat_byte(4));
    let eth = GoodPeers::load(&good);
    assert!(eth.record(eth_only, at(1), 71) && eth.record(both, at(2), 71));
    let snap = GoodPeers::load(&good.with_extension("snap.json"));
    assert!(snap.record(both, at(2), 1) && snap.record(snap_only, at(3), 1));
    let dns: crate::discovery::DnsBook = Default::default();
    dns.lock().unwrap().extend([(both, at(2)), (dns_only, at(4))]);
    let ids: Vec<_> = peer_books(dns, good)().into_iter().map(|(id, _)| id).collect();
    assert_eq!(ids.len(), 3, "each peer once");
    let (snap_first, rest) = ids.split_at(2);
    assert!(snap_first.contains(&both) && snap_first.contains(&snap_only), "saved SNAP servers first");
    assert_eq!(rest, [dns_only], "then the SNAP peers of the signed lists");
    assert!(!ids.contains(&eth_only), "saved eth-only peers are not Tor candidates");
    let _ = std::fs::remove_dir_all(dir);
}
