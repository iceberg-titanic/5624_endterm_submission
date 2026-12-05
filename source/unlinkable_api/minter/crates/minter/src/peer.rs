//! Authenticated, ephemeral-ECDH encrypted minter-to-minter peer channel
//! with multiplexed control RPC and isolated 2PC byte streams (spec section 8.1).

// --- TUNABLE PARAMETERS ---
/// Peer handshake version byte.
const PEER_PROTO_VERSION: u8 = 1;
/// Delay between dial attempts when waiting for the lower-index peer.
const DIAL_RETRY_MS: u64 = 250;
/// Maximum encrypted frame payload size (4 MiB).
const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;
/// Buffer size of each multiplexed 2PC duplex stream.
const DUPLEX_BUF_BYTES: usize = 256 * 1024;
/// Maximum coalesced TCP write batch size on the peer socket (bytes).
const WRITE_BATCH_BYTES: usize = 64 * 1024;
/// Challenge size in handshake auth frames.
const AUTH_CHALLENGE_BYTES: usize = 16;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use alloy::primitives::Address;
use anyhow::{anyhow, bail, ensure, Context, Result};
use crypto_box::aead::rand_core::RngCore;
use crypto_box::aead::{Aead, AeadCore, OsRng};
use crypto_box::{PublicKey, SalsaBox, SecretKey};
use joint_tls::Role;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};

#[derive(Debug, Clone, Deserialize)]
pub struct PeerSpec {
    pub index: u8,
    pub eth_address: String,
    pub x25519_public_key: String,
    pub addr: String,
}

#[derive(Debug, Clone)]
pub struct PeerIdentity {
    pub index: u8,
    pub eth_address: Address,
    pub x25519_pk: [u8; 32],
    pub addr: String,
}

pub fn load_peers(path: &Path) -> Result<Vec<PeerIdentity>> {
    let raw = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let specs: Vec<PeerSpec> = serde_json::from_slice(&raw).context("parsing peers file")?;
    let mut peers = Vec::with_capacity(specs.len());
    for s in specs {
        let eth_address: Address = s
            .eth_address
            .parse()
            .with_context(|| format!("invalid eth_address for peer {}", s.index))?;
        let pk_hex = s
            .x25519_public_key
            .trim()
            .strip_prefix("0x")
            .unwrap_or(s.x25519_public_key.trim());
        let x25519_pk: [u8; 32] = hex::decode(pk_hex)?
            .try_into()
            .map_err(|_| anyhow!("invalid x25519_public_key length for peer {}", s.index))?;
        peers.push(PeerIdentity {
            index: s.index,
            eth_address,
            x25519_pk,
            addr: s.addr,
        });
    }
    Ok(peers)
}

/// Normalizes `socks5h://host:port`, `socks5://host:port`, or bare `host:port`.
fn normalize_proxy_addr(proxy: &str) -> &str {
    let p = proxy.trim();
    p.strip_prefix("socks5h://")
        .or_else(|| p.strip_prefix("socks5://"))
        .unwrap_or(p)
}

/// Dials `addr` directly over TCP or through a SOCKS5 (`socks5h`) Tor proxy.
async fn dial_addr(addr: &str, tor_proxy: Option<&str>) -> Result<TcpStream> {
    let Some(proxy) = tor_proxy.map(normalize_proxy_addr) else {
        return Ok(TcpStream::connect(addr).await?);
    };
    let (host, port_str) = addr
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("peer address {addr} missing :port"))?;
    let port: u16 = port_str.parse().context("invalid peer port")?;

    let mut stream = TcpStream::connect(proxy)
        .await
        .with_context(|| format!("connecting to SOCKS5 proxy {proxy}"))?;
    // Greeting: version 5, 1 method = no auth (0x00).
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greet = [0u8; 2];
    stream.read_exact(&mut greet).await?;
    ensure!(greet == [0x05, 0x00], "SOCKS5 greeting rejected");

    let host_bytes = host.as_bytes();
    ensure!(host_bytes.len() <= u8::MAX as usize, "hostname too long for SOCKS5");
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    ensure!(hdr[0] == 0x05 && hdr[1] == 0x00, "SOCKS5 connect failed (code {})", hdr[1]);
    let skip_len = match hdr[3] {
        0x01 => 4 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            l[0] as usize + 2
        }
        0x04 => 16 + 2,
        other => bail!("unsupported SOCKS5 address type {other}"),
    };
    let mut discard = vec![0u8; skip_len];
    stream.read_exact(&mut discard).await?;
    Ok(stream)
}

async fn write_auth_packet(
    stream: &mut TcpStream,
    sender_index: u8,
    nonce: &[u8; 24],
    ct: &[u8],
) -> Result<()> {
    ensure!(ct.len() <= 1024, "auth ciphertext too large");
    let mut buf = Vec::with_capacity(2 + 24 + 2 + ct.len());
    buf.push(PEER_PROTO_VERSION);
    buf.push(sender_index);
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(&(ct.len() as u16).to_be_bytes());
    buf.extend_from_slice(ct);
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_auth_packet(stream: &mut TcpStream) -> Result<(u8, [u8; 24], Vec<u8>)> {
    let mut hdr = [0u8; 28];
    stream.read_exact(&mut hdr).await?;
    ensure!(hdr[0] == PEER_PROTO_VERSION, "unsupported peer protocol version");
    let sender_index = hdr[1];
    let nonce: [u8; 24] = hdr[2..26].try_into().unwrap();
    let ct_len = u16::from_be_bytes([hdr[26], hdr[27]]) as usize;
    ensure!(ct_len <= 1024, "oversized peer auth packet");
    let mut ct = vec![0u8; ct_len];
    stream.read_exact(&mut ct).await?;
    Ok((sender_index, nonce, ct))
}

async fn handshake_initiator(
    mut stream: TcpStream,
    my_index: u8,
    my_static_sk: &SecretKey,
    peer: &PeerIdentity,
) -> Result<(TcpStream, SalsaBox, SalsaBox, Role)> {
    let eph_sk = SecretKey::generate(&mut OsRng);
    let eph_pk = *eph_sk.public_key().as_bytes();
    let mut challenge = [0u8; AUTH_CHALLENGE_BYTES];
    OsRng.fill_bytes(&mut challenge);

    let peer_static_pk = PublicKey::from(peer.x25519_pk);
    let auth_box = SalsaBox::new(&peer_static_pk, my_static_sk);
    let mut payload = Vec::with_capacity(2 + 32 + AUTH_CHALLENGE_BYTES);
    payload.push(my_index);
    payload.push(peer.index);
    payload.extend_from_slice(&eph_pk);
    payload.extend_from_slice(&challenge);
    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let ct = auth_box
        .encrypt(&nonce, payload.as_slice())
        .map_err(|_| anyhow!("peer auth encrypt failed"))?;
    let nonce_arr: [u8; 24] = nonce.as_slice().try_into().unwrap();
    write_auth_packet(&mut stream, my_index, &nonce_arr, &ct).await?;

    let (resp_idx, r_nonce, r_ct) = read_auth_packet(&mut stream).await?;
    ensure!(resp_idx == peer.index, "unexpected responder index {resp_idx}");
    let r_pt = auth_box
        .decrypt((&r_nonce).into(), r_ct.as_slice())
        .map_err(|_| anyhow!("peer auth reply verification failed"))?;
    ensure!(
        r_pt.len() == 2 + 32 + 32 + AUTH_CHALLENGE_BYTES,
        "bad peer auth reply length"
    );
    ensure!(
        r_pt[0] == peer.index && r_pt[1] == my_index,
        "peer auth reply index mismatch"
    );
    ensure!(&r_pt[34..66] == &eph_pk, "peer auth reply ephemeral echo mismatch");
    ensure!(
        &r_pt[66..66 + AUTH_CHALLENGE_BYTES] == &challenge,
        "peer auth reply challenge mismatch"
    );
    let peer_eph_pk = PublicKey::from(<[u8; 32]>::try_from(&r_pt[2..34]).unwrap());

    let write_box = SalsaBox::new(&peer_eph_pk, &eph_sk);
    let read_box = SalsaBox::new(&peer_eph_pk, &eph_sk);
    let role = if my_index < peer.index {
        Role::Leader
    } else {
        Role::Follower
    };
    Ok((stream, write_box, read_box, role))
}

async fn handshake_responder(
    mut stream: TcpStream,
    my_index: u8,
    my_static_sk: &SecretKey,
    peers: &[PeerIdentity],
) -> Result<(TcpStream, SalsaBox, SalsaBox, PeerIdentity, Role)> {
    let (sender_idx, nonce, ct) = read_auth_packet(&mut stream).await?;
    let peer = peers
        .iter()
        .find(|p| p.index == sender_idx && p.index != my_index)
        .ok_or_else(|| anyhow!("unknown peer index {sender_idx}"))?
        .clone();

    let peer_static_pk = PublicKey::from(peer.x25519_pk);
    let auth_box = SalsaBox::new(&peer_static_pk, my_static_sk);
    let pt = auth_box
        .decrypt((&nonce).into(), ct.as_slice())
        .map_err(|_| anyhow!("peer auth verification failed from index {sender_idx}"))?;
    ensure!(pt.len() == 2 + 32 + AUTH_CHALLENGE_BYTES, "bad auth packet");
    ensure!(
        pt[0] == peer.index && pt[1] == my_index,
        "auth index mismatch"
    );
    let peer_eph_bytes: [u8; 32] = pt[2..34].try_into().unwrap();
    let challenge = &pt[34..34 + AUTH_CHALLENGE_BYTES];

    let eph_sk = SecretKey::generate(&mut OsRng);
    let my_eph_pk = *eph_sk.public_key().as_bytes();
    let mut reply = Vec::with_capacity(2 + 32 + 32 + AUTH_CHALLENGE_BYTES);
    reply.push(my_index);
    reply.push(peer.index);
    reply.extend_from_slice(&my_eph_pk);
    reply.extend_from_slice(&peer_eph_bytes);
    reply.extend_from_slice(challenge);
    let r_nonce = SalsaBox::generate_nonce(&mut OsRng);
    let r_ct = auth_box
        .encrypt(&r_nonce, reply.as_slice())
        .map_err(|_| anyhow!("peer auth reply encrypt failed"))?;
    let r_nonce_arr: [u8; 24] = r_nonce.as_slice().try_into().unwrap();
    write_auth_packet(&mut stream, my_index, &r_nonce_arr, &r_ct).await?;

    let peer_eph_pk = PublicKey::from(peer_eph_bytes);
    let write_box = SalsaBox::new(&peer_eph_pk, &eph_sk);
    let read_box = SalsaBox::new(&peer_eph_pk, &eph_sk);
    let role = if my_index < peer.index {
        Role::Leader
    } else {
        Role::Follower
    };
    Ok((stream, write_box, read_box, peer, role))
}

/// Connects to one authenticated peer using deterministic role convention:
/// every minter listens (when `listen_addr` is `Some`) for peers with `index > my_index`
/// and simultaneously dials lower-index peers (`index < my_index`). Lowest index = Leader.
pub async fn connect_peer(
    my_index: u8,
    my_static_sk: &SecretKey,
    peers: &[PeerIdentity],
    listen_addr: Option<&str>,
    tor_proxy: Option<&str>,
) -> Result<(PeerMux, PeerIdentity, Role)> {
    let listener = match listen_addr {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .with_context(|| format!("binding peer listener on {addr}"))?,
        ),
        None => None,
    };

    let lower_peers: Vec<PeerIdentity> = peers
        .iter()
        .filter(|p| p.index < my_index)
        .cloned()
        .collect();

    loop {
        let accept_fut = async {
            if let Some(ref l) = listener {
                l.accept().await.map(|(s, _)| s)
            } else {
                std::future::pending().await
            }
        };

        let dial_fut = async {
            if lower_peers.is_empty() {
                std::future::pending::<(PeerIdentity, TcpStream)>().await
            } else {
                let (tx, mut rx) = tokio::sync::mpsc::channel::<(PeerIdentity, TcpStream)>(4);
                let mut tasks = Vec::with_capacity(lower_peers.len());
                for p in lower_peers.clone() {
                    let tx = tx.clone();
                    let proxy = tor_proxy.map(str::to_owned);
                    tasks.push(tokio::spawn(async move {
                        loop {
                            if let Ok(s) = dial_addr(&p.addr, proxy.as_deref()).await {
                                let _ = tx.send((p, s)).await;
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(DIAL_RETRY_MS)).await;
                        }
                    }));
                }
                let chosen = rx
                    .recv()
                    .await
                    .expect("dial channel closed while lower_peers non-empty");
                for t in tasks {
                    t.abort();
                }
                chosen
            }
        };

        tokio::select! {
            accepted = accept_fut => {
                let tcp = accepted?;
                match handshake_responder(tcp, my_index, my_static_sk, peers).await {
                    Ok((stream, write_box, read_box, peer, role)) => {
                        let mux = PeerMux::start(stream, write_box, read_box, my_index, peer.index);
                        return Ok((mux, peer, role));
                    }
                    Err(e) => {
                        tracing::warn!("rejected inbound peer handshake: {e:#}");
                    }
                }
            }
            (peer, tcp) = dial_fut => {
                match handshake_initiator(tcp, my_index, my_static_sk, &peer).await {
                    Ok((stream, write_box, read_box, role)) => {
                        let mux = PeerMux::start(stream, write_box, read_box, my_index, peer.index);
                        return Ok((mux, peer, role));
                    }
                    Err(e) => {
                        tracing::warn!(peer = peer.index, "outbound peer handshake failed: {e:#}");
                        tokio::time::sleep(Duration::from_millis(DIAL_RETRY_MS)).await;
                    }
                }
            }
        }
    }
}

const FRAME_CONTROL: u8 = 0;
const FRAME_STREAM_DATA: u8 = 1;
const FRAME_STREAM_CLOSE: u8 = 2;

struct OutboundFrame {
    kind: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

/// Encrypted, multiplexed channel carrying JSON control RPCs alongside
/// isolated per-session `DuplexStream` byte pipes for `mpz_common::Context`.
pub struct PeerMux {
    out_tx: mpsc::Sender<OutboundFrame>,
    ctrl_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    streams: Arc<Mutex<HashMap<u32, mpsc::UnboundedSender<Option<Vec<u8>>>>>>,
    pending: Arc<Mutex<HashMap<u32, mpsc::UnboundedReceiver<Option<Vec<u8>>>>>>,
}

fn dir_nonce(dir_tag: u8, seq: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[0] = dir_tag;
    n[1..9].copy_from_slice(&seq.to_be_bytes());
    n
}

impl PeerMux {
    fn start(
        stream: TcpStream,
        write_box: SalsaBox,
        read_box: SalsaBox,
        my_index: u8,
        peer_index: u8,
    ) -> Self {
        let _ = stream.set_nodelay(true);
        let (mut rd, mut wr) = stream.into_split();
        let send_tag = if my_index < peer_index { 0u8 } else { 1u8 };
        let recv_tag = 1u8 ^ send_tag;

        let (out_tx, mut out_rx) = mpsc::channel::<OutboundFrame>(256);
        let (ctrl_tx, ctrl_rx) = mpsc::channel::<Vec<u8>>(64);
        let streams: Arc<Mutex<HashMap<u32, mpsc::UnboundedSender<Option<Vec<u8>>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let pending: Arc<Mutex<HashMap<u32, mpsc::UnboundedReceiver<Option<Vec<u8>>>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        tokio::spawn(async move {
            let mut seq = 0u64;
            let mut total_tx: u64 = 0;
            let mut next_log: u64 = 1024 * 1024;
            let mut batch = Vec::with_capacity(WRITE_BATCH_BYTES);
            while let Some(first) = out_rx.recv().await {
                batch.clear();
                let mut cur = Some(first);
                while let Some(frame) = cur {
                    let mut pt = Vec::with_capacity(5 + frame.payload.len());
                    pt.push(frame.kind);
                    pt.extend_from_slice(&frame.stream_id.to_be_bytes());
                    pt.extend_from_slice(&frame.payload);
                    let nonce = dir_nonce(send_tag, seq);
                    seq = seq.saturating_add(1);
                    let Ok(ct) = write_box.encrypt((&nonce).into(), pt.as_slice()) else {
                        return;
                    };
                    batch.extend_from_slice(&(ct.len() as u32).to_be_bytes());
                    batch.extend_from_slice(&ct);
                    cur = if batch.len() < WRITE_BATCH_BYTES {
                        out_rx.try_recv().ok()
                    } else {
                        None
                    };
                }
                if let Err(err) = wr.write_all(&batch).await {
                    tracing::warn!(%err, total_tx_kb = total_tx / 1024, "peer mux write loop exited");
                    break;
                }
                total_tx += batch.len() as u64;
                if total_tx >= next_log {
                    tracing::info!(total_tx_kb = total_tx / 1024, "peer mux tx progress");
                    next_log += 1024 * 1024;
                }
            }
        });

        let read_streams = streams.clone();
        let read_pending = pending.clone();
        tokio::spawn(async move {
            let mut seq = 0u64;
            let mut total_rx: u64 = 0;
            let mut next_log: u64 = 1024 * 1024;
            let mut len_buf = [0u8; 4];
            loop {
                if let Err(err) = rd.read_exact(&mut len_buf).await {
                    tracing::warn!(%err, total_rx_kb = total_rx / 1024, "peer mux read header exited");
                    break;
                }
                let ct_len = u32::from_be_bytes(len_buf) as usize;
                if ct_len == 0 || ct_len > MAX_FRAME_LEN {
                    tracing::warn!(ct_len, "peer mux frame length out of bounds");
                    break;
                }
                let mut ct = vec![0u8; ct_len];
                if let Err(err) = rd.read_exact(&mut ct).await {
                    tracing::warn!(%err, ct_len, total_rx_kb = total_rx / 1024, "peer mux read body exited");
                    break;
                }
                total_rx += (4 + ct_len) as u64;
                if total_rx >= next_log {
                    tracing::info!(total_rx_kb = total_rx / 1024, "peer mux rx progress");
                    next_log += 1024 * 1024;
                }
                let nonce = dir_nonce(recv_tag, seq);
                seq = seq.saturating_add(1);
                let Ok(pt) = read_box.decrypt((&nonce).into(), ct.as_slice()) else {
                    tracing::error!("peer frame AEAD verification failed");
                    break;
                };
                if pt.len() < 5 {
                    break;
                }
                let kind = pt[0];
                let stream_id = u32::from_be_bytes(pt[1..5].try_into().unwrap());
                let body = pt[5..].to_vec();
                match kind {
                    FRAME_CONTROL => {
                        if ctrl_tx.send(body).await.is_err() {
                            break;
                        }
                    }
                    FRAME_STREAM_DATA => {
                        let tx = {
                            let mut guard = read_streams.lock().await;
                            if let Some(tx) = guard.get(&stream_id) {
                                tx.clone()
                            } else {
                                let (tx, rx) = mpsc::unbounded_channel();
                                guard.insert(stream_id, tx.clone());
                                read_pending.lock().await.insert(stream_id, rx);
                                tx
                            }
                        };
                        let _ = tx.send(Some(body));
                    }
                    FRAME_STREAM_CLOSE => {
                        let tx = read_streams.lock().await.remove(&stream_id);
                        if let Some(tx) = tx {
                            let _ = tx.send(None);
                        }
                    }
                    _ => break,
                }
            }
            // Drop all active stream senders so blocked 2PC tasks observe EOF cleanly on disconnect.
            read_streams.lock().await.clear();
        });

        Self {
            out_tx,
            ctrl_rx: Mutex::new(ctrl_rx),
            streams,
            pending,
        }
    }

    pub async fn send_control<T: Serialize>(&self, msg: &T) -> Result<()> {
        let payload = serde_json::to_vec(msg)?;
        self.out_tx
            .send(OutboundFrame {
                kind: FRAME_CONTROL,
                stream_id: 0,
                payload,
            })
            .await
            .map_err(|_| anyhow!("peer connection closed"))
    }

    pub async fn recv_control<T: for<'de> Deserialize<'de>>(&self) -> Result<T> {
        let mut rx = self.ctrl_rx.lock().await;
        let bytes = rx
            .recv()
            .await
            .ok_or_else(|| anyhow!("peer disconnected while reading control message"))?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Allocates an isolated bidirectional `DuplexStream` bound to `stream_id`.
    /// Must be called on BOTH peers before any 2PC bytes for `stream_id` are written.
    pub async fn open_stream(&self, stream_id: u32) -> Result<DuplexStream> {
        let (local, remote) = tokio::io::duplex(DUPLEX_BUF_BYTES);
        let (mut r_half, mut w_half) = tokio::io::split(remote);
        let mut in_rx = if let Some(rx) = self.pending.lock().await.remove(&stream_id) {
            rx
        } else {
            let (in_tx, in_rx) = mpsc::unbounded_channel();
            let mut guard = self.streams.lock().await;
            ensure!(
                guard.insert(stream_id, in_tx).is_none(),
                "stream {stream_id} already active"
            );
            in_rx
        };

        tokio::spawn(async move {
            while let Some(chunk) = in_rx.recv().await {
                let Some(data) = chunk else {
                    break;
                };
                if w_half.write_all(&data).await.is_err() {
                    break;
                }
            }
            let _ = w_half.shutdown().await;
        });

        let out_tx = self.out_tx.clone();
        let streams = self.streams.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match r_half.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let _ = out_tx
                            .send(OutboundFrame {
                                kind: FRAME_STREAM_CLOSE,
                                stream_id,
                                payload: Vec::new(),
                            })
                            .await;
                        streams.lock().await.remove(&stream_id);
                        break;
                    }
                    Ok(n) => {
                        if out_tx
                            .send(OutboundFrame {
                                kind: FRAME_STREAM_DATA,
                                stream_id,
                                payload: buf[..n].to_vec(),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });

        Ok(local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_scheme_normalization() {
        assert_eq!(normalize_proxy_addr("socks5h://127.0.0.1:9050"), "127.0.0.1:9050");
        assert_eq!(normalize_proxy_addr("socks5://127.0.0.1:9050"), "127.0.0.1:9050");
        assert_eq!(normalize_proxy_addr("127.0.0.1:9050"), "127.0.0.1:9050");
    }

    #[tokio::test]
    async fn socks5_onion_peer_channel_round_trip() {
        let sk0 = SecretKey::generate(&mut OsRng);
        let sk1 = SecretKey::generate(&mut OsRng);
        let pk0 = *sk0.public_key().as_bytes();
        let pk1 = *sk1.public_key().as_bytes();

        // Real minter 0 listener on loopback.
        let listener0 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let real_addr0 = listener0.local_addr().unwrap();

        // Mock SOCKS5 Tor proxy that resolves `.onion` hostnames to `real_addr0`.
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = format!("socks5h://{}", proxy_listener.local_addr().unwrap());

        tokio::spawn(async move {
            let (mut client, _) = proxy_listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            client.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            client.write_all(&[0x05, 0x00]).await.unwrap();

            let mut hdr = [0u8; 5];
            client.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0x05);
            assert_eq!(hdr[1], 0x01); // CONNECT
            assert_eq!(hdr[3], 0x03); // ATYP DOMAINNAME (.onion)
            let host_len = hdr[4] as usize;
            let mut host_port = vec![0u8; host_len + 2];
            client.read_exact(&mut host_port).await.unwrap();
            let domain = std::str::from_utf8(&host_port[..host_len]).unwrap();
            assert_eq!(domain, "icebergtestpeer0.onion");

            let target = TcpStream::connect(real_addr0).await.unwrap();
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 1])
                .await
                .unwrap();
            let (mut cr, mut cw) = client.into_split();
            let (mut tr, mut tw) = target.into_split();
            let a = tokio::spawn(async move { tokio::io::copy(&mut cr, &mut tw).await });
            let b = tokio::spawn(async move { tokio::io::copy(&mut tr, &mut cw).await });
            let _ = tokio::join!(a, b);
        });

        let peers0 = vec![PeerIdentity {
            index: 1,
            eth_address: Address::repeat_byte(0x11),
            x25519_pk: pk1,
            addr: "unused:1".into(),
        }];
        let peers1 = vec![PeerIdentity {
            index: 0,
            eth_address: Address::repeat_byte(0x00),
            x25519_pk: pk0,
            addr: "icebergtestpeer0.onion:9100".into(),
        }];

        let responder_task = tokio::spawn(async move {
            let (tcp, _) = listener0.accept().await.unwrap();
            let (stream, wr, rd, peer, role) =
                handshake_responder(tcp, 0, &sk0, &peers0).await.unwrap();
            assert_eq!(peer.index, 1);
            assert_eq!(role, Role::Leader);
            PeerMux::start(stream, wr, rd, 0, 1)
        });

        let dialed = dial_addr(&peers1[0].addr, Some(&proxy_addr)).await.unwrap();
        let (stream1, wr1, rd1, role1) =
            handshake_initiator(dialed, 1, &sk1, &peers1[0]).await.unwrap();
        assert_eq!(role1, Role::Follower);
        let mux1 = PeerMux::start(stream1, wr1, rd1, 1, 0);
        let mux0 = responder_task.await.unwrap();

        mux0.send_control(&"hello-via-socks5-onion").await.unwrap();
        let msg: String = mux1.recv_control().await.unwrap();
        assert_eq!(msg, "hello-via-socks5-onion");
    }
}
