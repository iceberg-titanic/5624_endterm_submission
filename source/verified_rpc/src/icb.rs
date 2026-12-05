//! The Iceberg peer protocol `icb/1` (plan I-9, E-1, E-2, E-5, E-6; channel
//! decided in amendment A8): a separate application subprotocol on the
//! existing DevP2P RLPx encrypted transport. Ethereum protocols are not
//! modified, and there is no discovery, relay or hosted server.
//!
//! - Participants are configured statically by enode (node identity and
//!   address). The capability is offered only on connections to or from a
//!   participant's address, so ordinary Ethereum peers never see it, and a
//!   session is authenticated by the RLPx node identity against the list.
//! - Handshake (E-1): both sides send `Hello` with the chain and the registry
//!   digest; a mismatch ends the session.
//! - Evidence (E-2): `GetEvidence` carries an `EvidenceRequest`; the answer is
//!   an evidence group from the server's own holdings, or an explicit status.
//!   The requester verifies everything itself against its own headers; no
//!   answer is trusted because of who sent it.
//! - Bounds (E-6): frame size, requests in flight per session, a deadline per
//!   request, and strict decoding (an undecodable frame ends the session).
//!
//! - Consensus relay (E-4): `GetConsensus` is answered with the newest
//!   finality and optimistic light-client objects the participant applied.
//!   The receiver verifies them from its own checkpoint; who relayed an
//!   object says nothing about its validity or its first source.
//!
//! - Updates (E-3): `GetUpdates` names blocks by hash; the answer carries the
//!   raw block access lists the participant holds, as it received them. The
//!   requester checks each against its own header's commitment.
//! - Coverage (E-2): `GetCoverage` is answered with what the participant
//!   holds for the shared registry (never for a wallet): per registered
//!   account its newest anchor, and the range of its update archive. An
//!   advertisement expires after `COVERAGE_TTL`. It only routes requests: a
//!   participant that advertises nothing for an account is not asked for it,
//!   and one that advertises wrongly simply fails to answer. Disagreeing
//!   coverage, or an anchor on another fork, is never invalid evidence (E-5).
//! - Late and duplicate answers (E-6): an answer to a request that already
//!   timed out or was already answered is dropped and counted. Only an answer
//!   to an id that was never issued, or of the wrong kind, ends the session.
//! - Reconnection: a participant without a session is dialed again with a
//!   pause that doubles from `REDIAL_MIN` to `REDIAL_MAX`.
//!
//! Frames: one byte message id (0 Hello, 1 GetEvidence, 2 Evidence, 3 GetConsensus, 4 Consensus,
//! 5 GetUpdates, 6 Updates, 7 GetCoverage, 8 Coverage), then the message as JSON (the evidence schemas' own
//! encoding).
//!
//! TUNABLE PARAMETERS: INVALID_LIMIT, SHARED_REQUEST_TIMEOUT, CONSENSUS_REQUEST_TIMEOUT, UPDATE_REQUEST_TIMEOUT,
//! COVERAGE_REQUEST_TIMEOUT, COVERAGE_TTL, MAX_UPDATES_PER_REQUEST, MAX_UPDATE_ANSWER_BYTES, MAX_SERVED_PER_MINUTE,
//! RECENT_IDS, REDIAL_MIN, REDIAL_MAX, MAX_FRAME, MAX_PENDING, MAX_SERVED_PENDING (below).
use crate::evidence::{EvidenceGroup, request::EvidenceRequest};
use alloy_primitives::{B256, Bytes, bytes::BytesMut};
use dashmap::DashMap;
use futures_core::Stream;
use futures_util::StreamExt;
use reth_eth_wire::{Capability, capability::SharedCapabilities, multiplex::ProtocolConnection,
    protocol::{Protocol, ProtocolIngressLimits}};
use reth_network::protocol::{ConnectionHandler, OnNotSupported, ProtocolHandler};
use reth_network_api::{Direction, PeerId};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::{HashMap, HashSet, VecDeque}, net::{IpAddr, SocketAddr}, pin::Pin, sync::{Arc, Mutex},
    task::{Context, Poll}, time::{Duration, Instant}};
use tokio::sync::{mpsc, oneshot};

/// Answers that fail verification before a participant is no longer asked in this run.
const INVALID_LIMIT: u64 = 3;
/// How long a dependency fetch waits for one participant.
const SHARED_REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
/// How long a consensus-relay request waits for one participant.
const CONSENSUS_REQUEST_TIMEOUT: Duration = Duration::from_secs(4);
/// How long an update request waits for one participant.
const UPDATE_REQUEST_TIMEOUT: Duration = Duration::from_secs(4);
/// How long a coverage request waits for one participant.
const COVERAGE_REQUEST_TIMEOUT: Duration = Duration::from_secs(4);
/// How long a coverage advertisement routes requests before it is asked for again.
const COVERAGE_TTL: Duration = Duration::from_secs(60);
/// Blocks named in one update request.
pub const MAX_UPDATES_PER_REQUEST: usize = 16;
/// Raw bytes of access lists in one answer (hex in JSON doubles them; the frame bound is 4 MiB).
pub const MAX_UPDATE_ANSWER_BYTES: usize = 1_500_000;
/// Requests served to one participant per minute; beyond it the answer is "busy" or empty.
const MAX_SERVED_PER_MINUTE: u32 = 600;
/// Ids of finished requests remembered per session, to tell a late or duplicate answer from a forged one.
const RECENT_IDS: usize = 256;
/// Pause before dialing a participant without a session again: doubles from the first to the second.
const REDIAL_MIN: Duration = Duration::from_secs(5);
const REDIAL_MAX: Duration = Duration::from_secs(300);
/// Message ids 0 to 8.
const MESSAGE_COUNT: u8 = 9;
pub const NAME: &str = "icb";
pub const VERSION: u8 = 1;
/// Largest frame either side accepts.
pub const MAX_FRAME: usize = 4 * 1024 * 1024;
/// Requests this participant has in flight on one session.
const MAX_PENDING: usize = 16;
/// Requests a peer may have this participant serving at once.
const MAX_SERVED_PENDING: usize = 8;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub enum Message {
    #[serde(rename_all = "camelCase")]
    Hello { version: u8, chain_id: u64, registry_digest: B256 },
    #[serde(rename_all = "camelCase")]
    GetEvidence { id: u64, request: EvidenceRequest },
    /// `status`: "ok" (with `group`), "unavailable_anchor", "suspended",
    /// "busy" or "error". Failure classes stay distinct (E-5).
    #[serde(rename_all = "camelCase")]
    Evidence { id: u64, status: String, group: Option<EvidenceGroup>, reason: Option<String> },
    /// Consensus relay (E-4): asks for the participant's newest light-client objects.
    GetConsensus { id: u64 },
    /// `objects`: `{"finality", "optimistic", "period"}`, each as the participant
    /// received it, or null. The receiver verifies them from its own store.
    Consensus { id: u64, objects: Value },
    /// Update exchange (E-3): the access lists of these blocks, by block hash.
    GetUpdates { id: u64, hashes: Vec<B256> },
    /// `lists[i]` answers `hashes[i]`: the raw list as received, or null when
    /// not held. A shorter array means the rest were not answered (size bound).
    Updates { id: u64, lists: Vec<Option<Bytes>> },
    /// Asks what the participant holds for the shared registry.
    GetCoverage { id: u64 },
    /// `coverage`: `{"finalized", "accounts": {hashed key: {"anchor", "hash"}}, "updates": {"lowest", "highest"}}`,
    /// or null when the participant cannot say now.
    Coverage { id: u64, coverage: Value },
}

impl Message {
    fn id(&self) -> u8 {
        match self {
            Self::Hello { .. } => 0,
            Self::GetEvidence { .. } => 1,
            Self::Evidence { .. } => 2,
            Self::GetConsensus { .. } => 3,
            Self::Consensus { .. } => 4,
            Self::GetUpdates { .. } => 5,
            Self::Updates { .. } => 6,
            Self::GetCoverage { .. } => 7,
            Self::Coverage { .. } => 8,
        }
    }

    pub fn encode(&self) -> BytesMut {
        let mut frame = vec![self.id()];
        frame.extend(serde_json::to_vec(self).expect("serializable"));
        BytesMut::from(frame.as_slice())
    }

    /// Strict: the id byte must match the body's type, and the body must be
    /// one complete message within the frame bound.
    pub fn decode(frame: &[u8]) -> Option<Self> {
        if frame.is_empty() || frame.len() > MAX_FRAME {
            return None;
        }
        let message: Self = serde_json::from_slice(&frame[1..]).ok()?;
        (message.id() == frame[0]).then_some(message)
    }
}

/// What another participant asks this one to serve.
pub enum Served {
    Evidence(EvidenceRequest),
    Updates(Vec<B256>),
    Coverage,
}

/// A request served by this participant: answer through `reply`.
pub struct Incoming {
    pub peer: PeerId,
    pub id: u64,
    pub request: Served,
    pub reply: mpsc::Sender<Message>,
}

/// What this participant asks of another.
#[derive(Clone)]
enum Outgoing {
    Evidence(EvidenceRequest),
    Consensus,
    Updates(Vec<B256>),
    Coverage,
}

struct Command {
    request: Outgoing,
    deadline: Instant,
    response: oneshot::Sender<Message>,
}

/// Per-participant state for the status report.
#[derive(Debug, Default, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PeerStatus {
    connected: bool,
    handshake: Option<String>,
    sent: u64,
    answered: u64,
    served: u64,
    refused_sessions: u64,
    /// Answers that failed verification here (plan E-5). Transport failures,
    /// unavailable anchors and anchors on another fork are not counted.
    invalid: u64,
    /// Answers that arrived after their request timed out; dropped.
    late: u64,
    /// Second answers to one request; dropped.
    duplicate: u64,
    /// Requests of this participant answered "busy" by the per-minute bound.
    throttled: u64,
    /// Requests not sent because its coverage advertisement lacks the account or block.
    routed_away: u64,
    disconnects: u64,
    dials: u64,
}

/// One participant's last coverage advertisement.
struct Advertised {
    at: Instant,
    coverage: Value,
}

/// The configured participants and live sessions.
pub struct Participants {
    allowed: HashMap<PeerId, SocketAddr>,
    ips: HashSet<IpAddr>,
    chain_id: u64,
    digest: B256,
    sessions: DashMap<PeerId, mpsc::Sender<Command>>,
    ready: DashMap<PeerId, ()>,
    status: Mutex<HashMap<PeerId, PeerStatus>>,
    service: mpsc::Sender<Incoming>,
    next_id: std::sync::atomic::AtomicU64,
    local: Mutex<Option<String>>,
    /// This participant's newest light-client objects, for relaying (plan E-4).
    consensus: std::sync::OnceLock<Arc<dyn Fn() -> Value + Send + Sync>>,
    coverage: Mutex<HashMap<PeerId, Advertised>>,
}

impl Participants {
    pub fn new(allowed: HashMap<PeerId, SocketAddr>, chain_id: u64, digest: B256, service: mpsc::Sender<Incoming>) -> Arc<Self> {
        let ips = allowed.values().map(SocketAddr::ip).collect();
        let status = allowed.keys().map(|peer| (*peer, PeerStatus::default())).collect();
        Arc::new(Self {
            allowed, ips, chain_id, digest,
            sessions: DashMap::new(), ready: DashMap::new(), status: Mutex::new(status), service,
            next_id: std::sync::atomic::AtomicU64::new(1), local: Mutex::new(None), consensus: Default::default(),
            coverage: Default::default(),
        })
    }

    pub fn configured(&self) -> Vec<(PeerId, SocketAddr)> {
        self.allowed.iter().map(|(peer, addr)| (*peer, *addr)).collect()
    }

    pub fn set_local_enode(&self, enode: String) {
        *self.local.lock().unwrap() = Some(enode);
    }

    fn hello(&self) -> Message {
        Message::Hello { version: VERSION, chain_id: self.chain_id, registry_digest: self.digest }
    }

    fn update(&self, peer: PeerId, change: impl FnOnce(&mut PeerStatus)) {
        change(self.status.lock().unwrap().entry(peer).or_default());
    }

    /// Participants with a completed handshake.
    pub fn ready(&self) -> Vec<PeerId> {
        self.ready.iter().map(|entry| *entry.key()).collect()
    }

    /// The source of the objects this participant relays (plan E-4).
    pub fn set_consensus_source(&self, source: Arc<dyn Fn() -> Value + Send + Sync>) {
        let _ = self.consensus.set(source);
    }

    /// Asks one participant; the answer is unverified until the caller checks it.
    pub async fn request(&self, peer: PeerId, request: EvidenceRequest, timeout: Duration) -> anyhow::Result<Message> {
        self.ask(peer, Outgoing::Evidence(request), timeout).await
    }

    async fn ask(&self, peer: PeerId, request: Outgoing, timeout: Duration) -> anyhow::Result<Message> {
        anyhow::ensure!(self.ready.contains_key(&peer), "participant {peer} has no ready session");
        let session = self.sessions.get(&peer).map(|entry| entry.clone())
            .ok_or_else(|| anyhow::anyhow!("participant {peer} is not connected"))?;
        let (response, answer) = oneshot::channel();
        session.try_send(Command { request, deadline: Instant::now() + timeout, response })
            .map_err(|_| anyhow::anyhow!("participant {peer} is busy"))?;
        self.update(peer, |status| status.sent += 1);
        let message = tokio::time::timeout(timeout, answer).await
            .map_err(|_| anyhow::anyhow!("participant {peer} did not answer in time"))?
            .map_err(|_| anyhow::anyhow!("participant {peer} session ended"))?;
        self.update(peer, |status| status.answered += 1);
        Ok(message)
    }

    /// The participant's coverage advertisement, asked for again once it expired. `None`: unknown now.
    pub async fn coverage_of(&self, peer: PeerId) -> Option<Value> {
        if let Some(known) = self.coverage.lock().unwrap().get(&peer).filter(|known| known.at.elapsed() < COVERAGE_TTL) {
            return Some(known.coverage.clone());
        }
        match self.ask(peer, Outgoing::Coverage, COVERAGE_REQUEST_TIMEOUT).await {
            Ok(Message::Coverage { coverage, .. }) if coverage.is_object() => {
                self.coverage.lock().unwrap().insert(peer, Advertised { at: Instant::now(), coverage: coverage.clone() });
                Some(coverage)
            }
            _ => {
                self.coverage.lock().unwrap().remove(&peer);
                None
            }
        }
    }

    /// Whether to ask `peer` at all: no, only when its unexpired advertisement says it holds nothing
    /// that could answer. Unknown coverage is asked.
    async fn routes(&self, peer: PeerId, covers: impl Fn(&Value) -> bool) -> bool {
        let routed = self.coverage_of(peer).await.is_none_or(|coverage| covers(&coverage));
        if !routed {
            self.update(peer, |status| status.routed_away += 1);
        }
        routed
    }

    fn excluded(&self, peer: PeerId) -> bool {
        self.status.lock().unwrap().get(&peer).is_some_and(|status| status.invalid >= INVALID_LIMIT)
    }

    /// The raw access lists participants hold for `blocks` (number and hash), unverified: per block,
    /// every candidate with the participant that sent it. The caller checks each against its own
    /// header's commitment and reports an invalid one.
    pub async fn fetch_updates(&self, blocks: &[(u64, B256)]) -> HashMap<B256, Vec<(String, Bytes)>> {
        let mut found: HashMap<B256, Vec<(String, Bytes)>> = HashMap::new();
        for peer in self.ready() {
            if self.excluded(peer) {
                continue;
            }
            for chunk in blocks.chunks(MAX_UPDATES_PER_REQUEST) {
                let wanted: Vec<(u64, B256)> = chunk.iter().copied().filter(|(_, hash)| !found.contains_key(hash)).collect();
                if wanted.is_empty() {
                    continue;
                }
                let (lowest, highest) = (wanted.iter().map(|(n, _)| *n).min().unwrap_or(0), wanted.iter().map(|(n, _)| *n).max().unwrap_or(0));
                let holds = |coverage: &Value| match (coverage["updates"]["lowest"].as_u64(), coverage["updates"]["highest"].as_u64()) {
                    (Some(low), Some(high)) => low <= highest && lowest <= high,
                    _ => false,
                };
                if !self.routes(peer, holds).await {
                    continue;
                }
                let hashes: Vec<B256> = wanted.iter().map(|(_, hash)| *hash).collect();
                if let Ok(Message::Updates { lists, .. }) = self.ask(peer, Outgoing::Updates(hashes.clone()), UPDATE_REQUEST_TIMEOUT).await {
                    for (hash, list) in hashes.iter().zip(lists) {
                        if let Some(raw) = list {
                            found.entry(*hash).or_default().push((peer.to_string(), raw));
                        }
                    }
                }
            }
        }
        found
    }

    /// Counts an answer that failed verification against the participant (plan E-5).
    pub fn invalid_answer(&self, participant: &str) {
        if let Some(peer) = self.by_name(participant) {
            self.update(peer, |status| status.invalid += 1);
        }
    }

    /// Dials participants without a session, with a doubling pause each (reth also redials trusted
    /// peers; this bounds how long a lost participant stays lost and records the attempts).
    pub async fn redial(self: Arc<Self>, dial: impl Fn(PeerId, SocketAddr) + Send + 'static) {
        let mut next: HashMap<PeerId, (Instant, Duration)> = HashMap::new();
        let mut timer = tokio::time::interval(REDIAL_MIN);
        loop {
            timer.tick().await;
            for (peer, addr) in &self.allowed {
                if self.sessions.contains_key(peer) {
                    next.remove(peer);
                    continue;
                }
                let (due, pause) = next.entry(*peer).or_insert((Instant::now() + REDIAL_MIN, REDIAL_MIN));
                if Instant::now() < *due {
                    continue;
                }
                dial(*peer, *addr);
                self.update(*peer, |status| status.dials += 1);
                *pause = redial_pause(*pause);
                *due = Instant::now() + *pause;
            }
        }
    }

    fn by_name(&self, participant: &str) -> Option<PeerId> {
        self.allowed.keys().find(|peer| peer.to_string() == participant).copied()
    }

    pub fn status(&self) -> Value {
        let status = self.status.lock().unwrap();
        json!({"local": *self.local.lock().unwrap(), "protocol": format!("{NAME}/{VERSION}"),
            "registryDigest": self.digest.to_string(),
            "participants": self.allowed.iter().map(|(peer, addr)| json!({
                "peer": peer.to_string(), "address": addr.to_string(), "ready": self.ready.contains_key(peer),
                "state": status.get(peer)})).collect::<Vec<_>>()})
    }
}

impl crate::beacon::ConsensusRelay for Participants {
    fn fetch(&self) -> futures_util::future::BoxFuture<'_, Vec<(String, Value)>> {
        Box::pin(async move {
            let mut answers = Vec::new();
            for peer in self.ready() {
                if let Ok(Message::Consensus { objects, .. }) = self.ask(peer, Outgoing::Consensus, CONSENSUS_REQUEST_TIMEOUT).await {
                    if !objects.is_null() {
                        answers.push((peer.to_string(), objects));
                    }
                }
            }
            answers
        })
    }
}

impl crate::bal::SharedSource for Participants {
    fn fetch(&self, request: EvidenceRequest) -> futures_util::future::BoxFuture<'_, Vec<crate::bal::SharedAnswer>> {
        Box::pin(async move {
            let mut answers = Vec::new();
            let account = request.account.0.to_string();
            for peer in self.ready() {
                // A participant that sent invalid evidence is not asked again in this run.
                if self.excluded(peer) {
                    continue;
                }
                // Routing by advertisement: one that holds nothing for the account is not asked.
                if !self.routes(peer, |coverage| coverage["accounts"].get(&account).is_some()).await {
                    continue;
                }
                let answer = match self.request(peer, request.clone(), SHARED_REQUEST_TIMEOUT).await {
                    Err(error) => Err(("transport".to_owned(), format!("{error:#}"))),
                    Ok(Message::Evidence { status, group: Some(group), .. }) if status == "ok" => Ok(group),
                    Ok(Message::Evidence { status, reason, .. }) => Err((status, reason.unwrap_or_default())),
                    Ok(_) => Err(("invalid".to_owned(), "unexpected message".to_owned())),
                };
                answers.push(crate::bal::SharedAnswer { participant: peer.to_string(), answer });
            }
            answers
        })
    }

    fn report_invalid(&self, participant: &str) {
        self.invalid_answer(participant);
    }
}

/// The next redial pause: doubled, up to `REDIAL_MAX`.
fn redial_pause(pause: Duration) -> Duration {
    (pause * 2).min(REDIAL_MAX)
}

/// The RLPx protocol handler.
#[derive(Clone)]
pub struct Handler(pub Arc<Participants>);

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("icb::Handler")
    }
}

impl ProtocolHandler for Handler {
    type ConnectionHandler = Self;
    // Offered only towards participants' addresses: other peers never see it.
    fn on_incoming(&self, addr: SocketAddr) -> Option<Self> {
        self.0.ips.contains(&addr.ip()).then(|| self.clone())
    }
    fn on_outgoing(&self, _: SocketAddr, peer: PeerId) -> Option<Self> {
        self.0.allowed.contains_key(&peer).then(|| self.clone())
    }
}

impl ConnectionHandler for Handler {
    type Connection = Connection;
    fn protocol(&self) -> Protocol {
        Protocol::new(Capability::new_static(NAME, VERSION as usize), MESSAGE_COUNT)
    }
    fn inbound_limits(&self) -> ProtocolIngressLimits {
        ProtocolIngressLimits::new(MAX_FRAME).with_max_buffered_bytes(2 * MAX_FRAME).with_max_buffered_messages(16)
    }
    fn on_unsupported_by_peer(self, _: &SharedCapabilities, _: Direction, _: PeerId) -> OnNotSupported {
        OnNotSupported::KeepAlive
    }
    fn into_connection(self, _: Direction, peer: PeerId, conn: ProtocolConnection) -> Connection {
        let authorized = self.0.allowed.contains_key(&peer);
        let (send, commands) = mpsc::channel(MAX_PENDING);
        let (replies_tx, replies) = mpsc::channel(MAX_SERVED_PENDING);
        if authorized {
            self.0.sessions.insert(peer, send.clone());
            self.0.update(peer, |status| { status.connected = true; status.handshake = Some("pending".into()) });
        } else {
            // Not a configured participant: the session ends at once (the
            // Ethereum protocols on this connection are unaffected).
            self.0.update(peer, |status| status.refused_sessions += 1);
        }
        Connection {
            conn, peer, authorized, participants: self.0, send, commands, pending: HashMap::new(),
            replies_tx, replies, hello_sent: false, hello_received: false, serving: 0, timer: None,
            recent: VecDeque::new(), served_window: (Instant::now(), 0),
        }
    }
}

pub struct Connection {
    conn: ProtocolConnection,
    peer: PeerId,
    authorized: bool,
    participants: Arc<Participants>,
    send: mpsc::Sender<Command>,
    commands: mpsc::Receiver<Command>,
    pending: HashMap<u64, Command>,
    replies_tx: mpsc::Sender<Message>,
    replies: mpsc::Receiver<Message>,
    hello_sent: bool,
    hello_received: bool,
    serving: usize,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
    /// Ids of finished requests, newest last: `true` answered, `false` timed out or abandoned.
    recent: VecDeque<(u64, bool)>,
    /// Requests served in the current minute.
    served_window: (Instant, u32),
}

impl Drop for Connection {
    fn drop(&mut self) {
        if self.authorized {
            self.participants.sessions.remove_if(&self.peer, |_, sender| sender.same_channel(&self.send));
            self.participants.ready.remove(&self.peer);
            self.participants.coverage.lock().unwrap().remove(&self.peer);
            self.participants.update(self.peer, |status| { status.connected = false; status.disconnects += 1 });
        }
    }
}

enum Frame {
    Disconnect,
    Reply(BytesMut),
    Handled,
}

impl Connection {
    fn finished(&mut self, id: u64, answered: bool) {
        if self.recent.len() >= RECENT_IDS {
            self.recent.pop_front();
        }
        self.recent.push_back((id, answered));
    }

    /// Whether one more request may be served in this minute.
    fn within_rate(&mut self) -> bool {
        if self.served_window.0.elapsed() >= Duration::from_secs(60) {
            self.served_window = (Instant::now(), 0);
        }
        self.served_window.1 += 1;
        let allowed = self.served_window.1 <= MAX_SERVED_PER_MINUTE;
        if !allowed {
            self.participants.update(self.peer, |status| status.throttled += 1);
        }
        allowed
    }

    /// The answer that says "not now" for each request kind; none of them counts against anyone.
    fn busy(request: &Served, id: u64, reason: &str) -> Message {
        match request {
            Served::Evidence(_) => Message::Evidence { id, status: "busy".into(), group: None, reason: Some(reason.into()) },
            Served::Updates(_) => Message::Updates { id, lists: Vec::new() },
            Served::Coverage => Message::Coverage { id, coverage: Value::Null },
        }
    }

    fn serve(&mut self, id: u64, request: Served) -> Frame {
        if !self.within_rate() {
            return Frame::Reply(Self::busy(&request, id, "too many requests per minute").encode());
        }
        if self.serving >= MAX_SERVED_PENDING {
            return Frame::Reply(Self::busy(&request, id, "too many requests in flight").encode());
        }
        match self.participants.service.try_send(Incoming { peer: self.peer, id, request, reply: self.replies_tx.clone() }) {
            Ok(()) => {
                self.serving += 1;
                Frame::Handled
            }
            Err(mpsc::error::TrySendError::Full(incoming)) | Err(mpsc::error::TrySendError::Closed(incoming)) =>
                Frame::Reply(Self::busy(&incoming.request, id, "service busy").encode()),
        }
    }

    fn on_frame(&mut self, frame: BytesMut) -> Frame {
        let Some(message) = Message::decode(&frame) else { return Frame::Disconnect };
        match message {
            Message::Hello { version, chain_id, registry_digest } => {
                let participants = &self.participants;
                if version != VERSION || chain_id != participants.chain_id || registry_digest != participants.digest {
                    participants.update(self.peer, |status| status.handshake = Some(format!(
                        "refused: version {version}, chain {chain_id}, registry {registry_digest}")));
                    return Frame::Disconnect;
                }
                self.hello_received = true;
                participants.ready.insert(self.peer, ());
                participants.update(self.peer, |status| status.handshake = Some("ok".into()));
                Frame::Handled
            }
            // Nothing before the handshake.
            _ if !self.hello_received => Frame::Disconnect,
            Message::GetEvidence { id, request } => self.serve(id, Served::Evidence(request)),
            // More blocks than one request may name is a violation of the bound, not a busy server.
            Message::GetUpdates { hashes, .. } if hashes.len() > MAX_UPDATES_PER_REQUEST => Frame::Disconnect,
            Message::GetUpdates { id, hashes } => self.serve(id, Served::Updates(hashes)),
            Message::GetCoverage { id } => self.serve(id, Served::Coverage),
            // Answered at once from what this participant holds; nothing is fetched for it.
            Message::GetConsensus { id } => {
                let objects = self.participants.consensus.get().map_or(Value::Null, |source| source());
                self.participants.update(self.peer, |status| status.served += 1);
                Frame::Reply(Message::Consensus { id, objects }.encode())
            }
            Message::Evidence { id, .. } | Message::Consensus { id, .. } | Message::Updates { id, .. } | Message::Coverage { id, .. } => {
                let Some(command) = self.pending.remove(&id) else {
                    // Late (the request timed out or was abandoned) or a second answer: dropped and
                    // counted. An id this session never issued is a violation.
                    return match self.recent.iter().rev().find(|(known, _)| *known == id).map(|(_, answered)| *answered) {
                        Some(true) => {
                            self.participants.update(self.peer, |status| status.duplicate += 1);
                            Frame::Handled
                        }
                        Some(false) => {
                            self.participants.update(self.peer, |status| status.late += 1);
                            Frame::Handled
                        }
                        None => Frame::Disconnect,
                    };
                };
                // An answer of another kind than the question is a violation.
                let matches = matches!((&command.request, &message),
                    (Outgoing::Evidence(_), Message::Evidence { .. }) | (Outgoing::Consensus, Message::Consensus { .. })
                    | (Outgoing::Updates(_), Message::Updates { .. }) | (Outgoing::Coverage, Message::Coverage { .. }));
                if !matches {
                    return Frame::Disconnect;
                }
                // More lists than blocks asked for is a violation too.
                if let (Outgoing::Updates(hashes), Message::Updates { lists, .. }) = (&command.request, &message) {
                    if lists.len() > hashes.len() {
                        return Frame::Disconnect;
                    }
                }
                self.finished(id, true);
                let _ = command.response.send(message);
                Frame::Handled
            }
        }
    }
}

impl Stream for Connection {
    type Item = BytesMut;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<BytesMut>> {
        let this = self.get_mut();
        if !this.authorized {
            return Poll::Ready(None);
        }
        if !this.hello_sent {
            this.hello_sent = true;
            return Poll::Ready(Some(this.participants.hello().encode()));
        }
        for _ in 0..32 {
            // Answers to requests this participant served.
            if let Poll::Ready(Some(reply)) = this.replies.poll_recv(cx) {
                this.serving = this.serving.saturating_sub(1);
                this.participants.update(this.peer, |status| status.served += 1);
                return Poll::Ready(Some(reply.encode()));
            }
            let now = Instant::now();
            // Timed out or abandoned (cancelled by the caller): remembered, so a late answer is told
            // apart from one to an id that never existed.
            let expired: Vec<u64> = this.pending.iter()
                .filter(|(_, command)| command.response.is_closed() || command.deadline <= now)
                .map(|(id, _)| *id).collect();
            for id in expired {
                this.pending.remove(&id);
                this.finished(id, false);
            }
            if this.hello_received && this.pending.len() < MAX_PENDING {
                if let Poll::Ready(Some(command)) = this.commands.poll_recv(cx) {
                    if command.response.is_closed() || command.deadline <= now { continue; }
                    let id = this.participants.next_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let frame = match &command.request {
                        Outgoing::Evidence(request) => Message::GetEvidence { id, request: request.clone() },
                        Outgoing::Consensus => Message::GetConsensus { id },
                        Outgoing::Updates(hashes) => Message::GetUpdates { id, hashes: hashes.clone() },
                        Outgoing::Coverage => Message::GetCoverage { id },
                    }.encode();
                    this.pending.insert(id, command);
                    return Poll::Ready(Some(frame));
                }
            }
            match this.conn.poll_next_unpin(cx) {
                Poll::Ready(Some(frame)) => match this.on_frame(frame) {
                    Frame::Disconnect => return Poll::Ready(None),
                    Frame::Reply(bytes) => return Poll::Ready(Some(bytes)),
                    Frame::Handled => {}
                },
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => {
                    match this.pending.values().map(|command| command.deadline).min() {
                        Some(deadline) => {
                            let deadline = tokio::time::Instant::from_std(deadline);
                            let timer = this.timer.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
                            timer.as_mut().reset(deadline);
                            if timer.as_mut().poll(cx).is_ready() { continue; }
                        }
                        None => this.timer = None,
                    }
                    return Poll::Pending;
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// Parses `enode://<node id>@<ip>:<port>` participants (plan A8: static,
/// authenticated by node identity).
pub fn parse_participants(enodes: &[String]) -> anyhow::Result<HashMap<PeerId, SocketAddr>> {
    enodes.iter().map(|enode| {
        let record: reth_discv4::NodeRecord = enode.parse()
            .map_err(|e| anyhow::anyhow!("invalid participant {enode:?}: {e}"))?;
        anyhow::ensure!(record.tcp_port != 0, "participant {enode:?} has no TCP port");
        Ok((record.id, record.tcp_addr()))
    }).collect()
}

/// The registry digest exchanged in the handshake.
pub fn registry_digest(chain_id: u64) -> B256 {
    // The operation registry's version and the shared registry's content: both must match.
    alloy_primitives::keccak256(format!("iceberg/registry/v{}/chain/{chain_id}/shared/{}",
        crate::evm::operations::REGISTRY_VERSION, crate::registry::SharedRegistry::sepolia().digest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{HashedKey, SCHEMA_VERSION, request::{CodeMode, RequestKind}};

    fn request() -> EvidenceRequest {
        EvidenceRequest { version: SCHEMA_VERSION, account: HashedKey(B256::repeat_byte(1)), kind: RequestKind::Point,
            slots: vec![], anchor_upper_bound: B256::repeat_byte(2), max_anchor_age_secs: 7200, code: CodeMode::Omit }
    }

    #[test]
    fn frames_round_trip_and_reject_anything_else() {
        for message in [
            Message::Hello { version: VERSION, chain_id: 11155111, registry_digest: registry_digest(11155111) },
            Message::GetEvidence { id: 7, request: request() },
            Message::Evidence { id: 7, status: "unavailable_anchor".into(), group: None, reason: None },
            Message::GetConsensus { id: 8 },
            Message::Consensus { id: 8, objects: json!({"finality": null, "optimistic": {"data": {}}}) },
            Message::GetUpdates { id: 9, hashes: vec![B256::repeat_byte(3), B256::repeat_byte(4)] },
            Message::Updates { id: 9, lists: vec![Some(Bytes::from_static(&[0xc0])), None] },
            Message::GetCoverage { id: 10 },
            Message::Coverage { id: 10, coverage: json!({"accounts": {}, "updates": {"lowest": 1, "highest": 9}}) },
        ] {
            assert_eq!(Message::decode(&message.encode()), Some(message));
        }
        // A wrong id byte, trailing garbage, unknown fields, or an empty frame.
        let mut frame = Message::GetEvidence { id: 1, request: request() }.encode();
        frame[0] = 0;
        assert_eq!(Message::decode(&frame), None);
        let mut trailing = Message::Hello { version: 1, chain_id: 1, registry_digest: B256::ZERO }.encode().to_vec();
        trailing.extend(b"{}");
        assert_eq!(Message::decode(&trailing), None);
        assert_eq!(Message::decode(b"\x00{\"type\":\"hello\",\"version\":1,\"chainId\":1,\"registryDigest\":\"0x00\",\"extra\":1}"), None);
        assert_eq!(Message::decode(&[]), None);
    }

    #[test]
    fn redial_pauses_double_up_to_the_bound() {
        let mut pause = REDIAL_MIN;
        let mut seen = vec![pause];
        for _ in 0..8 {
            pause = redial_pause(pause);
            seen.push(pause);
        }
        assert_eq!(seen[1], Duration::from_secs(10));
        assert_eq!(seen[6], REDIAL_MAX);
        assert!(seen.windows(2).all(|pair| pair[1] >= pair[0] && pair[1] <= REDIAL_MAX));
    }

    #[test]
    fn participants_are_parsed_from_enodes() {
        let id = PeerId::repeat_byte(5);
        let enode = reth_discv4::NodeRecord::new("127.0.0.1:30313".parse().unwrap(), id).to_string();
        let parsed = parse_participants(&[enode]).unwrap();
        assert_eq!(parsed.get(&id), Some(&"127.0.0.1:30313".parse().unwrap()));
        assert!(parse_participants(&["not an enode".into()]).is_err());
    }
}
