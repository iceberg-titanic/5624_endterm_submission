//! Bounded snap/1 satellite. snap/2 uses Reth's native transport. The three
//! acquisition messages have identical wire encodings in both versions.
//!
//! Registering `snap/1` next to the native `snap/2` is safe: the hello message
//! keys capabilities by name and version, and the highest shared version of a
//! name wins (devp2p). A peer that also speaks snap/2 negotiates it natively
//! and this handler is dropped for that session (`OnNotSupported::KeepAlive`).
use crate::snap::Failure;
use alloy_primitives::bytes::BytesMut;
use dashmap::DashMap;
use futures_core::Stream;
use futures_util::StreamExt;
use reth_eth_wire::{Capability, capability::SharedCapabilities, multiplex::ProtocolConnection,
    protocol::{Protocol, ProtocolIngressLimits}, snap::*};
use reth_network::protocol::{ConnectionHandler, OnNotSupported, ProtocolHandler};
use reth_network_api::{Direction, PeerId};
use std::{collections::HashMap, future::Future, net::SocketAddr, pin::Pin, sync::Arc, task::{Context, Poll}, time::Instant};
use tokio::sync::{mpsc, oneshot};

pub const MAX_FRAME: usize = 2 * 1024 * 1024;
/// Requests outstanding on one session at once.
const MAX_PENDING: usize = 16;

pub struct Command {
    pub request: SnapProtocolMessage,
    pub deadline: Instant,
    pub response: oneshot::Sender<Result<SnapProtocolMessage, Failure>>,
}
pub type Sessions = Arc<DashMap<PeerId, mpsc::Sender<Command>>>;

#[derive(Clone, Debug)]
pub struct Snap1(pub Sessions);
impl ProtocolHandler for Snap1 {
    type ConnectionHandler = Self;
    fn on_incoming(&self, _: SocketAddr) -> Option<Self> { Some(self.clone()) }
    fn on_outgoing(&self, _: SocketAddr, _: PeerId) -> Option<Self> { Some(self.clone()) }
}
impl ConnectionHandler for Snap1 {
    type Connection = Connection;
    fn protocol(&self) -> Protocol { Protocol::new(Capability::new_static("snap", 1), 8) }
    fn inbound_limits(&self) -> ProtocolIngressLimits {
        ProtocolIngressLimits::new(MAX_FRAME).with_max_buffered_bytes(4 * MAX_FRAME).with_max_buffered_messages(16)
    }
    fn on_unsupported_by_peer(self, _: &SharedCapabilities, _: Direction, _: PeerId) -> OnNotSupported {
        OnNotSupported::KeepAlive
    }
    fn into_connection(self, _: Direction, peer: PeerId, conn: ProtocolConnection) -> Connection {
        let (send, commands) = mpsc::channel(MAX_PENDING);
        self.0.insert(peer, send.clone());
        Connection { conn, commands, pending: HashMap::new(), peer, sessions: self.0, send, timer: None }
    }
}
pub struct Connection {
    conn: ProtocolConnection,
    commands: mpsc::Receiver<Command>,
    pending: HashMap<u64, Command>,
    peer: PeerId,
    sessions: Sessions,
    send: mpsc::Sender<Command>,
    /// Wakes the session at the earliest pending deadline, so a silent peer
    /// cannot keep expired requests occupying every slot.
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}
impl Drop for Connection {
    fn drop(&mut self) {
        self.sessions.remove_if(&self.peer, |_, sender| sender.same_channel(&self.send));
    }
}

/// What one inbound frame calls for.
enum Frame {
    /// Protocol violation: end the satellite session.
    Disconnect,
    /// An answer to a request the peer sent us.
    Reply(BytesMut),
    /// A response, routed to its requester (or dropped when late).
    Handled,
}

impl Connection {
    fn on_frame(&mut self, frame: BytesMut) -> Frame {
        if frame.is_empty() || frame.len() > MAX_FRAME { return Frame::Disconnect; }
        // Trie-node requests are optional: answer unavailable, never claim
        // to serve state we do not have. Strictly decode the request shape.
        if frame[0] == 6 {
            let mut input = &frame[1..];
            use alloy_rlp::Decodable;
            let Ok(mut payload) = alloy_rlp::Header::decode_bytes(&mut input, true) else { return Frame::Disconnect };
            let Ok(id) = u64::decode(&mut payload) else { return Frame::Disconnect };
            let Ok(_) = alloy_primitives::B256::decode(&mut payload) else { return Frame::Disconnect };
            let Ok(_) = Vec::<Vec<alloy_primitives::Bytes>>::decode(&mut payload) else { return Frame::Disconnect };
            let Ok(_) = u64::decode(&mut payload) else { return Frame::Disconnect };
            if !input.is_empty() || !payload.is_empty() { return Frame::Disconnect; }
            let mut out = vec![7];
            use alloy_rlp::Encodable;
            let empty: Vec<alloy_primitives::Bytes> = vec![];
            alloy_rlp::Header { list: true, payload_length: id.length() + empty.length() }.encode(&mut out);
            id.encode(&mut out); empty.encode(&mut out);
            return Frame::Reply(BytesMut::from(out.as_slice()));
        }
        // We never request trie nodes, so a TrieNodes frame is unsolicited.
        if frame[0] > 5 { return Frame::Disconnect; }
        let mut input = &frame[1..];
        let Ok(message) = SnapProtocolMessage::decode(frame[0], &mut input) else { return Frame::Disconnect };
        if !input.is_empty() { return Frame::Disconnect; }
        let id = message.request_id();
        let unavailable = match &message {
            SnapProtocolMessage::GetAccountRange(_) => Some(SnapProtocolMessage::AccountRange(AccountRangeMessage { request_id: id, accounts: vec![], proof: vec![] })),
            SnapProtocolMessage::GetStorageRanges(_) => Some(SnapProtocolMessage::StorageRanges(StorageRangesMessage { request_id: id, slots: vec![], proof: vec![] })),
            SnapProtocolMessage::GetByteCodes(_) => Some(SnapProtocolMessage::ByteCodes(ByteCodesMessage { request_id: id, codes: vec![] })),
            _ => None,
        };
        if let Some(answer) = unavailable { return Frame::Reply(BytesMut::from(answer.encode().as_ref())); }
        if let Some(command) = self.pending.remove(&id) {
            let expected = command.request.message_id().response();
            if expected != Some(message.message_id()) {
                let _ = command.response.send(Err(Failure::Invalid("SNAP response type mismatch".into())));
                return Frame::Disconnect;
            }
            let _ = command.response.send(Ok(message));
        }
        Frame::Handled
    }
}

impl Stream for Connection {
    type Item = BytesMut;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<BytesMut>> {
        let this = self.get_mut();
        // A bounded amount of work per poll prevents inbound traffic starving ETH.
        for _ in 0..32 {
            let now = Instant::now();
            this.pending.retain(|_, cmd| !cmd.response.is_closed() && cmd.deadline > now);
            if this.pending.len() < MAX_PENDING {
                if let Poll::Ready(Some(command)) = this.commands.poll_recv(cx) {
                    if command.response.is_closed() || command.deadline <= now { continue; }
                    let bytes = command.request.encode();
                    this.pending.insert(command.request.request_id(), command);
                    return Poll::Ready(Some(BytesMut::from(bytes.as_ref())));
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
                            // Already due: expire now and keep serving commands.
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
