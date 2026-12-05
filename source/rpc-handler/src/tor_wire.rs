//! One devp2p session dialed over Tor that carries `eth` and, when the peer
//! shares it, `snap` (version 1 or 2) on the same connection.
//!
//! reth's `EthStream` ends a session on any message outside `eth`, and its
//! `EthSnapStream` accepts `snap/2` only, so the two are multiplexed here by
//! message id: `eth` sorts before `snap` and starts at offset 0; ids from the
//! snap offset on are snap. The acquisition messages (0x00-0x05) have the
//! same encoding in snap/1 and snap/2.

// TUNABLE PARAMETERS
use std::time::Duration;
/// Time allowed for the eth status exchange.
const STATUS_TIMEOUT: Duration = Duration::from_secs(10);

use alloy_primitives::bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use reth_chainspec::{ChainSpec, Head};
use reth_ecies::stream::ECIESStream;
use reth_eth_wire::{
    Capability, DisconnectReason, EthMessage, EthNetworkPrimitives, EthStreamInner, EthVersion,
    HelloMessageWithProtocols, P2PStream, UnauthedP2PStream, UnifiedStatus,
    handshake::{EthHandshake, EthRlpxHandshake},
    protocol::Protocol,
    snap::{SnapMessageId, SnapProtocolMessage},
};
use reth_network_api::PeerId;
use secp256k1::{SECP256K1, SecretKey};

type Wire = P2PStream<ECIESStream<tokio::net::TcpStream>>;

/// The highest snap message id either version uses for acquisition.
const LAST_ACQUISITION_ID: u8 = SnapMessageId::ByteCodes as u8;

/// A message received on the session.
#[derive(Debug)]
pub enum Incoming {
    Eth(EthMessage<EthNetworkPrimitives>),
    Snap(SnapProtocolMessage),
    /// A snap message this session does not use (trie nodes, block access lists).
    Ignored,
}

pub struct Session {
    wire: Wire,
    eth: EthStreamInner<EthNetworkPrimitives>,
    /// Negotiated snap version and its message-id offset.
    snap: Option<(u8, u8)>,
    client: String,
}

/// What the peer announced at hello, for filtering before the status exchange.
pub struct Hello {
    pub client: String,
}

impl Session {
    /// ECIES, hello (eth plus snap/1 and snap/2) and the eth status exchange.
    /// A fresh node key per session: nothing links it to the main node or to
    /// another session. `accept` may refuse the peer once its hello is known.
    pub async fn open(
        stream: tokio::net::TcpStream,
        peer: PeerId,
        spec: &ChainSpec,
        head: &Head,
        accept: impl FnOnce(&Hello) -> anyhow::Result<()>,
    ) -> anyhow::Result<Self> {
        let secret = SecretKey::new(&mut secp256k1::rand::thread_rng());
        let ecies = ECIESStream::connect(stream, secret, peer).await?;
        let (wire, client) = Self::hello(ecies, &secret).await?;
        accept(&Hello { client: client.clone() })?;
        Self::status(wire, client, spec, head).await
    }

    /// The listening side, for fake peers in tests.
    #[cfg(test)]
    pub async fn accept(stream: tokio::net::TcpStream, secret: SecretKey, spec: &ChainSpec, head: &Head) -> anyhow::Result<Self> {
        let ecies = ECIESStream::incoming(stream, secret).await?;
        let (wire, client) = Self::hello(ecies, &secret).await?;
        Self::status(wire, client, spec, head).await
    }

    async fn hello(ecies: ECIESStream<tokio::net::TcpStream>, secret: &SecretKey) -> anyhow::Result<(Wire, String)> {
        let mut hello = HelloMessageWithProtocols::builder(reth_network_peers::pk2id(&secret.public_key(SECP256K1))).build();
        let _ = hello.try_add_protocol(Protocol::new(Capability::new_static("snap", 1), 8));
        let hello = hello.with_snap(true);
        let (wire, theirs) = UnauthedP2PStream::new(ecies).handshake(hello).await?;
        Ok((wire, theirs.client_version))
    }

    async fn status(mut wire: Wire, client: String, spec: &ChainSpec, head: &Head) -> anyhow::Result<Self> {
        let caps = wire.shared_capabilities();
        let version = caps.eth_version()?;
        let eth = caps.eth()?;
        anyhow::ensure!(eth.relative_message_id_offset() == 0, "eth does not start the message space");
        let snap = caps
            .iter_caps()
            .find(|cap| cap.name() == "snap" && (1..=2).contains(&cap.version()))
            .map(|cap| (cap.version(), cap.relative_message_id_offset()));
        if let Some((_, offset)) = snap {
            anyhow::ensure!(offset >= eth.num_messages(), "snap overlaps eth");
        }
        let mut status = UnifiedStatus::spec_builder(spec, head);
        status.set_eth_version(version);
        status.earliest_block = Some(0);
        status.latest_block = Some(head.number);
        EthHandshake::default().handshake(&mut wire, status, spec.fork_filter(*head), STATUS_TIMEOUT).await?;
        Ok(Self { wire, eth: EthStreamInner::new(version), snap, client })
    }

    pub fn version(&self) -> EthVersion {
        self.eth.version()
    }

    /// The negotiated snap version, if any.
    pub fn snap_version(&self) -> Option<u8> {
        self.snap.map(|(version, _)| version)
    }

    pub fn client(&self) -> &str {
        &self.client
    }

    /// The next message; `None` when the session ended.
    pub async fn next(&mut self) -> Option<anyhow::Result<Incoming>> {
        let bytes = match self.wire.next().await? {
            Ok(bytes) => bytes,
            Err(error) => return Some(Err(error.into())),
        };
        Some(self.decode(bytes))
    }

    fn decode(&self, bytes: alloy_primitives::bytes::BytesMut) -> anyhow::Result<Incoming> {
        let Some(&id) = bytes.first() else { anyhow::bail!("empty message") };
        match self.snap {
            Some((_, offset)) if id >= offset => {
                let relative = id - offset;
                if relative > LAST_ACQUISITION_ID {
                    return Ok(Incoming::Ignored);
                }
                Ok(Incoming::Snap(SnapProtocolMessage::decode(relative, &mut &bytes[1..])?))
            }
            _ => Ok(Incoming::Eth(self.eth.decode_message(bytes)?)),
        }
    }

    pub async fn send(&mut self, message: EthMessage<EthNetworkPrimitives>) -> anyhow::Result<()> {
        let bytes = self.eth.encode_message(message)?;
        self.wire.send(bytes).await?;
        Ok(())
    }

    pub async fn send_snap(&mut self, message: &SnapProtocolMessage) -> anyhow::Result<()> {
        let Some((_, offset)) = self.snap else { anyhow::bail!("snap was not negotiated") };
        Ok(self.wire.send(encode_snap(message, offset)?).await?)
    }

    pub async fn flush(&mut self) -> anyhow::Result<()> {
        Ok(self.wire.flush().await?)
    }

    pub async fn close(&mut self) {
        let _ = self.wire.disconnect(DisconnectReason::ClientQuitting).await;
    }
}

/// A snap message in the session's combined id space.
fn encode_snap(message: &SnapProtocolMessage, offset: u8) -> anyhow::Result<Bytes> {
    let mut bytes = message.encode().to_vec();
    bytes[0] = bytes[0].checked_add(offset).ok_or_else(|| anyhow::anyhow!("snap id overflow"))?;
    Ok(bytes.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;
    use reth_eth_wire::snap::{AccountRangeMessage, GetAccountRangeMessage};

    #[test]
    fn snap_ids_are_shifted_by_the_offset_and_back() {
        let request = SnapProtocolMessage::GetAccountRange(GetAccountRangeMessage {
            request_id: 7, root_hash: B256::repeat_byte(1), starting_hash: B256::ZERO,
            limit_hash: B256::repeat_byte(0xff), response_bytes: 1024,
        });
        // eth/68+ uses 17 ids, so snap starts at 0x11.
        let bytes = encode_snap(&request, 0x11).unwrap();
        assert_eq!(bytes[0], 0x11);
        let decoded = SnapProtocolMessage::decode(bytes[0] - 0x11, &mut &bytes[1..]).unwrap();
        assert_eq!(decoded, request);
        let reply = SnapProtocolMessage::AccountRange(AccountRangeMessage { request_id: 7, accounts: vec![], proof: vec![] });
        assert_eq!(encode_snap(&reply, 0x11).unwrap()[0], 0x12);
    }
}
