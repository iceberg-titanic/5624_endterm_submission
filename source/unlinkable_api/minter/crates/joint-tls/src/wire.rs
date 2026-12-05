//! TLS 1.2 wire encoding, decoding, and independent certificate/signature
//! verification for the fixed profile of spec section 7.2.

// --- TUNABLE PARAMETERS ---
/// TLS 1.2 protocol version bytes.
pub const TLS_1_2: [u8; 2] = [0x03, 0x03];
/// `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`.
pub const CIPHER_ECDHE_ECDSA_AES128_GCM: u16 = 0xc02b;
/// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`.
pub const CIPHER_ECDHE_RSA_AES128_GCM: u16 = 0xc02f;
/// `secp256r1` (P-256) NamedGroup ID.
pub const NAMED_CURVE_P256: u16 = 0x0017;
/// ALPN protocol required by spec section 7.2.
pub const ALPN_HTTP_1_1: &[u8] = b"http/1.1";

const CONTENT_CCS: u8 = 20;
const CONTENT_ALERT: u8 = 21;
const CONTENT_HANDSHAKE: u8 = 22;
const CONTENT_APPLICATION_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_CERTIFICATE: u8 = 11;
const HS_SERVER_KEY_EXCHANGE: u8 = 12;
const HS_SERVER_HELLO_DONE: u8 = 14;
const HS_CLIENT_KEY_EXCHANGE: u8 = 16;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

use rustls::DigitallySignedStruct;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::internal::msgs::codec::{Codec, Reader};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{JointTlsError, MAX_TLS_RECORD_LEN};

/// TLS record content types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ContentType {
    ChangeCipherSpec = CONTENT_CCS,
    Alert = CONTENT_ALERT,
    Handshake = CONTENT_HANDSHAKE,
    ApplicationData = CONTENT_APPLICATION_DATA,
}

impl TryFrom<u8> for ContentType {
    type Error = JointTlsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            CONTENT_CCS => Ok(Self::ChangeCipherSpec),
            CONTENT_ALERT => Ok(Self::Alert),
            CONTENT_HANDSHAKE => Ok(Self::Handshake),
            CONTENT_APPLICATION_DATA => Ok(Self::ApplicationData),
            _ => Err(JointTlsError::Protocol("unknown TLS record content type")),
        }
    }
}

/// A raw TLS 1.2 record read from or written to the socket.
#[derive(Debug, Clone)]
pub struct TlsRecord {
    pub content_type: ContentType,
    pub fragment: Vec<u8>,
}

/// Writes one TLS 1.2 record to `stream`.
pub async fn write_record<W: AsyncWrite + Unpin>(
    stream: &mut W,
    content_type: ContentType,
    fragment: &[u8],
) -> Result<(), JointTlsError> {
    if fragment.len() > MAX_TLS_RECORD_LEN {
        return Err(JointTlsError::Protocol("outbound TLS record too large"));
    }
    let mut header = [0u8; 5];
    header[0] = content_type as u8;
    header[1..3].copy_from_slice(&TLS_1_2);
    header[3..5].copy_from_slice(&(fragment.len() as u16).to_be_bytes());
    stream.write_all(&header).await?;
    stream.write_all(fragment).await?;
    stream.flush().await?;
    Ok(())
}

/// Reads one TLS 1.2 record from `stream`.
pub async fn read_record<R: AsyncRead + Unpin>(stream: &mut R) -> Result<TlsRecord, JointTlsError> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    let content_type = ContentType::try_from(header[0])?;
    if header[1] != 0x03 {
        return Err(JointTlsError::Protocol("unexpected TLS record major version"));
    }
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > MAX_TLS_RECORD_LEN {
        return Err(JointTlsError::Protocol("inbound TLS record exceeds limit"));
    }
    let mut fragment = vec![0u8; len];
    stream.read_exact(&mut fragment).await?;
    Ok(TlsRecord {
        content_type,
        fragment,
    })
}

/// Wraps a handshake message (`msg_type || u24 len || body`) with its 4-byte header.
pub fn encode_handshake_msg(msg_type: u8, body: &[u8]) -> Result<Vec<u8>, JointTlsError> {
    if body.len() > 0x00ff_ffff {
        return Err(JointTlsError::Protocol("handshake message too large"));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    let len_be = (body.len() as u32).to_be_bytes();
    out.extend_from_slice(&len_be[1..4]);
    out.extend_from_slice(body);
    Ok(out)
}

/// Builds a TLS 1.2 `ClientHello` handshake message locked to the section 7.2 profile.
pub fn build_client_hello(
    client_random: &[u8; 32],
    server_name: &str,
) -> Result<Vec<u8>, JointTlsError> {
    let mut body = Vec::with_capacity(192);
    body.extend_from_slice(&TLS_1_2);
    body.extend_from_slice(client_random);
    body.push(0); // empty session_id

    // Cipher suites: ECDHE_ECDSA and ECDHE_RSA with AES_128_GCM_SHA256 only.
    body.extend_from_slice(&4u16.to_be_bytes());
    body.extend_from_slice(&CIPHER_ECDHE_ECDSA_AES128_GCM.to_be_bytes());
    body.extend_from_slice(&CIPHER_ECDHE_RSA_AES128_GCM.to_be_bytes());

    // Compression methods: null only.
    body.push(1);
    body.push(0);

    let mut exts = Vec::with_capacity(96);

    // SNI extension for DNS hostnames (omitted for raw IP literals per RFC 6066).
    if server_name.parse::<std::net::IpAddr>().is_err() {
        let name_bytes = server_name.as_bytes();
        let entry_len = 1 + 2 + name_bytes.len();
        let ext_len = 2 + entry_len;
        exts.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
        exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0); // host_name
        exts.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        exts.extend_from_slice(name_bytes);
    }

    // supported_groups: secp256r1 only.
    exts.extend_from_slice(&EXT_SUPPORTED_GROUPS.to_be_bytes());
    exts.extend_from_slice(&4u16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&NAMED_CURVE_P256.to_be_bytes());

    // ec_point_formats: uncompressed (0) only.
    exts.extend_from_slice(&EXT_EC_POINT_FORMATS.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.push(1);
    exts.push(0);

    // signature_algorithms: ECDSA/RSA with SHA-256/SHA-384.
    let sig_algs: &[u16] = &[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501];
    exts.extend_from_slice(&EXT_SIGNATURE_ALGORITHMS.to_be_bytes());
    exts.extend_from_slice(&((2 + sig_algs.len() * 2) as u16).to_be_bytes());
    exts.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for alg in sig_algs {
        exts.extend_from_slice(&alg.to_be_bytes());
    }

    // ALPN: http/1.1 only.
    let alpn_entry_len = 1 + ALPN_HTTP_1_1.len();
    exts.extend_from_slice(&EXT_ALPN.to_be_bytes());
    exts.extend_from_slice(&((2 + alpn_entry_len) as u16).to_be_bytes());
    exts.extend_from_slice(&(alpn_entry_len as u16).to_be_bytes());
    exts.push(ALPN_HTTP_1_1.len() as u8);
    exts.extend_from_slice(ALPN_HTTP_1_1);

    // Extended Master Secret (RFC 7627).
    exts.extend_from_slice(&EXT_EXTENDED_MASTER_SECRET.to_be_bytes());
    exts.extend_from_slice(&0u16.to_be_bytes());

    // Renegotiation info (RFC 5746).
    exts.extend_from_slice(&EXT_RENEGOTIATION_INFO.to_be_bytes());
    exts.extend_from_slice(&1u16.to_be_bytes());
    exts.push(0);

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    encode_handshake_msg(HS_CLIENT_HELLO, &body)
}

/// Validates a `ClientHello` received by Follower from Leader (spec H1) and
/// returns its 32-byte `client_random`.
pub fn inspect_client_hello(
    raw_msg: &[u8],
    expected_server_name: &str,
) -> Result<[u8; 32], JointTlsError> {
    let (msg_type, body) = parse_single_handshake_msg(raw_msg)?;
    if msg_type != HS_CLIENT_HELLO {
        return Err(JointTlsError::PeerMismatch("expected ClientHello"));
    }
    let mut c = Cursor::new(body);
    if c.take(2)? != TLS_1_2 {
        return Err(JointTlsError::PeerMismatch("ClientHello version must be TLS 1.2"));
    }
    let client_random: [u8; 32] = c
        .take(32)?
        .try_into()
        .map_err(|_| JointTlsError::Protocol("bad client_random"))?;
    let sid_len = c.u8()? as usize;
    let _ = c.take(sid_len)?;

    let cs_bytes = c.u16_vec()?;
    if cs_bytes.is_empty() || cs_bytes.len() % 2 != 0 {
        return Err(JointTlsError::PeerMismatch("bad ClientHello cipher_suites"));
    }
    for chunk in cs_bytes.chunks_exact(2) {
        let suite = u16::from_be_bytes([chunk[0], chunk[1]]);
        if suite != CIPHER_ECDHE_ECDSA_AES128_GCM && suite != CIPHER_ECDHE_RSA_AES128_GCM {
            return Err(JointTlsError::PeerMismatch("disallowed cipher suite in ClientHello"));
        }
    }

    let comp = c.u8_vec()?;
    if comp != [0] {
        return Err(JointTlsError::PeerMismatch("disallowed compression in ClientHello"));
    }

    let ext_bytes = c.u16_vec()?;
    if !c.is_empty() {
        return Err(JointTlsError::PeerMismatch("trailing bytes in ClientHello"));
    }

    let expect_sni = expected_server_name.parse::<std::net::IpAddr>().is_err();
    let mut saw_sni = false;
    let mut saw_groups = false;
    let mut saw_alpn = false;
    let mut saw_ems = false;

    let mut ec = Cursor::new(ext_bytes);
    while !ec.is_empty() {
        let ext_type = ec.u16()?;
        let data = ec.u16_vec()?;
        match ext_type {
            EXT_SERVER_NAME => {
                if !expect_sni {
                    return Err(JointTlsError::PeerMismatch("unexpected SNI for IP server"));
                }
                let mut sc = Cursor::new(data);
                let list = sc.u16_vec()?;
                if !sc.is_empty() {
                    return Err(JointTlsError::PeerMismatch("bad SNI extension"));
                }
                let mut lc = Cursor::new(list);
                if lc.u8()? != 0 {
                    return Err(JointTlsError::PeerMismatch("bad SNI name_type"));
                }
                let host = lc.u16_vec()?;
                if !lc.is_empty() || host != expected_server_name.as_bytes() {
                    return Err(JointTlsError::PeerMismatch("ClientHello SNI mismatch"));
                }
                saw_sni = true;
            }
            EXT_SUPPORTED_GROUPS => {
                let mut gc = Cursor::new(data);
                let list = gc.u16_vec()?;
                if !gc.is_empty() || list != NAMED_CURVE_P256.to_be_bytes() {
                    return Err(JointTlsError::PeerMismatch("ClientHello groups must be P-256 only"));
                }
                saw_groups = true;
            }
            EXT_ALPN => {
                let mut ac = Cursor::new(data);
                let list = ac.u16_vec()?;
                if !ac.is_empty() {
                    return Err(JointTlsError::PeerMismatch("bad ALPN extension"));
                }
                let mut lc = Cursor::new(list);
                let proto = lc.u8_vec()?;
                if !lc.is_empty() || proto != ALPN_HTTP_1_1 {
                    return Err(JointTlsError::PeerMismatch("ClientHello ALPN must be http/1.1"));
                }
                saw_alpn = true;
            }
            EXT_EXTENDED_MASTER_SECRET => {
                if !data.is_empty() {
                    return Err(JointTlsError::PeerMismatch("non-empty EMS extension"));
                }
                saw_ems = true;
            }
            _ => {}
        }
    }

    if (expect_sni && !saw_sni) || !saw_groups || !saw_alpn || !saw_ems {
        return Err(JointTlsError::PeerMismatch("ClientHello missing required extension"));
    }

    Ok(client_random)
}

/// Parsed `ServerHello` fields.
#[derive(Debug, Clone)]
pub struct ParsedServerHello {
    pub server_random: [u8; 32],
    pub cipher_suite: u16,
    pub extended_master_secret: bool,
}

/// Parses a `ServerHello` handshake message (`msg_type || u24 len || body`).
pub fn parse_server_hello(raw_msg: &[u8]) -> Result<ParsedServerHello, JointTlsError> {
    let (msg_type, body) = parse_single_handshake_msg(raw_msg)?;
    if msg_type != HS_SERVER_HELLO {
        return Err(JointTlsError::Protocol("expected ServerHello"));
    }
    let mut c = Cursor::new(body);
    if c.take(2)? != TLS_1_2 {
        return Err(JointTlsError::Protocol("server did not select TLS 1.2"));
    }
    let server_random: [u8; 32] = c
        .take(32)?
        .try_into()
        .map_err(|_| JointTlsError::Protocol("bad server_random"))?;
    let sid_len = c.u8()? as usize;
    if sid_len > 32 {
        return Err(JointTlsError::Protocol("ServerHello session_id too long"));
    }
    let _ = c.take(sid_len)?;
    let cipher_suite = c.u16()?;
    if cipher_suite != CIPHER_ECDHE_ECDSA_AES128_GCM && cipher_suite != CIPHER_ECDHE_RSA_AES128_GCM
    {
        return Err(JointTlsError::Protocol("server selected unsupported cipher suite"));
    }
    if c.u8()? != 0 {
        return Err(JointTlsError::Protocol("server selected non-null compression"));
    }

    let mut extended_master_secret = false;
    if !c.is_empty() {
        let ext_bytes = c.u16_vec()?;
        if !c.is_empty() {
            return Err(JointTlsError::Protocol("trailing bytes in ServerHello"));
        }
        let mut ec = Cursor::new(ext_bytes);
        while !ec.is_empty() {
            let ext_type = ec.u16()?;
            let data = ec.u16_vec()?;
            match ext_type {
                EXT_EXTENDED_MASTER_SECRET => {
                    if !data.is_empty() {
                        return Err(JointTlsError::Protocol("non-empty ServerHello EMS"));
                    }
                    extended_master_secret = true;
                }
                EXT_ALPN => {
                    let mut ac = Cursor::new(data);
                    let list = ac.u16_vec()?;
                    if !ac.is_empty() {
                        return Err(JointTlsError::Protocol("bad ServerHello ALPN"));
                    }
                    let mut lc = Cursor::new(list);
                    let proto = lc.u8_vec()?;
                    if !lc.is_empty() || proto != ALPN_HTTP_1_1 {
                        return Err(JointTlsError::Protocol("server ALPN is not http/1.1"));
                    }
                }
                _ => {}
            }
        }
    }

    Ok(ParsedServerHello {
        server_random,
        cipher_suite,
        extended_master_secret,
    })
}

/// Parses a `Certificate` handshake message into DER certificate chain.
pub fn parse_certificate_msg(raw_msg: &[u8]) -> Result<Vec<CertificateDer<'static>>, JointTlsError> {
    let (msg_type, body) = parse_single_handshake_msg(raw_msg)?;
    if msg_type != HS_CERTIFICATE {
        return Err(JointTlsError::Protocol("expected Certificate"));
    }
    let mut c = Cursor::new(body);
    let list_bytes = c.u24_vec()?;
    if !c.is_empty() {
        return Err(JointTlsError::Protocol("trailing bytes in Certificate"));
    }
    let mut lc = Cursor::new(list_bytes);
    let mut certs = Vec::new();
    while !lc.is_empty() {
        let der = lc.u24_vec()?;
        certs.push(CertificateDer::from(der.to_vec()));
    }
    if certs.is_empty() {
        return Err(JointTlsError::Protocol("server sent empty certificate chain"));
    }
    Ok(certs)
}

/// Parsed `ServerKeyExchange` (ECDHE P-256).
pub struct ParsedServerKeyExchange<'a> {
    pub ecdh_params: &'a [u8],
    pub server_point_sec1: [u8; 65],
    pub dss: DigitallySignedStruct,
}

/// Parses a `ServerKeyExchange` handshake message for ECDHE P-256.
pub fn parse_server_key_exchange(
    raw_msg: &[u8],
) -> Result<ParsedServerKeyExchange<'_>, JointTlsError> {
    let (msg_type, body) = parse_single_handshake_msg(raw_msg)?;
    if msg_type != HS_SERVER_KEY_EXCHANGE {
        return Err(JointTlsError::Protocol("expected ServerKeyExchange"));
    }
    if body.len() < 69 {
        return Err(JointTlsError::Protocol("ServerKeyExchange too short"));
    }
    let curve_type = body[0];
    let named_curve = u16::from_be_bytes([body[1], body[2]]);
    let point_len = body[3];
    if curve_type != 3 || named_curve != NAMED_CURVE_P256 || point_len != 65 {
        return Err(JointTlsError::Protocol("ServerKeyExchange not P-256 ECDHE"));
    }
    let ecdh_params = &body[..69];
    let server_point_sec1: [u8; 65] = body[4..69]
        .try_into()
        .map_err(|_| JointTlsError::Protocol("bad server ECDHE point"))?;

    let dss_bytes = &body[69..];
    let mut reader = Reader::init(dss_bytes);
    let dss = DigitallySignedStruct::read(&mut reader)
        .map_err(|_| JointTlsError::Protocol("bad ServerKeyExchange signature struct"))?;
    if reader.any_left() {
        return Err(JointTlsError::Protocol("trailing bytes after ServerKeyExchange signature"));
    }

    Ok(ParsedServerKeyExchange {
        ecdh_params,
        server_point_sec1,
        dss,
    })
}

/// Validates a `ServerHelloDone` handshake message.
pub fn parse_server_hello_done(raw_msg: &[u8]) -> Result<(), JointTlsError> {
    let (msg_type, body) = parse_single_handshake_msg(raw_msg)?;
    if msg_type != HS_SERVER_HELLO_DONE || !body.is_empty() {
        return Err(JointTlsError::Protocol("expected empty ServerHelloDone"));
    }
    Ok(())
}

/// Builds a `ClientKeyExchange` handshake message containing the 65-byte SEC1
/// uncompressed P-256 client public point.
pub fn build_client_key_exchange(client_point_sec1: &[u8; 65]) -> Result<Vec<u8>, JointTlsError> {
    let mut body = Vec::with_capacity(66);
    body.push(65);
    body.extend_from_slice(client_point_sec1);
    encode_handshake_msg(HS_CLIENT_KEY_EXCHANGE, &body)
}

/// Independently verifies the server's certificate chain and `ServerKeyExchange`
/// signature (spec section 7.4 H2).
pub fn verify_server_cert_and_sig(
    verifier: &WebPkiServerVerifier,
    server_name: &ServerName<'_>,
    certs: &[CertificateDer<'static>],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    ecdh_params: &[u8],
    dss: &DigitallySignedStruct,
) -> Result<(), JointTlsError> {
    let (end_entity, intermediates) = certs
        .split_first()
        .ok_or(JointTlsError::Protocol("empty certificate chain"))?;
    let now = UnixTime::now();
    verifier
        .verify_server_cert(end_entity, intermediates, server_name, &[], now)
        .map_err(|e| JointTlsError::CertificateRejected(e.to_string()))?;

    let mut signed = Vec::with_capacity(32 + 32 + ecdh_params.len());
    signed.extend_from_slice(client_random);
    signed.extend_from_slice(server_random);
    signed.extend_from_slice(ecdh_params);

    verifier
        .verify_tls12_signature(&signed, end_entity, dss)
        .map_err(|e| JointTlsError::CertificateRejected(e.to_string()))?;
    Ok(())
}

/// Extracts complete handshake messages (`msg_type || u24 len || body`) from an
/// accumulating buffer of `ContentType::Handshake` fragments.
pub fn pop_handshake_message(buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>, JointTlsError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let body_len = u32::from_be_bytes([0, buf[1], buf[2], buf[3]]) as usize;
    let total = 4 + body_len;
    if total > 128 * 1024 {
        return Err(JointTlsError::Protocol("handshake message exceeds 128 KiB"));
    }
    if buf.len() < total {
        return Ok(None);
    }
    let msg = buf.drain(..total).collect();
    Ok(Some(msg))
}

fn parse_single_handshake_msg(raw: &[u8]) -> Result<(u8, &[u8]), JointTlsError> {
    if raw.len() < 4 {
        return Err(JointTlsError::Protocol("handshake message too short"));
    }
    let body_len = u32::from_be_bytes([0, raw[1], raw[2], raw[3]]) as usize;
    if raw.len() != 4 + body_len {
        return Err(JointTlsError::Protocol("handshake message length mismatch"));
    }
    Ok((raw[0], &raw[4..]))
}

struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], JointTlsError> {
        if self.buf.len() < n {
            return Err(JointTlsError::Protocol("unexpected end of TLS message"));
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, JointTlsError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, JointTlsError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u24(&mut self) -> Result<usize, JointTlsError> {
        let b = self.take(3)?;
        Ok(u32::from_be_bytes([0, b[0], b[1], b[2]]) as usize)
    }

    fn u8_vec(&mut self) -> Result<&'a [u8], JointTlsError> {
        let len = self.u8()? as usize;
        self.take(len)
    }

    fn u16_vec(&mut self) -> Result<&'a [u8], JointTlsError> {
        let len = self.u16()? as usize;
        self.take(len)
    }

    fn u24_vec(&mut self) -> Result<&'a [u8], JointTlsError> {
        let len = self.u24()?;
        self.take(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_passes_follower_inspection_for_dns_and_ip() {
        let rnd = [0x42u8; 32];
        let ch_dns = build_client_hello(&rnd, "openrouter.ai").unwrap();
        assert_eq!(inspect_client_hello(&ch_dns, "openrouter.ai").unwrap(), rnd);
        assert!(inspect_client_hello(&ch_dns, "evil.example").is_err());

        let ch_ip = build_client_hello(&rnd, "127.0.0.1").unwrap();
        assert_eq!(inspect_client_hello(&ch_ip, "127.0.0.1").unwrap(), rnd);
        assert!(inspect_client_hello(&ch_ip, "localhost").is_err());
    }

    #[test]
    fn handshake_reassembly_handles_fragmented_and_batched_records() {
        let m1 = encode_handshake_msg(HS_SERVER_HELLO_DONE, &[]).unwrap();
        let m2 = encode_handshake_msg(HS_CLIENT_KEY_EXCHANGE, &[1, 2, 3]).unwrap();
        let mut combined = [m1.as_slice(), m2.as_slice()].concat();

        let mut buf = combined.drain(..2).collect::<Vec<_>>();
        assert!(pop_handshake_message(&mut buf).unwrap().is_none());
        buf.extend_from_slice(&combined);
        assert_eq!(pop_handshake_message(&mut buf).unwrap().unwrap(), m1);
        assert_eq!(pop_handshake_message(&mut buf).unwrap().unwrap(), m2);
        assert!(pop_handshake_message(&mut buf).unwrap().is_none());
    }
}
