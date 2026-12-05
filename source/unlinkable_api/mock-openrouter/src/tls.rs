//! TLS profile of spec section 7.2 and a throwaway server certificate.
//!
//! TEST-ONLY: the certificate is self-signed and generated at start-up.

// --- TUNABLE PARAMETERS ---
/// ALPN protocol offered by the server.
const ALPN_PROTOCOL: &[u8] = b"http/1.1";
/// Names placed in the self-signed certificate.
pub const DEFAULT_CERT_NAMES: &[&str] = &["localhost", "127.0.0.1"];

use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;

/// A generated certificate: PEM for clients to trust, DER and key for the server.
pub struct ServerIdentity {
    pub cert_pem: String,
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
}

/// Generates an ECDSA P-256 self-signed certificate for `names`.
pub fn generate_identity(names: &[String]) -> Result<ServerIdentity> {
    let certified = rcgen::generate_simple_self_signed(names.to_vec())
        .context("generating self-signed certificate")?;
    Ok(ServerIdentity {
        cert_pem: certified.cert.pem(),
        cert_der: certified.cert.der().clone(),
        key_der: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.key_pair.serialize_der(),
        )),
    })
}

/// Server configuration that accepts only TLS 1.2, ECDHE on P-256,
/// AES-128-GCM-SHA256 and ALPN http/1.1. Any other client offer fails the handshake.
pub fn server_config(identity: ServerIdentity) -> Result<Arc<ServerConfig>> {
    let mut provider = ring::default_provider();
    provider.cipher_suites = vec![
        ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    ];
    provider.kx_groups = vec![ring::kx_group::SECP256R1];

    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .context("selecting TLS 1.2")?
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert_der], identity.key_der)
        .context("installing server certificate")?;
    config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    Ok(Arc::new(config))
}
