//! Two-party joint TLS 1.2 client (spec section 7.2, 7.4-7.6).
//!
//! Leader owns the TCP socket to the server; Follower never talks to the
//! server directly. Certificate verification runs independently on both
//! parties (`rustls` + `webpki-roots`, plus an optional extra trust anchor for
//! local testing), and record authentication tags are verified inside 2PC
//! before any plaintext share is produced.

// --- TUNABLE PARAMETERS ---
/// Maximum TLS plaintext fragment size allowed by RFC 5246 (16 KiB).
pub const MAX_TLS_PLAINTEXT_LEN: usize = 16 * 1024;
/// Maximum TLS ciphertext record payload allowed by RFC 5246 (16 KiB + 2 KiB).
pub const MAX_TLS_RECORD_LEN: usize = 18 * 1024;

pub mod handshake;
pub mod record;
pub mod wire;

use std::path::Path;
use std::sync::Arc;

use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::ring;
use rustls::pki_types::ServerName;

pub use handshake::{
    JointTlsConnection, PreprocessedTls12, connect_follower, connect_follower_prepared,
    connect_leader, connect_leader_prepared, prepare_tls12, prepare_tls12_with_outbound,
};
pub use record::{PlaintextRun, RecordReader};
pub use twopc::Role;

/// Configuration for the fixed TLS 1.2 profile of spec section 7.2.
///
/// Server certificate and signature verification is always enforced (rule R3);
/// extra roots only add trust anchors (deviation D11).
#[derive(Clone)]
pub struct TlsConfig {
    /// Expected TLS server DNS name or IP address (used for SNI and certificate checks).
    pub server_name: String,
    roots: RootCertStore,
}

impl TlsConfig {
    /// Builds a configuration trusting the compiled-in `webpki-roots` web CAs.
    pub fn new(server_name: impl Into<String>) -> Self {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self {
            server_name: server_name.into(),
            roots,
        }
    }

    /// Adds PEM-encoded root certificate(s) to the trust store (e.g. for `mock-openrouter`).
    pub fn with_extra_root_pem_bytes(mut self, pem: &[u8]) -> Result<Self, JointTlsError> {
        let mut reader = pem;
        let mut added = 0usize;
        for cert in rustls_pemfile::certs(&mut reader) {
            let cert = cert.map_err(|_| JointTlsError::InvalidConfig("invalid PEM certificate"))?;
            self.roots
                .add(cert)
                .map_err(|_| JointTlsError::InvalidConfig("unusable root certificate"))?;
            added += 1;
        }
        if added == 0 {
            return Err(JointTlsError::InvalidConfig("PEM held no certificates"));
        }
        Ok(self)
    }

    /// Loads PEM-encoded root certificate(s) from disk into the trust store.
    pub fn with_extra_root_pem_path(self, path: &Path) -> Result<Self, JointTlsError> {
        let pem = std::fs::read(path)?;
        self.with_extra_root_pem_bytes(&pem)
    }

    pub(crate) fn parsed_server_name(&self) -> Result<ServerName<'static>, JointTlsError> {
        ServerName::try_from(self.server_name.clone())
            .map_err(|_| JointTlsError::InvalidConfig("invalid server name"))
    }

    pub(crate) fn build_verifier(&self) -> Result<Arc<WebPkiServerVerifier>, JointTlsError> {
        let provider = Arc::new(ring::default_provider());
        WebPkiServerVerifier::builder_with_provider(Arc::new(self.roots.clone()), provider)
            .build()
            .map_err(|_| JointTlsError::InvalidConfig("failed to build certificate verifier"))
    }
}

/// Errors produced by joint TLS handshake or record processing.
#[derive(Debug, thiserror::Error)]
pub enum JointTlsError {
    /// Two-party computation error.
    #[error("twopc error: {0}")]
    TwoPc(#[from] twopc::TwoPcError),
    /// Underlying I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Invalid configuration.
    #[error("invalid TLS config: {0}")]
    InvalidConfig(&'static str),
    /// Malformed or unexpected TLS wire message.
    #[error("TLS protocol error: {0}")]
    Protocol(&'static str),
    /// Peer (Leader/Follower) deviated from expected TLS profile or commitment.
    #[error("peer verification failed: {0}")]
    PeerMismatch(&'static str),
    /// Server certificate or handshake signature failed verification.
    #[error("TLS certificate or signature rejected: {0}")]
    CertificateRejected(String),
    /// Degenerate joint ECDH point (`Q_L == -Q_F` or `Z_L == +- Z_F`); caller may retry.
    #[error("degenerate ECDH point; restart handshake")]
    DegenerateHandshake,
    /// Server Finished verification failed inside 2PC.
    #[error("server Finished verification failed")]
    BadServerFinished,
    /// Incoming record GCM authentication tag failed inside 2PC.
    #[error("bad record MAC")]
    BadRecordMac,
    /// Received TLS alert from server.
    #[error("received TLS alert: level={level}, description={description}")]
    Alert { level: u8, description: u8 },
    /// Sequence number exhaustion (rule R4).
    #[error("TLS sequence number exhausted")]
    SequenceOverflow,
}
