//! TEST-ONLY OpenRouter client of the plain minter: ordinary TLS with the whole
//! management key in memory. The real minter replaces this file with the
//! two-party TLS client; the request and response formats stay the same.
//!
//! The TLS profile is the one of spec section 7.2. Server certificates are
//! always verified; the optional extra root only adds a trust anchor.

// --- TUNABLE PARAMETERS ---
/// ALPN protocol offered to the server.
const ALPN_PROTOCOL: &[u8] = b"http/1.1";
/// Port used when the host has no explicit port.
const DEFAULT_PORT: u16 = 443;
/// Time limit for one request and its response.
const EXCHANGE_TIMEOUT_SECONDS: u64 = 30;
/// Entries per page of the key list (OpenRouter and the mock both use 100).
const LIST_PAGE_SIZE: usize = 100;
/// Upper bound on list pages read while searching for one key.
const MAX_LIST_PAGES: usize = 1_000;
/// Socket read size.
const READ_CHUNK_BYTES: usize = 4096;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use openrouter_http::{
    check_status_prefix, parse_deleted, parse_key, parse_key_list, parse_response, KeyInfo, RequestTemplate, Response,
    STATUS_PREFIX_LEN,
};
use rustls::crypto::ring;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

/// Client configuration locked to TLS 1.2, ECDHE on P-256, AES-128-GCM-SHA256
/// and ALPN http/1.1. Trust anchors: the public web roots plus `extra_root_pem`.
pub fn tls_config(extra_root_pem: Option<&Path>) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = extra_root_pem {
        let pem = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let mut added = 0;
        for certificate in rustls_pemfile::certs(&mut pem.as_slice()) {
            roots.add(certificate.context("parsing extra root certificate")?)?;
            added += 1;
        }
        if added == 0 {
            bail!("{} holds no certificate", path.display());
        }
    }

    let mut provider = ring::default_provider();
    provider.cipher_suites = vec![
        ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    ];
    provider.kx_groups = vec![ring::kx_group::SECP256R1];

    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .context("selecting TLS 1.2")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    Ok(Arc::new(config))
}

/// Splits `host[:port]` into the TLS server name and the TCP address.
fn endpoint(host: &str) -> (String, String) {
    match host.rsplit_once(':') {
        Some((name, port)) if port.parse::<u16>().is_ok() => (name.to_string(), host.to_string()),
        _ => (host.to_string(), format!("{host}:{DEFAULT_PORT}")),
    }
}

pub struct OpenRouter {
    /// Value of the Host header, `name` or `name:port`.
    host: String,
    server_name: ServerName<'static>,
    address: String,
    connector: TlsConnector,
    management_key: Zeroizing<String>,
}

impl OpenRouter {
    pub fn new(host: &str, tls: Arc<ClientConfig>, management_key: Zeroizing<String>) -> Result<Self> {
        let (name, address) = endpoint(host);
        let server_name =
            ServerName::try_from(name).map_err(|_| anyhow!("invalid OpenRouter host name"))?;
        Ok(OpenRouter {
            host: host.to_string(),
            server_name,
            address,
            connector: TlsConnector::from(tls),
            management_key,
        })
    }

    /// Sends one request on a fresh connection and returns the raw response bytes.
    async fn exchange(&self, template: &RequestTemplate) -> Result<Zeroizing<Vec<u8>>> {
        tokio::time::timeout(Duration::from_secs(EXCHANGE_TIMEOUT_SECONDS), async {
            let tcp = TcpStream::connect(&self.address).await.context("connecting to OpenRouter")?;
            let mut tls = self
                .connector
                .connect(self.server_name.clone(), tcp)
                .await
                .context("TLS handshake with OpenRouter")?;
            let request = template.assemble(self.management_key.as_bytes());
            tls.write_all(&request).await.context("sending request")?;
            drop(request);

            let mut received = Zeroizing::new(Vec::new());
            let mut chunk = Zeroizing::new([0u8; READ_CHUNK_BYTES]);
            // The parser is used here only to find the end of the response.
            while parse_response(&received)?.is_none() {
                let read = tls.read(&mut chunk[..]).await.context("reading response")?;
                if read == 0 {
                    bail!("connection closed before the response was complete");
                }
                received.extend_from_slice(&chunk[..read]);
            }
            Ok(received)
        })
        .await
        .map_err(|_| anyhow!("OpenRouter request timed out"))?
    }

    async fn exchange_opened(&self, template: &RequestTemplate) -> Result<Response> {
        let raw = self.exchange(template).await?;
        parse_response(&raw)?.ok_or_else(|| anyhow!("incomplete response"))
    }

    /// X1. Creates the key and returns the unopened response. Only the first
    /// 12 bytes are inspected (spec section 7.7); the rest holds the API key.
    pub async fn create_key(
        &self,
        name: &str,
        limit_micro_usd: u64,
        expires_at: u64,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let template = openrouter_http::create_key(&self.host, name, limit_micro_usd, expires_at)?;
        let raw = self.exchange(&template).await?;
        let prefix = raw.get(..STATUS_PREFIX_LEN).ok_or_else(|| anyhow!("short response"))?;
        check_status_prefix(prefix).context("create request was not accepted")?;
        Ok(raw)
    }

    /// X2. Finds the key whose name is `name`, expired keys included.
    pub async fn find_key(&self, name: &str) -> Result<Option<KeyInfo>> {
        for page in 0..MAX_LIST_PAGES {
            let template = openrouter_http::list_keys(&self.host, page * LIST_PAGE_SIZE)?;
            let response = self.exchange_opened(&template).await?;
            require_ok(&response, "list keys")?;
            let entries = parse_key_list(&response.body)?;
            let count = entries.len();
            if let Some(found) = entries.into_iter().find(|entry| entry.name == name) {
                return Ok(Some(found));
            }
            if count < LIST_PAGE_SIZE {
                return Ok(None);
            }
        }
        bail!("key list did not end after {MAX_LIST_PAGES} pages")
    }

    /// X3. Reads one key by hash.
    pub async fn get_key(&self, hash: &str) -> Result<KeyInfo> {
        let response = self.exchange_opened(&openrouter_http::get_key(&self.host, hash)?).await?;
        require_ok(&response, "get key")?;
        Ok(parse_key(&response.body)?)
    }

    /// Deletes one key by hash (failure path F3 and cancelled sessions).
    pub async fn delete_key(&self, hash: &str) -> Result<()> {
        let response = self.exchange_opened(&openrouter_http::delete_key(&self.host, hash)?).await?;
        require_ok(&response, "delete key")?;
        if !parse_deleted(&response.body)? {
            bail!("OpenRouter did not delete the key");
        }
        Ok(())
    }
}

fn require_ok(response: &Response, action: &str) -> Result<()> {
    // The body is not put in the error: it can hold key metadata.
    if response.status != 200 {
        bail!("{action}: HTTP status {}", response.status);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_splits_host_and_port() {
        assert_eq!(endpoint("openrouter.ai"), ("openrouter.ai".into(), "openrouter.ai:443".into()));
        assert_eq!(endpoint("localhost:8443"), ("localhost".into(), "localhost:8443".into()));
        assert_eq!(endpoint("127.0.0.1:8443"), ("127.0.0.1".into(), "127.0.0.1:8443".into()));
    }

    #[test]
    fn profile_is_tls12_p256_aes128gcm_only() {
        let config = tls_config(None).unwrap();
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        let provider = config.crypto_provider();
        assert_eq!(provider.cipher_suites.len(), 2);
        assert!(provider.cipher_suites.iter().all(|suite| suite.tls13().is_none()));
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.kx_groups[0].name(), rustls::NamedGroup::secp256r1);
    }

    #[test]
    fn missing_extra_root_is_an_error() {
        assert!(tls_config(Some(Path::new("does-not-exist.pem"))).is_err());
    }

    #[test]
    fn only_status_200_is_accepted_for_opened_requests() {
        assert!(require_ok(&Response { status: 200, body: vec![] }, "x").is_ok());
        assert!(require_ok(&Response { status: 401, body: vec![] }, "x").is_err());
    }
}
