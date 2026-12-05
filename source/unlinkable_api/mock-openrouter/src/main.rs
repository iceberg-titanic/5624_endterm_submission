//! Mock OpenRouter key-management server (spec section 10.3).
//!
//! TEST-ONLY. Serves HTTPS with a self-signed certificate and accepts only the
//! TLS profile of spec section 7.2.

// --- TUNABLE PARAMETERS ---
const DEFAULT_LISTEN: &str = "127.0.0.1:8443";
const DEFAULT_CERT_OUT: &str = "mock-openrouter-cert.pem";

mod api;
mod store;
mod tls;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use clap::Parser;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[derive(Parser)]
#[command(about = "TEST-ONLY mock of the OpenRouter key-management API")]
struct Args {
    /// Address to listen on.
    #[arg(long, default_value = DEFAULT_LISTEN)]
    listen: SocketAddr,
    /// Management key the mock accepts. Use a throwaway test value.
    #[arg(long, env = "MOCK_MANAGEMENT_KEY", hide_env_values = true)]
    management_key: String,
    /// Where to write the self-signed certificate (PEM) that clients must trust.
    #[arg(long, default_value = DEFAULT_CERT_OUT)]
    cert_out: PathBuf,
    /// DNS names or IP addresses placed in the certificate.
    #[arg(long = "cert-name")]
    cert_names: Vec<String>,
    /// Send response bodies with chunked transfer encoding.
    #[arg(long)]
    chunked_responses: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let names = if args.cert_names.is_empty() {
        tls::DEFAULT_CERT_NAMES.iter().map(|name| (*name).to_owned()).collect()
    } else {
        args.cert_names
    };

    let identity = tls::generate_identity(&names)?;
    std::fs::write(&args.cert_out, &identity.cert_pem)
        .with_context(|| format!("writing {}", args.cert_out.display()))?;
    let acceptor = TlsAcceptor::from(tls::server_config(identity)?);

    let state = Arc::new(api::AppState {
        management_key: args.management_key,
        chunked_responses: args.chunked_responses,
        store: Mutex::new(store::KeyStore::default()),
    });

    let listener = TcpListener::bind(args.listen).await.context("binding listener")?;
    println!("mock-openrouter (TEST-ONLY) listening on https://{}", listener.local_addr()?);

    loop {
        let (stream, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let state = state.clone();
        tokio::spawn(async move {
            // A failed handshake is the expected outcome for a client outside the profile.
            let Ok(stream) = acceptor.accept(stream).await else { return };
            let service = service_fn(move |request| {
                let state = state.clone();
                async move { Ok::<_, std::convert::Infallible>(api::handle(state, request).await) }
            });
            let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
        });
    }
}
