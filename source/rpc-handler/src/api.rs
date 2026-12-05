//! HTTP routes of the local RPC, and the guard that keeps web pages out.
//!
//! The RPC listens on this computer, which every page open in a browser can
//! also reach. Removing CORS headers is not enough: a page can send a "simple"
//! POST without a preflight, and the call runs even though the page cannot read
//! the answer. So requests are refused here, before any route sees them:
//! - a `Host` that does not name this computer (DNS rebinding: a page's own
//!   domain re-pointed at 127.0.0.1);
//! - an `Origin` that is not allowed;
//! - without an `Origin`, a request a browser marks as coming from another site
//!   (an image or frame pointing here).
use crate::oracle::GasOracle;
use axum::{
    Json, Router,
    extract::{
        Path, Request, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::sync::broadcast;
use tracing::{info, warn};

#[derive(Clone)]
pub struct AppState {
    pub rpc: Arc<crate::rpc::RpcState>,
    pub tx_broadcaster: broadcast::Sender<String>,
    pub db_pool: PgPool,
    pub gas_oracle: Arc<GasOracle>,
}

#[derive(Deserialize, Serialize, sqlx::FromRow)]
pub struct ApiTransaction {
    pub hash: String,
    pub tx_type: i16,
    pub sender: Option<String>,
    pub receiver: Option<String>,
    pub value_wei: String,
    pub gas_limit: i64,
    pub gas_price_or_max_fee_wei: Option<String>,
    pub max_priority_fee_wei: Option<String>,
    pub input_len: i32,
    pub first_seen_at: DateTime<Utc>,
    pub is_private: bool,
}

async fn websocket_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    ws.on_upgrade(|socket| websocket(socket, state))
}

async fn websocket(mut socket: WebSocket, state: Arc<AppState>) {
    let mut rx = state.tx_broadcaster.subscribe();
    info!("New WebSocket client connected");

    loop {
        match rx.recv().await {
            Ok(tx_json) => {
                if socket.send(Message::Text(tx_json)).await.is_err() {
                    info!("WebSocket client disconnected");
                    break;
                }
            }
            Err(e) => {
                warn!("Error receiving from broadcast channel: {}", e);
                break;
            }
        }
    }
}

/// Handler to get a single transaction by its hash.
async fn get_transaction_by_hash(
    State(state): State<Arc<AppState>>,
    Path(hash): Path<String>,
) -> impl IntoResponse {
    let query = "SELECT * FROM transactions WHERE hash = $1";
    match sqlx::query_as::<_, ApiTransaction>(query)
        .bind(&hash)
        .fetch_one(&state.db_pool)
        .await
    {
        Ok(tx) => (StatusCode::OK, Json(tx)).into_response(),
        Err(sqlx::Error::RowNotFound) => (
            StatusCode::NOT_FOUND,
            format!("Transaction not found: {}", hash),
        )
            .into_response(),
        Err(e) => {
            warn!(target: "crawler::api", "Database error fetching tx {}: {}", hash, e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Database error".to_string(),
            )
                .into_response()
        }
    }
}

/// Handler to get the 10 most recently seen transactions.
async fn get_latest_transactions(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let query = "SELECT * FROM transactions ORDER BY first_seen_at DESC LIMIT 10";
    match sqlx::query_as::<_, ApiTransaction>(query)
        .fetch_all(&state.db_pool)
        .await
    {
        Ok(txs) => (StatusCode::OK, Json(txs)).into_response(),
        Err(e) => {
            warn!(target: "crawler::api", "Database error fetching latest txs: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Database error".to_string(),
            )
                .into_response()
        }
    }
}

/// Get gas prices
async fn get_gas_oracle(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let estimates = state.gas_oracle.get_estimates().await;
    (StatusCode::OK, Json(estimates))
}

/// Who may call the local RPC.
pub struct Guard {
    origins: Vec<HeaderValue>,
    listen: IpAddr,
}

impl Guard {
    pub fn new(origins: &[String], listen: SocketAddr) -> anyhow::Result<Self> {
        let origins = origins
            .iter()
            .map(|origin| {
                // A whole origin such as "chrome-extension://<id>": "*" would
                // let every page in, "null" every sandboxed frame and file.
                anyhow::ensure!(
                    origin.split_once("://").is_some_and(|(_, rest)| !rest.is_empty() && !rest.contains(['/', '*'])),
                    "rpc_allowed_origins entries must be origins like scheme://host, not {origin:?}"
                );
                Ok(HeaderValue::from_str(origin)?)
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self { origins, listen: listen.ip() })
    }

    /// Whether `host` (a Host header, maybe with a port) names this server: a
    /// domain name other than `localhost` never does, so a page cannot reach it
    /// by pointing its own domain here.
    fn is_this_server(&self, host: &str) -> bool {
        let name = match host.strip_prefix('[') {
            Some(rest) => rest.split(']').next().unwrap_or(""),
            None => host.split(':').next().unwrap_or(""),
        };
        name.eq_ignore_ascii_case("localhost")
            || name.parse::<IpAddr>().is_ok_and(|ip| {
                ip.is_loopback() || ip == self.listen || self.listen.is_unspecified()
            })
    }

    /// Why a request is refused, if it is.
    fn refusal(&self, host: Option<&str>, headers: &HeaderMap) -> Option<&'static str> {
        if !host.is_some_and(|host| self.is_this_server(host)) {
            return Some("this RPC answers only requests addressed to this computer");
        }
        let mut origins = headers.get_all(header::ORIGIN).iter().peekable();
        if origins.peek().is_some() {
            return (!origins.all(|origin| self.origins.contains(origin)))
                .then_some("this origin is not in rpc_allowed_origins");
        }
        let site = headers.get("sec-fetch-site").map(HeaderValue::as_bytes);
        matches!(site, Some(b"cross-site" | b"same-site")).then_some("requests from web pages are not accepted")
    }
}

async fn check_caller(State(guard): State<Arc<Guard>>, request: Request, next: Next) -> Response {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .or_else(|| request.uri().authority().map(|authority| authority.as_str()));
    if let Some(reason) = guard.refusal(host, request.headers()) {
        warn!(target: "crawler::api", reason, origin = ?request.headers().get(header::ORIGIN), ?host, "Refused a local RPC request");
        return (StatusCode::FORBIDDEN, reason).into_response();
    }
    next.run(request).await
}

pub fn create_router(app_state: Arc<AppState>, guard: Guard) -> Router {
    info!(target: "crawler::api", "Creating API router");
    Router::new()
        .route(
            "/",
            axum::routing::post(crate::rpc::handler).get(crate::rpc::info),
        )
        .route(
            "/rpc",
            axum::routing::post(crate::rpc::handler).get(crate::rpc::info),
        )
        .route("/ws", get(websocket_handler))
        .route("/api/gas/oracle", get(get_gas_oracle))
        .route("/tx/:hash", get(get_transaction_by_hash))
        .route("/txs/latest", get(get_latest_transactions))
        .with_state(app_state)
        .layer(
            tower_http::cors::CorsLayer::new()
                .allow_origin(guard.origins.clone())
                .allow_methods([axum::http::Method::POST, axum::http::Method::GET])
                .allow_headers(tower_http::cors::Any),
        )
        // Added last, so it runs first, preflight requests included.
        .layer(middleware::from_fn_with_state(Arc::new(guard), check_caller))
}

#[cfg(test)]
mod tests {
    use super::*;

    const METAMASK: &str = "chrome-extension://nkbihfbeogaeaoehlefnkodbefgpgknn";

    fn guard(listen: &str) -> Guard {
        Guard::new(&[METAMASK.to_owned()], listen.parse().unwrap()).unwrap()
    }

    fn refused(guard: &Guard, host: &str, headers: &[(&str, &str)]) -> bool {
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.append(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        guard.refusal(Some(host), &map).is_some()
    }

    #[test]
    fn scripts_and_allowed_extensions_pass() {
        let guard = guard("127.0.0.1:8000");
        for host in ["127.0.0.1:8000", "localhost:8000", "LocalHost", "[::1]:8000", "127.0.0.1"] {
            assert!(!refused(&guard, host, &[]), "{host}");
        }
        assert!(!refused(&guard, "127.0.0.1:8000", &[("origin", METAMASK)]));
        // An extension's request is cross-site to the browser; its origin decides.
        assert!(!refused(&guard, "localhost:8000", &[("origin", METAMASK), ("sec-fetch-site", "cross-site")]));
        // Typed into the address bar, and Node's fetch (no Sec-Fetch-Site).
        assert!(!refused(&guard, "localhost:8000", &[("sec-fetch-site", "none")]));
        assert!(!refused(&guard, "localhost:8000", &[("sec-fetch-mode", "cors")]));
    }

    #[test]
    fn web_pages_and_rebound_domains_are_refused() {
        let guard = guard("127.0.0.1:8000");
        for origin in ["https://evil.example", "null", "http://localhost:3000", "http://127.0.0.1:8000",
                       "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] {
            assert!(refused(&guard, "127.0.0.1:8000", &[("origin", origin)]), "{origin}");
        }
        // One allowed Origin does not carry a second, disallowed one.
        assert!(refused(&guard, "localhost", &[("origin", METAMASK), ("origin", "https://evil.example")]));
        // A tag pointing here sends no Origin.
        for site in ["cross-site", "same-site"] {
            assert!(refused(&guard, "127.0.0.1:8000", &[("sec-fetch-site", site)]), "{site}");
        }
        for host in ["evil.example:8000", "127.0.0.1.evil.example", "192.168.1.5:8000", "", "localhost.evil.example"] {
            assert!(refused(&guard, host, &[]), "{host:?}");
        }
        assert!(guard.refusal(None, &HeaderMap::new()).is_some());
    }

    #[test]
    fn a_deliberately_exposed_listener_accepts_its_addresses_but_still_no_domains() {
        let lan = guard("192.168.1.5:8000");
        assert!(!refused(&lan, "192.168.1.5:8000", &[]));
        assert!(refused(&lan, "192.168.1.9:8000", &[]));
        let any = guard("0.0.0.0:8000");
        assert!(!refused(&any, "192.168.1.9:8000", &[]));
        assert!(refused(&any, "evil.example:8000", &[]));
    }

    #[test]
    fn wildcard_and_partial_origins_are_refused_in_the_configuration() {
        for origin in ["*", "null", "evil.example", "https://", "https://*.example", "https://a.example/path"] {
            assert!(Guard::new(&[origin.to_owned()], "127.0.0.1:8000".parse().unwrap()).is_err(), "{origin}");
        }
    }
}
