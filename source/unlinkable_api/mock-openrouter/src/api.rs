//! HTTP routing of the mock: the key-management endpoints plus a test hook.

// --- TUNABLE PARAMETERS ---
/// Largest accepted request body.
const MAX_BODY_BYTES: usize = 64 * 1024;
/// Chunk size used when chunked responses are enabled.
const RESPONSE_CHUNK_BYTES: usize = 48;
/// Path prefix of the test-only hooks (not part of the real service).
const ADMIN_PREFIX: &str = "__mock";
/// USD charged to a minted key per mock chat completion.
const CHAT_COST_USD: f64 = 0.01;
/// Characters of the prompt quoted back in the mock reply.
const CHAT_ECHO_CHARS: usize = 160;

use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use futures_util::stream;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE};
use hyper::{Method, Request, Response, StatusCode};
use serde_json::{json, Value};

use crate::store::KeyStore;

pub type Body = BoxBody<Bytes, Infallible>;

pub struct AppState {
    pub management_key: String,
    /// Send bodies with chunked transfer encoding instead of Content-Length.
    pub chunked_responses: bool,
    pub store: Mutex<KeyStore>,
}

pub async fn handle(state: Arc<AppState>, request: Request<Incoming>) -> Response<Body> {
    let (status, body) = route(&state, request).await;
    respond(&state, status, body)
}

async fn route(state: &AppState, request: Request<Incoming>) -> (StatusCode, Value) {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or_default().to_owned();
    let bearer = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::to_owned);
    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();

    // The calling key describes itself; this is the only route a minted key may use.
    if method == Method::GET && segments == ["api", "v1", "key"] {
        let store = state.store.lock().expect("store lock");
        return match bearer.as_deref().and_then(|secret| store.by_secret(secret)) {
            Some(key) => (StatusCode::OK, json!({ "data": key.self_description() })),
            None => error(StatusCode::UNAUTHORIZED, "Invalid API key"),
        };
    }

    if method == Method::POST && segments == ["api", "v1", "chat", "completions"] {
        return chat(state, bearer.as_deref(), request).await;
    }

    if segments.first() == Some(&ADMIN_PREFIX) {
        return admin(state, &method, &segments[1..], request).await;
    }

    if !matches!(segments.as_slice(), ["api", "v1", "keys", ..]) {
        return error(StatusCode::NOT_FOUND, "Not found");
    }
    if bearer.as_deref() != Some(state.management_key.as_str()) {
        return error(StatusCode::UNAUTHORIZED, "Invalid management key");
    }

    match (&method, &segments[3..]) {
        (&Method::POST, []) => create(state, request).await,
        (&Method::GET, []) => {
            let include_expired = query.split('&').any(|pair| pair == "include_expired=true");
            let offset = query
                .split('&')
                .find_map(|pair| pair.strip_prefix("offset="))
                .and_then(|value| value.parse().ok())
                .unwrap_or(0);
            let store = state.store.lock().expect("store lock");
            (StatusCode::OK, json!({ "data": store.list(include_expired, offset) }))
        }
        (&Method::GET, [hash]) => {
            let store = state.store.lock().expect("store lock");
            match store.by_hash(hash) {
                Some(key) => (StatusCode::OK, json!({ "data": key.metadata() })),
                None => error(StatusCode::NOT_FOUND, "Key not found"),
            }
        }
        (&Method::DELETE, [hash]) => {
            if state.store.lock().expect("store lock").delete(hash) {
                (StatusCode::OK, json!({ "deleted": true }))
            } else {
                error(StatusCode::NOT_FOUND, "Key not found")
            }
        }
        _ => error(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed"),
    }
}

async fn create(state: &AppState, request: Request<Incoming>) -> (StatusCode, Value) {
    let Some(body) = read_json(request).await else {
        return error(StatusCode::BAD_REQUEST, "Invalid JSON body");
    };
    let Some(name) = body.get("name").and_then(Value::as_str).filter(|name| !name.is_empty())
    else {
        return error(StatusCode::BAD_REQUEST, "name is required");
    };
    let limit = match body.get("limit") {
        None | Some(Value::Null) => None,
        Some(Value::Number(number)) => Some(number.clone()),
        Some(_) => return error(StatusCode::BAD_REQUEST, "limit must be a number"),
    };
    let expires_at = match body.get("expires_at") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => return error(StatusCode::BAD_REQUEST, "expires_at must be a string"),
    };

    let mut store = state.store.lock().expect("store lock");
    let (record, secret) = store.create(name.to_owned(), limit, expires_at);
    (StatusCode::CREATED, json!({ "data": record.metadata(), "key": secret }))
}

/// Mock chat completion with a minted key: no model runs. The reply quotes the prompt back so a demo
/// shows what the provider received, and a fixed cost is added to the key's usage (so settle has
/// something to pay).
async fn chat(state: &AppState, bearer: Option<&str>, request: Request<Incoming>) -> (StatusCode, Value) {
    let Some(secret) = bearer else {
        return error(StatusCode::UNAUTHORIZED, "Invalid API key");
    };
    let Some(body) = read_json(request).await else {
        return error(StatusCode::BAD_REQUEST, "Invalid JSON body");
    };
    let model = body.get("model").and_then(Value::as_str).unwrap_or("mock/echo").to_owned();
    let prompt = body
        .get("messages")
        .and_then(Value::as_array)
        .and_then(|messages| messages.iter().rev().find(|m| m.get("role").and_then(Value::as_str) == Some("user")))
        .and_then(|m| m.get("content").and_then(Value::as_str))
        .unwrap_or_default()
        .to_owned();
    if prompt.is_empty() {
        return error(StatusCode::BAD_REQUEST, "messages must hold a user message");
    }
    if let Err(reason) = state.store.lock().expect("store lock").charge(secret, CHAT_COST_USD) {
        let status = if reason == "Key limit exceeded" { StatusCode::PAYMENT_REQUIRED } else { StatusCode::UNAUTHORIZED };
        return error(status, reason);
    }
    let quoted: String = prompt.chars().take(CHAT_ECHO_CHARS).collect();
    let ellipsis = if prompt.chars().count() > CHAT_ECHO_CHARS { "…" } else { "" };
    let content = format!(
        "(mock OpenRouter, no model ran) Received {} characters under an unlinkable key: \"{quoted}{ellipsis}\". A real provider would see this text, but not which group member sent it.",
        prompt.chars().count()
    );
    (
        StatusCode::OK,
        json!({
            "id": "gen-mock",
            "object": "chat.completion",
            "model": model,
            "choices": [{ "index": 0, "finish_reason": "stop", "message": { "role": "assistant", "content": content } }],
            "usage": { "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "cost": CHAT_COST_USD },
        }),
    )
}

/// Test hook: `POST /__mock/keys/{hash}/usage` with body `{"usage": <USD>}`.
async fn admin(
    state: &AppState,
    method: &Method,
    segments: &[&str],
    request: Request<Incoming>,
) -> (StatusCode, Value) {
    match (method, segments) {
        (&Method::POST, ["keys", hash, "usage"]) => {
            let hash = (*hash).to_owned();
            let usage = read_json(request)
                .await
                .and_then(|body| body.get("usage").and_then(Value::as_f64));
            let Some(usage) = usage else {
                return error(StatusCode::BAD_REQUEST, "usage must be a number");
            };
            if state.store.lock().expect("store lock").set_usage(&hash, usage) {
                (StatusCode::OK, json!({ "updated": true }))
            } else {
                error(StatusCode::NOT_FOUND, "Key not found")
            }
        }
        _ => error(StatusCode::NOT_FOUND, "Not found"),
    }
}

async fn read_json(request: Request<Incoming>) -> Option<Value> {
    let body = Limited::new(request.into_body(), MAX_BODY_BYTES);
    let bytes = body.collect().await.ok()?.to_bytes();
    serde_json::from_slice(&bytes).ok()
}

fn error(status: StatusCode, message: &str) -> (StatusCode, Value) {
    (status, json!({ "error": { "code": status.as_u16(), "message": message } }))
}

fn respond(state: &AppState, status: StatusCode, body: Value) -> Response<Body> {
    let bytes = Bytes::from(body.to_string());
    let body: Body = if state.chunked_responses {
        // A body of unknown length makes hyper use chunked transfer encoding.
        let frames: Vec<Result<Frame<Bytes>, Infallible>> = bytes
            .chunks(RESPONSE_CHUNK_BYTES)
            .map(|chunk| Ok(Frame::data(Bytes::copy_from_slice(chunk))))
            .collect();
        BodyExt::boxed(StreamBody::new(stream::iter(frames)))
    } else {
        Full::new(bytes).boxed()
    };
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .expect("static response parts are valid")
}
