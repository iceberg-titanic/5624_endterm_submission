//! JSON bodies of the key-management endpoints (shapes: docs/M0_VERIFICATION.md, V3).

use serde::Deserialize;
use serde_json::Number;

use crate::units::{iso8601_to_unix, usd_to_micro_usd_ceil};
use crate::HttpError;

/// Public metadata of one key. Amounts are micro-USD, usage rounded up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub hash: String,
    pub name: String,
    /// `None` for a key without a limit.
    pub limit_micro_usd: Option<u64>,
    pub usage_micro_usd: u64,
    /// Unix seconds; `None` for a key that never expires.
    pub expires_at: Option<u64>,
}

#[derive(Deserialize)]
struct RawKey {
    hash: String,
    name: String,
    limit: Option<Number>,
    usage: Number,
    expires_at: Option<String>,
}

#[derive(Deserialize)]
struct Envelope<T> {
    data: T,
}

#[derive(Deserialize)]
struct Deleted {
    deleted: bool,
}

impl TryFrom<RawKey> for KeyInfo {
    type Error = HttpError;

    fn try_from(raw: RawKey) -> Result<Self, HttpError> {
        Ok(KeyInfo {
            hash: raw.hash,
            name: raw.name,
            // With serde_json's arbitrary_precision the number keeps its exact text.
            limit_micro_usd: raw
                .limit
                .map(|limit| usd_to_micro_usd_ceil(&limit.to_string()))
                .transpose()?,
            usage_micro_usd: usd_to_micro_usd_ceil(&raw.usage.to_string())?,
            expires_at: raw.expires_at.as_deref().map(iso8601_to_unix).transpose()?,
        })
    }
}

/// Body of `GET /api/v1/keys`: `{"data": [...]}`.
pub fn parse_key_list(body: &[u8]) -> Result<Vec<KeyInfo>, HttpError> {
    let envelope: Envelope<Vec<RawKey>> = from_json(body)?;
    envelope.data.into_iter().map(KeyInfo::try_from).collect()
}

/// Body of `GET /api/v1/keys/{hash}`: `{"data": {...}}`.
pub fn parse_key(body: &[u8]) -> Result<KeyInfo, HttpError> {
    let envelope: Envelope<RawKey> = from_json(body)?;
    envelope.data.try_into()
}

/// Body of `DELETE /api/v1/keys/{hash}`: `{"deleted": true}`.
pub fn parse_deleted(body: &[u8]) -> Result<bool, HttpError> {
    Ok(from_json::<Deleted>(body)?.deleted)
}

fn from_json<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, HttpError> {
    // serde_json errors can quote a mismatched value. These bodies hold key
    // metadata only; the create response with the key is never parsed here.
    serde_json::from_slice(body).map_err(|error| HttpError::Body(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_JSON: &str = r#"{"hash":"ab12","name":"0xfeed","label":"sk-or-v1-abc...",
        "disabled":false,"limit":1.5,"limit_remaining":1.2499999,"usage":0.2500001,
        "created_at":"2025-12-31T00:00:00Z","updated_at":null,
        "expires_at":"2026-01-01T00:00:00.000Z"}"#;

    #[test]
    fn parses_a_single_key() {
        let key = parse_key(format!("{{\"data\":{KEY_JSON}}}").as_bytes()).unwrap();
        assert_eq!(
            key,
            KeyInfo {
                hash: "ab12".into(),
                name: "0xfeed".into(),
                limit_micro_usd: Some(1_500_000),
                usage_micro_usd: 250_001,
                expires_at: Some(1_767_225_600),
            }
        );
    }

    #[test]
    fn parses_a_list_with_unlimited_keys() {
        let body = format!(
            r#"{{"data":[{KEY_JSON},{{"hash":"cd","name":"other","limit":null,"usage":0,"expires_at":null}}]}}"#
        );
        let keys = parse_key_list(body.as_bytes()).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[1].limit_micro_usd, None);
        assert_eq!(keys[1].expires_at, None);
        assert_eq!(parse_key_list(br#"{"data":[]}"#).unwrap(), vec![]);
    }

    #[test]
    fn rejects_unexpected_shapes() {
        assert!(parse_key(br#"{"error":{"code":401,"message":"no"}}"#).is_err());
        assert!(parse_key(br#"{"data":{"hash":"a","name":"b","usage":-1}}"#).is_err());
        assert!(parse_key_list(b"not json").is_err());
    }

    #[test]
    fn parses_the_delete_result() {
        assert_eq!(parse_deleted(br#"{"deleted":true}"#), Ok(true));
        assert!(parse_deleted(br#"{}"#).is_err());
    }
}
