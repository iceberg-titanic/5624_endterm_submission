//! Request builders. Header order and spelling follow spec section 7.7 exactly.

// --- TUNABLE PARAMETERS ---
/// Path of the key collection.
const KEYS_PATH: &str = "/api/v1/keys";
/// Longest accepted key name, key hash or host name.
const MAX_FIELD_LEN: usize = 128;

use zeroize::Zeroizing;

use crate::units::{micro_usd_to_decimal, unix_to_iso8601};
use crate::HttpError;

/// A request split around the management key: `before_key || key || after_key`.
/// Both runs are public; only the key is secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestTemplate {
    before_key: Vec<u8>,
    after_key: Vec<u8>,
}

impl RequestTemplate {
    pub fn before_key(&self) -> &[u8] {
        &self.before_key
    }

    pub fn after_key(&self) -> &[u8] {
        &self.after_key
    }

    /// The full request bytes. The result contains the key and is wiped on drop.
    pub fn assemble(&self, key: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut bytes =
            Vec::with_capacity(self.before_key.len() + key.len() + self.after_key.len());
        bytes.extend_from_slice(&self.before_key);
        bytes.extend_from_slice(key);
        bytes.extend_from_slice(&self.after_key);
        Zeroizing::new(bytes)
    }
}

/// X1: create a key named `name` with a limit in micro-USD and an expiry.
pub fn create_key(
    host: &str,
    name: &str,
    limit_micro_usd: u64,
    expires_at_unix: u64,
) -> Result<RequestTemplate, HttpError> {
    check_token(name, "name")?;
    let body = format!(
        "{{\"name\":\"{name}\",\"limit\":{},\"expires_at\":\"{}\"}}",
        micro_usd_to_decimal(limit_micro_usd),
        unix_to_iso8601(expires_at_unix)?,
    );
    build("POST", KEYS_PATH, host, Some(&body))
}

/// X2: one page of the key list, expired keys included (deviation D2).
pub fn list_keys(host: &str, offset: usize) -> Result<RequestTemplate, HttpError> {
    let target = format!("{KEYS_PATH}?include_expired=true&offset={offset}");
    build("GET", &target, host, None)
}

/// X3: metadata of one key, including its usage.
pub fn get_key(host: &str, hash: &str) -> Result<RequestTemplate, HttpError> {
    check_token(hash, "hash")?;
    build("GET", &format!("{KEYS_PATH}/{hash}"), host, None)
}

/// Failure path F3: delete a key that was created but never attested.
pub fn delete_key(host: &str, hash: &str) -> Result<RequestTemplate, HttpError> {
    check_token(hash, "hash")?;
    build("DELETE", &format!("{KEYS_PATH}/{hash}"), host, None)
}

fn build(
    method: &str,
    target: &str,
    host: &str,
    body: Option<&str>,
) -> Result<RequestTemplate, HttpError> {
    check_host(host)?;
    let before_key = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer ");
    let mut after_key = String::from("\r\n");
    if body.is_some() {
        after_key.push_str("Content-Type: application/json\r\n");
    }
    after_key.push_str("Accept-Encoding: identity\r\n");
    if let Some(body) = body {
        after_key.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    after_key.push_str("\r\n");
    after_key.push_str(body.unwrap_or_default());
    Ok(RequestTemplate { before_key: before_key.into_bytes(), after_key: after_key.into_bytes() })
}

/// Names and hashes go into JSON strings and URL paths unescaped, so only
/// characters that need no escaping in either place are accepted.
fn check_token(value: &str, field: &'static str) -> Result<(), HttpError> {
    let valid = !value.is_empty()
        && value.len() <= MAX_FIELD_LEN
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    if valid {
        Ok(())
    } else {
        Err(HttpError::InvalidField(field))
    }
}

fn check_host(host: &str) -> Result<(), HttpError> {
    let valid = !host.is_empty()
        && host.len() <= MAX_FIELD_LEN
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':'));
    if valid {
        Ok(())
    } else {
        Err(HttpError::InvalidField("host"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"test-management-key";

    #[test]
    fn create_request_matches_the_specified_bytes() {
        let template = create_key("openrouter.ai", "0xabc123", 1_500_000, 1_767_225_600).unwrap();
        let body = r#"{"name":"0xabc123","limit":1.5,"expires_at":"2026-01-01T00:00:00Z"}"#;
        let expected = format!(
            "POST /api/v1/keys HTTP/1.1\r\n\
             Host: openrouter.ai\r\n\
             Authorization: Bearer test-management-key\r\n\
             Content-Type: application/json\r\n\
             Accept-Encoding: identity\r\n\
             Content-Length: {}\r\n\
             \r\n\
             {body}",
            body.len()
        );
        assert_eq!(template.assemble(KEY).as_slice(), expected.as_bytes());
    }

    #[test]
    fn key_is_the_only_secret_part() {
        let template = get_key("openrouter.ai", "abc").unwrap();
        assert!(template.before_key().ends_with(b"Authorization: Bearer "));
        assert!(template.after_key().starts_with(b"\r\n"));
        let mut joined = template.before_key().to_vec();
        joined.extend_from_slice(KEY);
        joined.extend_from_slice(template.after_key());
        assert_eq!(template.assemble(KEY).as_slice(), joined.as_slice());
    }

    #[test]
    fn requests_without_a_body_have_no_content_headers() {
        let list = list_keys("localhost:8443", 100).unwrap().assemble(KEY);
        assert_eq!(
            list.as_slice(),
            b"GET /api/v1/keys?include_expired=true&offset=100 HTTP/1.1\r\n\
              Host: localhost:8443\r\n\
              Authorization: Bearer test-management-key\r\n\
              Accept-Encoding: identity\r\n\
              \r\n"
        );
        let delete = delete_key("openrouter.ai", "deadbeef").unwrap().assemble(KEY);
        assert!(delete.starts_with(b"DELETE /api/v1/keys/deadbeef HTTP/1.1\r\n"));
    }

    #[test]
    fn rejects_fields_that_could_inject_bytes() {
        assert_eq!(
            create_key("openrouter.ai", "a\"b", 1, 1),
            Err(HttpError::InvalidField("name"))
        );
        assert_eq!(get_key("openrouter.ai", "a/b"), Err(HttpError::InvalidField("hash")));
        assert_eq!(get_key("openrouter.ai", ""), Err(HttpError::InvalidField("hash")));
        assert_eq!(list_keys("evil\r\nX: y", 0), Err(HttpError::InvalidField("host")));
    }
}
