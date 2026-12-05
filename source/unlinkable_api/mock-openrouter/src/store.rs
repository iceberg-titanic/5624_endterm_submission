//! In-memory key store of the mock. Shapes follow docs/M0_VERIFICATION.md (V3).

// --- TUNABLE PARAMETERS ---
/// Prefix of a minted key, as issued by the real service.
const KEY_PREFIX: &str = "sk-or-v1-";
/// Random bytes in a minted key (hex encoded after the prefix).
const KEY_RANDOM_BYTES: usize = 32;
/// Characters of the key shown in its public label.
const LABEL_VISIBLE_CHARS: usize = 12;
/// Keys returned per page of the list endpoint.
const LIST_PAGE_SIZE: usize = 100;

use rand::RngCore;
use serde_json::{json, Number, Value};
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// One minted key. `secret` never leaves the store except in the create response.
pub struct KeyRecord {
    pub hash: String,
    pub name: String,
    secret: String,
    limit: Option<Number>,
    usage: f64,
    created_at: String,
    expires_at: Option<String>,
}

impl KeyRecord {
    fn limit_remaining(&self) -> Value {
        match self.limit.as_ref().and_then(|limit| limit.to_string().parse::<f64>().ok()) {
            Some(limit) => json!((limit - self.usage).max(0.0)),
            None => Value::Null,
        }
    }

    /// Public metadata, the `data` object of the key-management endpoints.
    pub fn metadata(&self) -> Value {
        json!({
            "hash": self.hash,
            "name": self.name,
            "label": self.label(),
            "disabled": false,
            "limit": self.limit,
            "limit_remaining": self.limit_remaining(),
            "limit_reset": Value::Null,
            "include_byok_in_limit": false,
            "usage": self.usage,
            "created_at": self.created_at,
            "updated_at": Value::Null,
            "expires_at": self.expires_at,
        })
    }

    /// What `GET /api/v1/key` reports about the calling key. No `hash`.
    pub fn self_description(&self) -> Value {
        json!({
            "label": self.label(),
            "limit": self.limit,
            "limit_remaining": self.limit_remaining(),
            "usage": self.usage,
            "is_free_tier": false,
            "expires_at": self.expires_at,
        })
    }

    fn label(&self) -> String {
        format!("{}...", &self.secret[..LABEL_VISIBLE_CHARS])
    }

    fn is_expired(&self, now: OffsetDateTime) -> bool {
        self.expires_at
            .as_deref()
            .and_then(|text| OffsetDateTime::parse(text, &Rfc3339).ok())
            .is_some_and(|expiry| expiry <= now)
    }
}

#[derive(Default)]
pub struct KeyStore {
    keys: Vec<KeyRecord>,
}

impl KeyStore {
    /// Creates a key and returns its record together with the plaintext key.
    pub fn create(
        &mut self,
        name: String,
        limit: Option<Number>,
        expires_at: Option<String>,
    ) -> (&KeyRecord, String) {
        let mut random = [0u8; KEY_RANDOM_BYTES];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let secret = format!("{KEY_PREFIX}{}", hex::encode(random));
        self.keys.push(KeyRecord {
            hash: hex::encode(Sha256::digest(secret.as_bytes())),
            name,
            secret: secret.clone(),
            limit,
            usage: 0.0,
            created_at: now_rfc3339(),
            expires_at,
        });
        (self.keys.last().expect("just pushed"), secret)
    }

    /// One page of the key list, starting at `offset`.
    pub fn list(&self, include_expired: bool, offset: usize) -> Vec<Value> {
        let now = OffsetDateTime::now_utc();
        self.keys
            .iter()
            .filter(|key| include_expired || !key.is_expired(now))
            .skip(offset)
            .take(LIST_PAGE_SIZE)
            .map(KeyRecord::metadata)
            .collect()
    }

    pub fn by_hash(&self, hash: &str) -> Option<&KeyRecord> {
        self.keys.iter().find(|key| key.hash == hash)
    }

    pub fn by_secret(&self, secret: &str) -> Option<&KeyRecord> {
        self.keys.iter().find(|key| key.secret == secret)
    }

    pub fn delete(&mut self, hash: &str) -> bool {
        let before = self.keys.len();
        self.keys.retain(|key| key.hash != hash);
        self.keys.len() != before
    }

    /// A chat completion charged to the key with this secret: adds `cost` (USD) to its usage.
    /// `Err` names why the key may not be used (unknown, expired, or not enough limit left).
    pub fn charge(&mut self, secret: &str, cost: f64) -> Result<(), &'static str> {
        let now = OffsetDateTime::now_utc();
        let key = self.keys.iter_mut().find(|key| key.secret == secret).ok_or("Invalid API key")?;
        if key.is_expired(now) {
            return Err("Key expired");
        }
        if let Some(remaining) = key.limit_remaining().as_f64() {
            if remaining < cost {
                return Err("Key limit exceeded");
            }
        }
        key.usage += cost;
        Ok(())
    }

    /// Test hook: sets the usage (USD) reported for a key.
    pub fn set_usage(&mut self, hash: &str, usage: f64) -> bool {
        match self.keys.iter_mut().find(|key| key.hash == hash) {
            Some(key) => {
                key.usage = usage;
                true
            }
            None => false,
        }
    }
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .expect("RFC 3339 formatting of the current time")
}
