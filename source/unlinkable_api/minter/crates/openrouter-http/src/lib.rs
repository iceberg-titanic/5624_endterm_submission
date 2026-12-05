//! Byte-exact HTTP/1.1 messages for the three exchanges of spec section 7.7.
//!
//! This crate does no IO and holds no secrets beyond the buffer returned by
//! [`RequestTemplate::assemble`]. Requests are built as two public byte runs
//! around the management key, so a two-party backend can supply the key as
//! shared bytes without changing the request layout.

mod keys;
mod request;
mod response;
mod units;

pub use keys::{parse_deleted, parse_key, parse_key_list, KeyInfo};
pub use request::{create_key, delete_key, get_key, list_keys, RequestTemplate};
pub use response::{check_status_prefix, parse_response, Response, STATUS_PREFIX_LEN};
pub use units::{
    iso8601_to_unix, micro_usd_to_decimal, unix_to_iso8601, usd_to_micro_usd_ceil,
};

/// Everything that can go wrong while building a request or reading a response.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HttpError {
    #[error("invalid request field: {0}")]
    InvalidField(&'static str),
    #[error("malformed HTTP response: {0}")]
    Malformed(&'static str),
    #[error("unexpected HTTP status {0}")]
    Status(u16),
    #[error("unexpected JSON body: {0}")]
    Body(String),
    #[error("invalid amount: {0}")]
    Amount(&'static str),
    #[error("invalid timestamp")]
    Timestamp,
}
