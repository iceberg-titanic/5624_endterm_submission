//! Response parsing: status line, headers, Content-Length and chunked bodies.

// --- TUNABLE PARAMETERS ---
/// Bytes of the status prefix opened after the create exchange (spec X1).
pub const STATUS_PREFIX_LEN: usize = 12;
/// Protocol tag every response must start with.
const HTTP_VERSION_PREFIX: &[u8] = b"HTTP/1.1 ";
/// Largest accepted header block.
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Largest accepted decoded body.
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

use crate::HttpError;

/// A complete response with its body decoded from the transfer framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Checks the first [`STATUS_PREFIX_LEN`] bytes of a create response and returns
/// the status. Only 200 and 201 are accepted (spec X1).
pub fn check_status_prefix(prefix: &[u8]) -> Result<u16, HttpError> {
    if prefix.len() != STATUS_PREFIX_LEN || !prefix.starts_with(HTTP_VERSION_PREFIX) {
        return Err(HttpError::Malformed("status prefix"));
    }
    let status = parse_status(&prefix[HTTP_VERSION_PREFIX.len()..])?;
    match status {
        200 | 201 => Ok(status),
        other => Err(HttpError::Status(other)),
    }
}

/// Parses the bytes received so far. Returns `None` while the response is
/// incomplete, so a reader can call this after every read.
pub fn parse_response(bytes: &[u8]) -> Result<Option<Response>, HttpError> {
    let Some(header_end) = find(bytes, b"\r\n\r\n") else {
        if bytes.len() > MAX_HEADER_BYTES {
            return Err(HttpError::Malformed("header block too large"));
        }
        return Ok(None);
    };
    let head = std::str::from_utf8(&bytes[..header_end])
        .map_err(|_| HttpError::Malformed("header block is not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default().as_bytes();
    if status_line.len() < STATUS_PREFIX_LEN || !status_line.starts_with(HTTP_VERSION_PREFIX) {
        return Err(HttpError::Malformed("status line"));
    }
    let status = parse_status(&status_line[HTTP_VERSION_PREFIX.len()..STATUS_PREFIX_LEN])?;

    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        let (name, value) =
            line.split_once(':').ok_or(HttpError::Malformed("header without colon"))?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let length: usize =
                value.parse().map_err(|_| HttpError::Malformed("Content-Length"))?;
            content_length = Some(length);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(HttpError::Malformed("unsupported Transfer-Encoding"));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-encoding")
            && !value.eq_ignore_ascii_case("identity")
        {
            // Every request asks for identity; a compressed body breaks the profile.
            return Err(HttpError::Malformed("unexpected Content-Encoding"));
        }
    }

    let rest = &bytes[header_end + 4..];
    let body = if chunked {
        decode_chunked(rest)?
    } else {
        // A body delimited by connection close is not accepted.
        let length = content_length.ok_or(HttpError::Malformed("no body framing"))?;
        if length > MAX_BODY_BYTES {
            return Err(HttpError::Malformed("body too large"));
        }
        rest.get(..length).map(<[u8]>::to_vec)
    };
    Ok(body.map(|body| Response { status, body }))
}

fn parse_status(digits: &[u8]) -> Result<u16, HttpError> {
    if digits.len() != 3 || !digits.iter().all(u8::is_ascii_digit) {
        return Err(HttpError::Malformed("status code"));
    }
    Ok(digits.iter().fold(0, |status, digit| status * 10 + u16::from(digit - b'0')))
}

/// Decodes a chunked body. Returns `None` if the final chunk has not arrived.
fn decode_chunked(mut rest: &[u8]) -> Result<Option<Vec<u8>>, HttpError> {
    let mut body = Vec::new();
    loop {
        let Some(line_end) = find(rest, b"\r\n") else { return Ok(None) };
        let size_line = std::str::from_utf8(&rest[..line_end])
            .map_err(|_| HttpError::Malformed("chunk size"))?;
        // Chunk extensions after ';' carry no meaning here.
        let size_text = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| HttpError::Malformed("chunk size"))?;
        rest = &rest[line_end + 2..];

        if size == 0 {
            // Optional trailer fields, then an empty line.
            loop {
                let Some(trailer_end) = find(rest, b"\r\n") else { return Ok(None) };
                if trailer_end == 0 {
                    return Ok(Some(body));
                }
                rest = &rest[trailer_end + 2..];
            }
        }
        if size > MAX_BODY_BYTES - body.len() {
            return Err(HttpError::Malformed("body too large"));
        }
        if rest.len() < size + 2 {
            return Ok(None);
        }
        body.extend_from_slice(&rest[..size]);
        if &rest[size..size + 2] != b"\r\n" {
            return Err(HttpError::Malformed("chunk terminator"));
        }
        rest = &rest[size + 2..];
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_prefix_accepts_only_200_and_201() {
        assert_eq!(check_status_prefix(b"HTTP/1.1 201"), Ok(201));
        assert_eq!(check_status_prefix(b"HTTP/1.1 200"), Ok(200));
        assert_eq!(check_status_prefix(b"HTTP/1.1 401"), Err(HttpError::Status(401)));
        assert_eq!(check_status_prefix(b"HTTP/1.1 204"), Err(HttpError::Status(204)));
        assert!(check_status_prefix(b"HTTP/1.0 200").is_err());
        assert!(check_status_prefix(b"HTTP/1.1 2x1").is_err());
        assert!(check_status_prefix(b"HTTP/1.1 20").is_err());
    }

    #[test]
    fn parses_a_content_length_body() {
        let raw = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nContent-Length: 5\r\n\r\nhello";
        let response = parse_response(raw).unwrap().unwrap();
        assert_eq!(response, Response { status: 200, body: b"hello".to_vec() });
    }

    #[test]
    fn reports_incomplete_until_every_byte_arrived() {
        let raw = b"HTTP/1.1 201 Created\r\nContent-Length: 5\r\n\r\nhello";
        for end in 0..raw.len() {
            assert_eq!(parse_response(&raw[..end]), Ok(None), "prefix of {end} bytes");
        }
        assert!(parse_response(raw).unwrap().is_some());
    }

    #[test]
    fn parses_a_chunked_body() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                    4\r\nWiki\r\n6;ext=1\r\npedia \r\nE\r\nin \r\n\r\nchunks.\r\n0\r\nX-Trailer: 1\r\n\r\n";
        let response = parse_response(raw).unwrap().unwrap();
        assert_eq!(response.body, b"Wikipedia in \r\n\r\nchunks.");
        for end in 0..raw.len() {
            assert_eq!(parse_response(&raw[..end]), Ok(None), "prefix of {end} bytes");
        }
    }

    #[test]
    fn rejects_unsupported_framing() {
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbody").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n").is_err());
        assert!(parse_response(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n"
        )
        .is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")
            .is_err());
        assert!(parse_response(b"SPDY/3 200 OK\r\nContent-Length: 0\r\n\r\n").is_err());
    }
}
