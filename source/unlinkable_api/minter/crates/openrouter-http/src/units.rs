//! Conversions between on-chain units (micro-USD, unix seconds) and the text
//! forms the OpenRouter API uses (decimal USD, ISO 8601). No floating point.

// --- TUNABLE PARAMETERS ---
/// Decimal places of micro-USD relative to USD.
const MICRO_DECIMALS: i64 = 6;
/// Longest accepted run of mantissa digits in a USD amount.
const MAX_MANTISSA_DIGITS: usize = 30;

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::HttpError;

/// Renders micro-USD as a decimal USD number, for example 1500000 as `1.5`.
pub fn micro_usd_to_decimal(micro_usd: u64) -> String {
    let scale = 10u64.pow(MICRO_DECIMALS as u32);
    let whole = micro_usd / scale;
    let fraction = micro_usd % scale;
    if fraction == 0 {
        return whole.to_string();
    }
    let digits = format!("{fraction:0width$}", width = MICRO_DECIMALS as usize);
    format!("{whole}.{}", digits.trim_end_matches('0'))
}

/// Parses a JSON number holding USD and converts it to micro-USD, rounding up
/// (spec X3). Accepts decimals and exponents; rejects negative amounts.
pub fn usd_to_micro_usd_ceil(text: &str) -> Result<u64, HttpError> {
    let (mantissa_text, exponent_text) = match text.find(['e', 'E']) {
        Some(position) => (&text[..position], Some(&text[position + 1..])),
        None => (text, None),
    };
    let exponent: i64 = match exponent_text {
        Some(value) => value.parse().map_err(|_| HttpError::Amount("bad exponent"))?,
        None => 0,
    };
    let (whole, fraction) = mantissa_text.split_once('.').unwrap_or((mantissa_text, ""));
    let digits = format!("{whole}{fraction}");
    if whole.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(HttpError::Amount("not a non-negative decimal number"));
    }
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return Ok(0);
    }
    if digits.len() > MAX_MANTISSA_DIGITS {
        return Err(HttpError::Amount("too many digits"));
    }
    let mantissa: u128 = digits.parse().map_err(|_| HttpError::Amount("bad digits"))?;

    // value in micro-USD = mantissa * 10^shift
    let shift = exponent
        .checked_sub(fraction.len() as i64)
        .and_then(|value| value.checked_add(MICRO_DECIMALS))
        .ok_or(HttpError::Amount("exponent out of range"))?;
    let micro = if shift >= 0 {
        u32::try_from(shift)
            .ok()
            .and_then(|power| 10u128.checked_pow(power))
            .and_then(|factor| mantissa.checked_mul(factor))
            .ok_or(HttpError::Amount("too large"))?
    } else {
        match u32::try_from(-shift).ok().and_then(|power| 10u128.checked_pow(power)) {
            Some(divisor) => mantissa.div_ceil(divisor),
            // The divisor exceeds any accepted mantissa: a positive amount rounds up to 1.
            None => 1,
        }
    };
    u64::try_from(micro).map_err(|_| HttpError::Amount("too large"))
}

/// Formats unix seconds as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn unix_to_iso8601(unix_seconds: u64) -> Result<String, HttpError> {
    let seconds = i64::try_from(unix_seconds).map_err(|_| HttpError::Timestamp)?;
    OffsetDateTime::from_unix_timestamp(seconds)
        .map_err(|_| HttpError::Timestamp)?
        .format(&Rfc3339)
        .map_err(|_| HttpError::Timestamp)
}

/// Parses an RFC 3339 timestamp (any offset, optional fraction) to unix seconds.
pub fn iso8601_to_unix(text: &str) -> Result<u64, HttpError> {
    let parsed = OffsetDateTime::parse(text, &Rfc3339).map_err(|_| HttpError::Timestamp)?;
    u64::try_from(parsed.unix_timestamp()).map_err(|_| HttpError::Timestamp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn micro_usd_renders_without_trailing_zeros() {
        assert_eq!(micro_usd_to_decimal(0), "0");
        assert_eq!(micro_usd_to_decimal(1), "0.000001");
        assert_eq!(micro_usd_to_decimal(1_500_000), "1.5");
        assert_eq!(micro_usd_to_decimal(25_000_000), "25");
        assert_eq!(micro_usd_to_decimal(1_234_567), "1.234567");
    }

    #[test]
    fn usd_converts_with_rounding_up() {
        assert_eq!(usd_to_micro_usd_ceil("0"), Ok(0));
        assert_eq!(usd_to_micro_usd_ceil("0.0"), Ok(0));
        assert_eq!(usd_to_micro_usd_ceil("1.5"), Ok(1_500_000));
        assert_eq!(usd_to_micro_usd_ceil("0.000001"), Ok(1));
        assert_eq!(usd_to_micro_usd_ceil("0.0000001"), Ok(1));
        assert_eq!(usd_to_micro_usd_ceil("0.1234561"), Ok(123_457));
        assert_eq!(usd_to_micro_usd_ceil("0.30000000000000004"), Ok(300_001));
        assert_eq!(usd_to_micro_usd_ceil("12"), Ok(12_000_000));
    }

    #[test]
    fn usd_accepts_exponents() {
        assert_eq!(usd_to_micro_usd_ceil("1e-7"), Ok(1));
        assert_eq!(usd_to_micro_usd_ceil("1.5e-5"), Ok(15));
        assert_eq!(usd_to_micro_usd_ceil("2E2"), Ok(200_000_000));
        assert_eq!(usd_to_micro_usd_ceil("1e-400"), Ok(1));
        assert_eq!(usd_to_micro_usd_ceil("0e999"), Ok(0));
    }

    #[test]
    fn usd_rejects_bad_input() {
        for text in ["-1", "-0.5", "", ".5", "abc", "1.2.3", "1e", "1e400", "NaN"] {
            assert!(usd_to_micro_usd_ceil(text).is_err(), "{text}");
        }
    }

    #[test]
    fn round_trip_through_decimal_is_exact() {
        for micro in [0, 1, 999_999, 1_000_000, 1_500_000, 123_456_789, u32::MAX as u64] {
            assert_eq!(usd_to_micro_usd_ceil(&micro_usd_to_decimal(micro)), Ok(micro));
        }
    }

    #[test]
    fn timestamps_convert_both_ways() {
        assert_eq!(unix_to_iso8601(1_767_225_600).unwrap(), "2026-01-01T00:00:00Z");
        assert_eq!(iso8601_to_unix("2026-01-01T00:00:00Z"), Ok(1_767_225_600));
        assert_eq!(iso8601_to_unix("2026-01-01T00:00:00.000Z"), Ok(1_767_225_600));
        assert_eq!(iso8601_to_unix("2026-01-01T05:30:00+05:30"), Ok(1_767_225_600));
        assert_eq!(iso8601_to_unix("yesterday"), Err(HttpError::Timestamp));
    }
}
