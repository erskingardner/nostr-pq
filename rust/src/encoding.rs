//! Canonical encodings (wire §1). Every parser returns `None` for anything non-canonical.

use crate::consts::MAX_INT;
use base64::{Engine, engine::general_purpose::STANDARD};

/// Lowercase hex of exactly `len` bytes (§1.1).
pub fn hex_exact(s: &str, len: usize) -> Option<Vec<u8>> {
    let lower_hex = s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    if s.len() != 2 * len || !lower_hex {
        return None;
    }
    hex::decode(s).ok()
}

pub fn hex32(s: &str) -> Option<[u8; 32]> {
    hex_exact(s, 32).map(|v| v.try_into().unwrap())
}

pub fn hex8(s: &str) -> Option<[u8; 8]> {
    hex_exact(s, 8).map(|v| v.try_into().unwrap())
}

/// RFC 4648 §4 base64 with padding, canonical by round trip (§1.2), any length.
pub fn b64_canonical(s: &str) -> Option<Vec<u8>> {
    let body = s.trim_end_matches('=');
    let alphabet = body.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/');
    if !alphabet || s.len() - body.len() > 2 || !s.len().is_multiple_of(4) {
        return None;
    }
    let bytes = STANDARD.decode(s).ok()?;
    (STANDARD.encode(&bytes) == s).then_some(bytes)
}

/// Canonical base64 that decodes to exactly `len` bytes (§1.2 rule 4).
pub fn b64_exact(s: &str, len: usize) -> Option<Vec<u8>> {
    b64_canonical(s).filter(|b| b.len() == len)
}

pub fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Canonical decimal `^(0|[1-9][0-9]*)$`, at most `MAX_INT` (§1.3).
pub fn decimal(s: &str) -> Option<u64> {
    let digits = !s.is_empty() && s.len() <= 16 && s.bytes().all(|c| c.is_ascii_digit());
    if !digits || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse::<u64>().ok().filter(|&v| v <= MAX_INT)
}
