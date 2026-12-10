//! The one framing rule for every hash input, HKDF `info` and signed message (wire §3).

use sha2::{Digest, Sha256};

/// `enc(x_1, …, x_n) = u32be(len(x_1)) ‖ x_1 ‖ … ‖ u32be(len(x_n)) ‖ x_n`
pub fn enc(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(fields.iter().map(|f| 4 + f.len()).sum());
    for f in fields {
        let len = u32::try_from(f.len()).expect("field longer than 4 GiB");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// `H(label, x_1, …, x_n) = SHA-256(enc(label, x_1, …, x_n))`
pub fn h(label: &str, fields: &[&[u8]]) -> [u8; 32] {
    let mut all: Vec<&[u8]> = vec![label.as_bytes()];
    all.extend_from_slice(fields);
    Sha256::digest(enc(&all)).into()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
