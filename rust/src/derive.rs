//! Key derivation (wire §4).

use crate::alg::Alg;
use crate::consts::{HKDF_SALT, label};
use crate::crypto::{RootKey, schnorr_keypair};
use crate::framing::enc;
use hkdf::Hkdf;
use sha2::Sha512;

/// A BIP-39 mnemonic in canonical form: lowercase English words joined by single spaces (§4.1).
pub fn parse_canonical_mnemonic(mnemonic: &str) -> Option<bip39::Mnemonic> {
    let m = bip39::Mnemonic::parse_in(bip39::Language::English, mnemonic).ok()?;
    (m.to_string() == mnemonic).then_some(m)
}

/// `pq_seed` from a 24-word BIP-39 mnemonic (§4.1, path 1). Other lengths, and any spacing or
/// case other than the canonical form, are refused.
pub fn pq_seed_from_mnemonic(mnemonic: &str, passphrase: &str) -> Result<[u8; 32], &'static str> {
    let m = parse_canonical_mnemonic(mnemonic).ok_or("not a canonical BIP-39 mnemonic")?;
    if m.word_count() != 24 {
        return Err("only 24-word mnemonics may derive a pq_seed");
    }
    Ok(pq_seed_from_bip39_seed(&m.to_seed(passphrase)))
}

pub fn pq_seed_from_bip39_seed(bip39_seed: &[u8; 64]) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha512>::new(Some(HKDF_SALT), bip39_seed)
        .expand(&enc(&[label::PQ_SEED.as_bytes()]), &mut out)
        .expect("32 bytes is a valid HKDF-SHA512 length");
    out
}

/// `derive(seed, purpose, index, alg, out_len)` (§4.2).
pub fn derive(seed: &[u8], purpose: &str, index: u64, alg: Alg, out: &mut [u8]) {
    let info = enc(&[label::DERIVE.as_bytes(), purpose.as_bytes(), &index.to_be_bytes(), alg.id().as_bytes()]);
    Hkdf::<Sha512>::new(Some(HKDF_SALT), seed)
        .expand(&info, out)
        .expect("output lengths in this spec are valid for HKDF-SHA512");
}

/// The 96-byte SLH-DSA keygen seed for `Root_j` (`SK.seed ‖ SK.prf ‖ PK.seed`).
pub fn root_seed(seed: &[u8; 32], j: u64) -> [u8; 96] {
    let mut out = [0u8; 96];
    derive(seed, "root", j, Alg::SlhDsaSha2_256s, &mut out);
    out
}

pub fn root_key(seed: &[u8; 32], j: u64) -> RootKey {
    RootKey::from_seed96(&root_seed(seed, j))
}

/// The 32-byte X-Wing decapsulation seed for `KEM_k`.
pub fn kem_seed(pq_seed: &[u8; 32], k: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    derive(pq_seed, "kem", k, Alg::XWing, &mut out);
    out
}

/// The secp256k1 secret for `Host_k`, or `None` if index `k` yields 0 or a value ≥ n and must
/// be skipped (probability ≈ 2⁻¹²⁸).
pub fn host_secret(pq_seed: &[u8; 32], k: u64) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    derive(pq_seed, "host", k, Alg::SchnorrSecp256k1, &mut out);
    schnorr_keypair(&out).map(|_| out)
}
