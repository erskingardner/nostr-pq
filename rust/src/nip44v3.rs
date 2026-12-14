//! Provisional NIP-44 v3 (X-Wing) encryption envelope (`spec/nip44-v3-draft.md`).
//!
//! Same symmetric construction and padding as NIP-44 v2 (HKDF-SHA256, ChaCha20, HMAC-SHA256,
//! padded Base64), with one-way X-Wing encapsulation (`draft-connolly-cfrg-xwing-kem-11`) in
//! place of static-static secp256k1 ECDH and explicit AAD binding of `(version, alg, pk_R, ct)`.

use crate::encoding::{b64, b64_canonical};
use crate::framing::enc;
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use kem::Decapsulator;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x_wing::{Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport};

pub const VERSION: u8 = 3;
pub const SALT: &[u8] = b"nip44-v3";
pub const KEM_ALG: &[u8] = b"x-wing";
pub const PK_LEN: usize = 1216;
pub const CT_LEN: usize = 1120;
pub const NONCE_LEN: usize = 32;
pub const MAC_LEN: usize = 32;
pub const MIN_PLAINTEXT_LEN: usize = 1;
pub const MAX_PLAINTEXT_LEN: usize = u32::MAX as usize;
pub const EXTENDED_PREFIX_THRESHOLD: usize = 65_536;
pub const MIN_RAW_LEN: usize = 1 + CT_LEN + NONCE_LEN + 34 + MAC_LEN; // 1219
pub const MIN_B64_LEN: usize = MIN_RAW_LEN.div_ceil(3) * 4; // 1628

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nip44Error {
    InvalidPlaintextLen,
    InvalidPublicKey,
    InvalidPayload,
    UnknownVersion,
    InvalidMac,
    InvalidPadding,
    InvalidUtf8,
}

impl std::fmt::Display for Nip44Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidPlaintextLen => "invalid_plaintext_len",
            Self::InvalidPublicKey => "invalid_public_key",
            Self::InvalidPayload => "invalid_payload",
            Self::UnknownVersion => "unknown_version",
            Self::InvalidMac => "invalid_mac",
            Self::InvalidPadding => "invalid_padding",
            Self::InvalidUtf8 => "invalid_utf8",
        })
    }
}

impl std::error::Error for Nip44Error {}

/// NIP-44 padded length bucket (u64 arithmetic so lengths near 2^32 never overflow).
pub fn calc_padded_len(unpadded_len: u64) -> u64 {
    assert!(unpadded_len >= 1);
    if unpadded_len <= 32 {
        return 32;
    }
    let next_power = 1u64 << (64 - (unpadded_len - 1).leading_zeros());
    let chunk = if next_power <= 256 { 32 } else { next_power / 8 };
    chunk * ((unpadded_len - 1) / chunk + 1)
}

/// NIP-44 padding with extended 6-byte length prefix for plaintexts >= 65536 bytes.
pub fn pad(plaintext: &str) -> Result<Vec<u8>, Nip44Error> {
    let raw = plaintext.as_bytes();
    let len = raw.len();
    if !(MIN_PLAINTEXT_LEN..=MAX_PLAINTEXT_LEN).contains(&len) {
        return Err(Nip44Error::InvalidPlaintextLen);
    }
    let padded_len = calc_padded_len(len as u64) as usize;
    let prefix_len = if len >= EXTENDED_PREFIX_THRESHOLD { 6 } else { 2 };
    let mut out = vec![0u8; prefix_len + padded_len];
    if len >= EXTENDED_PREFIX_THRESHOLD {
        out[2..6].copy_from_slice(&(len as u32).to_be_bytes());
    } else {
        out[0..2].copy_from_slice(&(len as u16).to_be_bytes());
    }
    out[prefix_len..prefix_len + len].copy_from_slice(raw);
    Ok(out)
}

/// NIP-44 unpadding; also rejects non-zero trailing padding bytes and invalid UTF-8.
pub fn unpad(padded: &[u8]) -> Result<String, Nip44Error> {
    if padded.len() < 34 {
        return Err(Nip44Error::InvalidPadding);
    }
    let first_two = u16::from_be_bytes([padded[0], padded[1]]);
    let (unpadded_len, prefix_len) = if first_two == 0 {
        let len = u32::from_be_bytes([padded[2], padded[3], padded[4], padded[5]]) as usize;
        if len < EXTENDED_PREFIX_THRESHOLD {
            return Err(Nip44Error::InvalidPadding);
        }
        (len, 6usize)
    } else {
        (first_two as usize, 2usize)
    };
    let expected_padded = calc_padded_len(unpadded_len as u64) as usize;
    if padded.len() != prefix_len + expected_padded {
        return Err(Nip44Error::InvalidPadding);
    }
    let body = &padded[prefix_len..prefix_len + unpadded_len];
    let suffix = &padded[prefix_len + unpadded_len..];
    if suffix.iter().any(|&b| b != 0) {
        return Err(Nip44Error::InvalidPadding);
    }
    std::str::from_utf8(body).map(str::to_owned).map_err(|_| Nip44Error::InvalidUtf8)
}

/// 32-byte AAD hash binding version, KEM algorithm, recipient public key, and KEM ciphertext.
pub fn aad_hash(recipient_pk: &[u8], kem_ct: &[u8]) -> [u8; 32] {
    let framed = enc(&[SALT, &[VERSION], KEM_ALG, recipient_pk, kem_ct]);
    Sha256::digest(&framed).into()
}

/// Derive `(chacha_key, chacha_nonce, hmac_key)` from `(ss, nonce, aad_hash)`.
pub fn message_keys(ss: &[u8; 32], nonce: &[u8; 32], aad: &[u8; 32]) -> ([u8; 32], [u8; 12], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(SALT), ss);
    let mut info = [0u8; 64];
    info[..32].copy_from_slice(nonce);
    info[32..].copy_from_slice(aad);
    let mut okm = [0u8; 76];
    hk.expand(&info, &mut okm).expect("76 <= 255 * 32");
    let mut ck = [0u8; 32];
    let mut cn = [0u8; 12];
    let mut mk = [0u8; 32];
    ck.copy_from_slice(&okm[0..32]);
    cn.copy_from_slice(&okm[32..44]);
    mk.copy_from_slice(&okm[44..76]);
    (ck, cn, mk)
}

fn compute_mac(hmac_key: &[u8; 32], aad: &[u8; 32], nonce: &[u8; 32], ciphertext: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(hmac_key).expect("HMAC takes any key len");
    mac.update(aad);
    mac.update(nonce);
    mac.update(ciphertext);
    mac.finalize().into_bytes().into()
}

/// Encrypt with caller-supplied 64-byte X-Wing encapsulation seed and 32-byte nonce (for
/// deterministic test vectors).
pub fn encrypt_deterministic(
    plaintext: &str,
    recipient_pk: &[u8],
    eseed: &[u8; 64],
    nonce: &[u8; 32],
) -> Result<String, Nip44Error> {
    if recipient_pk.len() != PK_LEN {
        return Err(Nip44Error::InvalidPublicKey);
    }
    let ek = EncapsulationKey::try_from(recipient_pk).map_err(|_| Nip44Error::InvalidPublicKey)?;
    let mut data = pad(plaintext)?;
    let (ct, ss) = ek.encapsulate_deterministic(eseed.into());
    let ct_bytes: [u8; CT_LEN] = ct.as_slice().try_into().expect("X-Wing ct is 1120 bytes");
    let ss_bytes: [u8; 32] = ss.as_slice().try_into().expect("X-Wing ss is 32 bytes");

    let aad = aad_hash(recipient_pk, &ct_bytes);
    let (chacha_key, chacha_nonce, hmac_key) = message_keys(&ss_bytes, nonce, &aad);
    ChaCha20::new(&chacha_key.into(), &chacha_nonce.into()).apply_keystream(&mut data);
    let mac = compute_mac(&hmac_key, &aad, nonce, &data);

    let mut raw = Vec::with_capacity(1 + CT_LEN + NONCE_LEN + data.len() + MAC_LEN);
    raw.push(VERSION);
    raw.extend_from_slice(&ct_bytes);
    raw.extend_from_slice(nonce);
    raw.extend_from_slice(&data);
    raw.extend_from_slice(&mac);
    Ok(b64(&raw))
}

/// Encrypt `plaintext` to `recipient_pk` using fresh system randomness.
pub fn encrypt(plaintext: &str, recipient_pk: &[u8]) -> Result<String, Nip44Error> {
    let mut eseed = [0u8; 64];
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut eseed).expect("system RNG");
    getrandom::fill(&mut nonce).expect("system RNG");
    encrypt_deterministic(plaintext, recipient_pk, &eseed, &nonce)
}

/// Decrypt a NIP-44 v3 payload using the recipient's 32-byte X-Wing decapsulation seed.
pub fn decrypt(payload: &str, recipient_seed: &[u8; 32]) -> Result<String, Nip44Error> {
    if payload.is_empty() || payload.starts_with('#') {
        return Err(Nip44Error::UnknownVersion);
    }
    if payload.len() < MIN_B64_LEN {
        return Err(Nip44Error::InvalidPayload);
    }
    let raw = b64_canonical(payload).ok_or(Nip44Error::InvalidPayload)?;
    if raw.len() < MIN_RAW_LEN {
        return Err(Nip44Error::InvalidPayload);
    }
    if raw[0] != VERSION {
        return Err(Nip44Error::UnknownVersion);
    }
    let ct_bytes = &raw[1..1 + CT_LEN];
    let nonce: &[u8; 32] = raw[1 + CT_LEN..1 + CT_LEN + NONCE_LEN].try_into().unwrap();
    let ciphertext = &raw[1 + CT_LEN + NONCE_LEN..raw.len() - MAC_LEN];
    let mac: &[u8; 32] = raw[raw.len() - MAC_LEN..].try_into().unwrap();

    let dk = DecapsulationKey::from(*recipient_seed);
    let pk_bytes = dk.encapsulation_key().to_bytes();
    let ct_arr: [u8; CT_LEN] = ct_bytes.try_into().unwrap();
    let ct = Ciphertext::from(ct_arr);
    let ss = dk.decapsulate(&ct);
    let ss_bytes: [u8; 32] = ss.as_slice().try_into().expect("X-Wing ss is 32 bytes");

    let aad = aad_hash(pk_bytes.as_slice(), ct_bytes);
    let (chacha_key, chacha_nonce, hmac_key) = message_keys(&ss_bytes, nonce, &aad);
    let expected = compute_mac(&hmac_key, &aad, nonce, ciphertext);
    if !bool::from(expected.ct_eq(mac)) {
        return Err(Nip44Error::InvalidMac);
    }
    let mut padded = ciphertext.to_vec();
    ChaCha20::new(&chacha_key.into(), &chacha_nonce.into()).apply_keystream(&mut padded);
    unpad(&padded)
}

/// Try decrypting `payload` with each seed in `recipient_seeds` in order (for rotated `KEM_k`
/// keys), returning `(index, plaintext)` for the first key that authenticates.
pub fn decrypt_any(payload: &str, recipient_seeds: &[[u8; 32]]) -> Result<(usize, String), Nip44Error> {
    let mut last_err = Nip44Error::InvalidMac;
    for (i, seed) in recipient_seeds.iter().enumerate() {
        match decrypt(payload, seed) {
            Ok(pt) => return Ok((i, pt)),
            Err(e @ (Nip44Error::UnknownVersion | Nip44Error::InvalidPayload)) => return Err(e),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}
