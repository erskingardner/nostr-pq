//! Signing transcripts for `rootsig` and `pqsig` (wire §8.1).

use crate::alg::Alg;
use crate::consts::label;
use crate::event::{Tags, serialize};
use crate::framing::{enc, sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// `rootsig`; subject = `pq_id`.
    Root,
    /// `pqsig`; subject = the event's own `pubkey`.
    Hot,
}

impl Purpose {
    fn as_str(self) -> &'static str {
        match self {
            Purpose::Root => "root",
            Purpose::Hot => "hot",
        }
    }
}

/// `tags'`: every `rootsig` and `pqsig` tag removed, order otherwise kept.
pub fn strip_sig_tags(tags: &Tags) -> Tags {
    tags.iter().filter(|t| !matches!(t.first().map(String::as_str), Some("rootsig" | "pqsig"))).cloned().collect()
}

/// `D = SHA-256(serialize(subject, created_at, kind, tags', content))`. For `rootsig` this is
/// the state digest that fork detection compares.
pub fn digest(subject_hex: &str, created_at: u64, kind: u64, tags: &Tags, content: &str) -> [u8; 32] {
    sha256(&serialize(subject_hex, created_at, kind, &strip_sig_tags(tags), content))
}

/// `M = enc("nostr-pq-v1/sig", purpose, alg, key_id_bytes, D)`; `key_id` is empty for roots.
pub fn message(purpose: Purpose, alg: Alg, key_id: Option<&[u8; 8]>, d: &[u8; 32]) -> Vec<u8> {
    let key_id: &[u8] = key_id.map_or(&[], |k| k.as_slice());
    enc(&[label::SIG.as_bytes(), purpose.as_str().as_bytes(), alg.id().as_bytes(), key_id, d])
}
