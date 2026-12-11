//! Constants (wire §0) and verifier configuration.

use crate::alg::Alg;
use std::collections::{BTreeMap, BTreeSet};

/// Provisional key-state kind. Collides with PR #2434 on the live network, so every
/// implementation takes it from [`Config`] rather than hard-coding it.
pub const DEFAULT_KIND_KEY_STATE: u64 = 10203;
pub const VERSION_TAG: &str = "nostr-pq/v1";
pub const CTX: &[u8] = b"nostr-pq-v1";
pub const HKDF_SALT: &[u8] = b"nostr-pq-v1";
pub const CHAIN_END: [u8; 32] = [0; 32];
pub const MAX_ROOT_EPOCH: u64 = 16;
pub const DEFAULT_CHAIN_LEN: u64 = 10;
pub const MAX_CLASSICAL_EXP: u64 = 31_622_400;
pub const MAX_HOT_KEYS: usize = 512;
pub const MAX_INT: u64 = (1 << 53) - 1;
pub const MAX_KIND: u64 = 65535;
pub const MIN_RELAY_EVENT_SIZE: usize = 1 << 20;

/// Domain-separation labels (wire §3).
pub mod label {
    pub const PQ_SEED: &str = "nostr-pq-v1/pq-seed";
    pub const DERIVE: &str = "nostr-pq-v1/derive";
    pub const NEXT_ROOT: &str = "nostr-pq-v1/next-root";
    pub const PQ_ID: &str = "nostr-pq-v1/pq-id";
    pub const KEY_ID: &str = "nostr-pq-v1/key-id";
    pub const SIG: &str = "nostr-pq-v1/sig";
}

/// Verifier configuration: the key-state kind, the optional classical sunset times, and the
/// hot algorithms this verifier implements.
#[derive(Clone, Debug)]
pub struct Config {
    pub kind_key_state: u64,
    /// `sunset[alg]`: from this Unix time on, `alg` signatures are presumed forgeable.
    /// XX.md leaves the date TBD, so there is no default (DECISIONS D-022).
    pub sunset: BTreeMap<Alg, u64>,
    /// Hot algorithms whose signatures this verifier checks. `schnorr-secp256k1` and
    /// `ml-dsa-44` are required; `ml-dsa-65` and `ml-dsa-87` are optional, and a `pqsig` by a
    /// key of an algorithm not listed here is `unsupported` (§10.2). Default: all four.
    pub hot_algs: BTreeSet<Alg>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            kind_key_state: DEFAULT_KIND_KEY_STATE,
            sunset: BTreeMap::new(),
            hot_algs: crate::alg::HOT_ALGS.iter().copied().collect(),
        }
    }
}
