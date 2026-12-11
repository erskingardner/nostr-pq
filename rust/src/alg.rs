//! Algorithm identifiers (wire §2).

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Alg {
    SlhDsaSha2_256s,
    SchnorrSecp256k1,
    MlDsa44,
    MlDsa65,
    MlDsa87,
    XWing,
}

impl Alg {
    pub fn id(self) -> &'static str {
        match self {
            Alg::SlhDsaSha2_256s => "slh-dsa-sha2-256s",
            Alg::SchnorrSecp256k1 => "schnorr-secp256k1",
            Alg::MlDsa44 => "ml-dsa-44",
            Alg::MlDsa65 => "ml-dsa-65",
            Alg::MlDsa87 => "ml-dsa-87",
            Alg::XWing => "x-wing",
        }
    }

    /// Recognized identifiers only. Anything else returns `None`, which verifiers report as
    /// `unsupported_alg`.
    pub fn from_id(s: &str) -> Option<Alg> {
        ALL.iter().copied().find(|a| a.id() == s)
    }

    pub fn pk_len(self) -> usize {
        match self {
            Alg::SlhDsaSha2_256s => 64,
            Alg::SchnorrSecp256k1 => 32,
            Alg::MlDsa44 => 1312,
            Alg::MlDsa65 => 1952,
            Alg::MlDsa87 => 2592,
            Alg::XWing => 1216,
        }
    }

    /// Length of a signature in a `rootsig` / `pqsig` tag.
    pub fn sig_len(self) -> usize {
        match self {
            Alg::SlhDsaSha2_256s => 29_792,
            Alg::SchnorrSecp256k1 => 64,
            Alg::MlDsa44 => 2420,
            Alg::MlDsa65 => 3309,
            Alg::MlDsa87 => 4627,
            Alg::XWing => 0,
        }
    }

    pub fn is_classical(self) -> bool {
        self == Alg::SchnorrSecp256k1
    }
}

const ALL: &[Alg] =
    &[Alg::SlhDsaSha2_256s, Alg::SchnorrSecp256k1, Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87, Alg::XWing];

/// Which algorithms each slot accepts (wire §7.2). Every verifier accepts every hot algorithm
/// in key-states; which ones it can *verify* is [`crate::consts::Config::hot_algs`] (§2).
pub const ROOT_ALGS: &[Alg] = &[Alg::SlhDsaSha2_256s];
pub const HOT_ALGS: &[Alg] = &[Alg::SchnorrSecp256k1, Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87];
pub const KEM_ALGS: &[Alg] = &[Alg::XWing];
pub const HOT_MIN_ALGS: &[Alg] = &[Alg::MlDsa44];

/// Parse `s` as an algorithm allowed in `slot`.
pub fn in_slot(s: &str, slot: &[Alg]) -> Option<Alg> {
    Alg::from_id(s).filter(|a| slot.contains(a))
}
