//! Algorithm identifiers (wire §2).

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Alg {
    SlhDsaSha2_256s,
    SchnorrSecp256k1,
    MlDsa44,
    XWing,
}

impl Alg {
    pub fn id(self) -> &'static str {
        match self {
            Alg::SlhDsaSha2_256s => "slh-dsa-sha2-256s",
            Alg::SchnorrSecp256k1 => "schnorr-secp256k1",
            Alg::MlDsa44 => "ml-dsa-44",
            Alg::XWing => "x-wing",
        }
    }

    /// Recognized identifiers only. Reserved strings (`ml-dsa-65`, `ml-dsa-87`) and anything
    /// else return `None`, which verifiers report as `unsupported_alg`.
    pub fn from_id(s: &str) -> Option<Alg> {
        [Alg::SlhDsaSha2_256s, Alg::SchnorrSecp256k1, Alg::MlDsa44, Alg::XWing].into_iter().find(|a| a.id() == s)
    }

    pub fn pk_len(self) -> usize {
        match self {
            Alg::SlhDsaSha2_256s => 64,
            Alg::SchnorrSecp256k1 => 32,
            Alg::MlDsa44 => 1312,
            Alg::XWing => 1216,
        }
    }

    /// Length of a signature in a `rootsig` / `pqsig` tag.
    pub fn sig_len(self) -> usize {
        match self {
            Alg::SlhDsaSha2_256s => 29_792,
            Alg::SchnorrSecp256k1 => 64,
            Alg::MlDsa44 => 2420,
            Alg::XWing => 0,
        }
    }

    pub fn is_classical(self) -> bool {
        self == Alg::SchnorrSecp256k1
    }
}

/// Which algorithms each slot accepts (wire §7.2).
pub const ROOT_ALGS: &[Alg] = &[Alg::SlhDsaSha2_256s];
pub const HOT_ALGS: &[Alg] = &[Alg::SchnorrSecp256k1, Alg::MlDsa44];
pub const KEM_ALGS: &[Alg] = &[Alg::XWing];
pub const HOT_MIN_ALGS: &[Alg] = &[Alg::MlDsa44];

/// Parse `s` as an algorithm allowed in `slot`.
pub fn in_slot(s: &str, slot: &[Alg]) -> Option<Alg> {
    Alg::from_id(s).filter(|a| slot.contains(a))
}
