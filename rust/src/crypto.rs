//! Thin wrappers over the primitive crates, so the rest of the code never touches their APIs.
//! Every signature in this spec uses context `CTX` in pure mode (wire §8.1).

use crate::consts::CTX;
use secp256k1::{Keypair, XOnlyPublicKey, schnorr};

/// Deterministic signing is for test vectors only; production signers hedge (wire §8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Randomness {
    /// SLH-DSA `opt_rand = PK.seed`, ML-DSA `rnd = 0³²`, BIP-340 `aux_rand = 0³²`.
    Deterministic,
    /// Fresh randomness from the operating system for every signature.
    Hedged,
    /// Caller-supplied randomness (`opt_rand`, `rnd` or `aux_rand`). Test vectors only: shows
    /// that verifiers accept hedged signatures without needing an RNG to reproduce them.
    Fixed([u8; 32]),
}

impl Randomness {
    /// `None` for deterministic signing, otherwise the 32 random bytes to use.
    fn bytes(self) -> Option<[u8; 32]> {
        match self {
            Randomness::Deterministic => None,
            Randomness::Hedged => Some(random32()),
            Randomness::Fixed(b) => Some(b),
        }
    }
}

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("operating system RNG unavailable");
    b
}

// ---- SLH-DSA-SHA2-256s (roots) ----

type SlhParams = slh_dsa::Sha2_256s;

pub struct RootKey(slh_dsa::SigningKey<SlhParams>);

impl RootKey {
    /// FIPS 205 `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` from a 96-byte seed (wire §4.2).
    pub fn from_seed96(seed: &[u8; 96]) -> Self {
        RootKey(slh_dsa::SigningKey::slh_keygen_internal(&seed[0..32], &seed[32..64], &seed[64..96]))
    }

    pub fn public(&self) -> Vec<u8> {
        use slh_dsa::signature::Keypair;
        self.0.verifying_key().to_bytes().to_vec()
    }

    pub fn sign(&self, msg: &[u8], rnd: Randomness) -> Vec<u8> {
        let opt_rand = rnd.bytes(); // None: the crate uses PK.seed (deterministic variant)
        let sig = self.0.try_sign_with_context(msg, CTX, opt_rand.as_ref().map(|r| r.as_slice()));
        sig.expect("CTX is shorter than 256 bytes").to_bytes().to_vec()
    }
}

pub fn slh_dsa_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = slh_dsa::VerifyingKey::<SlhParams>::try_from(pk) else { return false };
    let Ok(sig) = slh_dsa::Signature::<SlhParams>::try_from(sig) else { return false };
    vk.try_verify_with_context(msg, CTX, &sig).is_ok()
}

// ---- ML-DSA-44 / -65 / -87 (post-quantum hot keys) ----

use crate::alg::Alg;
use ml_dsa::{B32, EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, SigningKey, VerifyingKey};

/// An ML-DSA hot key of one of the three parameter sets.
pub enum MlDsaKey {
    P44(SigningKey<MlDsa44>),
    P65(SigningKey<MlDsa65>),
    P87(SigningKey<MlDsa87>),
}

impl MlDsaKey {
    /// FIPS 204 `ML-DSA.KeyGen_internal(ξ)` for `alg` (one of the `ml-dsa-*` algorithms).
    pub fn from_xi(alg: Alg, xi: &[u8; 32]) -> Self {
        let xi = B32::from(*xi);
        match alg {
            Alg::MlDsa44 => MlDsaKey::P44(SigningKey::from_seed(&xi)),
            Alg::MlDsa65 => MlDsaKey::P65(SigningKey::from_seed(&xi)),
            Alg::MlDsa87 => MlDsaKey::P87(SigningKey::from_seed(&xi)),
            _ => panic!("{} is not an ML-DSA algorithm", alg.id()),
        }
    }

    pub fn alg(&self) -> Alg {
        match self {
            MlDsaKey::P44(_) => Alg::MlDsa44,
            MlDsaKey::P65(_) => Alg::MlDsa65,
            MlDsaKey::P87(_) => Alg::MlDsa87,
        }
    }

    pub fn public(&self) -> Vec<u8> {
        match self {
            MlDsaKey::P44(k) => public_of(k),
            MlDsaKey::P65(k) => public_of(k),
            MlDsaKey::P87(k) => public_of(k),
        }
    }

    pub fn sign(&self, msg: &[u8], rnd: Randomness) -> Vec<u8> {
        match self {
            MlDsaKey::P44(k) => sign_with(k, msg, rnd),
            MlDsaKey::P65(k) => sign_with(k, msg, rnd),
            MlDsaKey::P87(k) => sign_with(k, msg, rnd),
        }
    }
}

fn public_of<P: MlDsaParams>(k: &SigningKey<P>) -> Vec<u8> {
    use ml_dsa::Keypair;
    k.verifying_key().encode().to_vec()
}

fn sign_with<P: MlDsaParams>(k: &SigningKey<P>, msg: &[u8], rnd: Randomness) -> Vec<u8> {
    let sk = k.expanded_key();
    let sig = match rnd.bytes() {
        None => sk.sign_deterministic(msg, CTX).expect("CTX is short"),
        // Pure ML-DSA.Sign (FIPS 204 Alg. 2): M' = 0x00 ‖ len(ctx) ‖ ctx ‖ M.
        Some(r) => sk.sign_internal(&[&[0u8, CTX.len() as u8], CTX, msg], &B32::from(r)),
    };
    sig.encode().to_vec()
}

fn verify_with<P: MlDsaParams>(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = EncodedVerifyingKey::<P>::try_from(pk) else { return false };
    let Ok(sig) = EncodedSignature::<P>::try_from(sig) else { return false };
    let Some(sig) = Signature::<P>::decode(&sig) else { return false };
    VerifyingKey::<P>::decode(&pk).verify_with_context(msg, CTX, &sig)
}

/// Verify an ML-DSA signature; false for any non-ML-DSA `alg`.
pub fn ml_dsa_verify(alg: Alg, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match alg {
        Alg::MlDsa44 => verify_with::<MlDsa44>(pk, msg, sig),
        Alg::MlDsa65 => verify_with::<MlDsa65>(pk, msg, sig),
        Alg::MlDsa87 => verify_with::<MlDsa87>(pk, msg, sig),
        _ => false,
    }
}

// ---- BIP-340 Schnorr over secp256k1 (classical hot keys, home, event signatures) ----

/// A secp256k1 key pair from a 32-byte secret; `None` if the secret is 0 or ≥ n.
pub fn schnorr_keypair(secret: &[u8; 32]) -> Option<Keypair> {
    Keypair::from_secret_bytes(*secret).ok()
}

pub fn xonly(kp: &Keypair) -> [u8; 32] {
    kp.x_only_public_key().0.to_byte_array()
}

/// True iff `b` is a valid BIP-340 x-only public key, i.e. `lift_x` succeeds.
pub fn is_valid_xonly(b: &[u8]) -> bool {
    parse_xonly(b).is_some()
}

fn parse_xonly(b: &[u8]) -> Option<XOnlyPublicKey> {
    XOnlyPublicKey::from_byte_array(b.try_into().ok()?).ok()
}

pub fn schnorr_sign(kp: &Keypair, msg: &[u8], rnd: Randomness) -> [u8; 64] {
    let aux = rnd.bytes().unwrap_or([0u8; 32]);
    schnorr::sign_with_aux_rand(msg, kp, &aux).to_byte_array()
}

pub fn schnorr_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Some(pk) = parse_xonly(pk) else { return false };
    let Ok(sig) = <[u8; 64]>::try_from(sig) else { return false };
    let sig = schnorr::Signature::from_byte_array(sig);
    schnorr::verify(&sig, msg, &pk).is_ok()
}

// ---- X-Wing (KEM) ----

/// The 1,216-byte X-Wing encapsulation key for a 32-byte decapsulation seed (draft-11 §5).
pub fn x_wing_public(seed: &[u8; 32]) -> Vec<u8> {
    use kem::Decapsulator;
    use x_wing::KeyExport;
    x_wing::DecapsulationKey::from(*seed).encapsulation_key().to_bytes().to_vec()
}
