//! Known-answer tests for the third-party primitives the Rust reference composes.
//! Data comes from kat/data/ (see kat/data/SOURCES.json). Run with `cargo run --release`.
#![allow(deprecated)] // ACVP gives expanded ML-DSA / ML-KEM secret keys; the crates deprecate loading them.

use serde_json::Value;
use std::{fs, path::Path};

fn load(name: &str) -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../data").join(name);
    serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap()
}
fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

struct Tally {
    name: &'static str,
    pass: usize,
    fail: usize,
}
impl Tally {
    fn new(name: &'static str) -> Self {
        Tally { name, pass: 0, fail: 0 }
    }
    fn check(&mut self, ok: bool, what: &str) {
        if ok {
            self.pass += 1
        } else {
            self.fail += 1;
            eprintln!("FAIL {}: {}", self.name, what)
        }
    }
    fn report(&self) -> bool {
        println!("{:<22} {:>4} passed {:>3} failed", self.name, self.pass, self.fail);
        self.fail == 0 && self.pass > 0
    }
}

fn tests(groups: &Value) -> Vec<(&Value, &Value)> {
    groups
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|g| g["tests"].as_array().unwrap().iter().map(move |t| (g, t)))
        .collect()
}

fn slh_dsa() -> Tally {
    use slh_dsa::{signature::Keypair, Sha2_256s, Signature, SigningKey, VerifyingKey};
    let d = load("slh-dsa-sha2-256s.json");
    let mut t = Tally::new("SLH-DSA-SHA2-256s");
    for (_, v) in tests(&d["keyGen"]) {
        let sk = SigningKey::<Sha2_256s>::slh_keygen_internal(&h(&v["skSeed"]), &h(&v["skPrf"]), &h(&v["pkSeed"]));
        t.check(sk.to_bytes().as_slice() == h(&v["sk"]), &format!("keyGen {}", v["tcId"]));
        t.check(sk.verifying_key().to_bytes().as_slice() == h(&v["pk"]), &format!("keyGen pk {}", v["tcId"]));
    }
    for (g, v) in tests(&d["sigGen"]) {
        let sk = SigningKey::<Sha2_256s>::try_from(h(&v["sk"]).as_slice()).unwrap();
        let rnd = if g["deterministic"].as_bool().unwrap() { None } else { Some(h(&v["additionalRandomness"])) };
        let sig = sk.try_sign_with_context(&h(&v["message"]), &h(&v["context"]), rnd.as_deref()).unwrap();
        t.check(sig.to_bytes().as_slice() == h(&v["signature"]), &format!("sigGen {}", v["tcId"]));
    }
    for (_, v) in tests(&d["sigVer"]) {
        let vk = VerifyingKey::<Sha2_256s>::try_from(h(&v["pk"]).as_slice()).unwrap();
        let ok = Signature::<Sha2_256s>::try_from(h(&v["signature"]).as_slice())
            .map(|s| vk.try_verify_with_context(&h(&v["message"]), &h(&v["context"]), &s).is_ok())
            .unwrap_or(false);
        t.check(ok == v["testPassed"].as_bool().unwrap(), &format!("sigVer {} ({})", v["tcId"], v["reason"]));
    }
    t
}

fn ml_dsa<P: ml_dsa::MlDsaParams>(level: &'static str, name: &'static str) -> Tally {
    use ml_dsa::{Keypair, EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, Signature, SigningKey, VerifyingKey, B32};
    let d = load(&format!("ml-dsa-{level}.json"));
    let mut t = Tally::new(name);
    for (_, v) in tests(&d["keyGen"]) {
        let seed = B32::try_from(h(&v["seed"]).as_slice()).unwrap();
        let sk = SigningKey::<P>::from_seed(&seed);
        t.check(sk.verifying_key().encode().as_slice() == h(&v["pk"]), &format!("keyGen pk {}", v["tcId"]));
        t.check(sk.expanded_key().to_expanded().as_slice() == h(&v["sk"]), &format!("keyGen sk {}", v["tcId"]));
    }
    for (g, v) in tests(&d["sigGen"]) {
        let skb = h(&v["sk"]);
        let sk = ExpandedSigningKey::<P>::from_expanded(skb.as_slice().try_into().unwrap());
        let (msg, ctx) = (h(&v["message"]), h(&v["context"]));
        let sig = if g["deterministic"].as_bool().unwrap() {
            sk.sign_deterministic(&msg, &ctx).unwrap()
        } else {
            // Pure ML-DSA.Sign with explicit rnd: M' = 0x00 || len(ctx) || ctx || M (FIPS 204 Alg. 2).
            let rnd = B32::try_from(h(&v["rnd"]).as_slice()).unwrap();
            sk.sign_internal(&[&[0u8, ctx.len() as u8], &ctx, &msg], &rnd)
        };
        t.check(sig.encode().as_slice() == h(&v["signature"]), &format!("sigGen {}", v["tcId"]));
    }
    for (_, v) in tests(&d["sigVer"]) {
        let vk = VerifyingKey::<P>::decode(&EncodedVerifyingKey::<P>::try_from(h(&v["pk"]).as_slice()).unwrap());
        let ok = EncodedSignature::<P>::try_from(h(&v["signature"]).as_slice())
            .ok()
            .and_then(|e| Signature::<P>::decode(&e))
            .map(|s| vk.verify_with_context(&h(&v["message"]), &h(&v["context"]), &s))
            .unwrap_or(false);
        t.check(ok == v["testPassed"].as_bool().unwrap(), &format!("sigVer {} ({})", v["tcId"], v["reason"]));
    }
    t
}

fn ml_kem() -> Tally {
    use ml_kem::{ml_kem_768::*, Decapsulate, ExpandedKeyEncoding, FromSeed, KeyExport, MlKem768};
    let d = load("ml-kem-768.json");
    let mut t = Tally::new("ML-KEM-768");
    for (_, v) in tests(&d["keyGen"]) {
        let seed: Vec<u8> = [h(&v["d"]), h(&v["z"])].concat();
        let (dk, ek) = MlKem768::from_seed(seed.as_slice().try_into().unwrap());
        t.check(ek.to_bytes().as_slice() == h(&v["ek"]), &format!("keyGen ek {}", v["tcId"]));
        t.check(dk.to_expanded_bytes().as_slice() == h(&v["dk"]), &format!("keyGen dk {}", v["tcId"]));
    }
    for (g, v) in tests(&d["encapDecap"]) {
        if g["function"] == "encapsulation" {
            let ek = EncapsulationKey::new(h(&v["ek"]).as_slice().try_into().unwrap()).unwrap();
            let (c, k) = ek.encapsulate_deterministic(h(&v["m"]).as_slice().try_into().unwrap());
            t.check(c.as_slice() == h(&v["c"]) && k.as_slice() == h(&v["k"]), &format!("encap {}", v["tcId"]));
        } else {
            let dk = DecapsulationKey::from_expanded(h(&v["dk"]).as_slice().try_into().unwrap()).unwrap();
            let k = dk.decapsulate(h(&v["c"]).as_slice().try_into().unwrap());
            t.check(k.as_slice() == h(&v["k"]), &format!("decap {} ({})", v["tcId"], v["reason"]));
        }
    }
    t
}

fn x_wing() -> Tally {
    use kem::Decapsulator;
    use x_wing::{Decapsulate, DecapsulationKey, KeyExport};
    let d = load("x-wing.json");
    let mut t = Tally::new("X-Wing (draft-11)");
    for v in d.as_array().unwrap() {
        let seed: [u8; 32] = h(&v["seed"]).try_into().unwrap();
        let dk = DecapsulationKey::from(seed);
        let ek = dk.encapsulation_key().clone();
        t.check(ek.to_bytes().as_slice() == h(&v["pk"]), "pk");
        let (ct, ss) = ek.encapsulate_deterministic(h(&v["eseed"]).as_slice().try_into().unwrap());
        t.check(ct.as_slice() == h(&v["ct"]) && ss.as_slice() == h(&v["ss"]), "encap");
        t.check(dk.decapsulate(&ct).as_slice() == h(&v["ss"]), "decap");
    }
    t
}

fn hkdf_sha512() -> Tally {
    let d = load("hkdf-sha512.json");
    let mut t = Tally::new("HKDF-SHA512");
    for v in d.as_array().unwrap() {
        let size = v["size"].as_u64().unwrap() as usize;
        let mut okm = vec![0u8; size];
        let res = hkdf::Hkdf::<sha2::Sha512>::new(Some(&h(&v["salt"])), &h(&v["ikm"])).expand(&h(&v["info"]), &mut okm);
        let ok = match v["result"].as_str().unwrap() {
            "valid" => res.is_ok() && okm == h(&v["okm"]),
            _ => res.is_err(),
        };
        t.check(ok, &format!("tc {}", v["tcId"]));
    }
    t
}

fn bip340() -> Tally {
    use secp256k1::{schnorr, Keypair, XOnlyPublicKey};
    let d = load("bip340.json");
    let mut t = Tally::new("BIP-340");
    for v in d.as_array().unwrap() {
        let msg = h(&v["message"]);
        let sk = v["secret_key"].as_str().unwrap();
        if !sk.is_empty() {
            let kp = Keypair::from_seckey_slice(&hex::decode(sk).unwrap()).unwrap();
            let aux: [u8; 32] = h(&v["aux_rand"]).try_into().unwrap();
            let sig = schnorr::sign_with_aux_rand(&msg, &kp, &aux);
            t.check(sig.to_byte_array().as_slice() == h(&v["signature"]), &format!("sign {}", v["index"]));
        }
        let ok = XOnlyPublicKey::from_slice(&h(&v["public_key"]))
            .ok()
            .zip(schnorr::Signature::from_slice(&h(&v["signature"])).ok())
            .map(|(pk, sig)| schnorr::verify(&sig, &msg, &pk).is_ok())
            .unwrap_or(false);
        t.check(ok == v["valid"].as_bool().unwrap(), &format!("verify {} {}", v["index"], v["comment"]));
    }
    t
}

fn bip39() -> Tally {
    let d = load("bip39.json");
    let mut t = Tally::new("BIP-39");
    let pass = d["passphrase"].as_str().unwrap();
    for v in d["vectors"].as_array().unwrap() {
        let m = bip39::Mnemonic::from_entropy(&h(&v["entropy"])).unwrap();
        t.check(m.to_string() == v["mnemonic"].as_str().unwrap(), "mnemonic");
        let parsed = bip39::Mnemonic::parse_in(bip39::Language::English, v["mnemonic"].as_str().unwrap()).unwrap();
        t.check(parsed.to_seed(pass).as_slice() == h(&v["seed"]), "seed");
    }
    t
}

fn off_curve() -> Tally {
    // lift_x failure, as implemented by libsecp256k1's x-only pubkey parser.
    let d = load("offcurve.json");
    let mut t = Tally::new("is_off_secp256k1");
    for v in d.as_array().unwrap() {
        let off = secp256k1::XOnlyPublicKey::from_slice(&h(&v["x"])).is_err();
        t.check(off == v["off_curve"].as_bool().unwrap(), v["x"].as_str().unwrap());
    }
    t
}

fn main() {
    let all = [off_curve(), hkdf_sha512(), bip39(), bip340(), x_wing(), ml_kem(), ml_dsa::<ml_dsa::MlDsa44>("44", "ML-DSA-44"), ml_dsa::<ml_dsa::MlDsa65>("65", "ML-DSA-65"), ml_dsa::<ml_dsa::MlDsa87>("87", "ML-DSA-87"), slh_dsa()];
    let ok = all.iter().map(|t| t.report()).fold(true, |a, b| a & b);
    std::process::exit(if ok { 0 } else { 1 });
}
