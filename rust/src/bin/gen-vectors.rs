//! Writes every protocol test vector in `vectors/`, deterministically.
//!
//!     cargo run --release --bin gen-vectors -- ../vectors
//!
//! Test secrets come from `test_bytes(label, i)` (a SHA-256 of a fixed string). The secrets
//! themselves are written into the vectors, so other implementations never need that rule.
//!
//! Every case states the outcome it was designed for, and the generator asserts that the
//! reference library agrees before writing anything. A disagreement stops generation.

use nostr_pq::alg::Alg;
use nostr_pq::code::Code;
use nostr_pq::consts::{Config, MAX_CLASSICAL_EXP, MAX_INT};
use nostr_pq::crypto::{MlDsaKey, Randomness, RootKey, schnorr_keypair, x_wing_public, xonly};
use nostr_pq::daily::{History, sign_daily, verify_daily};
use nostr_pq::derive::{
    derive, host_secret, kem_seed, parse_canonical_mnemonic, pq_seed_from_mnemonic, root_key, root_seed,
};
use nostr_pq::encoding::b64;
use nostr_pq::event::{Event, Tags, serialize};
use nostr_pq::framing::{enc, h, sha256};
use nostr_pq::identity::{is_off_secp256k1, pq_id_candidate};
use nostr_pq::keystate::{key_id, verify_key_state};
use nostr_pq::nip44v3;
use nostr_pq::testvec::{Chain, ConfigJson, DailySigners, HotInput, StateInput};
use nostr_pq::tracker::Tracker;
use nostr_pq::transcript::{Purpose, digest, message};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

const SPEC_VERSION: &str = "0.5";
const T0: u64 = 1_800_000_000; // 2027-01-15T08:00:00Z
const DAY: u64 = 86_400;
const DET: Randomness = Randomness::Deterministic;

fn test_bytes(label: &str, i: u32) -> [u8; 32] {
    sha256(&[b"nostr-pq-v1 test vectors/".as_slice(), label.as_bytes(), &i.to_be_bytes()].concat())
}
fn hx(b: &[u8]) -> String {
    hex::encode(b)
}
fn kp(secret: &[u8; 32]) -> secp256k1::Keypair {
    schnorr_keypair(secret).expect("test secret is a valid scalar")
}
fn npub(secret: &[u8; 32]) -> [u8; 32] {
    xonly(&kp(secret))
}
fn s(x: &str) -> String {
    x.to_string()
}
fn tag(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|p| p.to_string()).collect()
}

/// Schnorr hot key secrets `S_i`, ML-DSA-44 seeds `M_i`, and ML-DSA-65 / -87 seeds.
fn sk_s(i: u32) -> [u8; 32] {
    test_bytes("schnorr", i)
}
fn xi_m(i: u32) -> [u8; 32] {
    test_bytes("ml-dsa", i)
}
fn mldsa_pk(i: u32) -> Vec<u8> {
    MlDsaKey::from_xi(Alg::MlDsa44, &xi_m(i)).public()
}
/// The seed of the `i`-th test key of an ML-DSA parameter set.
fn xi_p(alg: Alg, i: u32) -> [u8; 32] {
    if alg == Alg::MlDsa44 { xi_m(i) } else { test_bytes(alg.id(), i) }
}
/// The first `test_bytes(label, k)` that is not an x-coordinate on secp256k1.
fn off_curve(label: &str) -> [u8; 32] {
    (0..).map(|k| test_bytes(label, k)).find(is_off_secp256k1).unwrap()
}

struct Ident {
    pq_seed: [u8; 32],
    standby: Option<[u8; 32]>,
    chain_len: u64,
    chain: Chain,
}

impl Ident {
    fn new(pq_seed: [u8; 32], standby: Option<[u8; 32]>, chain_len: u64) -> Ident {
        Ident { pq_seed, standby, chain_len, chain: Chain::new(&pq_seed, standby.as_ref(), chain_len) }
    }
    fn pq_id_hex(&self) -> String {
        hx(&self.chain.pq_id)
    }
}

struct Ids {
    /// Existing npub user: pq_seed from the all-zero 24-word mnemonic, default chain length.
    a: Ident,
    /// PQ-native user with a separate standby seed and a short chain.
    b: Ident,
    /// One standby only, used for the exhausted-chain case.
    c: Ident,
}

fn zero_mnemonic() -> String {
    bip39::Mnemonic::from_entropy(&[0u8; 32]).unwrap().to_string()
}

fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| "../vectors".into());
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let ids = Ids {
        a: Ident::new(pq_seed_from_mnemonic(&zero_mnemonic(), "").unwrap(), None, 10),
        b: Ident::new(test_bytes("pq_seed", 1), Some(test_bytes("standby_seed", 1)), 3),
        c: Ident::new(test_bytes("pq_seed", 2), None, 1),
    };
    let write = |name: &str, description: &str, body: Value| {
        let mut v = json!({ "spec_version": SPEC_VERSION, "description": description });
        v.as_object_mut().unwrap().extend(body.as_object().unwrap().clone());
        let mut text = serde_json::to_string_pretty(&v).unwrap();
        text.push('\n');
        std::fs::write(dir.join(name), text).unwrap();
        println!("wrote {name}");
    };
    write("framing.json", "enc() and H() (wire §3)", framing());
    write("encoding.json", "canonical hex, base64 and decimal parsing (wire §1)", encoding());
    write("serialization.json", "NIP-01 serialization and event id (wire §1.4)", serialization());
    write("derive.json", "pq_seed, derive(), root/KEM/host keys, hot key ids (wire §4, §6)", derivation(&ids));
    write("identity.json", "standby chains and pq_id (wire §5)", identity(&ids));
    let valid = keystate_valid(&ids);
    write("keystate-valid.json", "key-states to rebuild byte for byte and accept (wire §7, §9.1)", valid);
    write(
        "keystate-invalid.json",
        "key-states with one fault each, and the reason code (wire §9.1)",
        keystate_invalid(&ids),
    );
    write(
        "keystate-sequence.json",
        "candidate key-states offered in order to one verifier (wire §9.2)",
        sequences(&ids),
    );
    write("daily.json", "daily event attribution and verification (wire §10)", daily(&ids));
    write("nip44-v3.json", "NIP-44 v3 (X-Wing) encryption envelope (spec/nip44-v3-draft.md)", nip44_v3(&ids));
}

fn cfg_default() -> Config {
    Config::default()
}
fn cfg_json(cfg: &Config) -> Value {
    serde_json::to_value(ConfigJson::from_config(cfg)).unwrap()
}

// ---------------------------------------------------------------- framing, encoding, serialization

fn framing() -> Value {
    let enc_cases: Vec<Vec<Vec<u8>>> = vec![
        vec![],
        vec![vec![]],
        vec![b"nostr-pq-v1/key-id".to_vec()],
        vec![vec![0x00], vec![], vec![0xff, 0x00, 0xff]],
        vec![vec![0x41; 300], 7u64.to_be_bytes().to_vec()],
    ];
    let enc_json: Vec<Value> = enc_cases
        .iter()
        .map(|fields| {
            let refs: Vec<&[u8]> = fields.iter().map(|f| f.as_slice()).collect();
            json!({ "fields": fields.iter().map(|f| hx(f)).collect::<Vec<_>>(), "out": hx(&enc(&refs)) })
        })
        .collect();
    let h_cases: Vec<(&str, Vec<Vec<u8>>)> = vec![
        ("nostr-pq-v1/key-id", vec![b"ml-dsa-44".to_vec(), vec![1, 2, 3]]),
        ("nostr-pq-v1/pq-id", vec![vec![0x00], b"slh-dsa-sha2-256s".to_vec(), vec![0; 64], vec![0; 32]]),
        ("nostr-pq-v1/next-root", vec![b"slh-dsa-sha2-256s".to_vec(), vec![0xab; 64], vec![0; 32]]),
    ];
    let h_json: Vec<Value> = h_cases
        .iter()
        .map(|(label, fields)| {
            let refs: Vec<&[u8]> = fields.iter().map(|f| f.as_slice()).collect();
            json!({ "label": label, "fields": fields.iter().map(|f| hx(f)).collect::<Vec<_>>(), "out": hx(&h(label, &refs)) })
        })
        .collect();
    json!({ "enc": enc_json, "h": h_json })
}

fn encoding() -> Value {
    use nostr_pq::encoding::{b64_canonical, b64_exact, decimal, hex_exact};
    let k32 = npub(&sk_s(0));
    let k32_b64 = b64(&k32);
    let trailing = set_unused_bit(&k32_b64);

    let b64_cases: Vec<(String, Option<usize>)> = vec![
        (s(""), None),
        (s("AA=="), None),
        (s("AAA="), None),
        (s("AAAA"), None),
        (s("AB=="), None),
        (s("AAB="), None),
        (s("AAA"), None),
        (s("AA="), None),
        (s("A==="), None),
        (s("AAAA===="), None),
        (s("AA==AA=="), None),
        (s("AA =="), None),
        (s("AA==\n"), None),
        (s("-_8="), None),
        (s("+/8="), None),
        (k32_b64.clone(), Some(32)),
        (k32_b64.clone(), Some(33)),
        (k32_b64.trim_end_matches('=').to_string(), Some(32)),
        (trailing, Some(32)),
    ];
    let b64_json: Vec<Value> = b64_cases
        .iter()
        .map(|(input, len)| {
            let out = match len {
                Some(n) => b64_exact(input, *n),
                None => b64_canonical(input),
            };
            json!({ "input": input, "len": len, "valid": out.is_some(), "bytes": out.map(|b| hx(&b)) })
        })
        .collect();
    let hex_cases: Vec<(&str, usize)> =
        vec![("", 0), ("0a", 1), ("0A", 1), ("0x0a", 2), ("a", 1), (" 0a", 1), ("0a0b", 1), ("0g", 1)];
    let hex_json: Vec<Value> = hex_cases
        .iter()
        .map(|(input, len)| {
            let out = hex_exact(input, *len);
            json!({ "input": input, "len": len, "valid": out.is_some(), "bytes": out.map(|b| hx(&b)) })
        })
        .collect();
    let dec_cases = [
        "0",
        "1",
        "10",
        "1800000000",
        "9007199254740991",
        "9007199254740992",
        "18446744073709551616",
        "01",
        "00",
        "-1",
        "+1",
        "",
        " 1",
        "1 ",
        "1.0",
        "1e3",
        "0x10",
        "\u{0663}",
    ];
    let dec_json: Vec<Value> =
        dec_cases.iter().map(|i| json!({ "input": i, "valid": decimal(i).is_some(), "value": decimal(i) })).collect();
    json!({ "base64": b64_json, "hex": hex_json, "decimal": dec_json })
}

fn serialization() -> Value {
    let pk = hx(&npub(&sk_s(0)));
    let controls: String = (0u32..0x20).map(|c| char::from_u32(c).unwrap()).collect();
    let cases: Vec<(u64, u64, Tags, String)> = vec![
        (0, 0, vec![], s("")),
        (T0, 1, vec![vec![s("t"), controls]], s("\"\\/\u{7f}")),
        (T0, 1, vec![vec![s("e"), s("\u{2028}\u{2029}\u{feff}")], vec![s("x")]], s("é😀 中文\r\n")),
        (MAX_INT, 65535, vec![vec![s("a"), s(""), s("b")]], s("<>&'")),
    ];
    let out: Vec<Value> = cases
        .iter()
        .map(|(created_at, kind, tags, content)| {
            let bytes = serialize(&pk, *created_at, *kind, tags, content);
            json!({
                "pubkey": pk, "created_at": created_at, "kind": kind, "tags": tags, "content": content,
                "serialized": hx(&bytes), "id": hx(&sha256(&bytes)),
            })
        })
        .collect();
    json!({ "cases": out })
}

// ---------------------------------------------------------------- derivation and identity

fn derivation(ids: &Ids) -> Value {
    let mn = |entropy: &[u8]| bip39::Mnemonic::from_entropy(entropy).unwrap().to_string();
    let bad_checksum = vec!["abandon"; 24].join(" ");
    let mnemonic_cases: Vec<(String, &str)> = vec![
        (mn(&[0; 32]), ""),
        (mn(&[0; 32]), "TREZOR"),
        (mn(&[0x7f; 32]), "TREZOR"),
        (mn(&[0xff; 32]), ""),
        (mn(&[0; 16]), ""),
        (mn(&[0; 24]), ""),
        (bad_checksum, ""),
        // Non-canonical spellings of the all-zero mnemonic: refused, not normalized.
        (mn(&[0; 32]).replacen(' ', "  ", 1), ""),
        (mn(&[0; 32]).replacen("abandon", "Abandon", 1), ""),
        (format!(" {}", mn(&[0; 32])), ""),
        (format!("{}\n", mn(&[0; 32])), ""),
        (mn(&[0; 32]).replace(' ', "\u{3000}"), ""),
        // The passphrase is NFKD-normalized (BIP-39): composed and decomposed é agree.
        (mn(&[0; 32]), "caf\u{e9}"),
        (mn(&[0; 32]), "cafe\u{301}"),
    ];
    assert_eq!(pq_seed_from_mnemonic(&mn(&[0; 32]), "caf\u{e9}"), pq_seed_from_mnemonic(&mn(&[0; 32]), "cafe\u{301}"));
    let mnemonics: Vec<Value> = mnemonic_cases
        .iter()
        .map(|(m, pass)| {
            let parsed = parse_canonical_mnemonic(m);
            json!({
                "mnemonic": m, "passphrase": pass,
                "bip39_seed": parsed.map(|p| hx(&p.to_seed(*pass))),
                "pq_seed": pq_seed_from_mnemonic(m, pass).ok().map(|p| hx(&p)),
            })
        })
        .collect();

    let seed = test_bytes("seed", 0);
    let derive_cases: Vec<(&str, u64, Alg, usize)> = vec![
        ("root", 0, Alg::SlhDsaSha2_256s, 96),
        ("root", 1, Alg::SlhDsaSha2_256s, 96),
        ("root", 4_294_967_296, Alg::SlhDsaSha2_256s, 96),
        ("kem", 0, Alg::XWing, 32),
        ("kem", 1, Alg::XWing, 32),
        ("host", 0, Alg::SchnorrSecp256k1, 32),
    ];
    let derives: Vec<Value> = derive_cases
        .iter()
        .map(|(purpose, index, alg, len)| {
            let mut out = vec![0u8; *len];
            derive(&seed, purpose, *index, *alg, &mut out);
            json!({ "seed": hx(&seed), "purpose": purpose, "index": index, "alg": alg.id(), "len": len, "out": hx(&out) })
        })
        .collect();

    let root = |seed: &[u8; 32], j: u64| json!({ "seed": hx(seed), "index": j, "seed96": hx(&root_seed(seed, j)), "pk": hx(&root_key(seed, j).public()) });
    let b_standby = ids.b.standby.unwrap();
    let roots = vec![
        root(&ids.a.pq_seed, 0),
        root(&ids.a.pq_seed, 1),
        root(&ids.a.pq_seed, 2),
        root(&ids.b.pq_seed, 0),
        root(&b_standby, 1),
    ];
    let kem = |seed: &[u8; 32], k: u64| {
        let dk = kem_seed(seed, k);
        json!({ "pq_seed": hx(seed), "index": k, "seed": hx(&dk), "pk": hx(&x_wing_public(&dk)) })
    };
    let kems = vec![kem(&ids.a.pq_seed, 0), kem(&ids.a.pq_seed, 1), kem(&ids.b.pq_seed, 1)];
    let host = |seed: &[u8; 32], k: u64| {
        let sk = host_secret(seed, k).expect("valid host index");
        json!({ "pq_seed": hx(seed), "index": k, "secret": hx(&sk), "pubkey": hx(&npub(&sk)) })
    };
    let hosts = vec![host(&ids.a.pq_seed, 0), host(&ids.a.pq_seed, 1), host(&ids.b.pq_seed, 0)];
    let mut hot: Vec<Value> = (0..4)
        .map(|i| {
            let pk = npub(&sk_s(i));
            json!({ "alg": "schnorr-secp256k1", "secret": hx(&sk_s(i)), "pk": hx(&pk), "key_id": hx(&key_id(Alg::SchnorrSecp256k1, &pk)) })
        })
        .collect();
    hot.extend((0..3).map(|i| {
        let pk = mldsa_pk(i);
        json!({ "alg": "ml-dsa-44", "secret": hx(&xi_m(i)), "pk": hx(&pk), "key_id": hx(&key_id(Alg::MlDsa44, &pk)) })
    }));
    hot.extend([Alg::MlDsa65, Alg::MlDsa87].into_iter().map(|alg| {
        let pk = MlDsaKey::from_xi(alg, &xi_p(alg, 0)).public();
        json!({ "alg": alg.id(), "secret": hx(&xi_p(alg, 0)), "pk": hx(&pk), "key_id": hx(&key_id(alg, &pk)) })
    }));
    json!({ "mnemonic": mnemonics, "derive": derives, "root": roots, "kem": kems, "host": hosts, "hot": hot })
}

fn identity_case(name: &str, id: &Ident) -> Value {
    let c = &id.chain;
    let candidates: Vec<String> = (0..=c.nonce).map(|n| hx(&pq_id_candidate(n, &c.pks[0], &c.next[0]))).collect();
    json!({
        "name": name,
        "pq_seed": hx(&id.pq_seed),
        "standby_seed": id.standby.map(|s| hx(&s)),
        "chain_len": id.chain_len,
        "roots": c.pks.iter().map(|r| hx(&r.pk)).collect::<Vec<_>>(),
        "next": c.next.iter().map(|n| hx(n)).collect::<Vec<_>>(),
        "candidates": candidates,
        "nonce": c.nonce,
        "pq_id": hx(&c.pq_id),
    })
}

fn identity(ids: &Ids) -> Value {
    let mut cases = vec![identity_case("A: 24-word zero mnemonic, N=10", &ids.a)];
    cases.push(identity_case("B: separate standby seed, N=3", &ids.b));
    cases.push(identity_case("C: N=1", &ids.c));
    // Short chains from fresh seeds until we have nonce 0, nonce 1 and nonce ≥ 2.
    let mut seen = [false; 3];
    for i in 0.. {
        let id = Ident::new(test_bytes("identity", i), None, 1);
        let bucket = (id.chain.nonce as usize).min(2);
        if !seen[bucket] {
            seen[bucket] = true;
            cases.push(identity_case(
                &format!("nonce {}{}", id.chain.nonce, if bucket == 2 { " (≥ 2)" } else { "" }),
                &id,
            ));
        }
        if seen.iter().all(|&b| b) {
            break;
        }
    }
    json!({ "cases": cases })
}

// ---------------------------------------------------------------- key-states

fn hot(alg: Alg, secret: [u8; 32], status: &str, time: Option<u64>) -> HotInput {
    HotInput { alg: alg.id().into(), secret: hx(&secret), status: status.into(), time }
}
fn schnorr(i: u32, status: &str, time: Option<u64>) -> HotInput {
    hot(Alg::SchnorrSecp256k1, sk_s(i), status, time)
}
fn mldsa(i: u32, status: &str, time: Option<u64>) -> HotInput {
    hot(Alg::MlDsa44, xi_m(i), status, time)
}
fn pq_hot(alg: Alg, i: u32, status: &str, time: Option<u64>) -> HotInput {
    hot(alg, xi_p(alg, i), status, time)
}
/// A verifier that implements only the required hot algorithms (§2).
fn cfg_required_only() -> Config {
    Config { hot_algs: [Alg::SchnorrSecp256k1, Alg::MlDsa44].into(), ..cfg_default() }
}

/// A state input for identity `id`, published under its home by default.
fn input(id: &Ident, e: u64, seq: u64, created_at: u64, home_secret: [u8; 32], hot: Vec<HotInput>) -> StateInput {
    StateInput {
        pq_seed: hx(&id.pq_seed),
        standby_seed: id.standby.map(|s| hx(&s)),
        chain_len: id.chain_len,
        root_epoch: e,
        seq,
        created_at,
        host_secret: hx(&home_secret),
        home: hx(&npub(&home_secret)),
        kem_index: None,
        hot_min: None,
        hot,
        randomness: None,
    }
}

/// Identity A's home is the existing npub, `S_0`.
fn a_input(ids: &Ids, seq: u64, created_at: u64, hot: Vec<HotInput>) -> StateInput {
    input(&ids.a, 0, seq, created_at, sk_s(0), hot)
}

/// The richest epoch-0 state of identity A; base for most negative vectors.
fn a_full(ids: &Ids) -> StateInput {
    let mut i = a_input(
        ids,
        5,
        T0,
        vec![
            schnorr(0, "active", Some(T0 + 180 * DAY)),
            schnorr(1, "retired", Some(T0 - 10 * DAY)),
            schnorr(2, "revoked", Some(T0 - 5 * DAY)),
            mldsa(0, "active", None),
            mldsa(1, "active", Some(T0 + 365 * DAY)),
        ],
    );
    i.kem_index = Some(0);
    i
}

/// Identity A at epoch 1 with its home moved to `Host_0`.
fn a_epoch1(ids: &Ids) -> StateInput {
    let host0 = host_secret(&ids.a.pq_seed, 0).unwrap();
    input(
        &ids.a,
        1,
        20,
        T0 + 60 * DAY,
        host0,
        vec![
            schnorr(0, "revoked", Some(T0 + 59 * DAY)),
            schnorr(3, "active", Some(T0 + 120 * DAY)),
            mldsa(0, "active", None),
        ],
    )
}

fn chain_for<'a>(ids: &'a Ids, input: &StateInput) -> &'a Chain {
    [&ids.a, &ids.b, &ids.c].into_iter().find(|i| hx(&i.pq_seed) == input.pq_seed).map(|i| &i.chain).unwrap()
}

fn keystate_valid(ids: &Ids) -> Value {
    let mut cases: Vec<(&str, &str, StateInput, Config)> = vec![];
    cases.push((
        "genesis-minimal",
        "epoch 0, existing npub as home and only hot key",
        a_input(ids, 0, T0, vec![schnorr(0, "active", Some(T0 + 180 * DAY))]),
        cfg_default(),
    ));
    cases.push(("full-epoch0", "KEM, all three statuses, PQ key with and without exp", a_full(ids), cfg_default()));
    cases.push((
        "exp-at-limit",
        "classical exp exactly created_at + MAX_CLASSICAL_EXP",
        a_input(ids, 6, T0, vec![schnorr(0, "active", Some(T0 + MAX_CLASSICAL_EXP))]),
        cfg_default(),
    ));
    let mut hm = a_input(
        ids,
        9,
        T0 + 30 * DAY,
        vec![
            schnorr(0, "retired", Some(T0 + 30 * DAY)),
            schnorr(1, "revoked", Some(T0 + 20 * DAY)),
            mldsa(0, "active", None),
        ],
    );
    hm.hot_min = Some(s("ml-dsa-44"));
    cases.push(("hot-min", "PQ-only: hot_min, classical keys retired (at created_at) or revoked", hm, cfg_default()));
    cases.push(("no-hot-keys", "zero hot entries", a_input(ids, 1, T0, vec![]), cfg_default()));
    cases.push((
        "epoch1-home-moved",
        "after one rotation, home moved to Host_0, old npub revoked",
        a_epoch1(ids),
        cfg_default(),
    ));
    let b_host0 = host_secret(&ids.b.pq_seed, 0).unwrap();
    let mut b2 = input(&ids.b, 2, 3, T0, b_host0, vec![mldsa(0, "active", None)]);
    b2.kem_index = Some(1);
    cases.push((
        "epoch2-standby-seed",
        "PQ-native (home Host_0), standbys from a separate seed, epoch 2",
        b2,
        cfg_default(),
    ));
    cases.push((
        "chain-exhausted",
        "N=1 at epoch 1: next_root is CHAIN_END",
        input(&ids.c, 1, 0, T0, test_bytes("home", 2), vec![schnorr(0, "active", Some(T0 + DAY))]),
        cfg_default(),
    ));
    let mut mirror = a_full(ids);
    mirror.host_secret = hx(&test_bytes("mirror", 0));
    mirror.randomness = Some(hx(&test_bytes("randomness", 0)));
    cases.push((
        "full-epoch0-mirror",
        "full-epoch0 under a mirror key, hedged with fixed randomness: same digest, different rootsig",
        mirror,
        cfg_default(),
    ));
    let mut sunset = cfg_default();
    sunset.sunset.insert(Alg::SchnorrSecp256k1, T0 + 30 * DAY);
    cases.push((
        "before-sunset",
        "active classical key in a state created before a configured sunset",
        a_input(ids, 2, T0, vec![schnorr(0, "active", Some(T0 + 29 * DAY))]),
        sunset,
    ));
    let pq_levels = a_input(
        ids,
        7,
        T0,
        vec![
            schnorr(0, "active", Some(T0 + 180 * DAY)),
            mldsa(0, "active", None),
            pq_hot(Alg::MlDsa65, 0, "active", None),
            pq_hot(Alg::MlDsa87, 0, "active", Some(T0 + 365 * DAY)),
        ],
    );
    cases.push((
        "ml-dsa-65-87",
        "optional hot algorithms ml-dsa-65 and ml-dsa-87 next to ml-dsa-44",
        pq_levels.clone(),
        cfg_default(),
    ));
    cases.push((
        "ml-dsa-65-87-not-implemented",
        "the same state, accepted by a verifier that implements only the required hot algorithms",
        pq_levels,
        cfg_required_only(),
    ));
    let custom = Config { kind_key_state: 30203, ..cfg_default() };
    cases.push((
        "custom-kind",
        "KIND_KEY_STATE configured to 30203",
        a_input(ids, 0, T0, vec![schnorr(0, "active", Some(T0 + DAY))]),
        custom,
    ));

    let out: Vec<Value> = cases
        .into_iter()
        .map(|(name, description, input, cfg)| {
            let ev = input.build_with(chain_for(ids, &input), &cfg);
            let v = verify_key_state(&ev, &cfg).unwrap_or_else(|c| panic!("{name}: valid vector rejected: {c}"));
            json!({
                "name": name, "description": description, "config": cfg_json(&cfg), "input": input,
                "event": ev, "digest": hx(&v.digest),
            })
        })
        .collect();
    json!({ "cases": out })
}

/// A valid state plus the means to re-sign mutated versions of it, so each negative vector
/// carries exactly one fault.
struct Base<'a> {
    chain: &'a Chain,
    input: StateInput,
    tags: Tags, // canonical, without rootsig
    event: Event,
    host: secp256k1::Keypair,
    cfg: Config,
}

struct Forge<'a> {
    created_at: u64,
    kind: u64,
    content: String,
    signer: &'a RootKey,
    subject: Option<String>,
    purpose: Purpose,
}

impl<'a> Base<'a> {
    fn new(ids: &'a Ids, input: StateInput) -> Base<'a> {
        let chain = chain_for(ids, &input);
        let cfg = cfg_default();
        let event = input.build_with(chain, &cfg);
        let tags = input.state(chain).tags();
        let host = kp(&testvec_secret(&input.host_secret));
        Base { chain, input, tags, event, host, cfg }
    }

    fn opts(&self) -> Forge<'a> {
        Forge {
            created_at: self.input.created_at,
            kind: self.cfg.kind_key_state,
            content: String::new(),
            signer: &self.chain.keys[self.input.root_epoch as usize],
            subject: None,
            purpose: Purpose::Root,
        }
    }

    /// Sign `tags` (without rootsig) as a key-state: rootsig, then id and outer sig.
    fn forge(&self, mut tags: Tags, o: &Forge) -> Event {
        let claimed = tags.iter().find(|t| t[0] == "Q" && t.len() > 1).map(|t| t[1].clone());
        let subject = o.subject.clone().or(claimed).unwrap_or_else(|| hx(&self.chain.pq_id));
        let d = digest(&subject, o.created_at, o.kind, &tags, &o.content);
        let sig = o.signer.sign(&message(o.purpose, Alg::SlhDsaSha2_256s, None, &d), DET);
        tags.push(vec![s("rootsig"), b64(&sig)]);
        Event::sign(&self.host, o.created_at, o.kind, tags, o.content.clone(), DET)
    }

    fn with_tags(&self, f: impl FnOnce(&mut Tags)) -> Event {
        let mut t = self.tags.clone();
        f(&mut t);
        self.forge(t, &self.opts())
    }

    fn with_opts(&self, f: impl FnOnce(&mut Forge<'a>)) -> Event {
        let mut o = self.opts();
        f(&mut o);
        self.forge(self.tags.clone(), &o)
    }

    /// Mutate the signed event; `resign` recomputes id and outer sig afterwards.
    fn with_event(&self, resign: bool, f: impl FnOnce(&mut Event)) -> Event {
        let mut ev = self.event.clone();
        f(&mut ev);
        if resign {
            ev.resign(&self.host, DET);
        }
        ev
    }
}

fn testvec_secret(h: &str) -> [u8; 32] {
    nostr_pq::testvec::unhex32(h)
}

fn idx(t: &Tags, name: &str) -> usize {
    t.iter().position(|x| x[0] == name).unwrap_or_else(|| panic!("no {name} tag"))
}
/// Index of the hot tag whose public key is `pk`.
fn hot_idx(t: &Tags, pk: &[u8]) -> usize {
    let pk = b64(pk);
    t.iter().position(|x| x[0] == "hot" && x[2] == pk).expect("hot entry")
}
/// Computed key_id of a hot tag (§6).
fn hot_kid(x: &[String]) -> [u8; 8] {
    key_id(Alg::from_id(&x[1]).unwrap(), &nostr_pq::encoding::b64_canonical(&x[2]).unwrap())
}
/// Re-sort the hot block by computed key_id after a mutation that changed a public key.
fn resort_hot(t: &mut Tags) {
    let start = t.iter().position(|x| x[0] == "hot").unwrap();
    let end = t.iter().rposition(|x| x[0] == "hot").unwrap() + 1;
    t[start..end].sort_by_key(|x| hot_kid(x));
}
fn flip_hex_char(s: &str, pos: usize) -> String {
    let mut b = s.as_bytes().to_vec();
    b[pos] = if b[pos] == b'0' { b'1' } else { b'0' };
    String::from_utf8(b).unwrap()
}
/// For base64 of 32 bytes (one `=`): set an unused low bit of the last data character, so the
/// string decodes to the same bytes in lenient decoders but is not canonical.
fn set_unused_bit(s: &str) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b = s.as_bytes().to_vec();
    let pos = ALPHABET.iter().position(|&c| c == b[42]).unwrap();
    b[42] = ALPHABET[pos | 1];
    String::from_utf8(b).unwrap()
}
/// Flip one base64 character in the middle of `s` (stays canonical).
fn flip_b64_char(s: &str) -> String {
    let mut b = s.as_bytes().to_vec();
    let mid = b.len() / 2;
    b[mid] = if b[mid] == b'A' { b'B' } else { b'A' };
    String::from_utf8(b).unwrap()
}

struct Negatives {
    cases: Vec<Value>,
}

impl Negatives {
    fn add(&mut self, name: &str, code: Code, cfg: &Config, ev: &Event) {
        let got = verify_key_state(ev, cfg).err();
        assert_eq!(got, Some(code), "negative vector {name}");
        self.cases.push(json!({ "name": name, "config": cfg_json(cfg), "event": ev, "code": code.as_str() }));
    }

    /// Mark the last case advisory: strict JSON parsing is a SHOULD (§9.1 step 1).
    fn advisory(&mut self) {
        self.cases.last_mut().unwrap()["advisory"] = json!(true);
    }

    /// For faults that a parsed event object can't express (raw JSON text).
    fn add_raw(&mut self, name: &str, code: Code, cfg: &Config, json_text: &str) {
        let got = Event::from_json(json_text).and_then(|e| verify_key_state(&e, cfg).map(|_| ())).err();
        assert_eq!(got, Some(code), "negative vector {name}");
        self.cases
            .push(json!({ "name": name, "config": cfg_json(cfg), "event_json": json_text, "code": code.as_str() }));
    }
}

fn keystate_invalid(ids: &Ids) -> Value {
    use Code::*;
    let b = Base::new(ids, a_full(ids));
    let b1 = Base::new(ids, a_epoch1(ids));
    let cfg = cfg_default();
    let mut n = Negatives { cases: vec![] };
    let s0_pk = npub(&sk_s(0));
    let off = hx(&off_curve("off-curve"));

    // Step 1: NIP-01.
    let text = b.event.to_json();
    n.add_raw("tag-element-not-string", BadEventJson, &cfg, &text.replacen("[\"v\",\"nostr-pq/v1\"]", "[\"v\",1]", 1));
    n.add_raw("lone-surrogate", BadEventJson, &cfg, &text.replacen("\"nostr-pq/v1\"", "\"nostr-pq/v1\\ud800\"", 1));
    let mut no_sig: Value = serde_json::from_str(&text).unwrap();
    no_sig.as_object_mut().unwrap().remove("sig");
    n.add_raw("missing-sig", BadEventJson, &cfg, &no_sig.to_string());
    n.add_raw(
        "created-at-negative",
        BadEventJson,
        &cfg,
        &text.replacen(&format!("\"created_at\":{}", T0), "\"created_at\":-1", 1),
    );
    n.add("empty-tag", BadEventJson, &cfg, &b.with_event(true, |e| e.tags.push(vec![])));
    n.add("created-at-above-max-int", BadEventJson, &cfg, &b.with_opts(|o| o.created_at = MAX_INT + 1));
    n.add("kind-above-65535", BadEventJson, &cfg, &b.with_opts(|o| o.kind = 65536));
    n.add("id-wrong", BadEventId, &cfg, &b.with_event(false, |e| e.id = flip_hex_char(&e.id, 63)));
    n.add("id-uppercase", BadEventId, &cfg, &b.with_event(false, |e| e.id = e.id.to_uppercase()));
    n.add("sig-wrong", BadEventSig, &cfg, &b.with_event(false, |e| e.sig = flip_hex_char(&e.sig, 100)));
    n.add("sig-uppercase", BadEventSig, &cfg, &b.with_event(false, |e| e.sig = e.sig.to_uppercase()));
    let pk_upper = |e: &mut Event| {
        e.pubkey = e.pubkey.to_uppercase();
        e.id = hx(&e.compute_id());
    };
    let mut upper = b.event.clone();
    pk_upper(&mut upper);
    if upper.pubkey != b.event.pubkey {
        n.add("pubkey-uppercase", BadEventSig, &cfg, &upper);
    }
    n.add(
        "pubkey-off-curve",
        BadEventSig,
        &cfg,
        &b.with_event(false, |e| {
            e.pubkey = off.clone();
            e.id = hx(&e.compute_id());
        }),
    );

    // Step 2: kind and content.
    n.add("wrong-kind", WrongKind, &cfg, &b.with_opts(|o| o.kind = 10204));
    n.add("content-not-empty", BadContent, &cfg, &b.with_opts(|o| o.content = s("x")));

    // Step 3: structure.
    n.add(
        "missing-v",
        BadTagStructure,
        &cfg,
        &b.with_tags(|t| {
            t.remove(0);
        }),
    );
    n.add("seq-before-root-epoch", BadTagStructure, &cfg, &b.with_tags(|t| t.swap(2, 3)));
    n.add("unknown-tag", BadTagStructure, &cfg, &b.with_tags(|t| t.push(tag(&["client", "x"]))));
    n.add(
        "legacy-pq-id-tag",
        BadTagStructure,
        &cfg,
        &b.with_tags(|t| {
            t[1][0] = s("pq_id");
        }),
    );
    n.add("alt-tag", BadTagStructure, &cfg, &b.with_tags(|t| t.insert(1, tag(&["alt", "nostr-pq key-state"]))));
    n.add(
        "pqsig-in-key-state",
        BadTagStructure,
        &cfg,
        &b.with_tags(|t| t.push(tag(&["pqsig", "0000000000000000", "AAAA"]))),
    );
    n.add(
        "rootsig-not-last",
        BadTagStructure,
        &cfg,
        &b.with_event(true, |e| {
            let rs = e.tags.pop().unwrap();
            let last = e.tags.len() - 1;
            e.tags.insert(last, rs);
        }),
    );
    n.add(
        "two-rootsigs",
        BadTagStructure,
        &cfg,
        &b.with_event(true, |e| {
            let rs = e.tags.last().unwrap().clone();
            e.tags.push(rs);
        }),
    );
    n.add(
        "rootsig-with-alg",
        BadTagStructure,
        &cfg,
        &b.with_event(true, |e| {
            let last = e.tags.len() - 1;
            e.tags[last].insert(1, s("slh-dsa-sha2-256s"));
        }),
    );
    n.add(
        "root-extra-element",
        BadTagStructure,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "root");
            t[i].push(s("x"));
        }),
    );
    n.add(
        "hot-six-elements",
        BadTagStructure,
        &cfg,
        &b.with_tags(|t| {
            let i = hot_idx(t, &s0_pk);
            t[i].push(s("x"));
        }),
    );
    n.add(
        "two-kem-tags",
        BadTagStructure,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "kem");
            let k = t[i].clone();
            t.insert(i, k);
        }),
    );
    n.add("root-epoch-without-past-root", BadTagStructure, &cfg, &b.with_tags(|t| t[2][1] = s("1")));
    n.add("root-epoch-above-max", BadTagStructure, &cfg, &b.with_tags(|t| t[2][1] = s("17")));
    n.add(
        "past-root-missing",
        BadTagStructure,
        &cfg,
        &b1.with_tags(|t| {
            let i = idx(t, "past_root");
            t.remove(i);
        }),
    );
    n.add(
        "missing-home",
        BadTagStructure,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "home");
            t.remove(i);
        }),
    );
    n.add("bad-version", BadVersion, &cfg, &b.with_tags(|t| t[0][1] = s("nostr-pq/v2")));

    // Step 3: encodings.
    n.add("pq-id-uppercase", BadEncoding, &cfg, &b.with_tags(|t| t[1][1] = t[1][1].to_uppercase()));
    n.add("nonce-one-char", BadEncoding, &cfg, &b.with_tags(|t| t[1][2] = format!("{}", ids.a.chain.nonce)));
    n.add("seq-leading-zero", BadEncoding, &cfg, &b.with_tags(|t| t[3][1] = s("05")));
    n.add("seq-above-max-int", BadEncoding, &cfg, &b.with_tags(|t| t[3][1] = (MAX_INT + 1).to_string()));
    n.add(
        "root-pk-unpadded",
        BadEncoding,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "root");
            t[i][2] = t[i][2].trim_end_matches('=').to_string();
        }),
    );
    n.add(
        "root-pk-63-bytes",
        BadEncoding,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "root");
            t[i][2] = b64(&[7u8; 63]);
        }),
    );
    n.add(
        "kem-pk-whitespace",
        BadEncoding,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "kem");
            t[i][2].insert(4, ' ');
        }),
    );
    n.add(
        "hot-pk-trailing-bits",
        BadEncoding,
        &cfg,
        &b.with_tags(|t| {
            let i = hot_idx(t, &s0_pk);
            t[i][2] = set_unused_bit(&t[i][2]);
        }),
    );
    n.add(
        "hot-time-leading-zero",
        BadEncoding,
        &cfg,
        &b.with_tags(|t| {
            let i = hot_idx(t, &s0_pk);
            t[i][4] = format!("0{}", t[i][4]);
        }),
    );
    n.add(
        "next-root-31-bytes",
        BadEncoding,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "next_root");
            t[i][1].truncate(62);
        }),
    );
    n.add(
        "home-uppercase",
        BadEncoding,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "home");
            t[i][1] = t[i][1].to_uppercase();
        }),
    );
    n.add(
        "rootsig-short",
        BadEncoding,
        &cfg,
        &b.with_event(true, |e| {
            let last = e.tags.len() - 1;
            e.tags[last][1] = b64(&[1u8; 29_791]);
        }),
    );

    // Step 3: algorithms and home.
    n.add(
        "root-alg-unknown",
        UnsupportedAlg,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "root");
            t[i][1] = s("slh-dsa-sha2-128s");
        }),
    );
    n.add(
        "hot-alg-unknown",
        UnsupportedAlg,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "hot");
            t[i][1] = s("falcon-512");
        }),
    );
    // An ML-DSA-44 key labelled as an optional parameter set: the pk has the wrong length.
    for (name, alg) in [("hot-ml-dsa-65-pk-length", "ml-dsa-65"), ("hot-ml-dsa-87-pk-length", "ml-dsa-87")] {
        n.add(
            name,
            BadEncoding,
            &cfg,
            &b.with_tags(|t| {
                let i = hot_idx(t, &mldsa_pk(0));
                t[i][1] = s(alg);
            }),
        );
    }
    n.add(
        "kem-alg-unknown",
        UnsupportedAlg,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "kem");
            t[i][1] = s("ml-kem-768");
        }),
    );
    n.add(
        "hot-min-classical",
        UnsupportedAlg,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "hot");
            t.insert(i, tag(&["hot_min", "schnorr-secp256k1"]));
        }),
    );
    n.add(
        "home-off-curve",
        BadHome,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "home");
            t[i][1] = off.clone();
        }),
    );

    // Step 4: hot entries.
    n.add(
        "hot-pk-off-curve",
        BadHotPk,
        &cfg,
        &b.with_tags(|t| {
            let i = hot_idx(t, &s0_pk);
            let pk = off_curve("off-curve");
            t[i][2] = b64(&pk);
            resort_hot(t);
        }),
    );
    n.add(
        "hot-not-sorted",
        HotNotSorted,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "hot");
            t.swap(i, i + 1);
        }),
    );
    n.add(
        "hot-duplicate",
        HotNotSorted,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "hot");
            let k = t[i].clone();
            t.insert(i, k);
        }),
    );
    n.add(
        "status-unknown",
        BadHotStatus,
        &cfg,
        &b.with_tags(|t| {
            let i = hot_idx(t, &s0_pk);
            t[i][3] = s("paused");
        }),
    );
    n.add(
        "retired-without-time",
        BadHotStatus,
        &cfg,
        &b.with_tags(|t| {
            let i = hot_idx(t, &npub(&sk_s(1)));
            t[i].truncate(4);
        }),
    );
    n.add(
        "revoked-without-time",
        BadHotStatus,
        &cfg,
        &b.with_tags(|t| {
            let i = hot_idx(t, &npub(&sk_s(2)));
            t[i].truncate(4);
        }),
    );
    n.add(
        "classical-active-without-exp",
        ExpMissing,
        &cfg,
        &b.with_tags(|t| {
            let i = hot_idx(t, &s0_pk);
            t[i].truncate(4);
        }),
    );
    n.add(
        "classical-exp-too-long",
        ExpTooLong,
        &cfg,
        &b.with_tags(|t| {
            let i = hot_idx(t, &s0_pk);
            t[i][4] = (T0 + MAX_CLASSICAL_EXP + 1).to_string();
        }),
    );
    n.add(
        "revoked-after-created-at",
        TimeAfterCreatedAt,
        &cfg,
        &b.with_tags(|t| {
            let i = hot_idx(t, &npub(&sk_s(2)));
            t[i][4] = (T0 + 1).to_string();
        }),
    );
    n.add(
        "retired-after-created-at",
        TimeAfterCreatedAt,
        &cfg,
        &b.with_tags(|t| {
            let i = hot_idx(t, &npub(&sk_s(1)));
            t[i][4] = (T0 + 1).to_string();
        }),
    );
    n.add(
        "hot-min-with-active-classical",
        HotMinViolation,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "hot");
            t.insert(i, tag(&["hot_min", "ml-dsa-44"]));
        }),
    );
    let mut sunset = cfg_default();
    sunset.sunset.insert(Alg::SchnorrSecp256k1, T0);
    n.add("active-classical-at-sunset", SunsetViolation, &sunset, &b.event);

    // Step 5: identity.
    n.add(
        "past-root-tampered",
        PqIdMismatch,
        &cfg,
        &b1.with_tags(|t| {
            let i = idx(t, "past_root");
            t[i][2] = b64(&[9u8; 64]);
        }),
    );
    n.add(
        "next-root-altered",
        PqIdMismatch,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "next_root");
            t[i][1] = flip_hex_char(&t[i][1], 0);
        }),
    );
    n.add("pq-id-altered", PqIdMismatch, &cfg, &b.with_tags(|t| t[1][1] = hx(&off_curve("other-pq-id"))));
    n.add("standby-claimed-out-of-order", PqIdMismatch, &cfg, &{
        // Epoch 0 claiming R_1 as its root, signed by R_1.
        let mut o = b.opts();
        o.signer = &b.chain.keys[1];
        let mut t = b.tags.clone();
        let i = idx(&t, "root");
        t[i][2] = b64(&b.chain.pks[1].pk);
        b.forge(t, &o)
    });
    let attacker = root_key(&test_bytes("attacker", 0), 0);
    n.add("rotation-to-attacker-root", PqIdMismatch, &cfg, &{
        // A thief holding R_0 rotates to a root of their own: R_0 revealed, attacker root current.
        let mut o = b.opts();
        o.signer = &attacker;
        let mut t = b.tags.clone();
        t[2][1] = s("1");
        let i = idx(&t, "root");
        t.insert(i, vec![s("past_root"), s("slh-dsa-sha2-256s"), b64(&b.chain.pks[0].pk)]);
        t[i + 1][2] = b64(&attacker.public());
        let j = idx(&t, "next_root");
        t[j][1] = hx(&[0u8; 32]);
        b.forge(t, &o)
    });
    let (r0, next0) = (&ids.a.chain.pks[0], &ids.a.chain.next[0]);
    let on = (0..=255u8).find(|&k| !is_off_secp256k1(&pq_id_candidate(k, r0, next0))).unwrap();
    n.add(
        "pq-id-on-curve",
        PqIdOnCurve,
        &cfg,
        &b.with_tags(|t| {
            t[1][1] = hx(&pq_id_candidate(on, r0, next0));
            t[1][2] = hx(&[on]);
        }),
    );
    let later = (ids.a.chain.nonce + 1..=255).find(|&k| is_off_secp256k1(&pq_id_candidate(k, r0, next0))).unwrap();
    n.add(
        "pq-id-nonce-not-minimal",
        PqIdNonceNotMinimal,
        &cfg,
        &b.with_tags(|t| {
            t[1][1] = hx(&pq_id_candidate(later, r0, next0));
            t[1][2] = hx(&[later]);
        }),
    );

    // Step 6: root signature.
    n.add(
        "rootsig-corrupted",
        BadRootsig,
        &cfg,
        &b.with_event(true, |e| {
            let last = e.tags.len() - 1;
            e.tags[last][1] = flip_b64_char(&e.tags[last][1]);
        }),
    );
    n.add("rootsig-by-standby", BadRootsig, &cfg, &b.with_opts(|o| o.signer = &b.chain.keys[1]));
    n.add("rootsig-by-past-root", BadRootsig, &cfg, &b1.with_opts(|o| o.signer = &b1.chain.keys[0]));
    n.add("rootsig-subject-outer-pubkey", BadRootsig, &cfg, &b.with_opts(|o| o.subject = Some(b.event.pubkey.clone())));
    n.add("rootsig-purpose-hot", BadRootsig, &cfg, &b.with_opts(|o| o.purpose = Purpose::Hot));
    n.add("rootsig-replayed-new-created-at", BadRootsig, &cfg, &b.with_event(true, |e| e.created_at += 1));

    // Event JSON rules (step 1) that a parsed object can't show.
    let created = format!("\"created_at\":{T0}");
    n.add_raw("created-at-minus-zero", BadEventJson, &cfg, &text.replacen(&created, "\"created_at\":-0", 1));
    n.advisory();
    n.add_raw("created-at-fraction", BadEventJson, &cfg, &text.replacen(&created, "\"created_at\":1800000000.0", 1));
    n.advisory();
    n.add_raw("created-at-exponent", BadEventJson, &cfg, &text.replacen(&created, "\"created_at\":1.8e9", 1));
    n.advisory();
    n.add_raw("kind-exponent", BadEventJson, &cfg, &text.replacen("\"kind\":10203", "\"kind\":1.0203e4", 1));
    n.advisory();
    n.add_raw("unknown-field", BadEventJson, &cfg, &text.replacen("{", "{\"relay\":\"wss://x\",", 1));
    n.advisory();
    n.add_raw("duplicate-key", BadEventJson, &cfg, &text.replacen("{", "{\"content\":\"\",", 1));
    n.advisory();

    // Structure-step bounds: too many past_root or hot tags fail before any value is read.
    n.add(
        "seventeen-past-roots",
        BadTagStructure,
        &cfg,
        &b.with_tags(|t| {
            t[1][1] = t[1][1].to_uppercase(); // would be bad_encoding if counted later
            t[2][1] = s("17");
            let i = idx(t, "root");
            for _ in 0..17 {
                t.insert(i, vec![s("past_root"), s("slh-dsa-sha2-256s"), b64(&b.chain.pks[0].pk)]);
            }
        }),
    );
    n.add(
        "hot-513-entries",
        BadTagStructure,
        &cfg,
        &b.with_tags(|t| {
            t.retain(|x| x[0] != "hot");
            let mut hot: Tags = (0..513)
                .map(|i| {
                    let pk = npub(&test_bytes("many", i));
                    vec![s("hot"), s("schnorr-secp256k1"), b64(&pk), s("active"), (T0 + DAY).to_string()]
                })
                .collect();
            hot.sort_by_key(|x| hot_kid(x));
            t.extend(hot);
        }),
    );

    // Two faults each: the expected code pins the order of two adjacent checks (§9.1).
    let last_hot = |t: &Tags| t.iter().rposition(|x| x[0] == "hot").unwrap();
    n.add(
        "order-json-before-id",
        BadEventJson,
        &cfg,
        &b.with_event(false, |e| {
            e.tags.push(vec![]);
            e.id = flip_hex_char(&e.id, 63);
        }),
    );
    n.add(
        "order-id-before-sig",
        BadEventId,
        &cfg,
        &b.with_event(false, |e| {
            e.id = flip_hex_char(&e.id, 63);
            e.sig = flip_hex_char(&e.sig, 100);
        }),
    );
    n.add("order-sig-before-kind", BadEventSig, &cfg, &{
        let mut e = b.with_opts(|o| o.kind = 10204);
        e.sig = flip_hex_char(&e.sig, 100);
        e
    });
    n.add(
        "order-kind-before-content",
        WrongKind,
        &cfg,
        &b.with_opts(|o| {
            o.kind = 10204;
            o.content = s("x");
        }),
    );
    n.add("order-content-before-tags", BadContent, &cfg, &{
        let mut o = b.opts();
        o.content = s("x");
        let mut t = b.tags.clone();
        t.push(tag(&["client", "x"]));
        b.forge(t, &o)
    });
    n.add(
        "order-structure-before-version",
        BadTagStructure,
        &cfg,
        &b.with_tags(|t| {
            t[0][1] = s("nostr-pq/v2");
            t.push(tag(&["client", "x"]));
        }),
    );
    n.add(
        "order-version-before-encoding",
        BadVersion,
        &cfg,
        &b.with_tags(|t| {
            t[0][1] = s("nostr-pq/v2");
            t[1][1] = t[1][1].to_uppercase();
        }),
    );
    n.add(
        "order-seq-before-root",
        BadEncoding,
        &cfg,
        &b.with_tags(|t| {
            t[3][1] = s("05");
            let i = idx(t, "root");
            t[i][1] = s("slh-dsa-sha2-128s");
        }),
    );
    n.add(
        "order-root-before-home",
        UnsupportedAlg,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "root");
            t[i][1] = s("slh-dsa-sha2-128s");
            let h = idx(t, "home");
            t[h][1] = off.clone();
        }),
    );
    n.add(
        "order-home-before-hot",
        BadHome,
        &cfg,
        &b.with_tags(|t| {
            let h = idx(t, "home");
            t[h][1] = off.clone();
            let i = hot_idx(t, &s0_pk);
            t[i][4] = format!("0{}", t[i][4]);
        }),
    );
    n.add(
        "order-values-before-hot-checks",
        BadEncoding,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "hot");
            t[i][3] = s("paused");
            let l = last_hot(t);
            t[l][2] = t[l][2].trim_end_matches('=').to_string();
        }),
    );
    n.add(
        "order-entry-by-entry",
        BadHotStatus,
        &cfg,
        &b.with_tags(|t| {
            let i = idx(t, "hot");
            t[i][3] = s("paused");
            let l = t.iter().rposition(|x| x[0] == "hot" && x[1] == "schnorr-secp256k1").unwrap();
            assert!(l > i);
            t[l][2] = b64(&off_curve("off-curve"));
        }),
    );
    n.add(
        "order-hot-pk-before-sorted",
        BadHotPk,
        &cfg,
        &b.with_tags(|t| {
            // A Schnorr entry (not the first) gets an off-curve pk that also sorts too early.
            let first = idx(t, "hot");
            let j = (first + 1..).find(|&j| t[j][1] == "schnorr-secp256k1").unwrap();
            let prev = hot_kid(&t[j - 1]);
            let pk = (0..)
                .map(|k| test_bytes("off-curve-early", k))
                .find(|v| is_off_secp256k1(v) && key_id(Alg::SchnorrSecp256k1, v) < prev)
                .unwrap();
            t[j][2] = b64(&pk);
        }),
    );
    let mut sunset_now = cfg_default();
    sunset_now.sunset.insert(Alg::SchnorrSecp256k1, T0);
    n.add(
        "order-hot-min-before-sunset",
        HotMinViolation,
        &sunset_now,
        &b.with_tags(|t| {
            let i = idx(t, "hot");
            t.insert(i, tag(&["hot_min", "ml-dsa-44"]));
        }),
    );
    n.add(
        "order-hot-before-identity",
        BadHotStatus,
        &cfg,
        &b.with_tags(|t| {
            let i = hot_idx(t, &s0_pk);
            t[i][3] = s("paused");
            let j = idx(t, "next_root");
            t[j][1] = flip_hex_char(&t[j][1], 0);
        }),
    );
    n.add("order-identity-before-rootsig", PqIdMismatch, &cfg, &{
        let mut e = b.with_tags(|t| {
            let j = idx(t, "next_root");
            t[j][1] = flip_hex_char(&t[j][1], 0);
        });
        let last = e.tags.len() - 1;
        e.tags[last][1] = flip_b64_char(&e.tags[last][1]);
        e.resign(&b.host, DET);
        e
    });

    json!({ "cases": n.cases })
}

// ---------------------------------------------------------------- stateful sequences

fn sequences(ids: &Ids) -> Value {
    let cfg = cfg_default();
    let a = |seq, created_at, hot| a_input(ids, seq, created_at, hot);
    let s0 = || schnorr(0, "active", Some(T0 + 180 * DAY));
    let at_epoch1 = |mut i: StateInput, seq| {
        i.root_epoch = 1;
        i.seq = seq;
        i
    };
    let build = |i: &StateInput| i.build_with(&ids.a.chain, &cfg);
    let corrupt_rootsig = |mut e: Event| {
        let last = e.tags.len() - 1;
        e.tags[last][1] = flip_b64_char(&e.tags[last][1]);
        e.resign(&kp(&sk_s(0)), DET);
        e
    };

    type Step = (Event, &'static str);
    let mut seqs: Vec<(&str, &str, Vec<Step>)> = vec![];

    let s1 = build(&a(1, T0, vec![s0()]));
    let s2 = build(&a(2, T0 + DAY, vec![s0()]));
    let s1_newer = build(&a(1, T0 + 2 * DAY, vec![s0(), schnorr(3, "active", Some(T0 + DAY))]));
    seqs.push((
        "monotonic",
        "higher seq wins; lower seq loses even with a newer created_at",
        vec![(s1.clone(), "accepted"), (s2, "accepted"), (s1, "ignored_downgrade"), (s1_newer, "ignored_downgrade")],
    ));

    let home = a(3, T0, vec![s0()]);
    let mut mirror = home.clone();
    mirror.host_secret = hx(&test_bytes("mirror", 0));
    mirror.randomness = Some(hx(&test_bytes("randomness", 1)));
    seqs.push((
        "mirror-duplicate",
        "a mirror copy with a different rootsig is the same state",
        vec![(build(&home), "accepted"), (build(&mirror), "duplicate"), (build(&home), "duplicate")],
    ));

    let f_a = build(&a(4, T0, vec![s0()]));
    let f_b = build(&a(4, T0, vec![s0(), mldsa(0, "active", None)]));
    seqs.push((
        "fork-taint-rotation",
        "a fork taints epoch 0; a higher seq keeps the taint; rotation clears it",
        vec![
            (f_a.clone(), "accepted"),
            (f_b, "fork"),
            (f_a, "duplicate"),
            (build(&a(5, T0 + DAY, vec![s0()])), "accepted"),
            (build(&at_epoch1(a(0, T0 + 2 * DAY, vec![s0()]), 6)), "accepted"),
        ],
    ));

    let rv = |at| schnorr(2, "revoked", Some(at));
    seqs.push((
        "revocations",
        "revoked entries must stay revoked, no later than before, even across rotation",
        vec![
            (build(&a(1, T0, vec![s0(), rv(T0 - 5 * DAY)])), "accepted"),
            (build(&a(2, T0 + DAY, vec![s0()])), "revocation_dropped"),
            (build(&a(2, T0 + DAY, vec![s0(), schnorr(2, "active", Some(T0 + 2 * DAY))])), "revocation_dropped"),
            (build(&a(2, T0 + DAY, vec![s0(), rv(T0 - 4 * DAY)])), "revocation_dropped"),
            (build(&at_epoch1(a(0, T0 + DAY, vec![s0()]), 2)), "revocation_dropped"),
            (build(&a(2, T0 + DAY, vec![s0(), rv(T0 - 6 * DAY)])), "accepted"),
            (build(&a(3, T0 + 2 * DAY, vec![s0(), rv(T0 - 6 * DAY)])), "accepted"),
        ],
    ));

    seqs.push((
        "rotation-beats-seq",
        "a higher root_epoch wins regardless of seq",
        vec![
            (build(&a(50, T0, vec![s0()])), "accepted"),
            (build(&at_epoch1(a(0, T0 + DAY, vec![s0()]), 0)), "accepted"),
            (build(&a(51, T0 + 2 * DAY, vec![s0()])), "ignored_downgrade"),
        ],
    ));

    seqs.push((
        "invalid-candidate",
        "an invalid candidate changes nothing",
        vec![
            (build(&a(1, T0, vec![s0()])), "accepted"),
            (corrupt_rootsig(build(&a(9, T0 + DAY, vec![s0()]))), "rejected:bad_rootsig"),
            (build(&a(2, T0 + DAY, vec![s0()])), "accepted"),
        ],
    ));

    seqs.push((
        "retired-may-be-dropped",
        "retired entries may disappear from later states",
        vec![
            (build(&a(1, T0, vec![s0(), schnorr(1, "retired", Some(T0 - DAY))])), "accepted"),
            (build(&a(2, T0 + DAY, vec![s0()])), "accepted"),
        ],
    ));

    let out: Vec<Value> = seqs
        .into_iter()
        .map(|(name, description, steps)| {
            let mut tr = Tracker::new(cfg.clone());
            let steps: Vec<Value> = steps
                .into_iter()
                .map(|(ev, expect)| {
                    let got = tr.offer(&ev, ev.created_at).as_string();
                    assert_eq!(got, expect, "sequence {name}");
                    let t = tr.ids.values().next().expect("one identity");
                    json!({
                        "event": ev, "result": got,
                        "current": [t.current.state.root_epoch, t.current.state.seq],
                        "tainted_epoch": t.tainted_epoch,
                    })
                })
                .collect();
            json!({ "name": name, "description": description, "config": cfg_json(&cfg), "steps": steps })
        })
        .collect();
    json!({ "cases": out })
}

// ---------------------------------------------------------------- daily events

struct Anchors(BTreeMap<String, u64>);

impl History for Anchors {
    fn anchor_time(&self, id: &str, _sig: &str) -> Option<u64> {
        self.0.get(id).copied()
    }
}

struct DailyCase {
    name: &'static str,
    cfg: Config,
    now: u64,
    states: Vec<&'static str>,
    state_received_at: BTreeMap<String, u64>,
    anchors: BTreeMap<String, u64>,
    received_at: Option<u64>,
    event: Result<Event, String>, // Err: raw JSON text
    signers: Option<DailySigners>,
    expect: &'static str,
    stale: bool,
    tainted: bool,
    conflict: bool,
}

fn daily(ids: &Ids) -> Value {
    let a = &ids.a;
    let home = npub(&sk_s(0));
    let pq_tag = || vec![s("Q"), a.pq_id_hex(), hx(&home)];
    // D0: A's state that every case verifies against.
    let mut d0 = a_input(
        ids,
        1,
        T0,
        vec![
            schnorr(0, "active", Some(T0 + 180 * DAY)),
            schnorr(1, "retired", Some(T0 - 10 * DAY)),
            schnorr(2, "revoked", Some(T0 - 5 * DAY)),
            schnorr(3, "active", Some(T0 + 90 * DAY)),
            mldsa(0, "active", None),
            mldsa(1, "retired", Some(T0 - 10 * DAY)),
            mldsa(2, "revoked", Some(T0 - 5 * DAY)),
        ],
    );
    d0.kem_index = Some(0);
    let mut d0_mirror = d0.clone();
    d0_mirror.host_secret = hx(&test_bytes("mirror", 0));
    let mut d0_fork = d0.clone();
    d0_fork.hot[3].time = Some(T0 + 91 * DAY);
    // Copies hosted by hot keys: a device key (S3) and a retired key (S1).
    let mut d0_s3 = d0.clone();
    d0_s3.host_secret = hx(&sk_s(3));
    let mut d0_s1 = d0.clone();
    d0_s1.host_secret = hx(&sk_s(1));
    // A later state in which the home key S0 is retired (it stays the home).
    let mut d0_home_retired = d0.clone();
    d0_home_retired.seq = 2;
    d0_home_retired.created_at = T0 + DAY;
    d0_home_retired.hot[0] = schnorr(0, "retired", Some(T0 + DAY));
    // The next state, published only under a mirror.
    let mut d0_next_mirror = d0_mirror.clone();
    d0_next_mirror.seq = 2;
    d0_next_mirror.created_at = T0 + DAY;
    // A state whose home key is not a hot entry, published under that home.
    let unlisted = test_bytes("unlisted", 0);
    let mut d0_unlisted = d0.clone();
    d0_unlisted.host_secret = hx(&unlisted);
    d0_unlisted.home = hx(&npub(&unlisted));
    // Mallory's own identity (B's chain) naming A's home S0 as home, with S0 revoked, published
    // under Mallory's key: S0 never consented.
    let mallory = test_bytes("mallory", 0);
    let mut m = input(&ids.b, 0, 1, T0, mallory, vec![schnorr(0, "revoked", Some(T0 - DAY))]);
    m.home = hx(&home);
    let mut m2 = m.clone();
    m2.host_secret = hx(&test_bytes("mallory", 1));
    // The next state drops S2's revocation; published under home.
    let mut d0_unrevoke = d0.clone();
    d0_unrevoke.seq = 2;
    d0_unrevoke.created_at = T0 + DAY;
    d0_unrevoke.hot[2] = schnorr(2, "retired", Some(T0 - 5 * DAY));
    // The next state moves home to a new key (listed as hot), published only under a mirror.
    let new_home = test_bytes("new-home", 0);
    let mut d0_moved = d0_next_mirror.clone();
    d0_moved.home = hx(&npub(&new_home));
    d0_moved.hot.push(hot(Alg::SchnorrSecp256k1, new_home, "active", Some(T0 + 90 * DAY)));
    let mut d0_moved_home = d0_moved.clone();
    d0_moved_home.host_secret = hx(&new_home);
    // Home moved to new_home AND old npub S0 revoked at T0 + DAY.
    let mut d0_moved_s0_revoked = d0_moved_home.clone();
    d0_moved_s0_revoked.hot[0] = schnorr(0, "revoked", Some(T0 + DAY));
    // Home moved to new_home AND old npub S0's retired entry dropped.
    let mut d0_moved_s0_dropped = d0_moved_home.clone();
    d0_moved_s0_dropped.hot.remove(0);
    // The next state adds ML-DSA-65 and ML-DSA-87 keys (optional algorithms), under home.
    let mut d0_levels = d0.clone();
    d0_levels.seq = 2;
    d0_levels.created_at = T0 + DAY;
    d0_levels.hot.push(pq_hot(Alg::MlDsa65, 0, "active", None));
    d0_levels.hot.push(pq_hot(Alg::MlDsa87, 0, "active", None));
    // After a secp256k1 break (or npub theft): identity C (whose pq_id sorts before A's) names
    // A's home S0 as home, revokes it, and publishes under S0.
    assert!(ids.c.chain.pq_id < a.chain.pq_id, "the forger's pq_id must win the tie-break");
    let forged = input(&ids.c, 0, 1, T0 + 2 * DAY, sk_s(0), vec![schnorr(0, "revoked", Some(T0 - DAY))]);
    // Same thief identity C, but with a backdated created_at earlier than A's T0.
    let backdated = input(&ids.c, 0, 1, T0 - 2 * DAY, sk_s(0), vec![schnorr(0, "revoked", Some(T0 - 3 * DAY))]);
    let mut states: BTreeMap<&str, Event> = BTreeMap::new();
    let named = [
        ("A", &d0, &a.chain),
        ("A-mirror", &d0_mirror, &a.chain),
        ("A-fork", &d0_fork, &a.chain),
        ("A-host-S3", &d0_s3, &a.chain),
        ("A-host-S1", &d0_s1, &a.chain),
        ("A-home-retired", &d0_home_retired, &a.chain),
        ("A-next-mirror", &d0_next_mirror, &a.chain),
        ("A-home-unlisted", &d0_unlisted, &a.chain),
        ("M-claims-S0", &m, &ids.b.chain),
        ("M-claims-S0-copy", &m2, &ids.b.chain),
        ("A-unrevokes-S2", &d0_unrevoke, &a.chain),
        ("A-home-moved-mirror", &d0_moved, &a.chain),
        ("A-home-moved", &d0_moved_home, &a.chain),
        ("A-home-moved-s0-revoked", &d0_moved_s0_revoked, &a.chain),
        ("A-home-moved-s0-dropped", &d0_moved_s0_dropped, &a.chain),
        ("A-ml-dsa-65-87", &d0_levels, &a.chain),
        ("C-forged-S0-home", &forged, &ids.c.chain),
        ("C-backdated-S0-home", &backdated, &ids.c.chain),
    ];
    for (name, input, chain) in named {
        states.insert(name, input.build_with(chain, &cfg_default()));
    }

    let content = s("gm ☕ \"pq\"\n");
    let honest = |carrier: [u8; 32], created_at: u64, tags: Tags, pq: Option<u32>| -> (Event, DailySigners) {
        let mk = pq.map(|i| MlDsaKey::from_xi(Alg::MlDsa44, &xi_m(i)));
        let ev = sign_daily(&kp(&carrier), created_at, 1, tags, content.clone(), mk.as_ref(), DET);
        let pq_alg = pq.map(|_| Alg::MlDsa44.id().to_string());
        (ev, DailySigners { carrier_secret: hx(&carrier), pq_alg, pq_secret: pq.map(|i| hx(&xi_m(i))) })
    };
    let honest_pq = |carrier: [u8; 32], tags: Tags, alg: Alg| -> (Event, DailySigners) {
        let mk = MlDsaKey::from_xi(alg, &xi_p(alg, 0));
        let ev = sign_daily(&kp(&carrier), T0 + DAY + 3600, 1, tags, content.clone(), Some(&mk), DET);
        let sg = DailySigners { carrier_secret: hx(&carrier), pq_alg: Some(alg.id().into()), pq_secret: Some(hx(&xi_p(alg, 0))) };
        (ev, sg)
    };
    let resign = |mut ev: Event, carrier: [u8; 32]| {
        ev.resign(&kp(&carrier), DET);
        ev
    };
    let mut sunset = cfg_default();
    sunset.sunset.insert(Alg::SchnorrSecp256k1, T0 + 30 * DAY);

    let mut cases: Vec<DailyCase> = vec![];
    let mut push = |name: &'static str,
                    cfg: &Config,
                    now: u64,
                    states: &[&'static str],
                    anchors: &[(&Event, u64)],
                    ev: Event,
                    signers: Option<DailySigners>,
                    expect: &'static str,
                    stale: bool,
                    tainted: bool| {
        let anchors = anchors.iter().map(|(e, t)| (e.id.clone(), *t)).collect();
        cases.push(DailyCase {
            name,
            cfg: cfg.clone(),
            now,
            states: states.to_vec(),
            state_received_at: BTreeMap::new(),
            anchors,
            received_at: None,
            event: Ok(ev),
            signers,
            expect,
            stale,
            tainted,
            conflict: false,
        });
    };
    let c = cfg_default();
    let now = T0 + DAY;
    let stranger = test_bytes("stranger", 0);
    let carrier = test_bytes("carrier", 0);

    // Attribution.
    let (e, sg) = honest(sk_s(0), T0 + 3600, vec![pq_tag()], None);
    push("home-tagged", &c, now, &["A"], &[], e, Some(sg), "valid", false, false);
    let (e, sg) = honest(sk_s(0), T0 + 3600, vec![], None);
    push("home-untagged-legacy", &c, now, &["A"], &[], e, Some(sg), "valid", false, false);
    let (e, sg) = honest(sk_s(3), T0 + 3600, vec![], None);
    push("device-untagged", &c, now, &["A"], &[], e, Some(sg), "not_pq", false, false);
    let (e, sg) = honest(test_bytes("mirror", 0), T0 + 3600, vec![], None);
    push("mirror-host-untagged", &c, now, &["A", "A-mirror"], &[], e, Some(sg), "not_pq", false, false);
    let (e, sg) = honest(stranger, T0 + 3600, vec![], None);
    push("stranger-untagged", &c, now, &["A"], &[], e, Some(sg), "not_pq", false, false);
    let b_home = npub(&host_secret(&ids.b.pq_seed, 0).unwrap());
    let (e, sg) = honest(sk_s(0), T0 + 3600, vec![vec![s("Q"), ids.b.pq_id_hex(), hx(&b_home)]], None);
    push("unknown-identity", &c, now, &["A"], &[], e, Some(sg), "need_state", false, false);
    let (e, sg) = honest(sk_s(3), T0 + 3600, vec![pq_tag()], None);
    push("device-tagged", &c, now, &["A"], &[], e, Some(sg), "valid", false, false);
    let (e, sg) = honest(stranger, T0 + 3600, vec![pq_tag()], None);
    push("stranger-tagged", &c, now, &["A"], &[], e, Some(sg), "invalid:not_authorized", false, false);

    // pqsig path.
    let (pq_ok, sg) = honest(sk_s(1), T0 + 3600, vec![pq_tag()], Some(0));
    push("pqsig-retired-carrier", &c, now, &["A"], &[], pq_ok.clone(), Some(sg), "valid", false, false);
    let (pq_fresh, sg) = honest(carrier, T0 + 3600, vec![pq_tag()], Some(0));
    push("pqsig-fresh-carrier", &c, now, &["A"], &[], pq_fresh.clone(), Some(sg), "valid", false, false);
    let (e, _) = honest(sk_s(0), T0 + 3600, vec![pq_tag()], Some(0));
    let bad = resign(
        {
            let mut e = e;
            let l = e.tags.len() - 1;
            e.tags[l][2] = flip_b64_char(&e.tags[l][2]);
            e
        },
        sk_s(0),
    );
    push("pqsig-bad-active-carrier-no-fallback", &c, now, &["A"], &[], bad, None, "invalid:bad_pqsig", false, false);
    let rewrapped = resign(
        {
            let mut e = pq_fresh.clone();
            e.pubkey = hx(&npub(&sk_s(1)));
            e
        },
        sk_s(1),
    );
    push("pqsig-rewrapped", &c, now, &["A"], &[], rewrapped, None, "invalid:bad_pqsig", false, false);
    let (e, sg) = honest(carrier, T0 + 3600, vec![pq_tag()], Some(9));
    push("pqsig-unknown-key-id", &c, now, &["A"], &[], e, Some(sg), "invalid:unknown_key_id", false, false);
    let s3_kid = hx(&key_id(Alg::SchnorrSecp256k1, &npub(&sk_s(3))));
    let e = resign(
        {
            let mut e = pq_fresh.clone();
            let l = e.tags.len() - 1;
            e.tags[l] = vec![s("pqsig"), s3_kid, b64(&[1u8; 64])];
            e
        },
        carrier,
    );
    push("pqsig-names-classical-key", &c, now, &["A"], &[], e, None, "invalid:pqsig_key_classical", false, false);

    // Optional algorithms (§2): verified when implemented, `unsupported` otherwise.
    let levels = &["A", "A-ml-dsa-65-87"];
    let later = T0 + 2 * DAY;
    let limited = cfg_required_only();
    let wrong_len = |mut ev: Event| {
        let l = ev.tags.len() - 1;
        ev.tags[l][2] = b64(&[1u8; 2420]); // an ML-DSA-44-sized signature
        resign(ev, carrier)
    };
    let (e65, g65) = honest_pq(carrier, vec![pq_tag()], Alg::MlDsa65);
    let (e87, g87) = honest_pq(carrier, vec![pq_tag()], Alg::MlDsa87);
    push("pqsig-ml-dsa-65", &c, later, levels, &[], e65.clone(), Some(g65.clone()), "valid", false, false);
    push("pqsig-ml-dsa-87", &c, later, levels, &[], e87.clone(), Some(g87.clone()), "valid", false, false);
    push("pqsig-ml-dsa-87-not-implemented", &limited, later, levels, &[], e87.clone(), Some(g87), "unsupported", false, false);
    let (e, g) = honest_pq(carrier, vec![pq_tag(), tag(&["ks", "0", "3"])], Alg::MlDsa65);
    push("pqsig-ml-dsa-65-not-implemented-stale", &limited, later, levels, &[], e, Some(g), "unsupported", true, false);
    push("pqsig-ml-dsa-65-wrong-length", &c, later, levels, &[], wrong_len(e65), None, "invalid:bad_pqsig", false, false);
    push("pqsig-ml-dsa-87-wrong-length", &c, later, levels, &[], wrong_len(e87.clone()), None, "invalid:bad_pqsig", false, false);
    push(
        "order-not-implemented-before-length",
        &limited,
        later,
        levels,
        &[],
        wrong_len(e87),
        None,
        "unsupported",
        false,
        false,
    );
    let e = resign(
        {
            let mut e = pq_fresh.clone();
            let l = e.tags.len() - 1;
            e.tags[l][2] = b64(&[1u8; 2419]);
            e
        },
        carrier,
    );
    push("pqsig-wrong-length", &c, now, &["A"], &[], e, None, "invalid:bad_pqsig", false, false);
    let e = resign(
        {
            let mut e = pq_fresh.clone();
            e.tags.push(tag(&["t", "x"]));
            e
        },
        carrier,
    );
    push("pqsig-not-last", &c, now, &["A"], &[], e, None, "invalid:pqsig_not_last", false, false);
    let e = resign(
        {
            let mut e = pq_fresh.clone();
            let p = e.tags.last().unwrap().clone();
            e.tags.push(p);
            e
        },
        carrier,
    );
    push("pqsig-twice", &c, now, &["A"], &[], e, None, "invalid:multiple_pqsig", false, false);
    let (e, sg) = honest(carrier, T0 + 3600, vec![], Some(0));
    push("pqsig-without-pq-id", &c, now, &["A"], &[], e, Some(sg), "invalid:pqsig_without_pq_id", false, false);
    let e = resign(
        {
            let mut e = pq_fresh.clone();
            let l = e.tags.len() - 1;
            e.tags[l][1].truncate(15);
            e
        },
        carrier,
    );
    push("pqsig-tag-malformed", &c, now, &["A"], &[], e, None, "invalid:bad_pqsig_tag", false, false);
    let e = resign(
        {
            let mut e = pq_fresh.clone();
            let l = e.tags.len() - 1;
            e.tags[l].insert(2, s("ml-dsa-44"));
            e
        },
        carrier,
    );
    push("pqsig-with-alg", &c, now, &["A"], &[], e, None, "invalid:bad_pqsig_tag", false, false);

    // Tag rules.
    let (e, sg) = honest(sk_s(0), T0 + 3600, vec![pq_tag(), pq_tag()], None);
    push("pq-id-twice", &c, now, &["A"], &[], e, Some(sg), "invalid:multiple_pq_id_tags", false, false);
    let (e, sg) = honest(sk_s(0), T0 + 3600, vec![vec![s("Q"), hx(&home), hx(&home)]], None);
    push("pq-id-on-curve", &c, now, &["A"], &[], e, Some(sg), "invalid:bad_pq_id_tag", false, false);
    let (e, sg) = honest(sk_s(0), T0 + 3600, vec![vec![s("Q"), a.pq_id_hex()]], None);
    push("pq-id-tag-without-home", &c, now, &["A"], &[], e, Some(sg), "invalid:bad_pq_id_tag", false, false);
    let (e, sg) = honest(sk_s(0), T0 + 3600, vec![vec![s("Q"), a.pq_id_hex(), hx(&off_curve("off-curve"))]], None);
    push("pq-id-tag-home-off-curve", &c, now, &["A"], &[], e, Some(sg), "invalid:bad_pq_id_tag", false, false);
    let (e, sg) = honest(sk_s(3), T0 + 3600, vec![vec![s("pq_id"), a.pq_id_hex(), hx(&home)]], None);
    push("legacy-pq-id-tag-device", &c, now, &["A"], &[], e, Some(sg), "not_pq", false, false);
    let (e, sg) = honest(carrier, T0 + 3600, vec![vec![s("pq_id"), a.pq_id_hex(), hx(&home)]], Some(0));
    push("legacy-pq-id-tag-with-pqsig", &c, now, &["A"], &[], e, Some(sg), "invalid:pqsig_without_pq_id", false, false);
    let (e, sg) = honest(sk_s(0), T0 + 3600, vec![pq_tag(), tag(&["rootsig", "AAAA"])], None);
    push("rootsig-in-daily", &c, now, &["A"], &[], e, Some(sg), "invalid:rootsig_in_daily_event", false, false);
    let e = sign_daily(&kp(&sk_s(0)), T0 + 3600, c.kind_key_state, vec![pq_tag()], content.clone(), None, DET);
    push("key-state-kind", &c, now, &["A"], &[], e, None, "invalid:wrong_kind", false, false);
    let (e, _) = honest(sk_s(0), T0 + 3600, vec![pq_tag()], None);
    let e = {
        let mut e = e;
        e.sig = flip_hex_char(&e.sig, 10);
        e
    };
    push("bad-outer-sig", &c, now, &["A"], &[], e, None, "invalid:bad_event_sig", false, false);

    // Time rules.
    let later = T0 + 100 * DAY;
    let (e, sg) = honest(sk_s(3), T0 + 90 * DAY, vec![pq_tag()], None);
    push("classical-created-at-exp", &c, later, &["A"], &[], e, Some(sg), "invalid:after_key_end", false, false);
    let (e, sg) = honest(sk_s(3), T0 + 89 * DAY, vec![pq_tag()], None);
    push("classical-expired-before-sunset", &c, later, &["A"], &[], e, Some(sg), "valid_historical", false, false);
    let (e, sg) = honest(sk_s(1), T0 - 11 * DAY, vec![pq_tag()], None);
    push("classical-retired-before", &c, now, &["A"], &[], e, Some(sg), "valid_historical", false, false);
    let (e, sg) = honest(sk_s(1), T0 - 10 * DAY, vec![pq_tag()], None);
    push("classical-retired-at", &c, now, &["A"], &[], e, Some(sg), "invalid:after_key_end", false, false);
    let (rev, sg) = honest(sk_s(2), T0 - 6 * DAY, vec![pq_tag()], None);
    push(
        "classical-revoked-unanchored",
        &c,
        now,
        &["A"],
        &[],
        rev.clone(),
        Some(sg.clone()),
        "unverified",
        false,
        false,
    );
    push(
        "classical-revoked-anchored",
        &c,
        now,
        &["A"],
        &[(&rev, T0 - 6 * DAY + 600)],
        rev.clone(),
        Some(sg.clone()),
        "valid_historical",
        false,
        false,
    );
    push(
        "classical-revoked-anchor-too-late",
        &c,
        now,
        &["A"],
        &[(&rev, T0 - 5 * DAY)],
        rev.clone(),
        Some(sg),
        "unverified",
        false,
        false,
    );
    let (sn, sg) = honest(sk_s(0), T0 + DAY, vec![pq_tag()], None);
    push(
        "past-sunset-unanchored",
        &sunset,
        T0 + 40 * DAY,
        &["A"],
        &[],
        sn.clone(),
        Some(sg.clone()),
        "unverified",
        false,
        false,
    );
    push(
        "past-sunset-anchored",
        &sunset,
        T0 + 40 * DAY,
        &["A"],
        &[(&sn, T0 + 2 * DAY)],
        sn.clone(),
        Some(sg.clone()),
        "valid_historical",
        false,
        false,
    );
    push("before-sunset", &sunset, T0 + 10 * DAY, &["A"], &[], sn, Some(sg), "valid", false, false);
    let (e, sg) = honest(sk_s(0), T0 + 30 * DAY, vec![pq_tag()], None);
    push("created-at-sunset", &sunset, T0 + 40 * DAY, &["A"], &[], e, Some(sg), "invalid:after_key_end", false, false);

    // Rule 2 after the sunset: the home copy must be anchored before the sunset (§10.1).
    // `u` is S0's untagged note; S0's T_end is the sunset (T0 + 30 days), so after it the note
    // itself needs an anchor too (step 5).
    let (u, ug) = honest(sk_s(0), T0 + 3600, vec![], None);
    let after = T0 + 40 * DAY;
    let (st, u_anchor) = (&states, (&u, T0 + 7200));
    let early = |name: &str| (&st[name], T0 + DAY);
    let mut post = |name: &'static str, now: u64, keys: &[&'static str], anchors: &[(&Event, u64)], expect: &'static str| {
        push(name, &sunset, now, keys, anchors, u.clone(), Some(ug.clone()), expect, false, false)
    };
    post("post-sunset-home-anchored", after, &["A"], &[early("A"), u_anchor], "valid_historical");
    post("post-sunset-home-anchored-note-unanchored", after, &["A"], &[early("A")], "unverified");
    post("post-sunset-home-not-anchored", after, &["A"], &[u_anchor], "not_pq");
    post(
        "post-sunset-home-anchored-at-sunset",
        after,
        &["A"],
        &[(&st["A"], T0 + 30 * DAY), u_anchor],
        "not_pq",
    );
    post("post-sunset-mirror-anchored", after, &["A", "A-mirror"], &[early("A-mirror"), u_anchor], "not_pq");
    post(
        "post-sunset-older-home-copy-anchored",
        after,
        &["A", "A-home-retired"],
        &[early("A"), u_anchor],
        "valid_historical",
    );
    post(
        "post-sunset-forged-home-copy",
        after,
        &["A", "C-forged-S0-home"],
        &[early("A"), u_anchor],
        "valid_historical",
    );
    post("post-sunset-forged-home-copy-only", after, &["C-forged-S0-home"], &[u_anchor], "not_pq");
    // Before the sunset both A and C qualify, and earliest claim wins: A is anchored at
    // T0 + DAY while C is unanchored (receipt = now = T0 + 10*DAY), so A wins with conflict.
    post("pre-sunset-home-not-anchored", T0 + 10 * DAY, &["A"], &[], "valid");
    // The anchored copy arrives after a newer state, so S3 ignores it; it still counts.
    post(
        "post-sunset-older-home-copy-offered-late",
        after,
        &["A-ml-dsa-65-87", "A"],
        &[early("A"), u_anchor],
        "valid_historical",
    );
    // `now` exactly at the sunset: the anchor is already required.
    post("at-sunset-home-not-anchored", T0 + 30 * DAY, &["A"], &[u_anchor], "not_pq");
    // A sunset configured for a PQ algorithm is ignored: no anchor needed.
    let mut pq_sunset = cfg_default();
    pq_sunset.sunset.insert(Alg::MlDsa44, T0 + 5 * DAY);
    push("pq-sunset-ignored-for-home-binding", &pq_sunset, T0 + 10 * DAY, &["A"], &[], u.clone(), Some(ug.clone()), "valid", false, false);
    // Home moved to a new key. Only a copy under the key that signed the event counts, so the
    // old home's anchored copy doesn't bind the new home's events.
    let (mv, mvg) = honest(new_home, T0 + DAY + 3600, vec![], None);
    let mv_anchor = (&mv, T0 + DAY + 7200);
    push(
        "post-sunset-moved-home-not-anchored",
        &sunset,
        after,
        &["A", "A-home-moved"],
        &[early("A"), mv_anchor],
        mv.clone(),
        Some(mvg.clone()),
        "not_pq",
        false,
        false,
    );
    push(
        "post-sunset-moved-home-anchored",
        &sunset,
        after,
        &["A", "A-home-moved"],
        &[(&states["A-home-moved"], T0 + 2 * DAY), mv_anchor],
        mv.clone(),
        Some(mvg),
        "valid_historical",
        false,
        false,
    );
    let (e, sg) = honest(carrier, T0 - 11 * DAY, vec![pq_tag()], Some(1));
    push("pq-retired-unanchored", &c, now, &["A"], &[], e, Some(sg), "valid_historical", false, false);
    let (e, sg) = honest(carrier, T0 - 6 * DAY, vec![pq_tag()], Some(2));
    push("pq-revoked-unanchored", &c, now, &["A"], &[], e, Some(sg), "unverified", false, false);

    // Flags.
    let (e, sg) = honest(sk_s(0), T0 + 3600, vec![pq_tag(), tag(&["ks", "0", "2"])], None);
    push("ks-newer", &c, now, &["A"], &[], e, Some(sg), "valid", true, false);
    let (e, sg) = honest(sk_s(0), T0 + 3600, vec![pq_tag(), tag(&["ks", "0", "1"])], None);
    push("ks-current", &c, now, &["A"], &[], e, Some(sg), "valid", false, false);
    let (e, sg) = honest(sk_s(0), T0 + 3600, vec![pq_tag(), tag(&["ks", "0", "02"])], None);
    push("ks-malformed-ignored", &c, now, &["A"], &[], e, Some(sg), "valid", false, false);
    let (e, sg) = honest(sk_s(0), T0 + 3600, vec![pq_tag()], None);
    push("tainted-identity", &c, now, &["A", "A-fork"], &[], e, Some(sg), "valid", false, true);
    let (e, sg) = honest(sk_s(0), T0 + 3600, vec![pq_tag(), tag(&["ks", "0", "2", "x"])], None);
    push("ks-four-elements-ignored", &c, now, &["A"], &[], e, Some(sg), "valid", false, false);
    let (e, sg) = honest(stranger, T0 + 3600, vec![pq_tag(), tag(&["ks", "0", "2"])], None);
    push("flags-on-invalid", &c, now, &["A"], &[], e, Some(sg), "invalid:not_authorized", true, false);
    let (e, sg) = honest(sk_s(3), T0 + 90 * DAY, vec![pq_tag()], None);
    push("tainted-on-invalid", &c, later, &["A", "A-fork"], &[], e, Some(sg), "invalid:after_key_end", false, true);

    // Attribution rule 2 goes through `home` only (§10.1): hosting a copy of the state binds nothing.
    let (e, sg) = honest(sk_s(3), T0 + 3600, vec![], None);
    push("device-hosting-copy-untagged", &c, now, &["A", "A-host-S3"], &[], e, Some(sg), "not_pq", false, false);
    let (e, sg) = honest(sk_s(1), T0 - 11 * DAY, vec![], None);
    push("retired-host-untagged", &c, now, &["A", "A-host-S1"], &[], e, Some(sg), "not_pq", false, false);
    let (e, sg) = honest(sk_s(0), T0, vec![], None);
    push("home-retired-untagged", &c, now, &["A-home-retired"], &[], e, Some(sg), "valid_historical", false, false);
    let (e, sg) = honest(sk_s(0), T0 + DAY, vec![], None);
    push(
        "home-retired-untagged-at",
        &c,
        now,
        &["A-home-retired"],
        &[],
        e,
        Some(sg),
        "invalid:after_key_end",
        false,
        false,
    );

    // Rule 2 needs the home key's consent: a copy of the current state under home (`home_seen`).
    let (untagged, sg) = honest(sk_s(0), T0 + 3600, vec![], None);
    let u = || (untagged.clone(), Some(sg.clone()));
    let (e, g) = u();
    push("home-copy-not-seen", &c, now, &["A-mirror"], &[], e, g, "not_pq", false, false);
    let (e, g) = u();
    push("home-copy-seen-as-duplicate", &c, now, &["A-mirror", "A"], &[], e, g, "valid", false, false);
    let (e, g) = u();
    push("newer-state-mirrored-same-home", &c, now, &["A", "A-next-mirror"], &[], e, g, "valid", false, false);
    let (e, g) = u();
    push("two-mirrors-no-home-copy", &c, now, &["A-mirror", "A-host-S3"], &[], e, g, "not_pq", false, false);
    let (e, g) = u();
    push("hot-key-copy-is-not-home", &c, now, &["A-host-S3"], &[], e, g, "not_pq", false, false);
    let (e, g) = u();
    push("home-copy-of-fork", &c, now, &["A-mirror", "A-fork"], &[], e, g, "valid", false, true);
    let (e, g) = u();
    push("home-copy-of-older-state", &c, now, &["A-next-mirror", "A"], &[], e, g, "valid", false, false);
    let (e, g) = u();
    push("home-copy-dropping-revocation", &c, now, &["A-mirror", "A-unrevokes-S2"], &[], e, g, "valid", false, false);
    let (e, g) = honest(new_home, T0 + 3600, vec![], None);
    push("moved-home-only-mirrored", &c, now, &["A", "A-home-moved-mirror"], &[], e, Some(g), "not_pq", false, false);
    let (e, g) = honest(new_home, T0 + 3600, vec![], None);
    push("moved-home-copy", &c, now, &["A", "A-home-moved"], &[], e, Some(g), "valid", false, false);
    let (e, g) = u();
    push(
        "newer-home-copy-after-mirror",
        &c,
        now,
        &["A-mirror", "A-home-retired"],
        &[],
        e,
        g,
        "valid_historical",
        false,
        false,
    );
    let (e, g) = u();
    push(
        "foreign-identity-two-copies",
        &c,
        now,
        &["M-claims-S0", "M-claims-S0-copy"],
        &[],
        e,
        g,
        "not_pq",
        false,
        false,
    );
    let (e, g) = u();
    push("foreign-identity-revokes-home", &c, now, &["M-claims-S0"], &[], e, g, "not_pq", false, false);
    let (e, g) = u();
    push("foreign-identity-loses-to-consented", &c, now, &["M-claims-S0", "A"], &[], e, g, "valid", false, false);
    let (e, g) = honest(unlisted, T0 + 3600, vec![], None);
    push("home-not-hot-untagged", &c, now, &["A-home-unlisted"], &[], e, Some(g), "not_pq", false, false);

    // A sunset configured for a post-quantum algorithm is ignored.
    let mut pq_sunset = cfg_default();
    pq_sunset.sunset.insert(Alg::MlDsa44, T0);
    let (e, sg) = honest(carrier, T0 + 3600, vec![pq_tag()], Some(0));
    push("pq-sunset-ignored", &pq_sunset, now, &["A"], &[], e, Some(sg), "valid", false, false);

    // Two faults each: the expected code pins the order of step 2 (§10.2).
    let rs = || tag(&["rootsig", "AAAA"]);
    let (e, sg) = honest(sk_s(0), T0 + 3600, vec![pq_tag(), pq_tag(), rs()], None);
    push(
        "order-rootsig-before-pq-id",
        &c,
        now,
        &["A"],
        &[],
        e,
        Some(sg),
        "invalid:rootsig_in_daily_event",
        false,
        false,
    );
    let e = resign(
        {
            let mut e = pq_fresh.clone();
            e.tags.insert(0, pq_tag());
            e.tags.push(tag(&["t", "x"]));
            e
        },
        carrier,
    );
    push("order-pq-id-count-before-pqsig", &c, now, &["A"], &[], e, None, "invalid:multiple_pq_id_tags", false, false);
    let e = resign(
        {
            let mut e = pq_fresh.clone();
            e.tags[0].truncate(2);
            let p = e.tags.last().unwrap().clone();
            e.tags.push(p);
            e
        },
        carrier,
    );
    push("order-pq-id-shape-before-pqsig", &c, now, &["A"], &[], e, None, "invalid:bad_pq_id_tag", false, false);
    let (e, _) = honest(carrier, T0 + 3600, vec![], Some(0));
    let e = resign(
        {
            let mut e = e;
            e.tags.push(tag(&["t", "x"]));
            e
        },
        carrier,
    );
    push("order-not-last-before-without-pq-id", &c, now, &["A"], &[], e, None, "invalid:pqsig_not_last", false, false);
    let (e, _) = honest(carrier, T0 + 3600, vec![], Some(0));
    let e = resign(
        {
            let mut e = e;
            let l = e.tags.len() - 1;
            e.tags[l][1].truncate(15);
            e
        },
        carrier,
    );
    push(
        "order-without-pq-id-before-malformed",
        &c,
        now,
        &["A"],
        &[],
        e,
        None,
        "invalid:pqsig_without_pq_id",
        false,
        false,
    );

    // Raw JSON.
    let (e, _) = honest(sk_s(0), T0 + 3600, vec![pq_tag()], None);
    let raw = e.to_json().replacen("\"gm", "\"\\udc00gm", 1);
    cases.push(DailyCase {
        name: "lone-surrogate",
        cfg: c.clone(),
        now,
        states: vec!["A"],
        state_received_at: BTreeMap::new(),
        anchors: BTreeMap::new(),
        received_at: None,
        event: Err(raw),
        signers: None,
        expect: "invalid:bad_event_json",
        stale: false,
        tainted: false,
        conflict: false,
    });

    // v0.5 pre-sunset conflicting claim (A anchored earlier than C's receipt = now).
    let (e, g) = u();
    cases.push(DailyCase {
        name: "pre-sunset-forged-home-copy",
        cfg: sunset.clone(),
        now: T0 + 10 * DAY,
        states: vec!["A", "C-forged-S0-home"],
        state_received_at: BTreeMap::new(),
        anchors: BTreeMap::from([(states["A"].id.clone(), T0 + DAY)]),
        received_at: None,
        event: Ok(e),
        signers: g,
        expect: "valid",
        stale: false,
        tainted: false,
        conflict: true,
    });

    // v0.5 bindings: moving home keeps binding while old npub is listed; dropping retired entry releases it.
    let (e, g) = honest(sk_s(0), T0 + DAY, vec![], None);
    cases.push(DailyCase {
        name: "moved-home-revoked-old-npub-after",
        cfg: c.clone(),
        now: T0 + 2 * DAY,
        states: vec!["A", "A-home-moved-s0-revoked"],
        state_received_at: BTreeMap::new(),
        anchors: BTreeMap::new(),
        received_at: None,
        event: Ok(e),
        signers: Some(g),
        expect: "invalid:after_key_end",
        stale: false,
        tainted: false,
        conflict: false,
    });
    let (e, g) = honest(sk_s(0), T0 + 3600, vec![], None);
    cases.push(DailyCase {
        name: "moved-home-revoked-old-npub-before-unanchored",
        cfg: c.clone(),
        now: T0 + 2 * DAY,
        states: vec!["A", "A-home-moved-s0-revoked"],
        state_received_at: BTreeMap::new(),
        anchors: BTreeMap::new(),
        received_at: None,
        event: Ok(e.clone()),
        signers: Some(g.clone()),
        expect: "unverified",
        stale: false,
        tainted: false,
        conflict: false,
    });
    cases.push(DailyCase {
        name: "moved-home-revoked-old-npub-before-received",
        cfg: c.clone(),
        now: T0 + 2 * DAY,
        states: vec!["A", "A-home-moved-s0-revoked"],
        state_received_at: BTreeMap::new(),
        anchors: BTreeMap::new(),
        received_at: Some(T0 + 3600),
        event: Ok(e),
        signers: Some(g),
        expect: "valid_historical",
        stale: false,
        tainted: false,
        conflict: false,
    });
    let (e, g) = u();
    cases.push(DailyCase {
        name: "moved-home-old-npub-dropped",
        cfg: c.clone(),
        now: T0 + 2 * DAY,
        states: vec!["A", "A-home-moved-s0-dropped"],
        state_received_at: BTreeMap::new(),
        anchors: BTreeMap::new(),
        received_at: None,
        event: Ok(e),
        signers: g,
        expect: "not_pq",
        stale: false,
        tainted: false,
        conflict: false,
    });

    // v0.5 conflicting claims: earliest provable claim time wins (OTS or receipt); tie -> smallest pq_id.
    let mut push_claim = |name: &'static str,
                          st_list: &[&'static str],
                          st_rcpt: &[(&str, u64)],
                          anchors: &[(&Event, u64)],
                          expect: &'static str| {
        let (e, g) = u();
        cases.push(DailyCase {
            name,
            cfg: c.clone(),
            now,
            states: st_list.to_vec(),
            state_received_at: st_rcpt.iter().map(|(k, t)| (s(k), *t)).collect(),
            anchors: anchors.iter().map(|(ev, t)| (ev.id.clone(), *t)).collect(),
            received_at: None,
            event: Ok(e),
            signers: g,
            expect,
            stale: false,
            tainted: false,
            conflict: true,
        });
    };
    push_claim(
        "thief-smaller-pq-id-later-claim",
        &["A", "C-forged-S0-home"],
        &[("A", T0 + 100), ("C-forged-S0-home", T0 + 200)],
        &[],
        "valid",
    );
    push_claim(
        "thief-smaller-pq-id-later-claim-reversed",
        &["C-forged-S0-home", "A"],
        &[("A", T0 + 100), ("C-forged-S0-home", T0 + 200)],
        &[],
        "valid",
    );
    push_claim(
        "claim-anchor-vs-anchor",
        &["C-forged-S0-home", "A"],
        &[],
        &[(&states["A"], T0 + 100), (&states["C-forged-S0-home"], T0 + 200)],
        "valid",
    );
    push_claim(
        "claim-receipt-vs-anchor",
        &["A", "C-forged-S0-home"],
        &[("A", T0 + 100)],
        &[(&states["C-forged-S0-home"], T0 + 200)],
        "valid",
    );
    push_claim(
        "claim-exact-tie",
        &["A", "C-forged-S0-home"],
        &[],
        &[(&states["A"], T0 + 100), (&states["C-forged-S0-home"], T0 + 100)],
        "invalid:after_key_end",
    );
    push_claim(
        "claim-thief-received-first-owner-anchored",
        &["C-forged-S0-home", "A"],
        &[("C-forged-S0-home", T0 + 200), ("A", T0 + 300)],
        &[(&states["A"], T0 + 100)],
        "valid",
    );
    push_claim(
        "claim-thief-backdated-created-at-loses-to-receipt",
        &["C-backdated-S0-home", "A"],
        &[("A", T0 + 100), ("C-backdated-S0-home", T0 + 200)],
        &[],
        "valid",
    );

    // v0.5 receipt anchors on daily events from a revoked key (revoked_at = T0 - 5*DAY).
    let (rev_r, rev_sg) = honest(sk_s(2), T0 - 6 * DAY, vec![pq_tag()], None);
    for (name, rcpt, expect) in [
        ("classical-revoked-received-before", T0 - 5 * DAY - 1, "valid_historical"),
        ("classical-revoked-received-at", T0 - 5 * DAY, "unverified"),
        ("classical-revoked-received-after", T0 - 5 * DAY + 1, "unverified"),
    ] {
        cases.push(DailyCase {
            name,
            cfg: c.clone(),
            now,
            states: vec!["A"],
            state_received_at: BTreeMap::new(),
            anchors: BTreeMap::new(),
            received_at: Some(rcpt),
            event: Ok(rev_r.clone()),
            signers: Some(rev_sg.clone()),
            expect,
            stale: false,
            tainted: false,
            conflict: false,
        });
    }

    let out: Vec<Value> = cases
        .iter()
        .map(|dc| {
            let mut tr = Tracker::new(dc.cfg.clone());
            for st in &dc.states {
                let rcpt = dc.state_received_at.get(*st).copied().unwrap_or(dc.now);
                let r = tr.offer(&states[st], rcpt).as_string();
                assert!(!r.starts_with("rejected"), "{}: state {st}: {r}", dc.name);
            }
            let (outcome, stale, tainted, conflict) = match &dc.event {
                Ok(ev) => {
                    let r = verify_daily(ev, dc.now, dc.received_at, &tr, &Anchors(dc.anchors.clone()));
                    if let Some(sg) = &dc.signers {
                        assert_eq!(&sg.rebuild(ev), ev, "{}: rebuild", dc.name);
                    }
                    (r.outcome.as_string(), r.stale, r.tainted, r.conflict)
                }
                Err(raw) => (format!("invalid:{}", Event::from_json(raw).unwrap_err()), false, false, false),
            };
            assert_eq!(
                (outcome.as_str(), stale, tainted, conflict),
                (dc.expect, dc.stale, dc.tainted, dc.conflict),
                "daily {}",
                dc.name
            );
            let mut v = json!({
                "name": dc.name, "config": cfg_json(&dc.cfg), "now": dc.now, "key_states": dc.states,
                "anchors": dc.anchors, "signers": dc.signers,
                "outcome": outcome, "stale": stale, "tainted": tainted, "conflict": conflict,
            });
            let o = v.as_object_mut().unwrap();
            if !dc.state_received_at.is_empty() {
                o.insert(s("key_state_received_at"), json!(dc.state_received_at));
            }
            if let Some(r) = dc.received_at {
                o.insert(s("received_at"), json!(r));
            }
            match &dc.event {
                Ok(ev) => o.insert(s("event"), serde_json::to_value(ev).unwrap()),
                Err(raw) => o.insert(s("event_json"), json!(raw)),
            };
            v
        })
        .collect();
    let states_json: BTreeMap<&str, Value> =
        states.iter().map(|(k, v)| (*k, serde_json::to_value(v).unwrap())).collect();
    let inputs: BTreeMap<&str, &StateInput> = named.into_iter().map(|(n, i, _)| (n, i)).collect();
    json!({ "key_states": states_json, "key_state_inputs": inputs, "cases": out })
}

fn nip44_v3(ids: &Ids) -> Value {
    let padded_len: Vec<Value> = [1u64, 16, 32, 33, 64, 65, 256, 257, 65535, 65536, 65537]
        .into_iter()
        .map(|n| json!([n, nip44v3::calc_padded_len(n)]))
        .collect();

    let kem_a0 = kem_seed(&ids.a.pq_seed, 0);
    let kem_b0 = kem_seed(&ids.b.pq_seed, 0);
    let pk_a0 = x_wing_public(&kem_a0);

    let eseed = |i: u32| -> [u8; 64] {
        let mut e = [0u8; 64];
        e[..32].copy_from_slice(&test_bytes("nip44v3-eseed-a", i));
        e[32..].copy_from_slice(&test_bytes("nip44v3-eseed-b", i));
        e
    };
    let nonce = |i: u32| test_bytes("nip44v3-nonce", i);

    let seal_sample = r#"{"id":"0000000000000000000000000000000000000000000000000000000000000000","pubkey":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","created_at":1800000000,"kind":13,"tags":[],"content":"gm","sig":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#;
    let short_cases = [
        ("minimal-1-byte", "a", 0u32),
        ("utf8-dm", "gm ☕ \"pq\"\n", 1u32),
        ("nip59-seal-json", seal_sample, 2u32),
        ("bucket-boundary-32", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 3u32),
        ("bucket-boundary-33", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 4u32),
    ];
    let valid: Vec<Value> = short_cases
        .into_iter()
        .map(|(name, pt, i)| {
            let es = eseed(i);
            let n = nonce(i);
            let payload = nip44v3::encrypt_deterministic(pt, &pk_a0, &es, &n).unwrap();
            assert_eq!(nip44v3::decrypt(&payload, &kem_a0).unwrap(), pt, "nip44v3 {name}");
            json!({
                "name": name,
                "recipient_seed": hx(&kem_a0),
                "recipient_pk": hx(&pk_a0),
                "eseed": hx(&es),
                "nonce": hx(&n),
                "plaintext": pt,
                "payload": payload,
            })
        })
        .collect();

    let valid_long: Vec<Value> = [(65535usize, 10u32), (65536, 11), (65537, 12)]
        .into_iter()
        .map(|(len, i)| {
            let pt = "a".repeat(len);
            let es = eseed(i);
            let n = nonce(i);
            let payload = nip44v3::encrypt_deterministic(&pt, &pk_a0, &es, &n).unwrap();
            assert_eq!(nip44v3::decrypt(&payload, &kem_a0).unwrap(), pt, "nip44v3 long {len}");
            json!({
                "name": format!("extended-prefix-{len}"),
                "recipient_seed": hx(&kem_a0),
                "recipient_pk": hx(&pk_a0),
                "eseed": hx(&es),
                "nonce": hx(&n),
                "plaintext_len": len,
                "plaintext_char": "a",
                "payload_sha256": hx(&sha256(payload.as_bytes())),
            })
        })
        .collect();

    let base_payload = nip44v3::encrypt_deterministic("hello", &pk_a0, &eseed(99), &nonce(99)).unwrap();
    let base_raw = nostr_pq::encoding::b64_canonical(&base_payload).unwrap();
    let flip = |idx: usize| -> String {
        let mut r = base_raw.clone();
        r[idx] ^= 0x01;
        b64(&r)
    };
    let mut wrong_ver = base_raw.clone();
    wrong_ver[0] = 0x02;

    let inv_cases: Vec<(&str, String, [u8; 32], &str)> = vec![
        ("empty", s(""), kem_a0, "unknown_version"),
        ("hash-prefix", s("#future"), kem_a0, "unknown_version"),
        ("too-short-b64", s("AAAA"), kem_a0, "invalid_payload"),
        ("non-canonical-b64", format!("{base_payload} "), kem_a0, "invalid_payload"),
        ("version-2", b64(&wrong_ver), kem_a0, "unknown_version"),
        ("tampered-kem-ct", flip(10), kem_a0, "invalid_mac"),
        ("tampered-nonce", flip(1 + nip44v3::CT_LEN + 5), kem_a0, "invalid_mac"),
        ("tampered-ciphertext", flip(1 + nip44v3::CT_LEN + nip44v3::NONCE_LEN + 2), kem_a0, "invalid_mac"),
        ("tampered-mac", flip(base_raw.len() - 1), kem_a0, "invalid_mac"),
        ("wrong-recipient", base_payload, kem_b0, "invalid_mac"),
    ];
    let invalid_decrypt: Vec<Value> = inv_cases
        .into_iter()
        .map(|(name, payload, seed, expect)| {
            let err = nip44v3::decrypt(&payload, &seed).unwrap_err().to_string();
            assert_eq!(err, expect, "nip44v3 invalid {name}");
            json!({ "name": name, "recipient_seed": hx(&seed), "payload": payload, "error": expect })
        })
        .collect();

    json!({
        "padded_len": padded_len,
        "valid": valid,
        "valid_long": valid_long,
        "invalid_decrypt": invalid_decrypt,
    })
}
