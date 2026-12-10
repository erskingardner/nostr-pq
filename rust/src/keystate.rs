//! Key-state events: model, construction (wire §7, §12) and stateless validation (§9.1).

use crate::alg::{self, Alg};
use crate::code::Code;
use crate::consts::{Config, MAX_CLASSICAL_EXP, MAX_HOT_KEYS, MAX_ROOT_EPOCH, VERSION_TAG, label};
use crate::crypto::{Randomness, RootKey, is_valid_xonly, slh_dsa_verify};
use crate::encoding::{b64, b64_exact, decimal, hex_exact, hex8, hex32};
use crate::event::{Event, Tags};
use crate::framing::h;
use crate::identity::{PubKey, check_identity};
use crate::transcript::{Purpose, digest, message};
use secp256k1::Keypair;
use std::collections::BTreeMap;

/// `key_id = H("nostr-pq-v1/key-id", alg, pk)[0:8]` (§6).
pub fn key_id(alg: Alg, pk: &[u8]) -> [u8; 8] {
    h(label::KEY_ID, &[alg.id().as_bytes(), pk])[..8].try_into().unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Active { exp: Option<u64> },
    Retired { at: u64 },
    Revoked { at: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotKey {
    pub alg: Alg,
    pub pk: Vec<u8>,
    pub status: Status,
}

impl HotKey {
    pub fn key_id(&self) -> [u8; 8] {
        key_id(self.alg, &self.pk)
    }

    /// `T_end(K)` (§7.4); `None` means +∞. Sunsets apply to classical algorithms only.
    pub fn t_end(&self, sunset: &BTreeMap<Alg, u64>) -> Option<u64> {
        let own = match self.status {
            Status::Active { exp } => exp,
            Status::Retired { at } | Status::Revoked { at } => Some(at),
        };
        let sunset = sunset.get(&self.alg).copied().filter(|_| self.alg.is_classical());
        [own, sunset].into_iter().flatten().min()
    }

    fn tag(&self) -> Vec<String> {
        let mut t = vec!["hot".into(), hex::encode(self.key_id()), self.alg.id().into(), b64(&self.pk)];
        match self.status {
            Status::Active { exp: None } => t.push("active".into()),
            Status::Active { exp: Some(x) } => t.extend(["active".into(), x.to_string()]),
            Status::Retired { at } => t.extend(["retired".into(), at.to_string()]),
            Status::Revoked { at } => t.extend(["revoked".into(), at.to_string()]),
        }
        t
    }
}

/// Everything a key-state says, independent of which host published it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyState {
    pub pq_id: [u8; 32],
    pub nonce: u8,
    pub root_epoch: u64,
    pub seq: u64,
    /// `R_0 … R_{e−1}`.
    pub past_roots: Vec<PubKey>,
    /// `R_e`.
    pub root: PubKey,
    /// `next_e`.
    pub next_root: [u8; 32],
    pub home: [u8; 32],
    pub kem: Option<Vec<u8>>,
    pub hot_min: Option<Alg>,
    pub hot: Vec<HotKey>,
}

impl KeyState {
    /// The canonical tags of §7.2, without `rootsig`. Hot entries are sorted by `key_id`.
    pub fn tags(&self) -> Tags {
        let s = |x: &str| x.to_string();
        let mut tags: Tags = vec![
            vec![s("v"), s(VERSION_TAG)],
            vec![s("pq_id"), hex::encode(self.pq_id), hex::encode([self.nonce])],
            vec![s("root_epoch"), self.root_epoch.to_string()],
            vec![s("seq"), self.seq.to_string()],
        ];
        for (j, r) in self.past_roots.iter().enumerate() {
            tags.push(vec![s("past_root"), j.to_string(), s(r.alg.id()), b64(&r.pk)]);
        }
        tags.push(vec![s("root"), s(self.root.alg.id()), b64(&self.root.pk)]);
        tags.push(vec![s("next_root"), hex::encode(self.next_root)]);
        tags.push(vec![s("home"), hex::encode(self.home)]);
        if let Some(kem) = &self.kem {
            tags.push(vec![s("kem"), s(Alg::XWing.id()), b64(kem)]);
        }
        if let Some(a) = self.hot_min {
            tags.push(vec![s("hot_min"), s(a.id())]);
        }
        let mut hot = self.hot.clone();
        hot.sort_by_key(|k| k.key_id());
        tags.extend(hot.iter().map(HotKey::tag));
        tags
    }

    /// `R_0 … R_e`.
    pub fn roots(&self) -> Vec<PubKey> {
        let mut r = self.past_roots.clone();
        r.push(self.root.clone());
        r
    }

    /// Sign with the current root and publish under `host` (§7, §8.1).
    pub fn sign(&self, cfg: &Config, created_at: u64, root: &RootKey, host: &Keypair, rnd: Randomness) -> Event {
        let mut tags = self.tags();
        tags.push(rootsig_tag(&tags, &hex::encode(self.pq_id), created_at, cfg.kind_key_state, root, rnd));
        Event::sign(host, created_at, cfg.kind_key_state, tags, String::new(), rnd)
    }
}

/// `["rootsig", alg, b64(sig)]` over `tags` (any `rootsig`/`pqsig` in them is ignored).
pub fn rootsig_tag(
    tags: &Tags,
    pq_id_hex: &str,
    created_at: u64,
    kind: u64,
    root: &RootKey,
    rnd: Randomness,
) -> Vec<String> {
    let d = digest(pq_id_hex, created_at, kind, tags, "");
    let sig = root.sign(&message(Purpose::Root, Alg::SlhDsaSha2_256s, None, &d), rnd);
    vec!["rootsig".into(), Alg::SlhDsaSha2_256s.id().into(), b64(&sig)]
}

/// A key-state that passed §9.1.
#[derive(Clone, Debug)]
pub struct Verified {
    pub state: KeyState,
    pub created_at: u64,
    /// The `rootsig` transcript digest `D`, compared for fork detection.
    pub digest: [u8; 32],
    /// The outer `pubkey` this copy was published under.
    pub host: [u8; 32],
}

/// Stateless validation (§9.1). Returns the first failing check's code.
pub fn verify_key_state(ev: &Event, cfg: &Config) -> Result<Verified, Code> {
    // Step 1: NIP-01.
    ev.check_nip01()?;
    // Step 2: kind and content.
    if ev.kind != cfg.kind_key_state {
        return Err(Code::WrongKind);
    }
    if !ev.content.is_empty() {
        return Err(Code::BadContent);
    }
    // Step 3: tag structure, then each tag's values in order.
    check_grammar(&ev.tags)?;
    let (state, hot_raw, rootsig) = parse_values(&ev.tags)?;
    // Step 4: hot entries.
    let state = check_hot(state, &hot_raw, ev.created_at, cfg)?;
    // Step 5: identity.
    check_identity(&state.pq_id, state.nonce, &state.roots(), &state.next_root)?;
    // Step 6: root signature.
    let d = digest(&hex::encode(state.pq_id), ev.created_at, ev.kind, &ev.tags, &ev.content);
    let m = message(Purpose::Root, state.root.alg, None, &d);
    if !slh_dsa_verify(&state.root.pk, &m, &rootsig) {
        return Err(Code::BadRootsig);
    }
    Ok(Verified { state, created_at: ev.created_at, digest: d, host: ev.pubkey_bytes() })
}

/// Tag names in canonical order with their cardinalities (§7.2), and element counts.
fn check_grammar(tags: &Tags) -> Result<(), Code> {
    const ORDER: &[(&str, usize, usize)] = &[
        ("v", 1, 1),
        ("pq_id", 1, 1),
        ("root_epoch", 1, 1),
        ("seq", 1, 1),
        ("past_root", 0, MAX_ROOT_EPOCH as usize),
        ("root", 1, 1),
        ("next_root", 1, 1),
        ("home", 1, 1),
        ("kem", 0, 1),
        ("hot_min", 0, 1),
        ("hot", 0, MAX_HOT_KEYS),
        ("rootsig", 1, 1),
    ];
    let mut i = 0;
    for &(name, min, max) in ORDER {
        let start = i;
        while i < tags.len() && i - start < max && tags[i][0] == name {
            i += 1;
        }
        if i - start < min {
            return Err(Code::BadTagStructure);
        }
    }
    if i != tags.len() {
        return Err(Code::BadTagStructure);
    }
    let arity_ok = tags.iter().all(|t| match t[0].as_str() {
        "v" | "root_epoch" | "seq" | "next_root" | "home" | "hot_min" => t.len() == 2,
        "pq_id" | "root" | "kem" | "rootsig" => t.len() == 3,
        "past_root" => t.len() == 4,
        "hot" => t.len() == 5 || t.len() == 6,
        _ => false,
    });
    if arity_ok { Ok(()) } else { Err(Code::BadTagStructure) }
}

/// A `hot` tag after step 3: encodings checked, status not yet interpreted.
struct HotRaw<'a> {
    key_id: [u8; 8],
    alg: Alg,
    pk: Vec<u8>,
    status: &'a str,
    time: Option<u64>,
}

/// Step 3, values: walks the (already well-formed) tag list in order.
fn parse_values(tags: &Tags) -> Result<(KeyState, Vec<HotRaw<'_>>, Vec<u8>), Code> {
    use Code::{BadEncoding as Enc, BadTagStructure as Structure, UnsupportedAlg as Unsupported};
    let mut it = tags.iter().peekable();
    let mut next = || it.next().expect("grammar checked");

    if next()[1] != VERSION_TAG {
        return Err(Code::BadVersion);
    }
    let t = next();
    let pq_id = hex32(&t[1]).ok_or(Enc)?;
    let nonce = hex_exact(&t[2], 1).ok_or(Enc)?[0];
    let root_epoch = decimal(&next()[1]).ok_or(Enc)?;
    let past_count = tags.iter().filter(|t| t[0] == "past_root").count() as u64;
    if root_epoch > MAX_ROOT_EPOCH || root_epoch != past_count {
        return Err(Structure);
    }
    let seq = decimal(&next()[1]).ok_or(Enc)?;
    let root_pk = |alg: &str, pk: &str| -> Result<PubKey, Code> {
        let alg = alg::in_slot(alg, alg::ROOT_ALGS).ok_or(Unsupported)?;
        Ok(PubKey { alg, pk: b64_exact(pk, alg.pk_len()).ok_or(Enc)? })
    };
    let mut past_roots = Vec::new();
    for j in 0..root_epoch {
        let t = next();
        if decimal(&t[1]).ok_or(Enc)? != j {
            return Err(Structure);
        }
        past_roots.push(root_pk(&t[2], &t[3])?);
    }
    let t = next();
    let root = root_pk(&t[1], &t[2])?;
    let next_root = hex32(&next()[1]).ok_or(Enc)?;
    let home = hex32(&next()[1]).ok_or(Enc)?;
    if !is_valid_xonly(&home) {
        return Err(Code::BadHome);
    }
    drop(next);

    let mut kem = None;
    if let Some(t) = it.next_if(|t| t[0] == "kem") {
        let alg = alg::in_slot(&t[1], alg::KEM_ALGS).ok_or(Unsupported)?;
        kem = Some(b64_exact(&t[2], alg.pk_len()).ok_or(Enc)?);
    }
    let mut hot_min = None;
    if let Some(t) = it.next_if(|t| t[0] == "hot_min") {
        hot_min = Some(alg::in_slot(&t[1], alg::HOT_MIN_ALGS).ok_or(Unsupported)?);
    }
    let mut hot = Vec::new();
    while let Some(t) = it.next_if(|t| t[0] == "hot") {
        let key_id = hex8(&t[1]).ok_or(Enc)?;
        let alg = alg::in_slot(&t[2], alg::HOT_ALGS).ok_or(Unsupported)?;
        let pk = b64_exact(&t[3], alg.pk_len()).ok_or(Enc)?;
        let time = match t.get(5) {
            Some(s) => Some(decimal(s).ok_or(Enc)?),
            None => None,
        };
        hot.push(HotRaw { key_id, alg, pk, status: &t[4], time });
    }
    let t = it.next().expect("grammar checked");
    let sig_alg = alg::in_slot(&t[1], alg::ROOT_ALGS).ok_or(Unsupported)?;
    if sig_alg != root.alg {
        return Err(Structure);
    }
    let rootsig = b64_exact(&t[2], sig_alg.sig_len()).ok_or(Enc)?;

    let state =
        KeyState { pq_id, nonce, root_epoch, seq, past_roots, root, next_root, home, kem, hot_min, hot: vec![] };
    Ok((state, hot, rootsig))
}

/// Step 4: each hot entry in tag order, each check in the order of §9.1.
fn check_hot(mut state: KeyState, raw: &[HotRaw], created_at: u64, cfg: &Config) -> Result<KeyState, Code> {
    let mut prev: Option<[u8; 8]> = None;
    for k in raw {
        if key_id(k.alg, &k.pk) != k.key_id {
            return Err(Code::KeyIdMismatch);
        }
        if k.alg == Alg::SchnorrSecp256k1 && !is_valid_xonly(&k.pk) {
            return Err(Code::BadHotPk);
        }
        if prev.is_some_and(|p| p >= k.key_id) {
            return Err(Code::HotNotSorted);
        }
        prev = Some(k.key_id);
        let status = match (k.status, k.time) {
            ("active", exp) => Status::Active { exp },
            ("retired", Some(at)) => Status::Retired { at },
            ("revoked", Some(at)) => Status::Revoked { at },
            _ => return Err(Code::BadHotStatus),
        };
        let classical = k.alg.is_classical();
        match status {
            Status::Active { exp: None } if classical => return Err(Code::ExpMissing),
            Status::Active { exp: Some(x) } if classical && x > created_at + MAX_CLASSICAL_EXP => {
                return Err(Code::ExpTooLong);
            }
            Status::Retired { at } | Status::Revoked { at } if at > created_at => {
                return Err(Code::TimeAfterCreatedAt);
            }
            _ => {}
        }
        let active = matches!(status, Status::Active { .. });
        if active && classical && state.hot_min.is_some() {
            return Err(Code::HotMinViolation);
        }
        if active && classical && cfg.sunset.get(&k.alg).is_some_and(|&s| created_at >= s) {
            return Err(Code::SunsetViolation);
        }
        state.hot.push(HotKey { alg: k.alg, pk: k.pk.clone(), status });
    }
    Ok(state)
}
