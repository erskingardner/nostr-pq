//! Test-vector input formats (documented in `vectors/README.md`) and the builders that turn
//! them into events. Shared by the generator and the Rust vector checker.

use crate::alg::Alg;
use crate::consts::Config;
use crate::crypto::{MlDsaKey, Randomness, RootKey, schnorr_keypair, xonly};
use crate::derive::{kem_seed, root_key};
use crate::event::Event;
use crate::identity::{PubKey, chain_commitments, compute_pq_id};
use crate::keystate::{HotKey, KeyState, Status};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub fn unhex32(s: &str) -> [u8; 32] {
    hex::decode(s).expect("hex").try_into().expect("32 bytes")
}

/// Verifier configuration as it appears in vector files.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConfigJson {
    pub kind_key_state: u64,
    /// Algorithm id → sunset time.
    pub sunset: BTreeMap<String, u64>,
    /// Hot algorithms the verifier implements (§2), in table order.
    pub hot_algs: Vec<String>,
}

impl ConfigJson {
    pub fn to_config(&self) -> Config {
        let alg = |a: &String| Alg::from_id(a).expect("known alg");
        let sunset = self.sunset.iter().map(|(a, t)| (alg(a), *t)).collect();
        Config { kind_key_state: self.kind_key_state, sunset, hot_algs: self.hot_algs.iter().map(alg).collect() }
    }

    pub fn from_config(cfg: &Config) -> Self {
        let sunset = cfg.sunset.iter().map(|(a, t)| (a.id().to_string(), *t)).collect();
        let hot_algs = cfg.hot_algs.iter().map(|a| a.id().to_string()).collect();
        ConfigJson { kind_key_state: cfg.kind_key_state, sunset, hot_algs }
    }
}

/// A hot key given by its secret: a secp256k1 secret key, or an ML-DSA seed `ξ`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HotInput {
    pub alg: String,
    pub secret: String,
    pub status: String,
    pub time: Option<u64>,
}

impl HotInput {
    pub fn to_hot_key(&self) -> HotKey {
        let alg = Alg::from_id(&self.alg).expect("hot alg");
        let secret = unhex32(&self.secret);
        let pk = match alg {
            Alg::SchnorrSecp256k1 => xonly(&schnorr_keypair(&secret).expect("valid secret")).to_vec(),
            Alg::MlDsa44 | Alg::MlDsa65 | Alg::MlDsa87 => MlDsaKey::from_xi(alg, &secret).public(),
            _ => panic!("not a hot algorithm"),
        };
        let status = match (self.status.as_str(), self.time) {
            ("active", exp) => Status::Active { exp },
            ("retired", Some(at)) => Status::Retired { at },
            ("revoked", Some(at)) => Status::Revoked { at },
            _ => panic!("bad status in vector input"),
        };
        HotKey { alg, pk, status }
    }
}

/// Everything needed to rebuild a key-state event byte for byte.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StateInput {
    pub pq_seed: String,
    /// Seed for `Root_1 … Root_N`; `null` means `pq_seed` (wire §4.2).
    pub standby_seed: Option<String>,
    pub chain_len: u64,
    pub root_epoch: u64,
    pub seq: u64,
    pub created_at: u64,
    /// Secret of the key the state is published under (the home key, or a mirror).
    pub host_secret: String,
    /// The `home` tag value.
    pub home: String,
    pub kem_index: Option<u64>,
    pub hot_min: Option<String>,
    pub hot: Vec<HotInput>,
    /// `null`: deterministic signing. Otherwise 32 bytes used as SLH-DSA `opt_rand` and
    /// BIP-340 `aux_rand`.
    pub randomness: Option<String>,
}

/// The full standby chain of an identity: `R_0 … R_N`, commitments, `pq_id`.
pub struct Chain {
    pub keys: Vec<RootKey>,
    pub pks: Vec<PubKey>,
    pub next: Vec<[u8; 32]>,
    pub pq_id: [u8; 32],
    pub nonce: u8,
}

impl Chain {
    pub fn new(pq_seed: &[u8; 32], standby_seed: Option<&[u8; 32]>, chain_len: u64) -> Chain {
        let keys: Vec<RootKey> = (0..=chain_len)
            .map(|j| root_key(if j > 0 { standby_seed.unwrap_or(pq_seed) } else { pq_seed }, j))
            .collect();
        let pks: Vec<PubKey> = keys.iter().map(|k| PubKey { alg: Alg::SlhDsaSha2_256s, pk: k.public() }).collect();
        let next = chain_commitments(&pks);
        let (pq_id, nonce) = compute_pq_id(&pks[0], &next[0]).expect("an off-curve nonce exists");
        Chain { keys, pks, next, pq_id, nonce }
    }

    /// A state at epoch `e` with no optional parts.
    pub fn state(&self, e: u64, seq: u64, home: [u8; 32]) -> KeyState {
        let e = e as usize;
        KeyState {
            pq_id: self.pq_id,
            nonce: self.nonce,
            root_epoch: e as u64,
            seq,
            past_roots: self.pks[..e].to_vec(),
            root: self.pks[e].clone(),
            next_root: self.next[e],
            home,
            kem: None,
            hot_min: None,
            hot: vec![],
        }
    }
}

impl StateInput {
    pub fn chain(&self) -> Chain {
        let standby = self.standby_seed.as_deref().map(unhex32);
        Chain::new(&unhex32(&self.pq_seed), standby.as_ref(), self.chain_len)
    }

    pub fn randomness(&self) -> Randomness {
        self.randomness.as_deref().map_or(Randomness::Deterministic, |r| Randomness::Fixed(unhex32(r)))
    }

    pub fn state(&self, chain: &Chain) -> KeyState {
        let mut s = chain.state(self.root_epoch, self.seq, unhex32(&self.home));
        s.kem = self.kem_index.map(|k| crate::crypto::x_wing_public(&kem_seed(&unhex32(&self.pq_seed), k)));
        s.hot_min = self.hot_min.as_deref().map(|a| Alg::from_id(a).expect("hot_min alg"));
        s.hot = self.hot.iter().map(HotInput::to_hot_key).collect();
        s
    }

    pub fn build_with(&self, chain: &Chain, cfg: &Config) -> Event {
        let host = schnorr_keypair(&unhex32(&self.host_secret)).expect("valid host secret");
        let root = &chain.keys[self.root_epoch as usize];
        self.state(chain).sign(cfg, self.created_at, root, &host, self.randomness())
    }

    pub fn build(&self, cfg: &Config) -> Event {
        self.build_with(&self.chain(), cfg)
    }
}

/// How an honestly produced daily event was signed, so it can be rebuilt byte for byte.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DailySigners {
    pub carrier_secret: String,
    /// Algorithm of the hot key that made the `pqsig`, if any (`ml-dsa-44`, `-65` or `-87`).
    pub pq_alg: Option<String>,
    /// Its `ξ`.
    pub pq_secret: Option<String>,
}

impl DailySigners {
    /// Rebuild `ev` from its own fields minus any `pqsig` (deterministic signing).
    pub fn rebuild(&self, ev: &Event) -> Event {
        let carrier = schnorr_keypair(&unhex32(&self.carrier_secret)).expect("carrier");
        let pq = self.pq_secret.as_deref().map(|x| {
            let alg = Alg::from_id(self.pq_alg.as_deref().expect("pq_alg with pq_secret")).expect("known alg");
            MlDsaKey::from_xi(alg, &unhex32(x))
        });
        let tags = ev.tags.iter().filter(|t| t[0] != "pqsig").cloned().collect();
        crate::daily::sign_daily(
            &carrier,
            ev.created_at,
            ev.kind,
            tags,
            ev.content.clone(),
            pq.as_ref(),
            Randomness::Deterministic,
        )
    }
}
