//! Daily events under option (b): attribution and verification (wire §10).

use crate::alg::Alg;
use crate::code::Code;
use crate::crypto::{is_valid_xonly, ml_dsa_verify};
use crate::encoding::{b64_canonical, decimal, hex8, hex32};
use crate::event::Event;
use crate::identity::is_off_secp256k1;
use crate::keystate::{HotKey, Status};
use crate::tracker::{Tracked, Tracker};
use crate::transcript::{Purpose, digest, message};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Valid,
    ValidHistorical,
    Unverified,
    /// The `pqsig` key's algorithm is one this verifier doesn't implement (§2, §10.2 step 4).
    Unsupported,
    NeedState,
    NotPq,
    Invalid(Code),
}

impl Outcome {
    pub fn as_string(&self) -> String {
        match self {
            Outcome::Valid => "valid".into(),
            Outcome::ValidHistorical => "valid_historical".into(),
            Outcome::Unverified => "unverified".into(),
            Outcome::Unsupported => "unsupported".into(),
            Outcome::NeedState => "need_state".into(),
            Outcome::NotPq => "not_pq".into(),
            Outcome::Invalid(c) => format!("invalid:{c}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DailyResult {
    pub outcome: Outcome,
    /// The identity `X` the event was attributed to, if any (§10.1).
    pub pq_id: Option<[u8; 32]>,
    /// A `ks` tag names a newer key-state than the verifier holds (§9.3).
    pub stale: bool,
    /// The identity's current epoch is tainted by a fork (§9.2).
    pub tainted: bool,
}

/// The history oracle (§10.3): is there an anchor proving `ev` existed before time `t`?
pub trait History {
    fn anchored_before(&self, ev: &Event, t: u64) -> bool;
}

/// Verify a daily event against the identities a [`Tracker`] holds (§10.2).
pub fn verify_daily(ev: &Event, now: u64, tracker: &Tracker, history: &dyn History) -> DailyResult {
    let result = |outcome, pq_id| DailyResult { outcome, pq_id, stale: false, tainted: false };
    let invalid = |c| result(Outcome::Invalid(c), None);

    // Step 1: NIP-01; key-states are verified by §9 instead.
    if let Err(c) = ev.check_nip01() {
        return invalid(c);
    }
    if ev.kind == tracker.cfg.kind_key_state {
        return invalid(Code::WrongKind);
    }
    // Step 2: tag rules.
    let tags = parse_tags(ev);
    let tags = match tags {
        Ok(t) => t,
        Err(c) => return invalid(c),
    };
    // Step 3: attribution.
    let pk = ev.pubkey_bytes();
    let tracked: &Tracked = match tags.pq_id {
        Some(x) => match tracker.ids.get(&x) {
            Some(t) => t,
            None => return result(Outcome::NeedState, Some(x)),
        },
        None => {
            // Rule 2: the home key, listed as a Schnorr hot key, and seen hosting the current
            // state (its consent). After the classical sunset, that consent must also be
            // anchored before the sunset. Smallest pq_id among those qualifying wins (BTreeMap
            // order).
            let consent_anchored = |t: &Tracked| match tracker.cfg.sunset.get(&Alg::SchnorrSecp256k1) {
                Some(&sunset) if now >= sunset => {
                    t.home_copies.iter().any(|c| c.pubkey_bytes() == pk && history.anchored_before(c, sunset))
                }
                _ => true,
            };
            let home_hot_key = |t: &&Tracked| {
                t.home_seen && t.current.state.home == pk && schnorr_entry(t, &pk).is_some() && consent_anchored(t)
            };
            match tracker.ids.values().find(home_hot_key) {
                Some(t) => t,
                None => return result(Outcome::NotPq, None),
            }
        }
    };
    let flags = |outcome| DailyResult {
        outcome,
        pq_id: Some(tracked.current.state.pq_id),
        stale: is_stale(ev, tracked),
        tainted: tracked.tainted_epoch.is_some(),
    };
    // Step 4: select and check the key.
    let key = match &tags.pqsig {
        Some(p) => match check_pqsig(ev, tracked, p, tracker) {
            Ok(k) => k,
            Err(outcome) => return flags(outcome),
        },
        None => match schnorr_entry(tracked, &pk) {
            Some(k) => k,
            None => return flags(Outcome::Invalid(Code::NotAuthorized)),
        },
    };
    // Step 5: time.
    flags(time_check(ev, key, now, tracker, history))
}

struct PqsigTag {
    key_id: [u8; 8],
    sig: Vec<u8>,
}

struct DailyTags {
    pq_id: Option<[u8; 32]>,
    pqsig: Option<PqsigTag>,
}

/// Step 2, in normative order.
fn parse_tags(ev: &Event) -> Result<DailyTags, Code> {
    let named = |n: &'static str| ev.tags.iter().filter(move |t| t[0] == n);
    if named("rootsig").next().is_some() {
        return Err(Code::RootsigInDailyEvent);
    }
    if named("pq_id").count() > 1 {
        return Err(Code::MultiplePqIdTags);
    }
    let pq_id = match named("pq_id").next() {
        None => None,
        Some(t) => {
            let ok = t.len() == 3
                && hex32(&t[1]).is_some_and(|x| is_off_secp256k1(&x))
                && hex32(&t[2]).is_some_and(|h| is_valid_xonly(&h));
            if !ok {
                return Err(Code::BadPqIdTag);
            }
            hex32(&t[1])
        }
    };
    if named("pqsig").count() > 1 {
        return Err(Code::MultiplePqsig);
    }
    let pqsig = match named("pqsig").next() {
        None => None,
        Some(t) => {
            if ev.tags.last() != Some(t) {
                return Err(Code::PqsigNotLast);
            }
            if pq_id.is_none() {
                return Err(Code::PqsigWithoutPqId);
            }
            let parsed = (t.len() == 3).then(|| (hex8(&t[1]), b64_canonical(&t[2])));
            let Some((Some(key_id), Some(sig))) = parsed else { return Err(Code::BadPqsigTag) };
            Some(PqsigTag { key_id, sig })
        }
    };
    Ok(DailyTags { pq_id, pqsig })
}

fn schnorr_entry<'a>(t: &'a Tracked, pk: &[u8; 32]) -> Option<&'a HotKey> {
    t.current.state.hot.iter().find(|k| k.alg == Alg::SchnorrSecp256k1 && k.pk == pk)
}

/// Step 4, pqsig path. The outer key is a carrier and is never consulted (§10.4).
fn check_pqsig<'a>(ev: &Event, t: &'a Tracked, p: &PqsigTag, tracker: &Tracker) -> Result<&'a HotKey, Outcome> {
    let invalid = |c| Err(Outcome::Invalid(c));
    let Some(k) = t.current.state.hot.iter().find(|k| k.key_id() == p.key_id) else {
        return invalid(Code::UnknownKeyId);
    };
    if k.alg.is_classical() {
        return invalid(Code::PqsigKeyClassical);
    }
    if !tracker.cfg.hot_algs.contains(&k.alg) {
        return Err(Outcome::Unsupported);
    }
    if p.sig.len() != k.alg.sig_len() {
        return invalid(Code::BadPqsig);
    }
    let d = digest(&ev.pubkey, ev.created_at, ev.kind, &ev.tags, &ev.content);
    let m = message(Purpose::Hot, k.alg, Some(&p.key_id), &d);
    if ml_dsa_verify(k.alg, &k.pk, &m, &p.sig) { Ok(k) } else { invalid(Code::BadPqsig) }
}

/// Step 5.
fn time_check(ev: &Event, k: &HotKey, now: u64, tracker: &Tracker, history: &dyn History) -> Outcome {
    let sunset = &tracker.cfg.sunset;
    let t_end = k.t_end(sunset);
    if t_end.is_some_and(|t| ev.created_at >= t) {
        return Outcome::Invalid(Code::AfterKeyEnd);
    }
    let active = matches!(k.status, Status::Active { .. });
    if active && t_end.is_none_or(|t| now < t) {
        return Outcome::Valid;
    }
    // The key is no longer live, so t_end is finite and the event claims an earlier time.
    let t_end = t_end.expect("a key that is not live has an end");
    let revoked = matches!(k.status, Status::Revoked { .. });
    let past_sunset = k.alg.is_classical() && sunset.get(&k.alg).is_some_and(|&s| now >= s);
    if !(revoked || past_sunset) || history.anchored_before(ev, t_end) {
        Outcome::ValidHistorical
    } else {
        Outcome::Unverified
    }
}

/// Any well-formed `["ks", "<e>", "<seq>"]` naming a newer state (§9.3).
fn is_stale(ev: &Event, t: &Tracked) -> bool {
    let cur = (t.current.state.root_epoch, t.current.state.seq);
    ev.tags.iter().filter(|tag| tag[0] == "ks" && tag.len() == 3).any(|tag| {
        let parsed = decimal(&tag[1]).zip(decimal(&tag[2]));
        parsed.is_some_and(|p| p > cur)
    })
}

/// Sign a daily event (§10.1). With `pq`, adds a `pqsig` by that ML-DSA hot key and uses
/// `carrier` only for the outer signature (§10.4). `tags` should already carry `pq_id` if
/// the event is to be attributed.
pub fn sign_daily(
    carrier: &secp256k1::Keypair,
    created_at: u64,
    kind: u64,
    mut tags: crate::event::Tags,
    content: String,
    pq: Option<&crate::crypto::MlDsaKey>,
    rnd: crate::crypto::Randomness,
) -> Event {
    if let Some(k) = pq {
        let key_id = crate::keystate::key_id(k.alg(), &k.public());
        let pubkey = hex::encode(crate::crypto::xonly(carrier));
        let d = digest(&pubkey, created_at, kind, &tags, &content);
        let sig = k.sign(&message(Purpose::Hot, k.alg(), Some(&key_id), &d), rnd);
        tags.push(vec!["pqsig".into(), hex::encode(key_id), crate::encoding::b64(&sig)]);
    }
    Event::sign(carrier, created_at, kind, tags, content, rnd)
}
