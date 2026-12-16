//! Multi-device replaceable-event resolution and key resolution (wire §10.5).

use nostr_pq::alg::Alg;
use nostr_pq::consts::Config;
use nostr_pq::crypto::{MlDsaKey, Randomness, schnorr_keypair, xonly};
use nostr_pq::daily::{History, sign_daily};
use nostr_pq::keystate::{HotKey, Status};
use nostr_pq::replaceable::{ReplaceableSlot, resolve_replaceable};
use nostr_pq::testvec::Chain;
use nostr_pq::tracker::{Offer, Resolution, Tracker};
use std::collections::HashMap;

struct Anchors(HashMap<String, u64>);
impl History for Anchors {
    fn anchor_time(&self, id: &str, _sig: &str) -> Option<u64> {
        self.0.get(id).copied()
    }
}

const T0: u64 = 1_800_000_000;
const EXP: u64 = T0 + 10_000_000;
const DET: Randomness = Randomness::Deterministic;

#[test]
fn multi_device_replaceable_merge_and_revocation_fallback() {
    let cfg = Config::default();
    let chain = Chain::new(&[10u8; 32], None, 2);
    let home = schnorr_keypair(&[11u8; 32]).unwrap();
    let phone = schnorr_keypair(&[12u8; 32]).unwrap();
    let laptop_carrier = schnorr_keypair(&[13u8; 32]).unwrap();
    let laptop_ml = MlDsaKey::from_xi(Alg::MlDsa44, &[14u8; 32]);
    let mallory = schnorr_keypair(&[15u8; 32]).unwrap();

    let pq_tag = || vec![vec!["Q".into(), hex::encode(chain.pq_id), hex::encode(xonly(&home))]];

    // State seq 0: home, phone (Schnorr), laptop (ML-DSA-44) all active.
    let mut s0 = chain.state(0, 0, xonly(&home));
    s0.hot = vec![
        HotKey { alg: Alg::SchnorrSecp256k1, pk: xonly(&home).to_vec(), status: Status::Active { exp: Some(EXP) } },
        HotKey { alg: Alg::SchnorrSecp256k1, pk: xonly(&phone).to_vec(), status: Status::Active { exp: Some(EXP) } },
        HotKey { alg: Alg::MlDsa44, pk: laptop_ml.public(), status: Status::Active { exp: None } },
    ];
    let ks0 = s0.sign(&cfg, T0, &chain.keys[0], &home, DET);

    let mut tr = Tracker::new(cfg.clone());
    assert_eq!(tr.offer(&ks0, T0), Offer::Accepted);

    // 1. Untagged legacy kind:0 from home, tagged kind:0 from phone, impostor kind:0, and a kind:1 note.
    let home_p0 = sign_daily(&home, T0 + 10, 0, vec![], r#"{"name":"Alice (home)"}"#.into(), None, DET);
    let phone_p0 = sign_daily(&phone, T0 + 20, 0, pq_tag(), r#"{"name":"Alice (phone)"}"#.into(), None, DET);
    let impostor_p0 = sign_daily(&mallory, T0 + 99, 0, pq_tag(), r#"{"name":"Mallory"}"#.into(), None, DET);
    let note = sign_daily(&phone, T0 + 30, 1, pq_tag(), "hello".into(), None, DET);

    let no_anchors = Anchors(HashMap::new());
    let slot0 = (chain.pq_id, ReplaceableSlot::Regular(0));

    // Before revocation: phone's kind:0 beats home's older kind:0; impostor and kind:1/key-state are ignored.
    let res = resolve_replaceable([&ks0, &home_p0, &phone_p0, &impostor_p0, &note], T0 + 200, &tr, &no_anchors);
    assert_eq!(res.len(), 1);
    assert_eq!(res[&slot0].id, phone_p0.id);

    // 2. Phone is stolen and posts a newer kind:0 (after revoked_at) and a backdated one (before revoked_at).
    let thief_after = sign_daily(&phone, T0 + 60, 0, pq_tag(), r#"{"name":"pwned"}"#.into(), None, DET);
    let thief_backdated = sign_daily(&phone, T0 + 40, 0, pq_tag(), r#"{"name":"backdated"}"#.into(), None, DET);

    // State seq 1: revoke phone at T0 + 50.
    let mut s1 = s0.clone();
    s1.seq = 1;
    s1.hot[1].status = Status::Revoked { at: T0 + 50 };
    let ks1 = s1.sign(&cfg, T0 + 100, &chain.keys[0], &home, DET);
    assert_eq!(tr.offer(&ks1, T0 + 100), Offer::Accepted);

    // Without anchors, every unanchored phone event is invalid or unverified -> falls back to home_p0!
    let all = [&home_p0, &phone_p0, &thief_after, &thief_backdated, &impostor_p0];
    let res = resolve_replaceable(all, T0 + 200, &tr, &no_anchors);
    assert_eq!(res[&slot0].id, home_p0.id);

    // If phone_p0 WAS anchored before revoked_at (T0 + 50), it stays valid_historical and wins over home_p0.
    let anchored = Anchors(HashMap::from([(phone_p0.id.clone(), T0 + 45)]));
    let res = resolve_replaceable(all, T0 + 200, &tr, &anchored);
    assert_eq!(res[&slot0].id, phone_p0.id);

    // 3. Laptop publishes a newer PQ-signed kind:0 -> supersedes everything.
    let laptop_p0 = sign_daily(
        &laptop_carrier,
        T0 + 150,
        0,
        pq_tag(),
        r#"{"name":"Alice (laptop PQ)"}"#.into(),
        Some(&laptop_ml),
        DET,
    );
    let res = resolve_replaceable([&home_p0, &phone_p0, &thief_after, &laptop_p0], T0 + 200, &tr, &anchored);
    assert_eq!(res[&slot0].id, laptop_p0.id);

    // 4. Clean retirement preserves the profile (valid_historical).
    let mut s2 = s1.clone();
    s2.seq = 2;
    s2.hot[2].status = Status::Retired { at: T0 + 180 };
    let ks2 = s2.sign(&cfg, T0 + 190, &chain.keys[0], &home, DET);
    assert_eq!(tr.offer(&ks2, T0 + 190), Offer::Accepted);
    let res = resolve_replaceable([&home_p0, &laptop_p0], T0 + 200, &tr, &no_anchors);
    assert_eq!(res[&slot0].id, laptop_p0.id);
}

#[test]
fn tie_break_and_addressable_slots() {
    let cfg = Config::default();
    let chain = Chain::new(&[20u8; 32], None, 2);
    let home = schnorr_keypair(&[21u8; 32]).unwrap();
    let phone = schnorr_keypair(&[22u8; 32]).unwrap();

    let mut s0 = chain.state(0, 0, xonly(&home));
    s0.hot = vec![
        HotKey { alg: Alg::SchnorrSecp256k1, pk: xonly(&home).to_vec(), status: Status::Active { exp: Some(EXP) } },
        HotKey { alg: Alg::SchnorrSecp256k1, pk: xonly(&phone).to_vec(), status: Status::Active { exp: Some(EXP) } },
    ];
    let ks0 = s0.sign(&cfg, T0, &chain.keys[0], &home, DET);

    let mut tr = Tracker::new(cfg);
    assert_eq!(tr.offer(&ks0, T0), Offer::Accepted);

    let pq_tag = vec!["Q".into(), hex::encode(chain.pq_id), hex::encode(xonly(&home))];
    let no_anchors = Anchors(HashMap::new());

    // Same created_at from two devices -> lowest id wins regardless of arrival order.
    let a = sign_daily(&home, T0 + 50, 3, vec![], "contacts A".into(), None, DET);
    let b = sign_daily(&phone, T0 + 50, 3, vec![pq_tag.clone()], "contacts B".into(), None, DET);
    let expected = if a.id < b.id { &a.id } else { &b.id };
    let slot3 = (chain.pq_id, ReplaceableSlot::Regular(3));
    assert_eq!(resolve_replaceable([&a, &b], T0 + 100, &tr, &no_anchors)[&slot3].id, *expected);
    assert_eq!(resolve_replaceable([&b, &a], T0 + 100, &tr, &no_anchors)[&slot3].id, *expected);

    // Addressable events (kind: 30023) resolve independently per `d` tag.
    let post1_v1 = sign_daily(&home, T0 + 10, 30023, vec![vec!["d".into(), "hello".into()]], "v1".into(), None, DET);
    let post1_v2 = sign_daily(
        &phone,
        T0 + 20,
        30023,
        vec![vec!["d".into(), "hello".into()], pq_tag.clone()],
        "v2".into(),
        None,
        DET,
    );
    let post2 = sign_daily(
        &phone,
        T0 + 15,
        30023,
        vec![vec!["d".into(), "other".into()], pq_tag],
        "other".into(),
        None,
        DET,
    );
    let res = resolve_replaceable([&post1_v1, &post1_v2, &post2], T0 + 100, &tr, &no_anchors);
    assert_eq!(res[&(chain.pq_id, ReplaceableSlot::Addressable(30023, "hello".into()))].id, post1_v2.id);
    assert_eq!(res[&(chain.pq_id, ReplaceableSlot::Addressable(30023, "other".into()))].id, post2.id);

    // Key resolution (§10.5): bound home resolves to pq_id; unbound device key and off-curve pq_id return themselves.
    assert_eq!(tr.resolve(&xonly(&home), T0 + 100, &no_anchors), Resolution { id: chain.pq_id, bound: true, conflict: false });
    assert_eq!(tr.resolve(&xonly(&phone), T0 + 100, &no_anchors), Resolution { id: xonly(&phone), bound: false, conflict: false });
    assert_eq!(tr.resolve(&chain.pq_id, T0 + 100, &no_anchors), Resolution { id: chain.pq_id, bound: false, conflict: false });
}
