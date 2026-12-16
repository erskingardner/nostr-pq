//! Tests for standalone NIP-85 (`kind: 30382`) PQ aggregation (XX.md "Resolving Keys to Identities").

use nostr_pq::alg::Alg;
use nostr_pq::consts::Config;
use nostr_pq::crypto::{MlDsaKey, Randomness, schnorr_keypair, xonly};
use nostr_pq::daily::{History, sign_daily};
use nostr_pq::keystate::{HotKey, Status};
use nostr_pq::nip85::{KIND_NIP85_USER, aggregate, sign_assertion};
use nostr_pq::replaceable::ReplaceableSlot;
use nostr_pq::testvec::Chain;
use nostr_pq::tracker::{Offer, Tracker};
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
fn nip85_aggregates_followers_posts_revocation_and_replaceables() {
    let cfg = Config::default();

    // Alice: existing npub (home0), phone (Schnorr), laptop (ML-DSA-44); later revokes phone & moves home.
    let alice = Chain::new(&[1u8; 32], None, 2);
    let alice_home0 = schnorr_keypair(&[2u8; 32]).unwrap();
    let alice_phone = schnorr_keypair(&[3u8; 32]).unwrap();
    let alice_carrier = schnorr_keypair(&[4u8; 32]).unwrap();
    let alice_ml = MlDsaKey::from_xi(Alg::MlDsa44, &[5u8; 32]);
    let alice_home1 = schnorr_keypair(&[6u8; 32]).unwrap();

    // Bob: PQ identity with two devices (home + phone).
    let bob = Chain::new(&[11u8; 32], None, 2);
    let bob_home = schnorr_keypair(&[12u8; 32]).unwrap();
    let bob_phone = schnorr_keypair(&[13u8; 32]).unwrap();

    // Carol: legacy (non-PQ) user.
    let carol = schnorr_keypair(&[21u8; 32]).unwrap();

    // Alice key-state seq 0: home0, phone, laptop active.
    let mut a_s0 = alice.state(0, 0, xonly(&alice_home0));
    a_s0.hot = vec![
        HotKey { alg: Alg::SchnorrSecp256k1, pk: xonly(&alice_home0).to_vec(), status: Status::Active { exp: Some(EXP) } },
        HotKey { alg: Alg::SchnorrSecp256k1, pk: xonly(&alice_phone).to_vec(), status: Status::Active { exp: Some(EXP) } },
        HotKey { alg: Alg::MlDsa44, pk: alice_ml.public(), status: Status::Active { exp: None } },
    ];
    let a_ks0 = a_s0.sign(&cfg, T0, &alice.keys[0], &alice_home0, DET);

    // Alice key-state seq 1: phone revoked at T0 + 50, home0 revoked at T0 + 60, home moved to alice_home1.
    let mut a_s1 = a_s0.clone();
    a_s1.seq = 1;
    a_s1.home = xonly(&alice_home1);
    a_s1.hot[0].status = Status::Revoked { at: T0 + 60 };
    a_s1.hot[1].status = Status::Revoked { at: T0 + 50 };
    a_s1.hot.push(HotKey {
        alg: Alg::SchnorrSecp256k1,
        pk: xonly(&alice_home1).to_vec(),
        status: Status::Active { exp: Some(EXP) },
    });
    let a_ks1 = a_s1.sign(&cfg, T0 + 70, &alice.keys[0], &alice_home1, DET);

    // Bob key-state seq 0.
    let mut b_s0 = bob.state(0, 0, xonly(&bob_home));
    b_s0.hot = vec![
        HotKey { alg: Alg::SchnorrSecp256k1, pk: xonly(&bob_home).to_vec(), status: Status::Active { exp: Some(EXP) } },
        HotKey { alg: Alg::SchnorrSecp256k1, pk: xonly(&bob_phone).to_vec(), status: Status::Active { exp: Some(EXP) } },
    ];
    let b_ks0 = b_s0.sign(&cfg, T0, &bob.keys[0], &bob_home, DET);

    let mut tr = Tracker::new(cfg.clone());
    assert_eq!(tr.offer(&a_ks0, T0), Offer::Accepted);
    assert_eq!(tr.offer(&a_ks1, T0 + 70), Offer::Accepted);
    assert_eq!(tr.offer(&b_ks0, T0), Offer::Accepted);

    let a_q = || vec!["Q".into(), hex::encode(alice.pq_id), hex::encode(xonly(&alice_home1))];
    let b_q = || vec!["Q".into(), hex::encode(bob.pq_id), hex::encode(xonly(&bob_home))];

    // Alice's events:
    // 1. Legacy untagged post from home0 before revocation, anchored -> counts (valid_historical).
    let a_post_legacy = sign_daily(&alice_home0, T0 + 10, 1, vec![], "legacy".into(), None, DET);
    // 2. Phone post before revocation, unanchored -> unverified -> MUST NOT count!
    let a_post_phone_unanchored = sign_daily(&alice_phone, T0 + 20, 1, vec![a_q()], "phone".into(), None, DET);
    // 3. Thief post from revoked home0 after revocation -> invalid -> MUST NOT count!
    let a_post_thief = sign_daily(&alice_home0, T0 + 80, 1, vec![], "thief".into(), None, DET);
    // 4. Laptop PQ-signed reply -> counts (valid, post_cnt +1, reply_cnt +1).
    let a_reply_pq = sign_daily(
        &alice_carrier,
        T0 + 90,
        1,
        vec![vec!["e".into(), a_post_legacy.id.clone()], a_q()],
        "pq reply".into(),
        Some(&alice_ml),
        DET,
    );
    // 5. Replaceable kind:0 from laptop PQ -> wins over revoked phone kind:0.
    let a_p0_phone = sign_daily(&alice_phone, T0 + 15, 0, vec![a_q()], r#"{"name":"old"}"#.into(), None, DET);
    let a_p0_laptop = sign_daily(
        &alice_carrier,
        T0 + 95,
        0,
        vec![a_q()],
        r#"{"name":"Alice PQ"}"#.into(),
        Some(&alice_ml),
        DET,
    );

    // Follows:
    // - Bob follows Alice's OLD npub (still bound via revoked entry!) AND Alice's new home AND Alice's pq_id
    //   via the 5th p-tag element -> must count Bob ONCE!
    let bob_k3_home = sign_daily(
        &bob_home,
        T0 + 30,
        3,
        vec![vec!["p".into(), hex::encode(xonly(&alice_home0))]],
        String::new(),
        None,
        DET,
    );
    let bob_k3_phone = sign_daily(
        &bob_phone,
        T0 + 40,
        3,
        vec![
            vec!["p".into(), hex::encode(xonly(&alice_home0))],
            vec!["p".into(), hex::encode(xonly(&alice_home1))],
            vec!["p".into(), hex::encode(xonly(&alice_home0)), String::new(), String::new(), hex::encode(alice.pq_id)],
            b_q(),
        ],
        String::new(),
        None,
        DET,
    );
    // - Carol (legacy) follows Alice's old npub -> resolves through persistent binding to Alice!
    let carol_k3 = sign_daily(
        &carol,
        T0 + 85,
        3,
        vec![vec!["p".into(), hex::encode(xonly(&alice_home0))]],
        String::new(),
        None,
        DET,
    );

    let anchors = Anchors(HashMap::from([(a_post_legacy.id.clone(), T0 + 15)]));
    let events = [
        &a_post_legacy,
        &a_post_phone_unanchored,
        &a_post_thief,
        &a_reply_pq,
        &a_p0_phone,
        &a_p0_laptop,
        &bob_k3_home,
        &bob_k3_phone,
        &carol_k3,
    ];

    let summaries = aggregate(events, T0 + 100, &tr, &anchors);
    let s_alice = &summaries[&alice.pq_id];
    assert_eq!(s_alice.followers, 2, "Bob (deduplicated across keys/devices) + Carol");
    assert_eq!(s_alice.rank, 100);
    assert_eq!(s_alice.post_cnt, 2, "anchored legacy post + PQ reply only");
    assert_eq!(s_alice.reply_cnt, 1);
    assert_eq!(s_alice.first_created_at, Some(T0 + 10));
    assert_eq!(s_alice.root_epoch, 0);
    assert_eq!(s_alice.seq, 1);
    assert_eq!(s_alice.home, xonly(&alice_home1));
    assert!(!s_alice.tainted);
    assert_eq!(s_alice.replaceable.get(&ReplaceableSlot::Regular(0)), Some(&a_p0_laptop.id));

    let s_bob = &summaries[&bob.pq_id];
    assert_eq!(s_bob.followers, 0);
    assert_eq!(s_bob.rank, 0);
    assert_eq!(s_bob.replaceable.get(&ReplaceableSlot::Regular(3)), Some(&bob_k3_phone.id));

    // Sign a NIP-85 kind:30382 assertion and verify it is a valid NIP-01 event.
    let svc = schnorr_keypair(&[99u8; 32]).unwrap();
    let ta = sign_assertion(&svc, T0 + 100, s_alice, hex::encode(alice.pq_id), DET);
    assert_eq!(ta.kind, KIND_NIP85_USER);
    assert!(ta.check_nip01().is_ok());
    assert!(ta.tags.contains(&vec!["d".into(), hex::encode(alice.pq_id)]));
    assert!(ta.tags.contains(&vec!["followers".into(), "2".into()]));
    assert!(ta.tags.contains(&vec!["post_cnt".into(), "2".into()]));
    assert!(ta.tags.contains(&vec!["pq_replaceable".into(), "0".into(), a_p0_laptop.id.clone()]));
    assert!(ta.to_json().len() < 1024, "compact assertion vs 42 KB key-state: {} B", ta.to_json().len());
}
