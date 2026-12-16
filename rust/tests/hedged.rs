//! Production signers hedge (wire §8.2). Vectors are deterministic, so check here that hedged
//! signatures verify and that two hedged signings of one state are a duplicate, not a fork.

use nostr_pq::alg::Alg;
use nostr_pq::consts::Config;
use nostr_pq::crypto::{MlDsaKey, Randomness, schnorr_keypair, xonly};
use nostr_pq::daily::{History, Outcome, sign_daily, verify_daily};
use nostr_pq::keystate::{HotKey, Status};
use nostr_pq::testvec::Chain;
use nostr_pq::tracker::{Offer, Tracker};

struct NoAnchors;
impl History for NoAnchors {
    fn anchor_time(&self, _: &str, _: &str) -> Option<u64> {
        None
    }
}

#[test]
fn hedged_signatures_verify() {
    let cfg = Config::default();
    let chain = Chain::new(&[1u8; 32], None, 2);
    let home = schnorr_keypair(&[2u8; 32]).unwrap();
    let ml = MlDsaKey::from_xi(nostr_pq::Alg::MlDsa44, &[3u8; 32]);
    let mut state = chain.state(0, 0, xonly(&home));
    state.hot = vec![
        HotKey {
            alg: Alg::SchnorrSecp256k1,
            pk: xonly(&home).to_vec(),
            status: Status::Active { exp: Some(1_810_000_000) },
        },
        HotKey { alg: Alg::MlDsa44, pk: ml.public(), status: Status::Active { exp: None } },
    ];
    let first = state.sign(&cfg, 1_800_000_000, &chain.keys[0], &home, Randomness::Hedged);
    let second = state.sign(&cfg, 1_800_000_000, &chain.keys[0], &home, Randomness::Hedged);
    assert_ne!(first.tags.last(), second.tags.last(), "hedged rootsigs differ");

    let mut tr = Tracker::new(cfg);
    assert_eq!(tr.offer(&first, 1_800_000_000), Offer::Accepted);
    assert_eq!(tr.offer(&second, 1_800_000_001), Offer::Duplicate);

    let carrier = schnorr_keypair(&[4u8; 32]).unwrap();
    let tags = vec![vec!["Q".into(), hex::encode(chain.pq_id), hex::encode(xonly(&home))]];
    let ev = sign_daily(&carrier, 1_800_000_100, 1, tags, "hi".into(), Some(&ml), Randomness::Hedged);
    assert_eq!(verify_daily(&ev, 1_800_000_200, None, &tr, &NoAnchors).outcome, Outcome::Valid);
}
