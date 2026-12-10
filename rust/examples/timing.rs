//! Rough timing of the SLH-DSA operations the vector generator depends on.
use nostr_pq::crypto::{Randomness, slh_dsa_verify};
use nostr_pq::derive::root_key;
use std::time::Instant;

fn main() {
    let t = Instant::now();
    let k = root_key(&[7u8; 32], 0);
    println!("keygen {:?}", t.elapsed());
    let t = Instant::now();
    let sig = k.sign(b"msg", Randomness::Deterministic);
    println!("sign   {:?}", t.elapsed());
    let t = Instant::now();
    assert!(slh_dsa_verify(&k.public(), b"msg", &sig));
    println!("verify {:?}", t.elapsed());
}
