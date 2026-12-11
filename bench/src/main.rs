//! Measurements for `bench/RESULTS.md`, using the Rust reference.
//!
//! ```text
//! nostr-pq-bench sizes                       event sizes (markdown table)
//! nostr-pq-bench timings                     native timings of primitives and verification
//! nostr-pq-bench gen-authors N STATES NOTES  N identities: key-states and one note each (JSONL)
//! nostr-pq-bench verify STATES NOTES         time verifying them, 1 thread and all threads
//! nostr-pq-bench slh-params                  SLH-DSA-SHA2-128s against 256s: sizes and timings
//! ```
//!
//! Keys are derived from fixed labels, so every run measures the same events.

use nostr_pq::Alg;
use nostr_pq::consts::Config;
use nostr_pq::crypto::{MlDsaKey, Randomness, schnorr_keypair, x_wing_public, xonly};
use nostr_pq::daily::{History, sign_daily, verify_daily};
use nostr_pq::derive::{kem_seed, root_key};
use nostr_pq::event::Event;
use nostr_pq::framing::h;
use nostr_pq::keystate::{HotKey, KeyState, Status, verify_key_state};
use nostr_pq::testvec::Chain;
use nostr_pq::tracker::Tracker;
use nostr_pq::transcript::{Purpose, message};
use std::io::{BufRead, Write};
use std::time::{Duration, Instant};

const T0: u64 = 1_796_000_000;
const DAY: u64 = 86_400;
const DET: Randomness = Randomness::Deterministic;

fn seed(label: &str, i: u64) -> [u8; 32] {
    h("nostr-pq bench", &[label.as_bytes(), &i.to_be_bytes()])
}
fn keypair(label: &str, i: u64) -> secp256k1::Keypair {
    (0..)
        .find_map(|k| schnorr_keypair(&seed(label, i * 1000 + k)))
        .unwrap()
}

// ---------------------------------------------------------------- sizes

/// The `i`-th ML-DSA test key of a parameter set.
fn ml_key(alg: Alg, i: u64) -> MlDsaKey {
    let label = if alg == Alg::MlDsa44 { "ml" } else { alg.id() };
    MlDsaKey::from_xi(alg, &seed(label, i))
}

/// A signed key-state for `chain` at `epoch`, with `n` hot keys of `alg` and optionally a KEM key.
fn state(chain: &Chain, epoch: u64, alg: Alg, n: usize, kem: bool) -> Event {
    let home = keypair("home", 0);
    let mut s: KeyState = chain.state(epoch, 1, xonly(&home));
    s.kem = kem.then(|| x_wing_public(&kem_seed(&seed("pq", 0), 0)));
    s.hot = (0..n as u64)
        .map(|i| match alg {
            Alg::MlDsa44 | Alg::MlDsa65 | Alg::MlDsa87 => HotKey {
                alg,
                pk: ml_key(alg, i).public(),
                status: Status::Active { exp: None },
            },
            _ => HotKey {
                alg,
                pk: xonly(&keypair("hot", i)).to_vec(),
                status: Status::Active {
                    exp: Some(T0 + 90 * DAY),
                },
            },
        })
        .collect();
    s.sign(
        &Config::default(),
        T0,
        &chain.keys[epoch as usize],
        &home,
        DET,
    )
}

fn sizes() {
    eprintln!("deriving a 16-root chain…");
    let chain = Chain::new(&seed("pq", 0), None, 16);
    let len = |e: &Event| e.to_json().len();
    println!("| Key-state | Hot keys | Epoch | KEM | Bytes |");
    println!("| --- | --- | --- | --- | ---: |");
    let row = |what: &str, alg: Alg, n: usize, epoch: u64, kem: bool| {
        let e = state(&chain, epoch, alg, n, kem);
        assert!(verify_key_state(&e, &Config::default()).is_ok());
        let keys = if n == 0 {
            "none".into()
        } else {
            format!("{n} × {}", alg.id())
        };
        println!(
            "| {what} | {keys} | {epoch} | {} | {} |",
            if kem { "yes" } else { "no" },
            len(&e)
        );
    };
    row("minimal", Alg::SchnorrSecp256k1, 0, 0, false);
    row("typical existing user", Alg::SchnorrSecp256k1, 1, 0, true);
    for n in [1, 3, 30] {
        row("Schnorr devices", Alg::SchnorrSecp256k1, n, 0, true);
    }
    for (what, alg) in [
        ("ML-DSA-44 devices", Alg::MlDsa44),
        ("ML-DSA-65 devices", Alg::MlDsa65),
        ("ML-DSA-87 devices", Alg::MlDsa87),
    ] {
        for n in [1, 3, 30] {
            row(what, alg, n, 0, true);
        }
    }
    for e in [1, 10, 16] {
        row("after rotations", Alg::SchnorrSecp256k1, 1, e, true);
    }
    for alg in [Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87] {
        row("largest allowed", alg, 512, 16, true);
    }
    // One hot entry of each algorithm, measured as the difference it makes.
    let base = len(&state(&chain, 0, Alg::SchnorrSecp256k1, 0, true));
    let per = [Alg::SchnorrSecp256k1, Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87]
        .map(|alg| format!("{} {}", alg.id(), len(&state(&chain, 0, alg, 1, true)) - base));
    println!();
    println!("One hot entry, including its comma: {}", per.join(", "));

    // Daily events: a short note, tagged, and with a pqsig.
    let carrier = keypair("carrier", 0);
    let pq_tag = vec![
        "pq_id".into(),
        hex::encode(chain.pq_id),
        hex::encode(xonly(&keypair("home", 0))),
    ];
    let note = |tags: Vec<Vec<String>>, pq: Option<&MlDsaKey>| {
        sign_daily(&carrier, T0, 1, tags, "gm".into(), pq, DET)
    };
    println!();
    println!("| Daily event (kind 1, content \"gm\") | Bytes |");
    println!("| --- | ---: |");
    println!("| plain NIP-01 | {} |", len(&note(vec![], None)));
    println!(
        "| with `pq_id` tag | {} |",
        len(&note(vec![pq_tag.clone()], None))
    );
    for alg in [Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87] {
        println!(
            "| with `pq_id` + `pqsig` ({}) | {} |",
            alg.id(),
            len(&note(vec![pq_tag.clone()], Some(&ml_key(alg, 0))))
        );
    }
}

// ---------------------------------------------------------------- timings

/// Run `f` until at least `min_n` runs and `min_t` have passed; return the median run time.
fn median<T>(min_n: usize, min_t: Duration, mut f: impl FnMut() -> T) -> (Duration, usize) {
    std::hint::black_box(f()); // warm-up
    let (mut runs, start) = (vec![], Instant::now());
    while runs.len() < min_n || start.elapsed() < min_t {
        let t = Instant::now();
        std::hint::black_box(f());
        runs.push(t.elapsed());
    }
    runs.sort();
    (runs[runs.len() / 2], runs.len())
}

fn fmt(d: Duration) -> String {
    let us = d.as_secs_f64() * 1e6;
    if us >= 1000.0 {
        format!("{:.2} ms", us / 1000.0)
    } else {
        format!("{us:.1} µs")
    }
}

struct Anchors;
impl History for Anchors {
    fn anchored_before(&self, _: &Event, _: u64) -> bool {
        false
    }
}

fn timings() {
    let msg = message(Purpose::Hot, Alg::MlDsa44, Some(&[0; 8]), &[7; 32]);
    let (slow, fast) = (Duration::from_secs(3), Duration::from_secs(1));
    println!("| Operation | Median | Runs |");
    println!("| --- | ---: | ---: |");
    let row = |what: &str, (d, n): (Duration, usize)| println!("| {what} | {} | {n} |", fmt(d));

    let root = root_key(&seed("pq", 0), 0);
    let root_pk = root.public();
    let root_sig = root.sign(&msg, DET);
    row(
        "SLH-DSA-SHA2-256s keygen",
        median(5, slow, || root_key(&seed("pq", 1), 0)),
    );
    row(
        "SLH-DSA-SHA2-256s sign (hedged)",
        median(5, slow, || root.sign(&msg, Randomness::Hedged)),
    );
    row(
        "SLH-DSA-SHA2-256s verify",
        median(20, fast, || {
            nostr_pq::crypto::slh_dsa_verify(&root_pk, &msg, &root_sig)
        }),
    );

    for alg in [Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87] {
        let ml = ml_key(alg, 0);
        let (ml_pk, ml_sig) = (ml.public(), ml.sign(&msg, DET));
        let name = alg.id().replace("ml-dsa", "ML-DSA");
        row(&format!("{name} keygen"), median(100, fast, || ml_key(alg, 1)));
        row(&format!("{name} sign (hedged)"), median(100, fast, || ml.sign(&msg, Randomness::Hedged)));
        row(
            &format!("{name} verify"),
            median(100, fast, || nostr_pq::crypto::ml_dsa_verify(alg, &ml_pk, &msg, &ml_sig)),
        );
    }

    let kp = keypair("carrier", 0);
    let (spk, ssig) = (
        xonly(&kp),
        nostr_pq::crypto::schnorr_sign(&kp, &[7; 32], DET),
    );
    row(
        "BIP-340 Schnorr sign",
        median(100, fast, || {
            nostr_pq::crypto::schnorr_sign(&kp, &[7; 32], DET)
        }),
    );
    row(
        "BIP-340 Schnorr verify",
        median(100, fast, || {
            nostr_pq::crypto::schnorr_verify(&spk, &[7; 32], &ssig)
        }),
    );

    eprintln!("deriving chains…");
    let chain = Chain::new(&seed("pq", 0), None, 10);
    let chain16 = Chain::new(&seed("pq", 0), None, 16);
    let cfg = Config::default();
    let e0 = state(&chain, 0, Alg::SchnorrSecp256k1, 1, true);
    let e16 = state(&chain16, 16, Alg::SchnorrSecp256k1, 1, true);
    let m30 = state(&chain, 0, Alg::MlDsa44, 30, true);
    row(
        "key-state verify (§9.1), 1 hot key, epoch 0",
        median(20, fast, || verify_key_state(&e0, &cfg)),
    );
    row(
        "key-state verify, 1 hot key, epoch 16",
        median(20, fast, || verify_key_state(&e16, &cfg)),
    );
    row(
        "key-state verify, 30 ML-DSA-44 hot keys",
        median(20, fast, || verify_key_state(&m30, &cfg)),
    );
    row("key-state sign (rootsig + outer sig), hedged", {
        let s = verify_key_state(&e0, &cfg).unwrap().state;
        let home = keypair("home", 0);
        median(5, slow, || {
            s.sign(&cfg, T0, &chain.keys[0], &home, Randomness::Hedged)
        })
    });

    // Daily events against a tracker holding the 30-ML-DSA state (published under its home).
    let mut t = Tracker::new(cfg.clone());
    t.offer(&m30);
    let tag = vec![
        "pq_id".into(),
        hex::encode(chain.pq_id),
        hex::encode(xonly(&keypair("home", 0))),
    ];
    let pq_note = sign_daily(&kp, T0 + 60, 1, vec![tag], "gm".into(), Some(&ml_key(Alg::MlDsa44, 0)), DET);
    let plain = sign_daily(&kp, T0 + 60, 1, vec![], "gm".into(), None, DET);
    row(
        "daily verify (§10.2), pqsig over a carrier",
        median(100, fast, || verify_daily(&pq_note, T0 + 120, &t, &Anchors)),
    );
    row(
        "daily verify, untagged legacy note (`not_pq`)",
        median(100, fast, || verify_daily(&plain, T0 + 120, &t, &Anchors)),
    );
}

// ---------------------------------------------------------------- 1,000 authors

/// N identities with the default chain (10 standbys), a home key that is also the one Schnorr
/// hot key, and a KEM key. Writes their key-states and one tagged note each.
fn gen_authors(n: u64, states_path: &str, notes_path: &str) {
    let threads = std::thread::available_parallelism().map_or(4, |p| p.get()) as u64;
    let start = Instant::now();
    let out: Vec<(String, String)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|w| {
                s.spawn(move || {
                    (w..n)
                        .step_by(threads as usize)
                        .map(|i| {
                            let chain = Chain::new(&seed("author", i), None, 10);
                            let home = keypair("author-home", i);
                            let mut st = chain.state(0, 0, xonly(&home));
                            st.kem = Some(x_wing_public(&kem_seed(&seed("author", i), 0)));
                            st.hot = vec![HotKey {
                                alg: Alg::SchnorrSecp256k1,
                                pk: xonly(&home).to_vec(),
                                status: Status::Active {
                                    exp: Some(T0 + 90 * DAY),
                                },
                            }];
                            let ks = st.sign(
                                &Config::default(),
                                T0,
                                &chain.keys[0],
                                &home,
                                Randomness::Hedged,
                            );
                            let tag = vec![
                                "pq_id".into(),
                                hex::encode(chain.pq_id),
                                hex::encode(xonly(&home)),
                            ];
                            let note = sign_daily(
                                &home,
                                T0 + 60,
                                1,
                                vec![tag],
                                format!("gm #{i}"),
                                None,
                                Randomness::Hedged,
                            );
                            (ks.to_json(), note.to_json())
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    let mut ks = std::fs::File::create(states_path).unwrap();
    let mut notes = std::fs::File::create(notes_path).unwrap();
    for (k, nt) in &out {
        writeln!(ks, "{k}").unwrap();
        writeln!(notes, "{nt}").unwrap();
    }
    eprintln!(
        "{n} authors in {:.1} s on {threads} threads",
        start.elapsed().as_secs_f64()
    );
}

fn read_events(path: &str) -> Vec<Event> {
    let f = std::fs::File::open(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    std::io::BufReader::new(f)
        .lines()
        .map(|l| Event::from_json(&l.unwrap()).expect("event"))
        .collect()
}

fn verify(states_path: &str, notes_path: &str) {
    let states = read_events(states_path);
    let notes = read_events(notes_path);
    let bytes: usize = states.iter().map(|e| e.to_json().len()).sum();
    let cfg = Config::default();
    let threads = std::thread::available_parallelism().map_or(4, |p| p.get());

    let t = Instant::now();
    let mut tracker = Tracker::new(cfg.clone());
    for e in &states {
        assert_eq!(tracker.offer(e).as_string(), "accepted");
    }
    let one = t.elapsed();

    let t = Instant::now();
    std::thread::scope(|s| {
        for chunk in states.chunks(states.len().div_ceil(threads)) {
            s.spawn(|| {
                chunk
                    .iter()
                    .for_each(|e| assert!(verify_key_state(e, &cfg).is_ok()))
            });
        }
    });
    let all = t.elapsed();

    let t = Instant::now();
    for n in &notes {
        assert_eq!(
            verify_daily(n, T0 + 120, &tracker, &Anchors)
                .outcome
                .as_string(),
            "valid"
        );
    }
    let daily = t.elapsed();

    let n = states.len();
    println!("| {n} authors | |");
    println!("| --- | ---: |");
    println!(
        "| key-state bytes | {bytes} ({:.1} MB, {:.1} KB each) |",
        bytes as f64 / 1e6,
        bytes as f64 / n as f64 / 1e3
    );
    println!(
        "| verify + accept, 1 thread | {:.2} s ({}/author) |",
        one.as_secs_f64(),
        fmt(one / n as u32)
    );
    println!("| verify, {threads} threads | {:.2} s |", all.as_secs_f64());
    println!(
        "| {} daily notes, 1 thread | {:.3} s |",
        notes.len(),
        daily.as_secs_f64()
    );
}

// ---------------------------------------------------------------- slh-params

/// What the root signature would cost with another FIPS 205 parameter set, for feedback on
/// XX.md. The protocol only uses 256s; this calls the same RustCrypto crate directly.
/// `n` is the parameter set's security parameter in bytes (16 for 128s, 32 for 256s).
fn slh_row<P: slh_dsa::ParameterSet>(n: usize) {
    use slh_dsa::signature::Keypair;
    let (msg, ctx, seed) = ([7u8; 100], b"nostr-pq bench", [7u8; 96]);
    let keygen = || slh_dsa::SigningKey::<P>::slh_keygen_internal(&seed[..n], &seed[n..2 * n], &seed[2 * n..3 * n]);
    let sk = keygen();
    let vk = sk.verifying_key();
    let sign = || sk.try_sign_with_context(&msg, ctx, Some(&seed[..n])).unwrap();
    let sig = sign();
    let (pk_len, sig_len) = (vk.to_bytes().len(), sig.to_bytes().len());
    let slow = Duration::from_secs(3);
    let (kg, sg) = (median(5, slow, keygen).0, median(5, slow, sign).0);
    let vf = median(20, Duration::from_secs(1), || vk.try_verify_with_context(&msg, ctx, &sig).is_ok()).0;
    let b64 = |len: usize| len.div_ceil(3) * 4;
    println!(
        "| {} | {pk_len} | {sig_len} | {} | {} | {} | {} |",
        P::NAME,
        b64(sig_len),
        fmt(kg),
        fmt(sg),
        fmt(vf)
    );
}

fn slh_params() {
    println!("| Parameter set | Public key | Signature | Signature, base64 | Keygen | Sign (hedged) | Verify |");
    println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: |");
    slh_row::<slh_dsa::Sha2_128s>(16);
    slh_row::<slh_dsa::Sha2_256s>(32);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["sizes"] => sizes(),
        ["timings"] => timings(),
        ["gen-authors", n, s, notes] => gen_authors(n.parse().expect("N"), s, notes),
        ["verify", s, notes] => verify(s, notes),
        ["slh-params"] => slh_params(),
        _ => {
            eprintln!(
                "usage: nostr-pq-bench sizes | timings | gen-authors N STATES NOTES | verify STATES NOTES | slh-params"
            );
            std::process::exit(2)
        }
    }
}
