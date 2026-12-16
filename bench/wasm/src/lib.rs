//! The Rust reference compiled to WebAssembly, for timing in browsers (bench/web).
//!
//! A plain C ABI, no bindings generator: JavaScript writes inputs into a buffer from `alloc`,
//! calls one operation at a time and times it with `performance.now()`. Each operation returns
//! 1 for success, 0 for failure. `setup` prepares keys and signatures once.

use nostr_pq::Alg;
use nostr_pq::consts::Config;
use nostr_pq::crypto::{MlDsaKey, Randomness, RootKey, ml_dsa_verify, schnorr_keypair, slh_dsa_verify};
use nostr_pq::daily::{History, verify_daily};
use nostr_pq::derive::root_key;
use nostr_pq::event::Event;
use nostr_pq::keystate::verify_key_state;
use nostr_pq::tracker::Tracker;
use nostr_pq::transcript::{Purpose, message};
use std::cell::RefCell;

#[link(wasm_import_module = "env")]
unsafe extern "C" {
    /// Supplied by the page: fill `len` bytes at `ptr` with `crypto.getRandomValues`.
    fn random_fill(ptr: *mut u8, len: usize);
}

/// getrandom's custom backend (`--cfg getrandom_backend="custom"`, see .cargo/config.toml).
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(dest: *mut u8, len: usize) -> Result<(), getrandom::Error> {
    unsafe { random_fill(dest, len) };
    Ok(())
}

type Slh128 = slh_dsa::SigningKey<slh_dsa::Sha2_128s>;
const SLH_CTX: &[u8] = b"nostr-pq bench";

/// SLH-DSA-SHA2-128s from 48 bytes of seed (FIPS 205 slh_keygen_internal, n = 16).
fn slh128_key(b: u8) -> Slh128 {
    Slh128::slh_keygen_internal(&[b; 16], &[b; 16], &[b; 16])
}

struct Fixture {
    msg: Vec<u8>,
    root: RootKey,
    root_pk: Vec<u8>,
    root_sig: Vec<u8>,
    ml: MlDsaKey,
    ml_pk: Vec<u8>,
    ml_sig: Vec<u8>,
    schnorr_pk: [u8; 32],
    schnorr_sig: [u8; 64],
    s128: Slh128,
    s128_sig: slh_dsa::Signature<slh_dsa::Sha2_128s>,
    state: Option<Event>,
    note: Option<Event>,
    tracker: Tracker,
}

thread_local! {
    static FX: RefCell<Option<Fixture>> = const { RefCell::new(None) };
    static INPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn with<T>(f: impl FnOnce(&mut Fixture) -> T) -> T {
    FX.with(|fx| f(fx.borrow_mut().as_mut().expect("call setup first")))
}

/// A buffer of `len` bytes for the next input; JavaScript writes into it, then calls `set_*`.
#[unsafe(no_mangle)]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    INPUT.with(|b| {
        let mut b = b.borrow_mut();
        *b = vec![0; len];
        b.as_mut_ptr()
    })
}

fn input_event() -> Option<Event> {
    INPUT.with(|b| std::str::from_utf8(&b.borrow()).ok().and_then(|s| Event::from_json(s).ok()))
}

#[unsafe(no_mangle)]
pub extern "C" fn setup() {
    let seed = [7u8; 32];
    let msg = message(Purpose::Hot, Alg::MlDsa44, Some(&[0; 8]), &[7; 32]);
    let root = root_key(&seed, 0);
    let ml = MlDsaKey::from_xi(Alg::MlDsa44, &seed);
    let kp = schnorr_keypair(&seed).unwrap();
    let s128 = slh128_key(7);
    let fx = Fixture {
        schnorr_pk: nostr_pq::crypto::xonly(&kp),
        schnorr_sig: nostr_pq::crypto::schnorr_sign(&kp, &[1; 32], Randomness::Deterministic),
        root_pk: root.public(),
        root_sig: root.sign(&msg, Randomness::Deterministic),
        ml_pk: ml.public(),
        ml_sig: ml.sign(&msg, Randomness::Deterministic),
        s128_sig: s128.try_sign_with_context(&msg, SLH_CTX, None).unwrap(),
        s128,
        root,
        ml,
        msg,
        state: None,
        note: None,
        tracker: Tracker::new(Config::default()),
    };
    FX.with(|f| *f.borrow_mut() = Some(fx));
}

#[unsafe(no_mangle)]
pub extern "C" fn slh_keygen() -> i32 {
    std::hint::black_box(root_key(&[9; 32], 0));
    1
}
#[unsafe(no_mangle)]
pub extern "C" fn slh_sign() -> i32 {
    with(|f| std::hint::black_box(f.root.sign(&f.msg, Randomness::Hedged)).len() as i32 > 0) as i32
}
#[unsafe(no_mangle)]
pub extern "C" fn slh_verify() -> i32 {
    with(|f| slh_dsa_verify(&f.root_pk, &f.msg, &f.root_sig)) as i32
}
#[unsafe(no_mangle)]
pub extern "C" fn slh128_keygen() -> i32 {
    std::hint::black_box(slh128_key(9));
    1
}
#[unsafe(no_mangle)]
pub extern "C" fn slh128_sign() -> i32 {
    let rnd = [5u8; 16]; // hedged: the cost is the same for any opt_rand
    with(|f| f.s128.try_sign_with_context(&f.msg, SLH_CTX, Some(&rnd)).is_ok()) as i32
}
#[unsafe(no_mangle)]
pub extern "C" fn slh128_verify() -> i32 {
    use slh_dsa::signature::Keypair;
    with(|f| f.s128.verifying_key().try_verify_with_context(&f.msg, SLH_CTX, &f.s128_sig).is_ok()) as i32
}
#[unsafe(no_mangle)]
pub extern "C" fn ml_keygen() -> i32 {
    std::hint::black_box(MlDsaKey::from_xi(Alg::MlDsa44, &[9; 32]));
    1
}
#[unsafe(no_mangle)]
pub extern "C" fn ml_sign() -> i32 {
    with(|f| std::hint::black_box(f.ml.sign(&f.msg, Randomness::Hedged)).len() as i32 > 0) as i32
}
#[unsafe(no_mangle)]
pub extern "C" fn ml_verify() -> i32 {
    with(|f| ml_dsa_verify(Alg::MlDsa44, &f.ml_pk, &f.msg, &f.ml_sig)) as i32
}
#[unsafe(no_mangle)]
pub extern "C" fn schnorr_verify() -> i32 {
    with(|f| nostr_pq::crypto::schnorr_verify(&f.schnorr_pk, &[1; 32], &f.schnorr_sig)) as i32
}

/// The input buffer holds a key-state: keep it, and offer it to the tracker.
#[unsafe(no_mangle)]
pub extern "C" fn set_state() -> i32 {
    let ev = input_event();
    with(|f| {
        let ok = ev.as_ref().is_some_and(|e| f.tracker.offer(e, e.created_at).as_string() == "accepted");
        f.state = ev;
        ok as i32
    })
}
/// The input buffer holds a daily event to time against the state.
#[unsafe(no_mangle)]
pub extern "C" fn set_note() -> i32 {
    let ev = input_event();
    with(|f| {
        f.note = ev;
        f.note.is_some() as i32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keystate_verify() -> i32 {
    with(|f| f.state.as_ref().is_some_and(|e| verify_key_state(e, &Config::default()).is_ok())) as i32
}

struct NoAnchors;
impl History for NoAnchors {
    fn anchor_time(&self, _: &str, _: &str) -> Option<u64> {
        None
    }
}

/// Verify the note at `now` (seconds); 1 if `valid` or `valid_historical`.
#[unsafe(no_mangle)]
pub extern "C" fn daily_verify(now: f64) -> i32 {
    with(|f| {
        let note = f.note.as_ref().expect("set_note first");
        let o = verify_daily(note, now as u64, None, &f.tracker, &NoAnchors).outcome.as_string();
        (o == "valid" || o == "valid_historical") as i32
    })
}
