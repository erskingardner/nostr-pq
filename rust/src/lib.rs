//! Reference implementation of the nostr-pq provisional wire spec, `spec/wire-draft.md` v0.5.
//!
//! Module order follows the spec: encodings (§1), algorithms (§2), framing (§3), derivation
//! (§4), identity (§5), events and transcripts (§1.4, §8), key-states (§6, §7, §9.1),
//! stateful acceptance (§9.2), daily events (§10).
//!
//! No primitive is implemented here. Every hash, KDF and signature comes from an established
//! crate, checked against upstream known-answer tests in `kat/`.

pub mod alg;
pub mod code;
pub mod consts;
pub mod crypto;
pub mod daily;
pub mod derive;
pub mod encoding;
pub mod event;
pub mod framing;
pub mod identity;
pub mod keystate;
pub mod nip44v3;
pub mod nip85;
pub mod replaceable;
pub mod testvec;
pub mod tracker;
pub mod transcript;

pub use alg::Alg;
pub use code::Code;
pub use consts::Config;
