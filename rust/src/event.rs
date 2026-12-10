//! NIP-01 events: parsing, serialization (wire §1.4), id and outer signature.

use crate::code::Code;
use crate::consts::{MAX_INT, MAX_KIND};
use crate::crypto::{Randomness, schnorr_sign, schnorr_verify, xonly};
use crate::encoding::{hex_exact, hex32};
use crate::framing::sha256;
use secp256k1::Keypair;
use serde::{Deserialize, Serialize};

pub type Tags = Vec<Vec<String>>;

/// Exactly the seven NIP-01 fields; any other or repeated key is `bad_event_json` (§9.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u64,
    pub tags: Tags,
    pub content: String,
    pub sig: String,
}

/// `serialize(pubkey, created_at, kind, tags, content)`: exactly `serde_json`'s compact output,
/// which matches `JSON.stringify` byte for byte (DECISIONS D-004).
pub fn serialize(pubkey: &str, created_at: u64, kind: u64, tags: &Tags, content: &str) -> Vec<u8> {
    serde_json::to_vec(&(0, pubkey, created_at, kind, tags, content)).expect("strings and integers serialize")
}

impl Event {
    /// Parse event JSON. Malformed JSON, missing, unknown or repeated fields, wrong types,
    /// integers written with a sign, fraction or exponent, and lone UTF-16 surrogates (all of
    /// which `serde_json` refuses for this struct) are `bad_event_json`.
    pub fn from_json(json: &str) -> Result<Event, Code> {
        serde_json::from_str(json).map_err(|_| Code::BadEventJson)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("events serialize")
    }

    pub fn compute_id(&self) -> [u8; 32] {
        sha256(&serialize(&self.pubkey, self.created_at, self.kind, &self.tags, &self.content))
    }

    /// Build and sign: sets `pubkey`, `id` and `sig` from the other fields.
    pub fn sign(signer: &Keypair, created_at: u64, kind: u64, tags: Tags, content: String, rnd: Randomness) -> Event {
        let mut ev = Event {
            id: String::new(),
            pubkey: hex::encode(xonly(signer)),
            created_at,
            kind,
            tags,
            content,
            sig: String::new(),
        };
        ev.resign(signer, rnd);
        ev
    }

    /// Recompute `id` and `sig` after changing other fields (keeps `pubkey`).
    pub fn resign(&mut self, signer: &Keypair, rnd: Randomness) {
        let id = self.compute_id();
        self.id = hex::encode(id);
        self.sig = hex::encode(schnorr_sign(signer, &id, rnd));
    }

    /// NIP-01 validity, in normative order: structure, id, signature.
    pub fn check_nip01(&self) -> Result<(), Code> {
        let tags_ok = self.tags.iter().all(|t| !t.is_empty());
        if !tags_ok || self.created_at > MAX_INT || self.kind > MAX_KIND {
            return Err(Code::BadEventJson);
        }
        let id = self.compute_id();
        if hex32(&self.id) != Some(id) {
            return Err(Code::BadEventId);
        }
        let pk = hex32(&self.pubkey).ok_or(Code::BadEventSig)?;
        let sig = hex_exact(&self.sig, 64).ok_or(Code::BadEventSig)?;
        if !schnorr_verify(&pk, &id, &sig) {
            return Err(Code::BadEventSig);
        }
        Ok(())
    }

    pub fn pubkey_bytes(&self) -> [u8; 32] {
        hex32(&self.pubkey).expect("call after check_nip01")
    }
}
