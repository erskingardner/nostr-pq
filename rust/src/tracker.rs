//! Stateful acceptance of key-states (wire §9.2), bindings (§7.6), and key resolution (§10.5).

use crate::alg::Alg;
use crate::code::Code;
use crate::consts::Config;
use crate::daily::History;
use crate::event::Event;
use crate::identity::is_off_secp256k1;
use crate::keystate::{Status, Verified, verify_key_state};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offer {
    Rejected(Code),
    Accepted,
    Duplicate,
    IgnoredDowngrade,
    Fork,
    RevocationDropped,
}

impl Offer {
    pub fn as_string(&self) -> String {
        match self {
            Offer::Rejected(c) => format!("rejected:{c}"),
            Offer::Accepted => "accepted".into(),
            Offer::Duplicate => "duplicate".into(),
            Offer::IgnoredDowngrade => "ignored_downgrade".into(),
            Offer::Fork => "fork".into(),
            Offer::RevocationDropped => "revocation_dropped".into(),
        }
    }
}

/// A recorded home copy of an identity under key `home` (§7.6, §9.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeCopy {
    pub home: [u8; 32],
    pub id: String,
    pub sig: String,
    /// Earliest verifier clock time this copy was received.
    pub first_received_at: u64,
}

/// The resolved binding of a secp256k1 key `k` to an identity (§7.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub pq_id: [u8; 32],
    /// More than one identity met both binding conditions for this key.
    pub conflict: bool,
}

/// Result of resolving a 32-byte key or `pq_id` (§10.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolution {
    /// The `pq_id` if `key` is bound (or is already an off-curve `pq_id`), else `key`.
    pub id: [u8; 32],
    /// Whether `key` is a secp256k1 key bound to an identity.
    pub bound: bool,
    /// Whether multiple identities have conflicting claims on `key`.
    pub conflict: bool,
}

/// What a verifier remembers about one identity.
#[derive(Clone, Debug)]
pub struct Tracked {
    pub current: Verified,
    /// Set by a fork; cleared by accepting a state with a higher `root_epoch`.
    pub tainted_epoch: Option<u64>,
    /// Every §9.1-valid copy of any state of this identity that arrived under the home key it
    /// names (`pubkey == home`), whatever S2–S5 decided about it (§7.6, §9.2).
    pub home_copies: Vec<HomeCopy>,
}

#[derive(Clone, Debug, Default)]
pub struct Tracker {
    pub cfg: Config,
    pub ids: BTreeMap<[u8; 32], Tracked>,
}

impl Tracker {
    pub fn new(cfg: Config) -> Self {
        Tracker { cfg, ids: BTreeMap::new() }
    }

    /// Steps S1–S5 for one candidate key-state received at verifier clock time `received_at`.
    pub fn offer(&mut self, ev: &Event, received_at: u64) -> Offer {
        let s = match verify_key_state(ev, &self.cfg) {
            Ok(v) => v,
            Err(code) => return Offer::Rejected(code), // S1: unavailability, not a change
        };
        let under_home = s.host == s.state.home;
        let home_copy = under_home.then(|| HomeCopy {
            home: s.state.home,
            id: ev.id.clone(),
            sig: ev.sig.clone(),
            first_received_at: received_at,
        });
        let Some(t) = self.ids.get_mut(&s.state.pq_id) else {
            let home_copies = home_copy.into_iter().collect();
            self.ids.insert(s.state.pq_id, Tracked { current: s, tainted_epoch: None, home_copies });
            return Offer::Accepted; // S2
        };
        if let Some(c) = home_copy {
            if let Some(existing) = t.home_copies.iter_mut().find(|h| h.id == c.id) {
                existing.first_received_at = existing.first_received_at.min(c.first_received_at);
            } else {
                t.home_copies.push(c);
            }
        }
        let c = &t.current;
        let (s_pos, c_pos) = ((s.state.root_epoch, s.state.seq), (c.state.root_epoch, c.state.seq));
        if s_pos < c_pos {
            return Offer::IgnoredDowngrade; // S3
        }
        if s_pos == c_pos {
            // S4
            if s.digest == c.digest {
                return Offer::Duplicate;
            }
            t.tainted_epoch = Some(c.state.root_epoch);
            return Offer::Fork;
        }
        // S5
        if !keeps_revocations(c, &s) {
            return Offer::RevocationDropped;
        }
        if t.tainted_epoch.is_some_and(|e| s.state.root_epoch > e) {
            t.tainted_epoch = None;
        }
        t.current = s;
        Offer::Accepted
    }

    /// Resolve which identity (if any) secp256k1 key `key` is bound to at `now` (§7.6).
    ///
    /// Both conditions must hold:
    /// 1. the verifier holds a home copy of `X` under `key` (and after the classical sunset,
    ///    one `anchored_before` the sunset);
    /// 2. `X`'s current state still names `key`, as `home` or as a `schnorr-secp256k1` hot key
    ///    of any status.
    ///
    /// Conflicting claims go to the earliest claim time, with smallest `pq_id` on a tie.
    pub fn binding(&self, key: &[u8; 32], now: u64, history: &dyn History) -> Option<Binding> {
        let sunset = self.cfg.sunset.get(&Alg::SchnorrSecp256k1).copied().filter(|&s| now >= s);
        let mut best: Option<(u64, [u8; 32])> = None;
        let mut count: usize = 0;

        for (&pq_id, t) in &self.ids {
            let names_key = t.current.state.home == *key
                || t.current.state.hot.iter().any(|h| h.alg == Alg::SchnorrSecp256k1 && h.pk == key.as_slice());
            if !names_key {
                continue;
            }
            let Some(claim_time) = t
                .home_copies
                .iter()
                .filter(|c| c.home == *key)
                .map(|c| match history.anchor_time(&c.id, &c.sig) {
                    Some(ots) => ots.min(c.first_received_at),
                    None => c.first_received_at,
                })
                .min()
            else {
                continue;
            };
            if sunset.is_some_and(|s| claim_time >= s) {
                continue;
            }
            count += 1;
            let cand = (claim_time, pq_id);
            if best.is_none_or(|b| cand < b) {
                best = Some(cand);
            }
        }
        best.map(|(_, pq_id)| Binding { pq_id, conflict: count > 1 })
    }

    /// Resolve a 32-byte key (or `pq_id`) to an identity (§10.5).
    ///
    /// Returns the bound `pq_id` if `key` is bound, or `key` itself if unbound or off-curve.
    pub fn resolve(&self, key: &[u8; 32], now: u64, history: &dyn History) -> Resolution {
        if is_off_secp256k1(key) {
            return Resolution { id: *key, bound: false, conflict: false };
        }
        match self.binding(key, now, history) {
            Some(b) => Resolution { id: b.pq_id, bound: true, conflict: b.conflict },
            None => Resolution { id: *key, bound: false, conflict: false },
        }
    }
}

/// Every key revoked in `old` is still revoked in `new`, no later than before.
fn keeps_revocations(old: &Verified, new: &Verified) -> bool {
    old.state.hot.iter().all(|k| match k.status {
        Status::Revoked { at } => {
            new.state.hot.iter().any(|n| {
                n.alg == k.alg && n.pk == k.pk && matches!(n.status, Status::Revoked { at: n_at } if n_at <= at)
            })
        }
        _ => true,
    })
}
