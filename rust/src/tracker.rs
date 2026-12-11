//! Stateful acceptance of key-states (wire §9.2): one current state per `pq_id`.

use crate::code::Code;
use crate::consts::Config;
use crate::event::Event;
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

/// What a verifier remembers about one identity.
#[derive(Clone, Debug)]
pub struct Tracked {
    pub current: Verified,
    /// Set by a fork; cleared by accepting a state with a higher `root_epoch`.
    pub tainted_epoch: Option<u64>,
    /// Some copy of `current` came under its own home key: the home key's consent to
    /// attribution rule 2 (§10.1).
    pub home_seen: bool,
    /// Every valid copy of any state of this identity that arrived under the home key it names
    /// (`pubkey == home`), whatever S2–S5 decided about it. After the classical sunset, rule 2
    /// needs one of them anchored before the sunset (§10.1).
    pub home_copies: Vec<Event>,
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

    /// Steps S1–S5 for one candidate key-state.
    pub fn offer(&mut self, ev: &Event) -> Offer {
        let s = match verify_key_state(ev, &self.cfg) {
            Ok(v) => v,
            Err(code) => return Offer::Rejected(code), // S1: unavailability, not a change
        };
        let under_home = s.host == s.state.home;
        let home_copy = under_home.then(|| ev.clone());
        let Some(t) = self.ids.get_mut(&s.state.pq_id) else {
            let home_copies = home_copy.into_iter().collect();
            self.ids.insert(s.state.pq_id, Tracked { current: s, tainted_epoch: None, home_seen: under_home, home_copies });
            return Offer::Accepted; // S2
        };
        if let Some(c) = home_copy.filter(|c| t.home_copies.iter().all(|h| h.id != c.id)) {
            t.home_copies.push(c);
        }
        let c = &t.current;
        let (s_pos, c_pos) = ((s.state.root_epoch, s.state.seq), (c.state.root_epoch, c.state.seq));
        if s_pos < c_pos {
            return Offer::IgnoredDowngrade; // S3
        }
        if s_pos == c_pos {
            // S4
            if s.digest == c.digest {
                t.home_seen |= under_home;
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
        // Consent carries over while home is unchanged: only this identity's root signs states.
        t.home_seen = under_home || (t.home_seen && s.state.home == t.current.state.home);
        t.current = s;
        Offer::Accepted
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
