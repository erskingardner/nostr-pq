//! Stateful acceptance of key-states (wire §9.2): one current state per `pq_id`.

use crate::code::Code;
use crate::consts::Config;
use crate::event::Event;
use crate::keystate::{Status, Verified, verify_key_state};
use std::collections::{BTreeMap, BTreeSet};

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
    /// Pubkeys seen publishing a copy of `current` (the home key and mirrors).
    pub hosts: BTreeSet<[u8; 32]>,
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
        let Some(t) = self.ids.get_mut(&s.state.pq_id) else {
            let hosts = BTreeSet::from([s.host]);
            self.ids.insert(s.state.pq_id, Tracked { current: s, tainted_epoch: None, hosts });
            return Offer::Accepted; // S2
        };
        let c = &t.current;
        let (s_pos, c_pos) = ((s.state.root_epoch, s.state.seq), (c.state.root_epoch, c.state.seq));
        if s_pos < c_pos {
            return Offer::IgnoredDowngrade; // S3
        }
        if s_pos == c_pos {
            // S4
            if s.digest == c.digest {
                t.hosts.insert(s.host);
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
        t.hosts = BTreeSet::from([s.host]);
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
