//! Client-side replaceable-event resolution across multiple device keys (wire §10.5,
//! XX.md "Resolving Keys to Identities").
//!
//! Under option (b), different devices of one `pq_id` publish replaceable events (`kind: 0`,
//! `3`, `10002`, `10050`, addressable `30000..40000`, etc.) under different outer `pubkey`s.
//! Upgraded clients merge them per `(pq_id, kind)` (or `(pq_id, kind, d)` for addressable
//! kinds):
//!
//! 1. Keep only events attributed to a `pq_id` whose daily verification outcome is `valid` or
//!    `valid_historical`. (`unverified`, `invalid`, `unsupported`, `need_state`, and `not_pq`
//!    are ignored, so revoking a stolen device automatically drops its unanchored updates and
//!    falls back to the latest valid or historical event from another device.)
//! 2. Among qualifying events for the same slot, pick the highest `created_at`; on a tie,
//!    pick the lowest `id` lexicographically (matching NIP-01).

use crate::daily::{History, Outcome, verify_daily};
use crate::event::Event;
use crate::tracker::Tracker;
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// A NIP-01 replaceable slot for an event (excluding `KIND_KEY_STATE`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReplaceableSlot {
    /// `kind: 0`, `3`, or `10000..20000` (other than `kind_key_state`).
    Regular(u64),
    /// `kind: 30000..40000`, parameterized by the first `d` tag value (or `""` if absent).
    Addressable(u64, String),
}

/// Return the replaceable slot an event occupies, or `None` if it is not a replaceable
/// daily event (e.g. `kind: 1` or `kind_key_state`).
pub fn replaceable_slot(ev: &Event, kind_key_state: u64) -> Option<ReplaceableSlot> {
    if ev.kind == kind_key_state {
        return None;
    }
    if ev.kind == 0 || ev.kind == 3 || (10_000..20_000).contains(&ev.kind) {
        return Some(ReplaceableSlot::Regular(ev.kind));
    }
    if (30_000..40_000).contains(&ev.kind) {
        let d = ev
            .tags
            .iter()
            .find(|t| t.first().map(String::as_str) == Some("d"))
            .and_then(|t| t.get(1))
            .cloned()
            .unwrap_or_default();
        return Some(ReplaceableSlot::Addressable(ev.kind, d));
    }
    None
}

/// Resolve the winning replaceable event per `(pq_id, slot)` from a collection of candidate
/// events against `tracker`'s current key-states.
pub fn resolve_replaceable<'a>(
    events: impl IntoIterator<Item = &'a Event>,
    now: u64,
    tracker: &Tracker,
    history: &dyn History,
) -> BTreeMap<([u8; 32], ReplaceableSlot), &'a Event> {
    let mut winners: BTreeMap<([u8; 32], ReplaceableSlot), &'a Event> = BTreeMap::new();
    for ev in events {
        let Some(slot) = replaceable_slot(ev, tracker.cfg.kind_key_state) else {
            continue;
        };
        let r = verify_daily(ev, now, None, tracker, history);
        if !matches!(r.outcome, Outcome::Valid | Outcome::ValidHistorical) {
            continue;
        }
        let Some(pq_id) = r.pq_id else {
            continue;
        };
        let key = (pq_id, slot);
        match winners.get(&key) {
            Some(&cur) if !beats(ev, cur) => {}
            _ => {
                winners.insert(key, ev);
            }
        }
    }
    winners
}

/// NIP-01 replaceable ordering: newer `created_at` wins; on a tie, lowest `id` wins.
fn beats(candidate: &Event, current: &Event) -> bool {
    match candidate.created_at.cmp(&current.created_at) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => candidate.id < current.id,
    }
}
