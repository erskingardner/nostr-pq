//! Standalone NIP-85 (`kind: 30382`) Trusted Assertions aggregator for PQ identities
//! (XX.md "Resolving Keys to Identities" & "Fetching Key-States Efficiently", NIP-85).
//!
//! Reads key-states and daily events, verifies and resolves them through [`Tracker`],
//! [`verify_daily`], and [`resolve_replaceable`], and produces signed `kind: 30382` assertions
//! with `d = pq_id` (and optionally a duplicate with `d = home` for legacy clients).
//!
//! Standard NIP-85 tags emitted: `followers`, `post_cnt`, `reply_cnt`, `first_created_at`, `rank`.
//! Experimental / illustrative PQ tags emitted for cold-start and replaceable-event aggregation:
//! `pq_state` (`[epoch, seq, home, state_digest, tainted]`) and `pq_replaceable` (`[slot, event_id]`).

use crate::crypto::{Randomness, is_valid_xonly};
use crate::daily::{History, Outcome, verify_daily};
use crate::encoding::hex32;
use crate::event::{Event, Tags};
use crate::identity::is_off_secp256k1;
use crate::replaceable::{ReplaceableSlot, resolve_replaceable};
use crate::tracker::Tracker;
use secp256k1::Keypair;
use std::collections::{BTreeMap, BTreeSet};

/// NIP-85 User Trusted Assertion event kind.
pub const KIND_NIP85_USER: u64 = 30382;

/// Aggregated metrics and pointers for one PQ identity (`pq_id`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentitySummary {
    pub pq_id: [u8; 32],
    pub home: [u8; 32],
    pub root_epoch: u64,
    pub seq: u64,
    pub state_digest: [u8; 32],
    pub tainted: bool,
    /// Distinct follower identities (PQ identities or unbound legacy pubkeys).
    pub followers: usize,
    /// Normalized 0..=100 WoT rank across the aggregated corpus.
    pub rank: u64,
    /// Valid + valid_historical `kind: 1` posts across all devices.
    pub post_cnt: usize,
    /// Valid + valid_historical `kind: 1` replies (carrying at least one `e` tag).
    pub reply_cnt: usize,
    /// Earliest `created_at` among valid + valid_historical daily events of this identity.
    pub first_created_at: Option<u64>,
    /// Winning replaceable daily events per slot (`kind: 0`, `3`, `10002`, `30000..40000`, etc.).
    pub replaceable: BTreeMap<ReplaceableSlot, String>,
}

/// Aggregate all tracked identities across `events` at time `now`.
///
/// Key-states should already have been offered to `tracker` (any key-states still present in
/// `events` are ignored here).
pub fn aggregate<'a>(
    events: impl IntoIterator<Item = &'a Event>,
    now: u64,
    tracker: &Tracker,
    history: &dyn History,
) -> BTreeMap<[u8; 32], IdentitySummary> {
    let all: Vec<&'a Event> = events.into_iter().collect();

    // 1. Initialize one summary per tracked PQ identity.
    let mut out: BTreeMap<[u8; 32], IdentitySummary> = tracker
        .ids
        .iter()
        .map(|(&pq_id, t)| {
            (
                pq_id,
                IdentitySummary {
                    pq_id,
                    home: t.current.state.home,
                    root_epoch: t.current.state.root_epoch,
                    seq: t.current.state.seq,
                    state_digest: t.current.digest,
                    tainted: t.tainted_epoch.is_some(),
                    followers: 0,
                    rank: 0,
                    post_cnt: 0,
                    reply_cnt: 0,
                    first_created_at: None,
                    replaceable: BTreeMap::new(),
                },
            )
        })
        .collect();

    // 2. Resolve replaceable events across devices for every PQ identity.
    let winners = resolve_replaceable(all.iter().copied(), now, tracker, history);
    for ((pq_id, slot), ev) in &winners {
        if let Some(s) = out.get_mut(pq_id) {
            s.replaceable.insert(slot.clone(), ev.id.clone());
        }
    }

    // 3. Verify daily events once: collect post/reply/first_created_at for PQ identities, and
    //    track the latest kind:3 follow list per unbound legacy pubkey.
    let mut legacy_kind3: BTreeMap<[u8; 32], &'a Event> = BTreeMap::new();
    for &ev in &all {
        if ev.kind == tracker.cfg.kind_key_state {
            continue;
        }
        let r = verify_daily(ev, now, None, tracker, history);
        match r.outcome {
            Outcome::Valid | Outcome::ValidHistorical => {
                if let Some(pq_id) = r.pq_id
                    && let Some(s) = out.get_mut(&pq_id)
                {
                    s.first_created_at = Some(match s.first_created_at {
                        Some(prev) => prev.min(ev.created_at),
                        None => ev.created_at,
                    });
                    if ev.kind == 1 {
                        s.post_cnt += 1;
                        if ev.tags.iter().any(|t| t.first().map(String::as_str) == Some("e")) {
                            s.reply_cnt += 1;
                        }
                    }
                }
            }
            Outcome::NotPq if ev.kind == 3 => {
                let pk = ev.pubkey_bytes();
                let replace = match legacy_kind3.get(&pk) {
                    None => true,
                    Some(cur) => {
                        ev.created_at > cur.created_at || (ev.created_at == cur.created_at && ev.id < cur.id)
                    }
                };
                if replace {
                    legacy_kind3.insert(pk, ev);
                }
            }
            _ => {}
        }
    }

    // 4. Count identity-deduplicated followers on both sides (XX.md "Follows" & "Lists"):
    //    each follower identity (PQ identity or unbound legacy pubkey) contributes at most once
    //    to each followed PQ identity, even if it lists multiple keys of the target.
    let mut follower_sets: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>> = BTreeMap::new();

    // PQ followers: use their resolved multi-device kind:3.
    for ((follower_id, slot), ev) in &winners {
        if *slot == ReplaceableSlot::Regular(3) {
            record_follows(*follower_id, ev, now, tracker, history, &out, &mut follower_sets);
        }
    }
    // Legacy followers: use their latest kind:3 (skip if their key is bound to a PQ identity).
    for (pk, ev) in &legacy_kind3 {
        let resolved = tracker.resolve(pk, now, history);
        if resolved.bound {
            continue;
        }
        record_follows(*pk, ev, now, tracker, history, &out, &mut follower_sets);
    }

    for (target, set) in &follower_sets {
        if let Some(s) = out.get_mut(target) {
            s.followers = set.len();
        }
    }

    // 5. Simple normalized 0..=100 WoT rank based on follower count within the corpus.
    let max_followers = out.values().map(|s| s.followers).max().unwrap_or(0);
    if max_followers > 0 {
        for s in out.values_mut() {
            s.rank = ((s.followers as u64) * 100) / (max_followers as u64);
        }
    }

    out
}

/// Extract followed PQ identities from a `kind: 3` event.
///
/// Per XX.md "Lists": if a `p` tag has a 5th element (`tag[4]`) that is a valid 64-hex off-curve
/// `pq_id`, it takes precedence over resolving `tag[1]`. Otherwise `tag[1]` is resolved via
/// [`Tracker::resolve`].
fn record_follows(
    follower_id: [u8; 32],
    kind3: &Event,
    now: u64,
    tracker: &Tracker,
    history: &dyn History,
    known: &BTreeMap<[u8; 32], IdentitySummary>,
    follower_sets: &mut BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
) {
    for tag in &kind3.tags {
        if tag.first().map(String::as_str) != Some("p") {
            continue;
        }
        let target = tag
            .get(4)
            .and_then(|s| hex32(s))
            .filter(is_off_secp256k1)
            .or_else(|| {
                tag.get(1)
                    .and_then(|s| hex32(s))
                    .filter(|k| is_off_secp256k1(k) || is_valid_xonly(k))
                    .map(|k| tracker.resolve(&k, now, history).id)
            });
        if let Some(t) = target
            && known.contains_key(&t)
        {
            follower_sets.entry(t).or_default().insert(follower_id);
        }
    }
}

/// Sign a NIP-85 `kind: 30382` Trusted Assertion event for `summary`.
///
/// `subject_hex` is `hex(summary.pq_id)` for the primary assertion, or `hex(summary.home)` when
/// duplicating for legacy clients (XX.md "Scores").
pub fn sign_assertion(
    service_key: &Keypair,
    created_at: u64,
    summary: &IdentitySummary,
    subject_hex: String,
    rnd: Randomness,
) -> Event {
    let mut tags: Tags = vec![
        vec!["d".into(), subject_hex],
        vec!["rank".into(), summary.rank.to_string()],
        vec!["followers".into(), summary.followers.to_string()],
        vec!["post_cnt".into(), summary.post_cnt.to_string()],
        vec!["reply_cnt".into(), summary.reply_cnt.to_string()],
    ];
    if let Some(first) = summary.first_created_at {
        tags.push(vec!["first_created_at".into(), first.to_string()]);
    }
    // Experimental / illustrative PQ cold-start & replaceable-event summary tags.
    tags.push(vec![
        "pq_state".into(),
        summary.root_epoch.to_string(),
        summary.seq.to_string(),
        hex::encode(summary.home),
        hex::encode(summary.state_digest),
        if summary.tainted { "1".into() } else { "0".into() },
    ]);
    for (slot, id) in &summary.replaceable {
        let slot_str = match slot {
            ReplaceableSlot::Regular(k) => k.to_string(),
            ReplaceableSlot::Addressable(k, d) => format!("{k}:{d}"),
        };
        tags.push(vec!["pq_replaceable".into(), slot_str, id.clone()]);
    }
    Event::sign(service_key, created_at, KIND_NIP85_USER, tags, String::new(), rnd)
}
