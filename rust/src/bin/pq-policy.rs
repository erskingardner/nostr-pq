//! `pq-policy`: a write-policy plugin applying wire §11 (R1–R9), for strfry and wok.
//!
//! Both relays use strfry's plugin protocol (`strfry/docs/plugins.md`): one JSON request per
//! line on stdin, one JSON verdict per line on stdout, one request at a time.
//!
//! ```text
//! pq-policy [--state FILE] [--kind N] [--require-known-state] [--reject-unsupported]
//!           [--hot-algs ALG,...] [--sunset ALG=UNIX_TIME]...
//! ```
//!
//! `--hot-algs` lists the hot algorithms the relay verifies (default: all four; the required
//! `schnorr-secp256k1` and `ml-dsa-44` are always included). Events signed by a key of any
//! other listed-in-key-state algorithm are `unsupported`: accepted, or rejected with
//! `--reject-unsupported` (R8).
//!
//! The relay's clock is `receivedAt`. Key-states that change what the plugin knows (accepted
//! ones, and forks, which taint an epoch) are appended to `--state` and replayed on start, so a
//! restart doesn't forget identities. The relay has no history oracle (§10.3): nothing is
//! anchored, so revoked keys' events are `unverified` and rejected (R6).

use nostr_pq::Alg;
use nostr_pq::consts::{Config, DEFAULT_KIND_KEY_STATE};
use nostr_pq::daily::{History, Outcome, verify_daily};
use nostr_pq::event::Event;
use nostr_pq::tracker::{Offer, Tracker};
use serde_json::{Value, json};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::process::exit;

/// No OpenTimestamps oracle; receipt times recorded by the plugin still count (§10.3).
struct NoAnchors;
impl History for NoAnchors {
    fn anchor_time(&self, _: &str, _: &str) -> Option<u64> {
        None
    }
}

struct Policy {
    tracker: Tracker,
    require_known_state: bool,
    reject_unsupported: bool,
    log: Option<File>,
}

enum Verdict {
    Accept,
    Reject(String),
}

impl Policy {
    fn key_state(&mut self, ev: &Event, received_at: u64) -> Verdict {
        let offer = self.tracker.offer(ev, received_at);
        eprintln!("pq-policy: key-state {} from {}: {}", short(&ev.id), short(&ev.pubkey), offer.as_string());
        if !matches!(offer, Offer::Rejected(_)) {
            self.remember(ev, received_at);
        }
        match offer {
            Offer::Accepted | Offer::Duplicate => Verdict::Accept, // R4
            Offer::Rejected(code) => Verdict::Reject(format!("invalid: pq key-state: {code}")), // R1
            Offer::IgnoredDowngrade => Verdict::Reject("blocked: pq key-state downgrade".into()), // R2
            Offer::Fork => Verdict::Reject("blocked: pq key-state fork".into()), // R3
            Offer::RevocationDropped => Verdict::Reject("blocked: pq key-state drops a revocation".into()), // R3
        }
    }

    fn daily(&self, ev: &Event, now: u64) -> Verdict {
        let r = verify_daily(ev, now, Some(now), &self.tracker, &NoAnchors);
        if r.outcome != Outcome::NotPq {
            let flags = format!(
                "{}{}{}",
                if r.stale { " stale" } else { "" },
                if r.tainted { " tainted" } else { "" },
                if r.conflict { " conflict" } else { "" }
            );
            eprintln!("pq-policy: event {} kind {}: {}{flags}", short(&ev.id), ev.kind, r.outcome.as_string());
        }
        match r.outcome {
            Outcome::Invalid(code) => Verdict::Reject(format!("invalid: pq {code}")), // R5
            Outcome::Unverified => Verdict::Reject("blocked: pq unverified".into()),  // R6
            Outcome::Valid | Outcome::ValidHistorical => Verdict::Accept,             // R7
            Outcome::NeedState if self.require_known_state => {
                Verdict::Reject("blocked: pq key-state unknown to this relay".into()) // R8
            }
            Outcome::Unsupported if self.reject_unsupported => {
                Verdict::Reject("blocked: pq signature algorithm not supported by this relay".into()) // R8
            }
            Outcome::NeedState | Outcome::Unsupported | Outcome::NotPq => Verdict::Accept, // R8, R9
        }
    }

    fn remember(&mut self, ev: &Event, received_at: u64) {
        if let Some(f) = &mut self.log {
            let rec = json!({ "received_at": received_at, "event": serde_json::from_str::<Value>(&ev.to_json()).unwrap() });
            if let Err(e) = writeln!(f, "{rec}").and_then(|_| f.flush()) {
                eprintln!("pq-policy: can't write state file: {e}"); // keep serving from memory
            }
        }
    }

    fn decide(&mut self, req: &Value) -> Verdict {
        let Some(ev) = req.get("event").map(Value::to_string) else {
            return Verdict::Reject("error: pq-policy: request has no event".into());
        };
        let ev = match Event::from_json(&ev) {
            Ok(ev) => ev,
            Err(code) => return Verdict::Reject(format!("invalid: pq {code}")),
        };
        let now = req.get("receivedAt").and_then(Value::as_u64).unwrap_or_else(unix_now);
        if ev.kind == self.tracker.cfg.kind_key_state { self.key_state(&ev, now) } else { self.daily(&ev, now) }
    }
}

/// First 16 characters, for logs; malformed input may be shorter.
fn short(s: &str) -> &str {
    s.get(..16).unwrap_or(s)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn usage(msg: &str) -> ! {
    eprintln!("pq-policy: {msg}");
    eprintln!(
        "usage: pq-policy [--state FILE] [--kind N] [--require-known-state] [--reject-unsupported] \
         [--hot-algs ALG,...] [--sunset ALG=UNIX_TIME]..."
    );
    exit(2)
}

fn main() {
    let mut cfg = Config { kind_key_state: DEFAULT_KIND_KEY_STATE, ..Config::default() };
    let (mut state_path, mut require_known_state, mut reject_unsupported) = (None, false, false);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_else(|| usage(&format!("{a} needs a value")));
        match a.as_str() {
            "--state" => state_path = Some(val()),
            "--kind" => cfg.kind_key_state = val().parse().unwrap_or_else(|_| usage("bad --kind")),
            "--require-known-state" => require_known_state = true,
            "--reject-unsupported" => reject_unsupported = true,
            "--hot-algs" => {
                let v = val();
                let mut algs: std::collections::BTreeSet<Alg> = [Alg::SchnorrSecp256k1, Alg::MlDsa44].into();
                for name in v.split(',') {
                    let alg = Alg::from_id(name).filter(|a| nostr_pq::alg::HOT_ALGS.contains(a));
                    algs.insert(alg.unwrap_or_else(|| usage(&format!("not a hot algorithm: {name}"))));
                }
                cfg.hot_algs = algs;
            }
            "--sunset" => {
                let v = val();
                let (alg, t) = v.split_once('=').unwrap_or_else(|| usage("--sunset wants ALG=UNIX_TIME"));
                let alg = Alg::from_id(alg).unwrap_or_else(|| usage("unknown algorithm"));
                cfg.sunset.insert(alg, t.parse().unwrap_or_else(|_| usage("bad sunset time")));
            }
            _ => usage(&format!("unknown argument {a}")),
        }
    }

    let mut policy = Policy { tracker: Tracker::new(cfg), require_known_state, reject_unsupported, log: None };
    if let Some(path) = state_path {
        if let Ok(f) = File::open(&path) {
            let mut n = 0;
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                if let Ok(rec) = serde_json::from_str::<Value>(&line)
                    && let Some(ev_val) = rec.get("event")
                    && let Ok(ev) = Event::from_json(&ev_val.to_string())
                {
                    let rcpt = rec.get("received_at").and_then(Value::as_u64).unwrap_or_else(unix_now);
                    policy.tracker.offer(&ev, rcpt);
                    n += 1;
                } else if let Ok(ev) = Event::from_json(&line) {
                    policy.tracker.offer(&ev, unix_now());
                    n += 1;
                }
            }
            eprintln!("pq-policy: replayed {n} key-states, {} identities", policy.tracker.ids.len());
        }
        let log = OpenOptions::new().create(true).append(true).open(&path);
        policy.log = Some(log.unwrap_or_else(|e| usage(&format!("can't open {path}: {e}"))));
    }

    let stdout = std::io::stdout();
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let Ok(req) = serde_json::from_str::<Value>(&line) else {
            eprintln!("pq-policy: unparseable request");
            continue;
        };
        let id = req.pointer("/event/id").cloned().unwrap_or(Value::Null);
        let out = match policy.decide(&req) {
            Verdict::Accept => json!({ "id": id, "action": "accept" }),
            Verdict::Reject(msg) => json!({ "id": id, "action": "reject", "msg": msg }),
        };
        let mut w = stdout.lock();
        if writeln!(w, "{out}").and_then(|_| w.flush()).is_err() {
            break;
        }
    }
}
