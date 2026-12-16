//! `pq-nip85`: standalone NIP-85 (`kind: 30382`) Trusted Assertions aggregator for PQ identities.
//!
//! Reads NIP-01 events as JSONL on stdin (for example from `nak req`), verifies key-states and
//! daily events through `nostr_pq`, aggregates identity-deduplicated follower/post counts and
//! multi-device replaceable-event pointers, and prints signed `kind: 30382` Trusted Assertions
//! as JSONL on stdout (ready to pipe into `nak event`).
//!
//! ```text
//! pq-nip85 --service-secret <64-hex> [--kind N] [--now UNIX_TIME] [--duplicate-home]
//!          [--sunset ALG=UNIX_TIME]...
//! ```

use nostr_pq::Alg;
use nostr_pq::consts::{Config, DEFAULT_KIND_KEY_STATE};
use nostr_pq::crypto::{Randomness, schnorr_keypair};
use nostr_pq::daily::History;
use nostr_pq::encoding::hex32;
use nostr_pq::event::Event;
use nostr_pq::nip85::{aggregate, sign_assertion};
use nostr_pq::tracker::Tracker;
use serde_json::Value;
use std::io::BufRead;
use std::process::exit;

struct NoAnchors;
impl History for NoAnchors {
    fn anchor_time(&self, _: &str, _: &str) -> Option<u64> {
        None
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn usage(msg: &str) -> ! {
    eprintln!("pq-nip85: {msg}");
    eprintln!(
        "usage: pq-nip85 --service-secret <64-hex> [--kind N] [--now UNIX_TIME] \
         [--duplicate-home] [--sunset ALG=UNIX_TIME]..."
    );
    exit(2)
}

fn main() {
    let mut cfg = Config { kind_key_state: DEFAULT_KIND_KEY_STATE, ..Config::default() };
    let mut service_sec: Option<String> = None;
    let mut now: Option<u64> = None;
    let mut duplicate_home = false;

    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_else(|| usage(&format!("{a} needs a value")));
        match a.as_str() {
            "--service-secret" => service_sec = Some(val()),
            "--kind" => cfg.kind_key_state = val().parse().unwrap_or_else(|_| usage("bad --kind")),
            "--now" => now = Some(val().parse().unwrap_or_else(|_| usage("bad --now"))),
            "--duplicate-home" => duplicate_home = true,
            "--sunset" => {
                let v = val();
                let (alg, t) = v.split_once('=').unwrap_or_else(|| usage("--sunset wants ALG=UNIX_TIME"));
                let alg = Alg::from_id(alg).unwrap_or_else(|| usage("unknown algorithm"));
                cfg.sunset.insert(alg, t.parse().unwrap_or_else(|_| usage("bad sunset time")));
            }
            "--help" | "-h" => usage("standalone NIP-85 Trusted Assertions aggregator for PQ identities"),
            _ => usage(&format!("unknown argument {a}")),
        }
    }

    let sec_hex = service_sec.unwrap_or_else(|| usage("--service-secret is required"));
    let sec = hex32(&sec_hex).unwrap_or_else(|| usage("--service-secret must be 64 lowercase hex chars"));
    let service_key = schnorr_keypair(&sec).unwrap_or_else(|| usage("invalid secp256k1 secret key"));
    let now = now.unwrap_or_else(unix_now);

    let mut tracker = Tracker::new(cfg.clone());
    let mut daily_events: Vec<Event> = Vec::new();
    let mut ks_count = 0usize;

    // Pass 1: ingest all events; offer key-states to Tracker (preserving optional received_at
    // wrapper lines if piped from pq-policy's --state file) and buffer daily events.
    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (ev, rcpt) = if let Ok(v) = serde_json::from_str::<Value>(line)
            && let Some(ev_val) = v.get("event")
            && let Ok(ev) = Event::from_json(&ev_val.to_string())
        {
            let r = v.get("received_at").and_then(Value::as_u64).unwrap_or(now);
            (ev, r)
        } else if let Ok(ev) = Event::from_json(line) {
            (ev, now)
        } else {
            continue;
        };
        if ev.kind == cfg.kind_key_state {
            tracker.offer(&ev, rcpt);
            ks_count += 1;
        } else {
            daily_events.push(ev);
        }
    }

    let summaries = aggregate(&daily_events, now, &tracker, &NoAnchors);
    eprintln!(
        "pq-nip85: ingested {ks_count} key-state(s), {} daily event(s) -> {} identit(ies)",
        daily_events.len(),
        summaries.len()
    );

    for summary in summaries.values() {
        let ev = sign_assertion(&service_key, now, summary, hex::encode(summary.pq_id), Randomness::Hedged);
        println!("{}", ev.to_json());
        if duplicate_home {
            let legacy = sign_assertion(&service_key, now, summary, hex::encode(summary.home), Randomness::Hedged);
            println!("{}", legacy.to_json());
        }
    }
}
