//! Checks the reference library against every file in `vectors/`, reading only the JSON.
//! `cargo test --release --test vectors`

use nostr_pq::alg::Alg;
use nostr_pq::crypto::{MlDsaKey, schnorr_keypair, x_wing_public, xonly};
use nostr_pq::daily::{History, verify_daily};
use nostr_pq::derive::{derive, host_secret, kem_seed, pq_seed_from_mnemonic, root_key, root_seed};
use nostr_pq::encoding::{b64_canonical, b64_exact, decimal, hex_exact};
use nostr_pq::event::{Event, Tags, serialize};
use nostr_pq::framing::{enc, h, sha256};
use nostr_pq::identity::pq_id_candidate;
use nostr_pq::keystate::{key_id, verify_key_state};
use nostr_pq::testvec::{Chain, ConfigJson, DailySigners, StateInput, unhex32};
use nostr_pq::tracker::Tracker;
use serde_json::Value;
use std::collections::BTreeMap;

fn load(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors").join(name);
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(v["spec_version"], "0.5", "{name}: vectors are for a different spec version");
    v
}
fn arr(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap()
}
fn st(v: &Value) -> &str {
    v.as_str().unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(st(v)).unwrap()
}
fn hx(b: &[u8]) -> String {
    hex::encode(b)
}
fn config(v: &Value) -> nostr_pq::Config {
    serde_json::from_value::<ConfigJson>(v.clone()).unwrap().to_config()
}
fn event(v: &Value) -> Event {
    serde_json::from_value(v.clone()).unwrap()
}

#[test]
fn framing() {
    let v = load("framing.json");
    for c in arr(&v["enc"]) {
        let fields: Vec<Vec<u8>> = arr(&c["fields"]).iter().map(bytes).collect();
        let refs: Vec<&[u8]> = fields.iter().map(|f| f.as_slice()).collect();
        assert_eq!(hx(&enc(&refs)), st(&c["out"]));
    }
    for c in arr(&v["h"]) {
        let fields: Vec<Vec<u8>> = arr(&c["fields"]).iter().map(bytes).collect();
        let refs: Vec<&[u8]> = fields.iter().map(|f| f.as_slice()).collect();
        assert_eq!(hx(&h(st(&c["label"]), &refs)), st(&c["out"]));
    }
}

#[test]
fn encoding() {
    let v = load("encoding.json");
    for c in arr(&v["base64"]) {
        let out = match c["len"].as_u64() {
            Some(n) => b64_exact(st(&c["input"]), n as usize),
            None => b64_canonical(st(&c["input"])),
        };
        assert_eq!(out.is_some(), c["valid"].as_bool().unwrap(), "base64 {:?}", c["input"]);
        assert_eq!(out.map(|b| hx(&b)), c["bytes"].as_str().map(String::from));
    }
    for c in arr(&v["hex"]) {
        let out = hex_exact(st(&c["input"]), c["len"].as_u64().unwrap() as usize);
        assert_eq!(out.is_some(), c["valid"].as_bool().unwrap(), "hex {:?}", c["input"]);
    }
    for c in arr(&v["decimal"]) {
        assert_eq!(decimal(st(&c["input"])), c["value"].as_u64(), "decimal {:?}", c["input"]);
    }
}

#[test]
fn serialization() {
    for c in arr(&load("serialization.json")["cases"]) {
        let tags: Tags = serde_json::from_value(c["tags"].clone()).unwrap();
        let ser = serialize(
            st(&c["pubkey"]),
            c["created_at"].as_u64().unwrap(),
            c["kind"].as_u64().unwrap(),
            &tags,
            st(&c["content"]),
        );
        assert_eq!(hx(&ser), st(&c["serialized"]));
        assert_eq!(hx(&sha256(&ser)), st(&c["id"]));
    }
}

#[test]
fn derivation() {
    let v = load("derive.json");
    for c in arr(&v["mnemonic"]) {
        let got = pq_seed_from_mnemonic(st(&c["mnemonic"]), st(&c["passphrase"])).ok().map(|p| hx(&p));
        assert_eq!(got, c["pq_seed"].as_str().map(String::from), "{}", c["mnemonic"]);
    }
    for c in arr(&v["derive"]) {
        let mut out = vec![0u8; c["len"].as_u64().unwrap() as usize];
        derive(
            &bytes(&c["seed"]),
            st(&c["purpose"]),
            c["index"].as_u64().unwrap(),
            Alg::from_id(st(&c["alg"])).unwrap(),
            &mut out,
        );
        assert_eq!(hx(&out), st(&c["out"]));
    }
    for c in arr(&v["root"]) {
        let (seed, j) = (unhex32(st(&c["seed"])), c["index"].as_u64().unwrap());
        assert_eq!(hx(&root_seed(&seed, j)), st(&c["seed96"]));
        assert_eq!(hx(&root_key(&seed, j).public()), st(&c["pk"]));
    }
    for c in arr(&v["kem"]) {
        let dk = kem_seed(&unhex32(st(&c["pq_seed"])), c["index"].as_u64().unwrap());
        assert_eq!(hx(&dk), st(&c["seed"]));
        assert_eq!(hx(&x_wing_public(&dk)), st(&c["pk"]));
    }
    for c in arr(&v["host"]) {
        let sk = host_secret(&unhex32(st(&c["pq_seed"])), c["index"].as_u64().unwrap()).unwrap();
        assert_eq!(hx(&sk), st(&c["secret"]));
        assert_eq!(hx(&xonly(&schnorr_keypair(&sk).unwrap())), st(&c["pubkey"]));
    }
    for c in arr(&v["hot"]) {
        let alg = Alg::from_id(st(&c["alg"])).unwrap();
        let secret = unhex32(st(&c["secret"]));
        let pk = match alg {
            Alg::MlDsa44 | Alg::MlDsa65 | Alg::MlDsa87 => MlDsaKey::from_xi(alg, &secret).public(),
            _ => xonly(&schnorr_keypair(&secret).unwrap()).to_vec(),
        };
        assert_eq!(hx(&pk), st(&c["pk"]));
        assert_eq!(hx(&key_id(alg, &pk)), st(&c["key_id"]));
    }
}

#[test]
fn identity() {
    for c in arr(&load("identity.json")["cases"]) {
        let standby = c["standby_seed"].as_str().map(unhex32);
        let chain = Chain::new(&unhex32(st(&c["pq_seed"])), standby.as_ref(), c["chain_len"].as_u64().unwrap());
        let roots: Vec<String> = chain.pks.iter().map(|r| hx(&r.pk)).collect();
        let next: Vec<String> = chain.next.iter().map(|n| hx(n)).collect();
        assert_eq!(serde_json::to_value(roots).unwrap(), c["roots"], "{}", c["name"]);
        assert_eq!(serde_json::to_value(next).unwrap(), c["next"]);
        assert_eq!(hx(&chain.pq_id), st(&c["pq_id"]));
        assert_eq!(chain.nonce as u64, c["nonce"].as_u64().unwrap());
        for (n, cand) in arr(&c["candidates"]).iter().enumerate() {
            assert_eq!(hx(&pq_id_candidate(n as u8, &chain.pks[0], &chain.next[0])), st(cand));
        }
    }
}

#[test]
fn keystate_valid() {
    for c in arr(&load("keystate-valid.json")["cases"]) {
        let cfg = config(&c["config"]);
        let input: StateInput = serde_json::from_value(c["input"].clone()).unwrap();
        let expected = event(&c["event"]);
        assert_eq!(input.build(&cfg), expected, "{}: rebuild", c["name"]);
        let v = verify_key_state(&expected, &cfg).unwrap_or_else(|e| panic!("{}: {e}", c["name"]));
        assert_eq!(hx(&v.digest), st(&c["digest"]));
    }
}

#[test]
fn keystate_invalid() {
    for c in arr(&load("keystate-invalid.json")["cases"]) {
        let cfg = config(&c["config"]);
        let got = match c.get("event_json") {
            Some(raw) => Event::from_json(st(raw)).and_then(|e| verify_key_state(&e, &cfg).map(|_| ())),
            None => verify_key_state(&event(&c["event"]), &cfg).map(|_| ()),
        };
        assert_eq!(got.err().map(|e| e.as_str()), Some(st(&c["code"])), "{}", c["name"]);
    }
}

#[test]
fn keystate_sequence() {
    for c in arr(&load("keystate-sequence.json")["cases"]) {
        let mut tr = Tracker::new(config(&c["config"]));
        for step in arr(&c["steps"]) {
            let ev = event(&step["event"]);
            assert_eq!(tr.offer(&ev, ev.created_at).as_string(), st(&step["result"]), "{}", c["name"]);
            let t = tr.ids.values().next().unwrap();
            let cur = [t.current.state.root_epoch, t.current.state.seq];
            assert_eq!(serde_json::to_value(cur).unwrap(), step["current"]);
            assert_eq!(t.tainted_epoch, step["tainted_epoch"].as_u64());
        }
    }
}

struct Anchors(BTreeMap<String, u64>);
impl History for Anchors {
    fn anchor_time(&self, id: &str, _sig: &str) -> Option<u64> {
        self.0.get(id).copied()
    }
}

#[test]
fn daily() {
    let v = load("daily.json");
    for (name, input) in v["key_state_inputs"].as_object().unwrap() {
        let input: StateInput = serde_json::from_value(input.clone()).unwrap();
        assert_eq!(input.build(&Default::default()), event(&v["key_states"][name]), "state {name}");
    }
    for c in arr(&v["cases"]) {
        let now = c["now"].as_u64().unwrap();
        let state_rcpt = c.get("key_state_received_at").and_then(Value::as_object);
        let mut tr = Tracker::new(config(&c["config"]));
        for name in arr(&c["key_states"]) {
            let n = st(name);
            let rcpt = state_rcpt.and_then(|m| m.get(n)).and_then(Value::as_u64).unwrap_or(now);
            tr.offer(&event(&v["key_states"][n]), rcpt);
        }
        let anchors = Anchors(serde_json::from_value(c["anchors"].clone()).unwrap());
        let received_at = c.get("received_at").and_then(Value::as_u64);
        let (outcome, stale, tainted, conflict) = match c.get("event_json") {
            Some(raw) => match Event::from_json(st(raw)) {
                Err(code) => (format!("invalid:{code}"), false, false, false),
                Ok(ev) => {
                    let r = verify_daily(&ev, now, received_at, &tr, &anchors);
                    (r.outcome.as_string(), r.stale, r.tainted, r.conflict)
                }
            },
            None => {
                let ev = event(&c["event"]);
                if let Some(sg) = c["signers"].as_object() {
                    let sg: DailySigners = serde_json::from_value(Value::Object(sg.clone())).unwrap();
                    assert_eq!(sg.rebuild(&ev), ev, "{}: rebuild", c["name"]);
                }
                let r = verify_daily(&ev, now, received_at, &tr, &anchors);
                (r.outcome.as_string(), r.stale, r.tainted, r.conflict)
            }
        };
        assert_eq!(outcome, st(&c["outcome"]), "{}", c["name"]);
        assert_eq!(stale, c["stale"].as_bool().unwrap(), "{}", c["name"]);
        assert_eq!(tainted, c["tainted"].as_bool().unwrap(), "{}", c["name"]);
        assert_eq!(conflict, c["conflict"].as_bool().unwrap(), "{}", c["name"]);
    }
}

#[test]
fn nip44_v3() {
    use nostr_pq::framing::sha256;
    use nostr_pq::nip44v3;
    let dehex = |v: &Value| hex::decode(st(v)).unwrap();
    let v = load("nip44-v3.json");
    for pair in arr(&v["padded_len"]) {
        assert_eq!(nip44v3::calc_padded_len(pair[0].as_u64().unwrap()), pair[1].as_u64().unwrap());
    }
    for c in arr(&v["valid"]) {
        let seed: [u8; 32] = dehex(&c["recipient_seed"]).try_into().unwrap();
        let pk = dehex(&c["recipient_pk"]);
        let eseed: [u8; 64] = dehex(&c["eseed"]).try_into().unwrap();
        let nonce: [u8; 32] = dehex(&c["nonce"]).try_into().unwrap();
        let pt = st(&c["plaintext"]);
        let payload = nip44v3::encrypt_deterministic(pt, &pk, &eseed, &nonce).unwrap();
        assert_eq!(payload, st(&c["payload"]), "{}", c["name"]);
        assert_eq!(nip44v3::decrypt(&payload, &seed).unwrap(), pt, "{}", c["name"]);
    }
    for c in arr(&v["valid_long"]) {
        let seed: [u8; 32] = dehex(&c["recipient_seed"]).try_into().unwrap();
        let pk = dehex(&c["recipient_pk"]);
        let eseed: [u8; 64] = dehex(&c["eseed"]).try_into().unwrap();
        let nonce: [u8; 32] = dehex(&c["nonce"]).try_into().unwrap();
        let pt = st(&c["plaintext_char"]).repeat(c["plaintext_len"].as_u64().unwrap() as usize);
        let payload = nip44v3::encrypt_deterministic(&pt, &pk, &eseed, &nonce).unwrap();
        assert_eq!(hex::encode(sha256(payload.as_bytes())), st(&c["payload_sha256"]), "{}", c["name"]);
        assert_eq!(nip44v3::decrypt(&payload, &seed).unwrap(), pt, "{}", c["name"]);
    }
    for c in arr(&v["invalid_decrypt"]) {
        let seed: [u8; 32] = dehex(&c["recipient_seed"]).try_into().unwrap();
        let err = nip44v3::decrypt(st(&c["payload"]), &seed).unwrap_err().to_string();
        assert_eq!(err, st(&c["error"]), "{}", c["name"]);
    }
}
