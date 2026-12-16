//! `naq`: a CLI signer for nostr-pq identities (wire §12), named for nak, the nostr army knife.
//! For local testing with generated keys.
//!
//! Three kinds of file, all plain JSON written with mode 0600 (no encryption: test keys only):
//!
//! - **signer** (online): the current root's 96-byte seed, the home key, and the last key-state
//!   event it signed. That event is the signer's state: each command re-verifies it, edits it,
//!   signs a successor and checks the successor before saving.
//! - **backup** (offline): the mnemonic, `pq_seed`, the standby seed and the chain length.
//!   Needed only to rotate to the next root.
//! - **device**: a Schnorr key (a hot key, or a carrier for a post-quantum key) and optionally
//!   an ML-DSA-44 key, plus the identity it posts for once authorized.
//!
//! Commands that change the key-state print the new event as one JSON line on stdout; publish
//! it with any client, e.g. `naq authorize … | nak event ws://localhost:7777`.

use nostr_pq::Alg;
use nostr_pq::consts::{Config, DEFAULT_CHAIN_LEN, DEFAULT_KIND_KEY_STATE, MAX_CLASSICAL_EXP, MAX_ROOT_EPOCH};
use nostr_pq::crypto::{MlDsaKey, Randomness, RootKey, schnorr_keypair, x_wing_public, xonly};
use nostr_pq::daily::{History, sign_daily, verify_daily};
use nostr_pq::derive::{host_secret, kem_seed, pq_seed_from_mnemonic, root_seed};
use nostr_pq::event::Event;
use nostr_pq::identity::{PubKey, chain_commitments, compute_pq_id};
use nostr_pq::keystate::{HotKey, KeyState, Status, key_id, verify_key_state};
use nostr_pq::nip44v3;
use nostr_pq::replaceable::resolve_replaceable;
use nostr_pq::tracker::{Offer, Tracker};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::BufRead;
use std::process::exit;

const DAY: u64 = 86_400;
const RND: Randomness = Randomness::Hedged;

const USAGE: &str = "usage: naq <command> [options]

  genesis   --signer F --backup F [--home-secret HEX] [--chain-len N] [--standby-seed]
            [--mnemonic WORDS] [--kem] [--days N]
  device    --out F [--ml-dsa [--ml-dsa-alg ml-dsa-44|ml-dsa-65|ml-dsa-87]]
  authorize --signer F --device F [--key schnorr|ml-dsa] [--days N]
  renew     --signer F [KEY] [--days N]          (no KEY: every active classical key)
  retire    --signer F KEY
  revoke    --signer F KEY [--at UNIX_TIME]
  rotate    --signer F --backup F [--new-home]
  note      --device F --content TEXT [--key schnorr|ml-dsa] [--event-kind N] [--d VAL]
            [--untagged] [--created-at T] [--pq-id HEX --home HEX] (claim another identity)
  show      --signer F | --device F
  verify    [--now T]                                 (JSONL events on stdin)
  resolve   [--now T]                                 (JSONL events on stdin -> winning replaceable events)
  encrypt   (--signer F | --kem-pk HEX) --content TEXT
  decrypt   --backup F --payload B64 [--max-kem N]    (tries KEM_N..KEM_0, default N=0)

KEY is --key-id HEX, or --device F [--key schnorr|ml-dsa].
Every command takes [--now UNIX_TIME] and [--kind N] (key-state kind, default 10203).
--days is the lifetime of classical hot keys (default 90, at most 366).";

// ---------------------------------------------------------------- files

#[derive(Serialize, Deserialize)]
struct SignerFile {
    kind: u64,
    /// `SK.seed ‖ SK.prf ‖ PK.seed` of the current root `R_e`.
    root_seed: String,
    home_secret: String,
    /// The last key-state this signer produced.
    state: Value,
}

#[derive(Serialize, Deserialize)]
struct BackupFile {
    mnemonic: Option<String>,
    pq_seed: String,
    /// Seed of `R_1 … R_N`; `null` means `pq_seed`.
    standby_seed: Option<String>,
    chain_len: u64,
    pq_id: String,
}

#[derive(Serialize, Deserialize)]
struct DeviceFile {
    schnorr_secret: String,
    ml_dsa_xi: Option<String>,
    /// The ML-DSA parameter set of `ml_dsa_xi`; absent means `ml-dsa-44`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ml_dsa_alg: Option<String>,
    /// Set by `authorize`: the identity this device posts for.
    pq_id: Option<String>,
    home: Option<String>,
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &str) -> T {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| die(&format!("can't read {path}: {e}")));
    serde_json::from_str(&text).unwrap_or_else(|e| die(&format!("{path}: {e}")))
}

/// Write a secret file: 0600, replaced atomically.
fn write_json<T: Serialize>(path: &str, value: &T) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = format!("{path}.tmp");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp);
    let text = serde_json::to_string_pretty(value).unwrap() + "\n";
    let r = f.as_mut().map_err(|e| e.to_string()).and_then(|f| f.write_all(text.as_bytes()).map_err(|e| e.to_string()));
    r.and_then(|_| std::fs::rename(&tmp, path).map_err(|e| e.to_string()))
        .unwrap_or_else(|e| die(&format!("can't write {path}: {e}")));
}

// ---------------------------------------------------------------- small helpers

fn die(msg: &str) -> ! {
    eprintln!("naq: {msg}");
    exit(1)
}

fn unhex<const N: usize>(s: &str, what: &str) -> [u8; N] {
    let v = hex::decode(s).unwrap_or_else(|_| die(&format!("{what}: not hex")));
    v.try_into().unwrap_or_else(|_| die(&format!("{what}: wrong length")))
}

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).unwrap_or_else(|e| die(&format!("no system randomness: {e}")));
    b
}

/// Minimal `--name value` / `--flag` parsing. Unknown options are an error.
struct Args {
    opts: Vec<(String, Option<String>)>,
    used: Vec<String>,
}

impl Args {
    fn parse(raw: impl Iterator<Item = String>, flags: &[&str]) -> Args {
        let mut raw = raw.peekable();
        let mut opts = vec![];
        while let Some(a) = raw.next() {
            if !a.starts_with("--") {
                die(&format!("unexpected argument {a}"));
            }
            let v = if flags.contains(&a.as_str()) {
                None
            } else {
                Some(raw.next().unwrap_or_else(|| die(&format!("{a} needs a value"))))
            };
            opts.push((a, v));
        }
        Args { opts, used: vec![] }
    }
    fn get(&mut self, name: &str) -> Option<String> {
        self.used.push(name.into());
        self.opts.iter().find(|(n, _)| n == name).and_then(|(_, v)| v.clone())
    }
    fn req(&mut self, name: &str) -> String {
        self.get(name).unwrap_or_else(|| die(&format!("{name} is required")))
    }
    fn flag(&mut self, name: &str) -> bool {
        self.used.push(name.into());
        self.opts.iter().any(|(n, _)| n == name)
    }
    fn num(&mut self, name: &str) -> Option<u64> {
        self.get(name).map(|v| v.parse().unwrap_or_else(|_| die(&format!("{name}: not a number"))))
    }
    /// Call after reading every option the command accepts.
    fn done(&self) {
        if let Some((n, _)) = self.opts.iter().find(|(n, _)| !self.used.contains(n)) {
            die(&format!("unknown option {n}"));
        }
    }
}

struct Ctx {
    now: u64,
    cfg: Config,
}

fn days(args: &mut Args) -> u64 {
    let d = args.num("--days").unwrap_or(90);
    if d * DAY > MAX_CLASSICAL_EXP {
        die("--days: a classical key may be authorized for at most 366 days");
    }
    d * DAY
}

fn root_pubkey(seed: &[u8; 32], j: u64) -> (RootKey, PubKey) {
    let key = RootKey::from_seed96(&root_seed(seed, j));
    let pk = PubKey { alg: Alg::SlhDsaSha2_256s, pk: key.public() };
    (key, pk)
}

/// The public keys `R_0 … R_N` of a backup (§4.2: standbys optionally from their own seed).
fn chain_pubkeys(b: &BackupFile) -> Vec<PubKey> {
    let pq_seed: [u8; 32] = unhex(&b.pq_seed, "pq_seed");
    let standby: [u8; 32] = b.standby_seed.as_deref().map_or(pq_seed, |s| unhex(s, "standby_seed"));
    eprintln!("naq: deriving {} SLH-DSA roots…", b.chain_len + 1);
    (0..=b.chain_len).map(|j| root_pubkey(if j == 0 { &pq_seed } else { &standby }, j).1).collect()
}

/// `Host_k` for the first index `k ≥ from` that yields a valid key (§4.3).
fn host_from(pq_seed: &[u8; 32], from: u64) -> [u8; 32] {
    (from..).find_map(|k| host_secret(pq_seed, k)).unwrap()
}

fn schnorr_pk(secret_hex: &str) -> [u8; 32] {
    xonly(&schnorr_keypair(&unhex(secret_hex, "secret")).unwrap_or_else(|| die("invalid secp256k1 secret")))
}

// ---------------------------------------------------------------- the signer

impl SignerFile {
    fn current(&self, ctx: &Ctx) -> (KeyState, u64) {
        let ev = Event::from_json(&self.state.to_string()).unwrap_or_else(|c| die(&format!("signer state: {c}")));
        let v = verify_key_state(&ev, &ctx.cfg).unwrap_or_else(|c| die(&format!("signer state doesn't verify: {c}")));
        (v.state, v.created_at)
    }

    /// Sign `next` (`seq` already bumped by the caller), check it is a valid successor, save.
    fn publish(&mut self, ctx: &Ctx, path: &str, next: &KeyState, prev_created_at: Option<u64>) {
        let created_at = prev_created_at.map_or(ctx.now, |p| ctx.now.max(p + 1));
        let root = RootKey::from_seed96(&unhex(&self.root_seed, "root_seed"));
        let home = schnorr_keypair(&unhex(&self.home_secret, "home_secret")).unwrap();
        let ev = next.sign(&ctx.cfg, created_at, &root, &home, RND);

        // Refuse to save anything a verifier holding the previous state wouldn't accept.
        let mut t = Tracker::new(ctx.cfg.clone());
        if prev_created_at.is_some() {
            t.offer(&Event::from_json(&self.state.to_string()).unwrap(), ctx.now);
        }
        match t.offer(&ev, ctx.now) {
            Offer::Accepted => {}
            other => die(&format!("refusing to publish: the new state would be {}", other.as_string())),
        }
        self.state = serde_json::from_str(&ev.to_json()).unwrap();
        write_json(path, self);
        println!("{}", ev.to_json());
        eprintln!("naq: key-state epoch {} seq {} ({} bytes)", next.root_epoch, next.seq, ev.to_json().len());
    }
}

/// A device's public key: its Schnorr key, or (`ml-dsa`) its ML-DSA key.
fn device_key(dev: &DeviceFile, which: &str) -> (Alg, Vec<u8>) {
    match which {
        "schnorr" => (Alg::SchnorrSecp256k1, schnorr_pk(&dev.schnorr_secret).to_vec()),
        "ml-dsa" => {
            let k = ml_dsa_key(dev);
            (k.alg(), k.public())
        }
        _ => die("--key is schnorr or ml-dsa"),
    }
}

fn ml_dsa_key(dev: &DeviceFile) -> MlDsaKey {
    let xi = dev.ml_dsa_xi.as_deref().unwrap_or_else(|| die("device has no ML-DSA key (naq device --ml-dsa)"));
    MlDsaKey::from_xi(ml_dsa_alg(dev.ml_dsa_alg.as_deref()), &unhex(xi, "ml_dsa_xi"))
}

fn ml_dsa_alg(name: Option<&str>) -> Alg {
    match Alg::from_id(name.unwrap_or("ml-dsa-44")) {
        Some(a @ (Alg::MlDsa44 | Alg::MlDsa65 | Alg::MlDsa87)) => a,
        _ => die("--ml-dsa-alg is ml-dsa-44, ml-dsa-65 or ml-dsa-87"),
    }
}

/// The hot key a command acts on: `--key-id HEX`, or `--device F [--key schnorr|ml-dsa]`.
fn selected_key_id(a: &mut Args) -> Option<String> {
    let (id, dev, which) = (a.get("--key-id"), a.get("--device"), a.get("--key"));
    match (id, dev) {
        (Some(_), Some(_)) => die("give --key-id or --device, not both"),
        (Some(id), None) => Some(id),
        (None, Some(dev)) => {
            let (alg, pk) = device_key(&read_json(&dev), which.as_deref().unwrap_or("schnorr"));
            Some(hex::encode(key_id(alg, &pk)))
        }
        (None, None) => None,
    }
}

fn find_hot<'a>(s: &'a mut KeyState, key_id_hex: &str) -> &'a mut HotKey {
    let want: [u8; 8] = unhex(key_id_hex, "--key-id");
    s.hot.iter_mut().find(|k| k.key_id() == want).unwrap_or_else(|| die("no hot key with that key_id"))
}

fn genesis(ctx: &Ctx, mut a: Args) {
    let (signer_path, backup_path) = (a.req("--signer"), a.req("--backup"));
    let chain_len = a.num("--chain-len").unwrap_or(DEFAULT_CHAIN_LEN);
    let (separate_standby, with_kem) = (a.flag("--standby-seed"), a.flag("--kem"));
    let home_secret = a.get("--home-secret");
    let mnemonic = a.get("--mnemonic");
    let lifetime = days(&mut a);
    a.done();
    if !(1..MAX_ROOT_EPOCH + 1).contains(&chain_len) {
        die("--chain-len must be 1 … 16");
    }
    for p in [&signer_path, &backup_path] {
        if std::path::Path::new(p).exists() {
            die(&format!("{p} exists; not overwriting"));
        }
    }

    let mnemonic = mnemonic.unwrap_or_else(|| bip39::Mnemonic::from_entropy(&random32()).unwrap().to_string());
    let pq_seed = pq_seed_from_mnemonic(&mnemonic, "").unwrap_or_else(|e| die(e));
    let backup = BackupFile {
        mnemonic: Some(mnemonic),
        pq_seed: hex::encode(pq_seed),
        standby_seed: separate_standby.then(|| hex::encode(random32())),
        chain_len,
        pq_id: String::new(),
    };
    let roots = chain_pubkeys(&backup);
    let next = chain_commitments(&roots);
    let (pq_id, nonce) = compute_pq_id(&roots[0], &next[0]).unwrap_or_else(|| die("no off-curve nonce"));

    // Home: the existing npub, or Host_0 for a new account. It is listed as an active hot key
    // so its untagged events are attributed (§10.1 rule 2).
    let home_secret = home_secret.map_or_else(|| host_from(&pq_seed, 0), |h| unhex(&h, "--home-secret"));
    let home = xonly(&schnorr_keypair(&home_secret).unwrap_or_else(|| die("invalid --home-secret")));
    let state = KeyState {
        pq_id,
        nonce,
        root_epoch: 0,
        seq: 0,
        past_roots: vec![],
        root: roots[0].clone(),
        next_root: next[0],
        home,
        kem: with_kem.then(|| x_wing_public(&kem_seed(&pq_seed, 0))),
        hot_min: None,
        hot: vec![HotKey {
            alg: Alg::SchnorrSecp256k1,
            pk: home.to_vec(),
            status: Status::Active { exp: Some(ctx.now + lifetime) },
        }],
    };
    let mut signer = SignerFile {
        kind: ctx.cfg.kind_key_state,
        root_seed: hex::encode(root_seed(&pq_seed, 0)),
        home_secret: hex::encode(home_secret),
        state: Value::Null,
    };
    write_json(&backup_path, &BackupFile { pq_id: hex::encode(pq_id), ..backup });
    signer.publish(ctx, &signer_path, &state, None);
    eprintln!("naq: pq_id {}  home {}", hex::encode(pq_id), hex::encode(home));
    eprintln!("naq: move {backup_path} offline; the signer needs only {signer_path}");
}

/// Commands that edit the current state: load, apply `edit`, bump `seq`, publish.
fn update(ctx: &Ctx, path: &str, edit: impl FnOnce(&mut KeyState, &mut SignerFile)) {
    let mut signer: SignerFile = read_json(path);
    let ctx = &Ctx { now: ctx.now, cfg: Config { kind_key_state: signer.kind, ..ctx.cfg.clone() } };
    let (mut s, created_at) = signer.current(ctx);
    edit(&mut s, &mut signer);
    s.seq += 1;
    signer.publish(ctx, path, &s, Some(created_at));
}

fn authorize(ctx: &Ctx, mut a: Args) {
    let (path, dev_path) = (a.req("--signer"), a.req("--device"));
    let mut dev: DeviceFile = read_json(&dev_path);
    let which = a.get("--key").unwrap_or_else(|| "schnorr".into());
    let lifetime = days(&mut a);
    a.done();
    let (alg, pk) = device_key(&dev, &which);
    let exp = alg.is_classical().then_some(ctx.now + lifetime);
    let key = HotKey { alg, pk, status: Status::Active { exp } };
    let mut ids = (String::new(), String::new());
    update(ctx, &path, |s, _| {
        if s.hot.iter().any(|k| k.key_id() == key.key_id()) {
            die("that key is already listed");
        }
        eprintln!("naq: authorizing {} key {}", key.alg.id(), hex::encode(key.key_id()));
        s.hot.push(key);
        ids = (hex::encode(s.pq_id), hex::encode(s.home));
    });
    (dev.pq_id, dev.home) = (Some(ids.0), Some(ids.1));
    write_json(&dev_path, &dev);
}

fn renew(ctx: &Ctx, mut a: Args) {
    let (path, id) = (a.req("--signer"), selected_key_id(&mut a));
    let exp = ctx.now + days(&mut a);
    a.done();
    update(ctx, &path, |s, _| {
        let keys: Vec<&mut HotKey> = match &id {
            Some(id) => vec![find_hot(s, id)],
            None => {
                s.hot.iter_mut().filter(|k| k.alg.is_classical() && matches!(k.status, Status::Active { .. })).collect()
            }
        };
        for k in keys {
            match k.status {
                Status::Active { .. } if k.alg.is_classical() => k.status = Status::Active { exp: Some(exp) },
                _ => die("only active classical keys have an expiry to renew"),
            }
        }
    });
}

fn retire_or_revoke(ctx: &Ctx, mut a: Args, revoke: bool) {
    let path = a.req("--signer");
    let id = selected_key_id(&mut a).unwrap_or_else(|| die("--key-id or --device is required"));
    let at = if revoke { a.num("--at").unwrap_or(ctx.now) } else { ctx.now };
    a.done();
    update(ctx, &path, |s, _| {
        let k = find_hot(s, &id);
        k.status = match (k.status, revoke) {
            (Status::Revoked { .. }, _) => die("already revoked"),
            (Status::Retired { .. }, false) => die("already retired"),
            (_, true) => Status::Revoked { at },
            (_, false) => Status::Retired { at },
        };
    });
}

fn rotate(ctx: &Ctx, mut a: Args) {
    let (path, backup): (String, BackupFile) = (a.req("--signer"), read_json(&a.req("--backup")));
    let new_home = a.flag("--new-home");
    let lifetime = days(&mut a);
    a.done();
    update(ctx, &path, |s, signer| {
        if s.pq_id != unhex::<32>(&backup.pq_id, "backup pq_id") {
            die("backup is for a different identity");
        }
        if s.next_root == [0; 32] {
            die("no standby root left: this is the last epoch of the chain");
        }
        let e = s.root_epoch + 1;
        let roots = chain_pubkeys(&backup);
        if roots[..e as usize] != s.roots()[..] {
            die("backup doesn't reproduce the published roots");
        }
        let pq_seed: [u8; 32] = unhex(&backup.pq_seed, "pq_seed");
        let standby = backup.standby_seed.as_deref().map_or(pq_seed, |x| unhex(x, "standby_seed"));
        s.past_roots.push(s.root.clone());
        s.root = roots[e as usize].clone();
        s.next_root = chain_commitments(&roots)[e as usize];
        s.root_epoch = e;
        signer.root_seed = hex::encode(root_seed(&standby, e));

        if new_home {
            // A compromised signer held the home key: revoke it and move home (§12).
            let old = s.home;
            for k in s.hot.iter_mut().filter(|k| k.pk == old) {
                k.status = Status::Revoked { at: ctx.now };
            }
            let secret = host_from(&pq_seed, e);
            s.home = xonly(&schnorr_keypair(&secret).unwrap());
            s.hot.push(HotKey {
                alg: Alg::SchnorrSecp256k1,
                pk: s.home.to_vec(),
                status: Status::Active { exp: Some(ctx.now + lifetime) },
            });
            signer.home_secret = hex::encode(secret);
            eprintln!("naq: home moved to {}", hex::encode(s.home));
        }
        eprintln!("naq: rotated to epoch {e}");
    });
}

// ---------------------------------------------------------------- devices and verification

fn device(mut a: Args) {
    let out = a.req("--out");
    let ml_alg = a.get("--ml-dsa-alg");
    let ml_dsa = a.flag("--ml-dsa") || ml_alg.is_some();
    let ml_alg = ml_alg.map(|n| ml_dsa_alg(Some(&n)).id().to_string());
    a.done();
    if std::path::Path::new(&out).exists() {
        die(&format!("{out} exists; not overwriting"));
    }
    let dev = DeviceFile {
        schnorr_secret: hex::encode(random32()),
        ml_dsa_xi: ml_dsa.then(|| hex::encode(random32())),
        ml_dsa_alg: ml_alg,
        pq_id: None,
        home: None,
    };
    write_json(&out, &dev);
    show_device(&dev);
}

fn note(ctx: &Ctx, mut a: Args) {
    let dev: DeviceFile = read_json(&a.req("--device"));
    let content = a.req("--content");
    let which = a.get("--key").unwrap_or_else(|| "schnorr".into());
    let event_kind = a.num("--event-kind").unwrap_or(1);
    let d_tag = a.get("--d");
    let untagged = a.flag("--untagged");
    let created_at = a.num("--created-at").unwrap_or(ctx.now);
    // Claim an identity other than the device's own (to show what verifiers do with it).
    let (pq_id, home) = (a.get("--pq-id").or(dev.pq_id.clone()), a.get("--home").or(dev.home.clone()));
    a.done();
    let carrier = schnorr_keypair(&unhex(&dev.schnorr_secret, "schnorr_secret")).unwrap();
    let pq = match which.as_str() {
        "schnorr" => None,
        "ml-dsa" => Some(ml_dsa_key(&dev)),
        _ => die("--key is schnorr or ml-dsa"),
    };
    let mut tags = vec![];
    if let Some(d) = d_tag {
        tags.push(vec!["d".into(), d]);
    }
    if !untagged {
        let (Some(id), Some(home)) = (pq_id, home) else { die("device isn't authorized yet (naq authorize)") };
        tags.push(vec!["Q".into(), id, home]);
    }
    let ev = sign_daily(&carrier, created_at, event_kind, tags, content, pq.as_ref(), RND);
    println!("{}", ev.to_json());
}

fn show_device(dev: &DeviceFile) {
    let mut out = json!({ "schnorr": { "pubkey": hex::encode(schnorr_pk(&dev.schnorr_secret)),
        "key_id": hex::encode(key_id(Alg::SchnorrSecp256k1, &schnorr_pk(&dev.schnorr_secret))) } });
    if dev.ml_dsa_xi.is_some() {
        let k = ml_dsa_key(dev);
        out[k.alg().id()] = json!({ "key_id": hex::encode(key_id(k.alg(), &k.public())) });
    }
    out["pq_id"] = json!(dev.pq_id);
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}

fn show(ctx: &Ctx, mut a: Args) {
    if let Some(p) = a.get("--device") {
        a.done();
        return show_device(&read_json(&p));
    }
    let signer: SignerFile = read_json(&a.req("--signer"));
    a.done();
    let (s, created_at) = signer.current(ctx);
    let hot: Vec<Value> = s
        .hot
        .iter()
        .map(|k| {
            let (status, time) = match k.status {
                Status::Active { exp } => ("active", exp),
                Status::Retired { at } => ("retired", Some(at)),
                Status::Revoked { at } => ("revoked", Some(at)),
            };
            json!({ "key_id": hex::encode(k.key_id()), "alg": k.alg.id(), "status": status, "time": time })
        })
        .collect();
    let out = json!({ "pq_id": hex::encode(s.pq_id), "root_epoch": s.root_epoch, "seq": s.seq,
        "created_at": created_at, "home": hex::encode(s.home), "standby_left": s.next_root != [0; 32], "hot": hot });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}

struct NoAnchors;
impl History for NoAnchors {
    fn anchor_time(&self, _: &str, _: &str) -> Option<u64> {
        None
    }
}

/// Read events (JSONL) and report what a fresh client verifier makes of each, in order.
fn verify(ctx: &Ctx, a: Args) {
    a.done();
    let mut t = Tracker::new(ctx.cfg.clone());
    for line in std::io::stdin().lock().lines().map_while(Result::ok).filter(|l| !l.trim().is_empty()) {
        let ev = match Event::from_json(&line) {
            Ok(ev) => ev,
            Err(c) => {
                println!("?                kind ?: invalid:{c}");
                continue;
            }
        };
        let id = ev.id.get(..16).unwrap_or(&ev.id).to_string();
        let result = if ev.kind == ctx.cfg.kind_key_state {
            t.offer(&ev, ctx.now).as_string()
        } else {
            let r = verify_daily(&ev, ctx.now, None, &t, &NoAnchors);
            format!(
                "{}{}{}{}",
                r.outcome.as_string(),
                if r.stale { " stale" } else { "" },
                if r.tainted { " tainted" } else { "" },
                if r.conflict { " conflict" } else { "" }
            )
        };
        println!("{id} kind {}: {result}", ev.kind);
    }
}

/// Read events (JSONL) and print the winning replaceable event per `(pq_id, slot)` as JSONL.
fn resolve(ctx: &Ctx, a: Args) {
    a.done();
    let mut t = Tracker::new(ctx.cfg.clone());
    let mut daily = vec![];
    for line in std::io::stdin().lock().lines().map_while(Result::ok).filter(|l| !l.trim().is_empty()) {
        let Ok(ev) = Event::from_json(&line) else { continue };
        if ev.kind == ctx.cfg.kind_key_state {
            t.offer(&ev, ctx.now);
        } else {
            daily.push(ev);
        }
    }
    for (_, ev) in resolve_replaceable(&daily, ctx.now, &t, &NoAnchors) {
        println!("{}", ev.to_json());
    }
}

fn encrypt_cmd(ctx: &Ctx, mut a: Args) {
    let content = a.req("--content");
    let pk = if let Some(h) = a.get("--kem-pk") {
        hex::decode(&h).unwrap_or_else(|_| die("--kem-pk: not hex"))
    } else {
        let signer: SignerFile = read_json(&a.req("--signer"));
        let (s, _) = signer.current(ctx);
        s.kem.unwrap_or_else(|| die("signer key-state has no KEM key"))
    };
    a.done();
    let payload = nip44v3::encrypt(&content, &pk).unwrap_or_else(|e| die(&format!("encrypt: {e}")));
    println!("{payload}");
}

fn decrypt_cmd(mut a: Args) {
    let backup: BackupFile = read_json(&a.req("--backup"));
    let payload = a.req("--payload");
    let max_k = a.num("--max-kem").unwrap_or(0);
    a.done();
    let pq_seed: [u8; 32] = unhex(&backup.pq_seed, "pq_seed");
    let seeds: Vec<[u8; 32]> = (0..=max_k).rev().map(|k| kem_seed(&pq_seed, k)).collect();
    let (_, pt) = nip44v3::decrypt_any(&payload, &seeds).unwrap_or_else(|e| die(&format!("decrypt: {e}")));
    println!("{pt}");
}

fn main() {
    let mut raw = std::env::args().skip(1);
    let Some(cmd) = raw.next() else { die(USAGE) };
    let flags = ["--standby-seed", "--kem", "--ml-dsa", "--untagged", "--new-home"];
    let mut a = Args::parse(raw, &flags);
    let now = a
        .num("--now")
        .unwrap_or_else(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs());
    let cfg = Config { kind_key_state: a.num("--kind").unwrap_or(DEFAULT_KIND_KEY_STATE), ..Config::default() };
    let ctx = Ctx { now, cfg };
    match cmd.as_str() {
        "genesis" => genesis(&ctx, a),
        "device" => device(a),
        "authorize" => authorize(&ctx, a),
        "renew" => renew(&ctx, a),
        "retire" => retire_or_revoke(&ctx, a, false),
        "revoke" => retire_or_revoke(&ctx, a, true),
        "rotate" => rotate(&ctx, a),
        "note" => note(&ctx, a),
        "show" => show(&ctx, a),
        "verify" => verify(&ctx, a),
        "resolve" => resolve(&ctx, a),
        "encrypt" => encrypt_cmd(&ctx, a),
        "decrypt" => decrypt_cmd(a),
        "help" | "--help" | "-h" => println!("{USAGE}"),
        _ => die(&format!("unknown command {cmd}\n{USAGE}")),
    }
}
