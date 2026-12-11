# nostr-pq

**An implementation test for the draft NIP "Post-Quantum Rotatable Identities and Hybrid
Encryption"
([nostr-protocol/nips#2566](https://github.com/nostr-protocol/nips/pull/2566)).**

The NIP describes an architecture. This repo pins it down to bytes and builds it twice, to
answer three questions:

1. **Can it be implemented as written?** Where the NIP left a choice open, the choice made here
   is recorded in [`spec/DECISIONS.md`](spec/DECISIONS.md). The changes this work suggested for
   the NIP itself have all been made there;
   [`spec/feedback-for-xx.md`](spec/feedback-for-xx.md) maps each one to its NIP section.
2. **Does it work?** Two implementations, Rust and TypeScript, agree on 317 shared test vectors.
   The TypeScript one was written from the spec text alone, without reading the Rust. A CLI
   signer and a relay plugin run an identity's whole life (genesis, devices, revocation,
   rotation, theft) against real relays.
3. **What does it cost?** Real event sizes, signing and verification times (native, browser,
   phone), and a 1,000-author cold start, in [`bench/RESULTS.md`](bench/RESULTS.md).

> [!WARNING]
> This is a test bed, not a library to depend on. The wire format is provisional
> ([`spec/wire-draft.md`](spec/wire-draft.md), v0.4) and will change with the NIP. Use generated
> test keys only, and test against local relays only: `kind: 10203` is already used on the
> live network by a different format (PR #2434). The kind is one configurable constant
> everywhere.

## The idea in one minute

Today a Nostr identity *is* a secp256k1 key, so a quantum computer that breaks secp256k1 takes
the identity, and a stolen key can never be revoked. The NIP separates the two:

- **The identity is a hash, `pq_id`.** It commits to a post-quantum **root key**
  (SLH-DSA-SHA2-256s, hash-based) and to a pre-committed chain of **standby roots**. The root
  stays offline and signs rarely. If a root leaks, the owner rotates to the next standby, and
  nobody else can, because every standby was fixed inside `pq_id` at genesis.
- **The root signs one replaceable *key-state* event.** It lists the identity's **hot keys**,
  one per device. These are Schnorr keys by default (nothing new for relays or old clients)
  or ML-DSA for post-quantum daily signatures (ML-DSA-44 required, ML-DSA-65 and -87
  optional). Each key is `active`, `retired` or
  `revoked`. It also lists an X-Wing encryption key and the current root.
- **Devices sign everyday events with their own hot key** and tag them with the `pq_id`.
  Upgraded clients group those events under one identity and check each signer against the
  key-state. Old clients see ordinary events.
- **The existing npub becomes the identity's `home` key.** It publishes the canonical copy of
  the key-state, so followers find it, and its past events stay attributed to the identity.

Revoking a stolen phone is a new key-state with that key marked `revoked`. Losing every
device is a re-derivation from the backup seed. Losing the root is a rotation.

## What the events look like

Real events from [`vectors/daily.json`](vectors/daily.json). Long values are cut, with their
full length in brackets.

**Key-state** (`kind: 10203`, published by the home key, signed inside by the root):

```jsonc
{
  "kind": 10203,
  "pubkey": "a84f14cf…",                  // the home key (the existing npub)
  "content": "",
  "tags": [
    ["v", "nostr-pq/v1"],
    ["pq_id", "57ff346d…", "00"],          // the identity, and the nonce that keeps it off-curve
    ["root_epoch", "0"],                   // how many times the root has rotated
    ["seq", "1"],                          // state number within this root
    ["root", "slh-dsa-sha2-256s", "KeMkThCM…[88]"],
    ["next_root", "74f80b9c…"],            // commitment to the remaining standby roots
    ["home", "a84f14cf…"],
    ["kem", "x-wing", "SLaVZ+UQ…[1,624]"], // encryption key
    ["hot", "ml-dsa-44", "AOEpt1xM…[1,752]", "active"],
    ["hot", "schnorr-secp256k1", "qE8Uz+BA…[44]", "active", "1815552000"],   // expiry
    ["hot", "schnorr-secp256k1", "hXudzZTu…[44]", "revoked", "1799568000"],  // revoked at
    ["hot", "schnorr-secp256k1", "AVZmkQkG…[44]", "retired", "1799136000"],  // retired at
    // … more hot keys, sorted by key_id …
    ["rootsig", "A1HCyRoE…[39,724]"]       // SLH-DSA signature by the root over all of the above
  ],
  "id": "…", "sig": "…"                    // ordinary NIP-01 signature by the home key
}
```

**Everyday note from a device** (its Schnorr hot key is the event's `pubkey`):

```jsonc
{
  "kind": 1,
  "pubkey": "<a schnorr hot key listed in the key-state>",
  "content": "gm",
  "tags": [
    ["pq_id", "57ff346d…", "a84f14cf…"]    // the identity, and where to find its key-state
  ],
  "id": "…", "sig": "…"
}
```

**Post-quantum-signed note** (an ML-DSA-44 hot key signs; `pubkey` is only a carrier):

```jsonc
{
  "kind": 1,
  "pubkey": "790adc17…",                   // any Schnorr key, so legacy relays accept it
  "content": "gm ☕ \"pq\"\n",
  "tags": [
    ["pq_id", "57ff346d…", "a84f14cf…"],
    ["pqsig", "011e7cdab51530e1", "jblYrH1W…[3,228]"]   // key_id of the ML-DSA-44 hot key, signature
  ],
  "id": "…", "sig": "…"
}
```

The full rules, including what every verifier checks and in what order, are in
[`spec/wire-draft.md`](spec/wire-draft.md).

## What it costs

From [`bench/RESULTS.md`](bench/RESULTS.md) (Apple M4 Max; iPhone 16e with Safari 27):

| | |
| --- | ---: |
| Key-state, one device plus encryption key | **42.2 KB** (39.7 KB of it is the SLH-DSA root signature) |
| Each extra device: Schnorr / ML-DSA-44 / ML-DSA-65 / ML-DSA-87 | +97 B / +1.8 KB / +2.6 KB / +3.5 KB |
| Each root rotation | +125 B |
| Key-state with 512 devices (the limit), ML-DSA-44 / ML-DSA-87 | 958 KB / 1.83 MB |
| Note: plain / with `pq_id` / with `pq_id` + ML-DSA-44 `pqsig` | 344 B / 487 B / 3.7 KB |
| Verify a key-state: native / desktop browser / iPhone | 0.32 ms / 1.1–2.9 ms / 1.8–2.6 ms |
| Sign a key-state (SLH-DSA): native / desktop browser / iPhone | 141 ms / 0.5–0.7 s / 0.8–1.1 s |
| Verify a `pqsig` note: native / desktop browser / iPhone | 71 µs / 0.27–0.45 ms / 0.28–0.47 ms |
| Cold start, 1,000 authors | 42 MB to fetch; 0.3 s (Rust) or 3.5 s (TS) to verify on one core |

Verifying is cheap everywhere; the root signature's size is the real cost. A default strfry
(64 KiB events) fits a key-state with up to 13 ML-DSA-44 devices, so the spec asks relays to
accept events of at least 1 MiB. Safari without a JIT (Lockdown Mode, or any plain-`http://`
page on iOS 27) is 20–100× slower. RESULTS.md also compares SLH-DSA-SHA2-128s, which makes a
key-state 3.3× smaller; the NIP keeps 256s.

## Try it

Needs Rust 1.85+ and Node 23.6+.

```sh
./check-vectors.sh     # KATs, vectors up to date, Rust and TypeScript reproduce every vector
demo/run.sh            # an identity's life on a local relay running the policy plugin
```

`demo/run.sh` needs [nak](https://github.com/fiatjaf/nak) and either
[wok](https://github.com/erskingardner/wok) or a relay you start yourself (`RELAY=ws://…`;
[`relay/README.md`](relay/README.md) has a strfry Docker setup). It creates an identity, adds a
phone and a laptop, posts tagged and `pqsig` notes, rejects an impostor, revokes a stolen phone
and rejects the thief's posts (including backdated ones), rotates the root, refuses replays of
old states, and checks the relay's answer at every step.

The CLI signer, `naq` (after [nak](https://github.com/fiatjaf/nak)), is in `rust/`:

```sh
cd rust && cargo run --release --bin naq -- --help
```

## Layout

| Path | Contents |
| --- | --- |
| [`spec/wire-draft.md`](spec/wire-draft.md) | the provisional wire spec: encodings, derivation, events, verification, relay policy |
| [`spec/DECISIONS.md`](spec/DECISIONS.md) | every choice the NIP left open, with the alternatives |
| [`spec/feedback-for-xx.md`](spec/feedback-for-xx.md) | the changes this work suggested for the NIP, all now made, and where each landed |
| [`spec/xx-consistency.md`](spec/xx-consistency.md) | the XX.md consistency check against wire v0.4: no contradictions, five suggestions, all applied in XX.md |
| [`spec/libraries.md`](spec/libraries.md) | which crypto libraries were chosen, and their known-answer test results |
| [`vectors/`](vectors/) | test vectors generated by the Rust reference; both implementations must reproduce them |
| [`kat/`](kat/) | upstream known-answer tests for the primitives |
| [`rust/`](rust/) | reference implementation, vector generator, `naq` CLI signer, `pq-policy` relay plugin |
| [`ts/`](ts/) | independent second implementation in TypeScript, on noble |
| [`relay/`](relay/) | the `pq-policy` write-policy plugin for strfry and wok, with configs |
| [`demo/run.sh`](demo/run.sh) | the local demo, which is also an integration test |
| [`bench/`](bench/) | measurements: sizes, native / WASM / browser / phone timings, cold start, relay limits |
| [`check-vectors.sh`](check-vectors.sh) | one script that checks everything above agrees |

No cryptographic primitive is implemented here. Both implementations compose established
libraries (RustCrypto, libsecp256k1, noble) and check them against upstream known-answer tests.

## Not covered yet

The NIP's Phase 3 (a native post-quantum event envelope), the X-Wing message encryption
envelope, OpenTimestamps proofs, and NIP-46 / NIP-55 signer RPCs. The open issues are listed at
the end of the wire spec.

## License

[MIT](LICENSE).
