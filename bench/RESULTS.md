# Measurements (M5)

Wire spec v0.4, measured 2026-12-10; the ML-DSA-65 and ML-DSA-87 rows on 2026-12-11. v0.4 changed
no bytes of the events measured here, only added the optional algorithms. How to reproduce each table is in [README.md](README.md).

**Machine:** Apple M4 Max (14 cores), macOS 27.2.1. Rust reference with crates pinned as in
`rust/Cargo.toml`, release build. Node 24.22.1. Headless Chrome 158. Phone: iPhone 16e, Safari 27 (see
[Phone](#phone-iphone-16e-safari-27)).

**Summary.**
- A key-state is about **42 KB**, and 39.7 KB of that is the SLH-DSA `rootsig`. Rotations and
  Schnorr devices barely change it. 30 ML-DSA-44 devices bring it to 96 KB (121 KB with
  ML-DSA-65, 147 KB with ML-DSA-87). Key-states have no size cap: 512 hot keys at epoch 16 come
  to 958 KB with ML-DSA-44, which fits the 1 MiB relay floor (R10), and 1.83 MB with ML-DSA-87,
  which does not.
- Verifying one is cheap: **0.32 ms** natively, 1.1 ms (WASM) to 2.9 ms (JS) in a desktop browser,
  1.8–2.6 ms on an iPhone 16e. Signing one is the slow part: 141 ms natively, 0.5–0.7 s in a
  desktop browser, 0.8–1.1 s on the phone. It happens only when the state changes, on the signer.
- **Phone (iPhone 16e):** about desktop-browser speed. A key-state verify takes 1.8 ms (WASM)
  to 2.6 ms (JS), and an SLH-DSA sign about 1 s. Without a JIT (Lockdown Mode, or iOS 27 Safari
  on a plain-http page) it's 20–100× slower: 35–122 ms to verify, 16–74 s to sign.
- **Cold start for 1,000 authors is bandwidth-bound:** 42 MB to fetch, then 0.3 s (Rust) or
  3.5 s (JS) to verify on one core. SLH-DSA signatures are random bytes, so WebSocket
  compression can't shrink them.
- A daily note grows from 344 to 487 bytes with a `pq_id` tag, and to 3.7 KB with an ML-DSA-44
  `pqsig` (4.9 KB with ML-DSA-65, 6.7 KB with ML-DSA-87). Verifying a `pqsig` note costs 71 µs
  natively. ML-DSA-65 and -87 sign in 0.23–0.25 ms and verify in 63–101 µs.
- **Default relay limits:** strfry's 64 KiB rejects any state with more than 13 ML-DSA-44 hot keys.
  nostr-rs-relay (256 KiB) and khatru (500 KB) take every typical state but not the largest.
  wok (1 MiB) takes them all.

## Event sizes

Serialized NIP-01 JSON, as sent to and stored by relays. Root chain of 16 standbys, home
key as the outer signer, deterministic signing (hedged signing gives the same lengths).

| Key-state | Hot keys | Epoch | KEM | Bytes |
| --- | --- | --- | --- | ---: |
| minimal | none | 0 | no | 40,494 |
| Schnorr devices | 1 × schnorr-secp256k1 | 0 | yes | 42,235 |
| Schnorr devices | 3 × schnorr-secp256k1 | 0 | yes | 42,429 |
| Schnorr devices | 30 × schnorr-secp256k1 | 0 | yes | 45,048 |
| ML-DSA-44 devices | 1 × ml-dsa-44 | 0 | yes | 43,922 |
| ML-DSA-44 devices | 3 × ml-dsa-44 | 0 | yes | 47,490 |
| ML-DSA-44 devices | 30 × ml-dsa-44 | 0 | yes | 95,658 |
| ML-DSA-65 devices | 1 × ml-dsa-65 | 0 | yes | 44,774 |
| ML-DSA-65 devices | 3 × ml-dsa-65 | 0 | yes | 50,046 |
| ML-DSA-65 devices | 30 × ml-dsa-65 | 0 | yes | 121,218 |
| ML-DSA-87 devices | 1 × ml-dsa-87 | 0 | yes | 45,626 |
| ML-DSA-87 devices | 3 × ml-dsa-87 | 0 | yes | 52,602 |
| ML-DSA-87 devices | 30 × ml-dsa-87 | 0 | yes | 146,778 |
| after rotations | 1 × schnorr-secp256k1 | 1 | yes | 42,360 |
| after rotations | 1 × schnorr-secp256k1 | 10 | yes | 43,486 |
| after rotations | 1 × schnorr-secp256k1 | 16 | yes | 44,236 |
| largest allowed | 512 × ml-dsa-44 | 16 | yes | 957,547 |
| largest allowed | 512 × ml-dsa-65 | 16 | yes | 1,393,771 |
| largest allowed | 512 × ml-dsa-87 | 16 | yes | 1,829,995 |

"Largest allowed" is `MAX_HOT_KEYS` (512) entries at the highest epoch the default chain reaches.
The protocol puts no size cap on a key-state (wire spec §7.2), so the ML-DSA-65 and -87 states are
valid even though they exceed the 1 MiB relay floor.

Per tag, including its separating comma: `rootsig` 39,739 bytes (base64 of 29,792); the X-Wing
`kem` tag 1,644; a hot entry 97 (Schnorr), 1,784 (ML-DSA-44), 2,636 (ML-DSA-65) or 3,488
(ML-DSA-87); a rotation (`past_root`) 125.

| Daily event (kind 1, content "gm") | Bytes |
| --- | ---: |
| plain NIP-01 | 344 |
| with `pq_id` tag | 487 |
| with `pq_id` + `pqsig` (ML-DSA-44) | 3,747 |
| with `pq_id` + `pqsig` (ML-DSA-65) | 4,931 |
| with `pq_id` + `pqsig` (ML-DSA-87) | 6,691 |

## Native timings (Rust reference)

Median of at least 5 (slow operations) to thousands of runs, on an otherwise idle machine.
Signing is hedged (production mode). The ML-DSA-65 and -87 rows come from a later run on a busier
machine; its ML-DSA-44 rows matched the ones here within 1%. The browser and phone tables below
cover only ML-DSA-44, the required algorithm.

| Operation | Median |
| --- | ---: |
| SLH-DSA-SHA2-256s keygen | 10.2 ms |
| SLH-DSA-SHA2-256s sign | 141 ms |
| SLH-DSA-SHA2-256s verify | 196 µs |
| ML-DSA-44 keygen | 41.6 µs |
| ML-DSA-44 sign | 134 µs |
| ML-DSA-44 verify | 40.5 µs |
| ML-DSA-65 keygen | 71.5 µs |
| ML-DSA-65 sign | 229 µs |
| ML-DSA-65 verify | 62.9 µs |
| ML-DSA-87 keygen | 108 µs |
| ML-DSA-87 sign | 251 µs |
| ML-DSA-87 verify | 101 µs |
| BIP-340 Schnorr sign | 21.4 µs |
| BIP-340 Schnorr verify | 15.2 µs |
| key-state verify (§9.1), 1 hot key, epoch 0 | 316 µs |
| key-state verify, 1 hot key, epoch 16 | 314 µs |
| key-state verify, 30 ML-DSA-44 hot keys | 473 µs |
| key-state sign (`rootsig` + outer sig) | 142 ms |
| daily verify (§10.2), `pqsig` over a carrier | 70.7 µs |
| daily verify, untagged legacy note | 16.0 µs |

A key-state verify is one SLH-DSA verify plus the outer Schnorr signature, parsing, and up to
17 hashes for the root chain. The epoch costs nothing measurable, while 30 ML-DSA hot keys add
0.16 ms of decoding. Genesis derives `N + 1` roots: 0.11 s for the default chain of 10.

## Browser timings

The same operations on two engines in one page (`web/`): the TypeScript implementation on
`@noble/post-quantum` 0.8.0 and `@noble/curves` 2.5.0 (pure JS), and the Rust reference
compiled to WebAssembly. Median time per call; fast operations are timed in batches.

### Desktop: headless Chrome 158 (V8), M4 Max

| Operation | TS (noble) | WASM (Rust) | Native, for reference |
| --- | ---: | ---: | ---: |
| SLH-DSA-SHA2-256s keygen | 44.7 ms | 42.7 ms | 10.2 ms |
| SLH-DSA-SHA2-256s sign | 736 ms | 537 ms | 141 ms |
| SLH-DSA-SHA2-256s verify | 1.06 ms | 747 µs | 196 µs |
| ML-DSA-44 keygen | 97.7 µs | 129 µs | 41.6 µs |
| ML-DSA-44 sign | 241 µs | 478 µs | 134 µs |
| ML-DSA-44 verify | 95.3 µs | 115 µs | 40.5 µs |
| BIP-340 Schnorr verify | 191 µs | 110 µs | 15.2 µs |
| key-state verify, 7 hot keys + KEM | 2.90 ms | 1.14 ms | 0.32 ms (1 hot key) |
| daily verify, `pqsig` over a carrier | 450 µs | 266 µs | 70.7 µs |

WASM is 3–4× slower than native (7× for BIP-340). Pure JS is within 1.4× of WASM for SLH-DSA,
and faster than WASM for ML-DSA-44. The full key-state verify is 2.5× slower in JS, because it
also does strict JSON parsing, base64 decoding and BIP-340, where the Rust path is faster. Neither engine is near a budget that matters: a client verifies a
key-state once per identity per change.

### Phone: iPhone 16e, Safari 27

The page was served from the Mac over the LAN and opened with `devicectl`. Safari's timer has
1 ms resolution, so fast operations are timed in batches.

**iOS 27 Safari turns its JIT off for plain-`http://` pages that aren't localhost.** Our first
runs were interpreted: a plain JS loop took 8.75 ns per iteration, against 0.28 ns in desktop
Chrome. Turning off the matching Safari feature flag (Settings → Apps → Safari → Advanced →
Feature Flags) brought the loop to 0.27 ns. A developer report ties the behaviour to WebKit
bug 324968; we found nothing from Apple on it. Real clients are apps or HTTPS sites, so the
JIT column is the one that applies. The no-JIT column still shows what users with Lockdown
Mode get, since Lockdown Mode also turns the JIT off.

| Operation | JIT: TS (noble) | JIT: WASM (Rust) | No JIT: TS | No JIT: WASM | Desktop Chrome, WASM |
| --- | ---: | ---: | ---: | ---: | ---: |
| key-state verify, 7 hot keys + KEM | 2.63 ms | 1.81 ms | 122 ms | 35 ms | 1.14 ms |
| daily verify, `pqsig` over a carrier | 469 µs | 281 µs | 11.5 ms | 10.5 ms | 266 µs |
| SLH-DSA-SHA2-256s verify | 1.06 ms | 1.31 ms | 95 ms | 19 ms | 747 µs |
| ML-DSA-44 verify | 74 µs | 129 µs | 8.0 ms | 4.4 ms | 115 µs |
| BIP-340 Schnorr verify | 266 µs | 113 µs | 1.3 ms | 4.8 ms | 110 µs |
| ML-DSA-44 keygen | 74 µs | 148 µs | 7.8 ms | 4.8 ms | 129 µs |
| ML-DSA-44 sign | 211 µs | 453 µs | 20 ms | 13 ms | 478 µs |
| SLH-DSA-SHA2-256s keygen | 47 ms | 84 ms | 4.9 s | 1.27 s | 42.7 ms |
| SLH-DSA-SHA2-256s sign | 838 ms | 1.07 s | 73.5 s | 15.8 s | 537 ms |

Results: `web/results/iphone-16e-safari-flag-off-1796975134733.json` (JIT) and
`iphone-16e-safari-1796933125341.json` (no JIT). A second no-JIT run (`iphone-16e-safari-nojit-2.json`,
recovered from the server log after the phone locked before the last row) agrees within 25%
except key-state verify (174 ms JS, 53 ms WASM), so phone figures are good to about ±25%.

- **With a JIT, the phone is close to a desktop browser.** A key-state verify takes 1.8 ms in
  WASM (1.6× desktop Chrome) and 2.6 ms in JS. On Safari's JavaScriptCore, noble's JS beats
  WASM for SLH-DSA and ML-DSA, while WASM wins for Schnorr and the full key-state verify.
- **Signing on the phone is fine.** A state change costs 0.84 s (JS) to 1.07 s (WASM), and
  genesis (11 root keygens for the default chain of 10, plus a sign) about 1.4 s in JS.
- **Without a JIT, everything is 20–100× slower.** A key-state verify takes 35–122 ms and a root
  signature 16–74 s. Verifying stays workable if the client fetches lazily and caches (wire
  spec §13.1). Signing roots in such a browser isn't practical.

## Root parameter set: SLH-DSA-SHA2-128s for comparison

The protocol uses SLH-DSA-SHA2-256s (NIST Category 5) for roots, and XX.md keeps it after
weighing these numbers (F-022). Here is the Category 1 set from the same libraries, for
comparison. Native: `cargo run --release --
slh-params`; browser rows come from the same page as above. Keygen, signing and verifying here
call the crates directly with a context string, outside the protocol.

| | 256s | 128s |
| --- | ---: | ---: |
| public key | 64 B | 32 B |
| signature (base64) | 29,792 B (39,724) | 7,856 B (10,476) |
| base key-state: 1 Schnorr hot key + KEM (computed) | 42,235 B | 12,943 B |
| a rotation (`past_root`) (computed) | 125 B | 81 B |
| ML-DSA-44 hot keys that fit a default strfry (64 KiB) | 13 | 29 |
| 1,000 authors' key-states on cold start | 42 MB | 13 MB |
| keygen, native | 10.3 ms | 10.8 ms |
| sign, native | 143 ms | 81 ms |
| verify, native | 195 µs | 84 µs |
| keygen, Chrome: TS / WASM | 44.5 / 42.9 ms | 43.2 / 45.6 ms |
| sign, Chrome: TS / WASM | 739 / 537 ms | 331 / 347 ms |
| verify, Chrome: TS / WASM | 1.05 / 0.75 ms | 0.37 / 0.35 ms |
| keygen, iPhone: TS / WASM | 47 / 84 ms | 45 / 89 ms |
| sign, iPhone: TS / WASM | 838 / 1,070 ms | 356 / 690 ms |
| verify, iPhone: TS / WASM | 1.06 / 1.31 ms | 0.36 / 0.66 ms |

The 128s sizes are computed from the measured 256s events: the `rootsig` value shrinks by
29,248 base64 characters and each root public key by 44. 128s makes a key-state 3.3× smaller
but signs only 1.5–2.4× faster, and keygen costs the same. So the choice trades security margin
for bandwidth, not for signing time.

## Cold start: 1,000 authors

1,000 identities with the default chain (10 standbys), a KEM key, one Schnorr hot key that is
also home, and one tagged note each (`cargo run --release -- gen-authors`). They were published
to a local wok with `pq-policy` and then fetched by a fresh client in REQs of 250 authors.

| | |
| --- | ---: |
| key-states fetched | 1,000 (42.2 MB, 42.2 KB each) |
| fetch over loopback | 0.19 s |
| same 42.2 MB at 100 Mbit/s / 20 Mbit/s / 5 Mbit/s | ≈ 3.4 s / 17 s / 68 s |
| verify + accept (§9.1–9.2), Rust, 1 thread | 0.32 s (319 µs per author) |
| verify, Rust, 14 threads | 0.04 s |
| verify + accept, TypeScript in Node 24, 1 thread | 3.5 s (3.5 ms per author) |
| 1,000 tagged notes, Rust / TypeScript | 0.025 s / 0.96 s |
| publish 1,000 key-states + 1,000 notes through `pq-policy` (wok) | 0.66 s |

The download dominates: a client following 1,000 PQ accounts fetches about 42 MB of
key-states once, then only the ones that change. For scale, kind-0 profiles for the same
authors would be about 0.5 MB, assuming about 500 bytes each. That cost is per follower per state change, so caching, `ks` freshness
hints and fetching lazily (only for accounts actually displayed) matter more than verification
speed. The relay side is cheap: the plugin verified and stored 2,000 events in 0.66 s.

## Relay limits (default configuration, read from source)

| Relay (commit) | Max event | Max WebSocket message | Typical state (42 KB) | 30 ML-DSA-44 (96 KB) | Largest ML-DSA-44 (958 KB) | Largest ML-DSA-87 (1.83 MB) |
| --- | --- | --- | :---: | :---: | :---: | :---: |
| strfry (`4cd3cf6`) | 65,536 B normalized JSON (`events.maxEventSize`) | 131,072 B | yes | **no** | **no** | **no** |
| nostr-rs-relay (`6324877`) | 262,144 B, the whole `EVENT` message (`limits.max_event_bytes`) | 262,144 B (frame and message) | yes | yes | **no** | **no** |
| khatru (`9f99b98`) | none of its own | 512,000 B (`Relay.MaxMessageSize`) | yes | yes | **no** | **no** |
| wok (`43129c3`) | 1,048,576 B (`events.max_event_size`) | 2,097,152 B | yes | yes | yes | **no** |

Sources:
- strfry: `strfry.conf:21` (`maxEventSize = 65536`) and `:102` (`maxWebsocketPayloadSize =
  131072`). The 1,024-byte `maxTagValSize` (`src/events.cpp:37`) applies only to single-letter
  tag names, so `rootsig` is not affected.
- nostr-rs-relay: `src/config.rs:328-330` sets all three limits to `Some(2 << 17)`, which is
  262,144. The comment there and the sample `config.toml` say "128K", which is wrong.
  `src/server.rs:1021-1046` enforces it on the whole `EVENT` message after parsing, and rejects
  with a NOTICE, not an `OK false`. There are no tag or content limits (`src/event.rs:336-370`).
- khatru: `relay.go:45` (`MaxMessageSize: 512000`), enforced by
  `ws.conn.SetReadLimit` at `handlers.go:110`. It has no event-size or tag limits of its own; the
  tag-limit policies in `policies/events.go` are opt-in and single-letter-only. How
  `fasthttp/websocket` v1.5.12 counts the limit (whole message or per frame) is unverified: the
  module source wasn't available.
- wok: `docs/config.md:320` and `:827`.
- None of the four advertises a size limit in NIP-11 by default.

So at default settings, a state with one Schnorr key plus `k` ML-DSA-44 keys
(42,235 + 1,784·k bytes) fits strfry for `k ≤ 13`, nostr-rs-relay for `k ≤ 123` and khatru for
`k ≤ 263`. Moving the ecosystem to PQ-only devices (`hot_min`) therefore needs strfry operators to
raise `maxEventSize`, which is what R10 asks of relays that claim support. The 1 MiB floor covers
every ML-DSA-44 state; an identity with hundreds of ML-DSA-65 or -87 devices needs relays that
go beyond it.
