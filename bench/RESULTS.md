# Measurements (M5)

Wire spec v0.3, measured 2026-12-10. How to reproduce each table is in [README.md](README.md).

**Machine:** Apple M4 Max (14 cores), macOS 27.2.1. Rust reference with crates pinned as in
`rust/Cargo.toml`, release build. Node 24.22.1. Headless Chrome 158. Phone: iPhone 16e, whose Safari
ran without a JIT (see [Phone](#phone-iphone-16e-safari-without-a-jit)).

**Summary.**
- A key-state is about **42 KB**, and 39.7 KB of that is the SLH-DSA `rootsig`. Rotations and
  Schnorr devices barely change it. 30 ML-DSA-44 devices bring it to 96 KB, and the largest state
  the limits allow is 958 KB, just under the 1 MiB floor (R10).
- Verifying one is cheap: **0.32 ms** natively, 1.1 ms (WASM) to 2.9 ms (JS) in a desktop browser.
  Signing one is the slow part: 141 ms natively, 0.5–0.7 s in a desktop browser. It happens only
  when the state changes, on the signer.
- **Phone, worst case (Safari without a JIT):** a key-state verify takes 35 ms (WASM) to
  122 ms (JS), and an SLH-DSA sign takes 16–74 s, so signing on such a phone is impractical.
- **Cold start for 1,000 authors is bandwidth-bound:** 42 MB to fetch, then 0.3 s (Rust) or
  3.5 s (JS) to verify on one core. SLH-DSA signatures are random bytes, so WebSocket
  compression can't shrink them.
- A daily note grows from 344 to 487 bytes with a `pq_id` tag, and to 3.7 KB with an ML-DSA-44
  `pqsig`. Verifying a `pqsig` note costs 71 µs natively.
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
| after rotations | 1 × schnorr-secp256k1 | 1 | yes | 42,360 |
| after rotations | 1 × schnorr-secp256k1 | 10 | yes | 43,486 |
| after rotations | 1 × schnorr-secp256k1 | 16 | yes | 44,236 |
| largest allowed | 512 × ml-dsa-44 | 16 | yes | 957,547 |

Per tag, including its separating comma: `rootsig` 39,739 bytes (base64 of 29,792); the X-Wing
`kem` tag 1,644; a Schnorr hot entry 97; an ML-DSA-44 hot entry 1,784; a rotation
(`past_root`) 125.

| Daily event (kind 1, content "gm") | Bytes |
| --- | ---: |
| plain NIP-01 | 344 |
| with `pq_id` tag | 487 |
| with `pq_id` + `pqsig` (ML-DSA-44) | 3,747 |

## Native timings (Rust reference)

Median of at least 5 (slow operations) to thousands of runs, on an otherwise idle machine.
Signing is hedged (production mode).

| Operation | Median |
| --- | ---: |
| SLH-DSA-SHA2-256s keygen | 10.2 ms |
| SLH-DSA-SHA2-256s sign | 141 ms |
| SLH-DSA-SHA2-256s verify | 196 µs |
| ML-DSA-44 keygen | 41.6 µs |
| ML-DSA-44 sign | 134 µs |
| ML-DSA-44 verify | 40.5 µs |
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

### Phone: iPhone 16e, Safari without a JIT

On the test phone, Safari ran both engines interpreted. A plain JS loop took 8.75 ns per
iteration, against 0.28 ns in desktop Chrome. The cause is unknown: Lockdown Mode, which turns
the JIT off, was reported off. Treat this as the worst case for a phone; numbers with a JIT
are still to measure. The page was served over the LAN and opened with `devicectl`. The table is the first run
(`web/results/iphone-16e-safari-1796933125341.json`). A second run
(`iphone-16e-safari-nojit-2.json`, recovered from the server log after the phone locked
before the last row) agrees within 25% on every row except key-state verify (174 ms JS,
53 ms WASM), so phone numbers are good to about ±25%. Safari's timer
has 1 ms resolution, so fast operations are timed in batches.

| Operation | TS (noble) | WASM (Rust) | Desktop Chrome, WASM |
| --- | ---: | ---: | ---: |
| key-state verify, 7 hot keys + KEM | 122 ms | 35 ms | 1.14 ms |
| daily verify, `pqsig` over a carrier | 11.5 ms | 10.5 ms | 266 µs |
| SLH-DSA-SHA2-256s verify | 95 ms | 19 ms | 747 µs |
| ML-DSA-44 verify | 8.0 ms | 4.4 ms | 115 µs |
| BIP-340 Schnorr verify | 1.3 ms | 4.8 ms | 110 µs |
| ML-DSA-44 keygen | 7.8 ms | 4.8 ms | 129 µs |
| ML-DSA-44 sign | 20 ms | 13 ms | 478 µs |
| SLH-DSA-SHA2-256s keygen | 4.9 s | 1.27 s | 42.7 ms |
| SLH-DSA-SHA2-256s sign | 73.5 s | 15.8 s | 537 ms |

Without a JIT, WASM runs 25–43× slower than in desktop Chrome and JS 26–110× slower (except
Schnorr, at 7×), so WASM's lead over JS grows to 4–5× for SLH-DSA. Schnorr is the odd one out:
noble's JS is 3.6× faster than the WASM libsecp256k1 build here. What it means:

- **Verifying is still workable.** One key-state takes 35 ms in WASM, and a feed of 1,000 new
  authors about 35 s (2 min in JS) of CPU, so such a client should verify lazily and cache
  (wire spec §13.1).
- **A phone without a JIT is a poor root signer.** Each state change costs 16 s in WASM or 74 s in
  JS, and genesis (11 root keygens for the default chain of 10, plus a sign) about 30 s
  (2 min in JS). A JIT-enabled phone should be far faster, but that run is still to do.

## Root parameter set: SLH-DSA-SHA2-128s for comparison

The protocol uses SLH-DSA-SHA2-256s (NIST Category 5) for roots. For feedback on XX.md
(F-022), here is the Category 1 set from the same libraries. Native: `cargo run --release --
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
| keygen, iPhone without JIT: TS / WASM | 5.1 / 1.30 s | 4.8 / 1.29 s |
| sign, iPhone without JIT: TS / WASM (256s from the first run) | 73.5 / 15.8 s | 37.3 / 10.0 s |
| verify, iPhone without JIT: TS / WASM | 97 / 19 ms | 31 / 9 ms |

The 128s sizes are computed from the measured 256s events: the `rootsig` value shrinks by
29,248 base64 characters and each root public key by 44. 128s makes a key-state 3.3× smaller
but signs only 1.5–2.2× faster, and keygen costs the same. So the choice trades security margin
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

| Relay (commit) | Max event | Max WebSocket message | Typical state (42 KB) | 30 ML-DSA (96 KB) | Largest (958 KB) |
| --- | --- | --- | :---: | :---: | :---: |
| strfry (`4cd3cf6`) | 65,536 B normalized JSON (`events.maxEventSize`) | 131,072 B | yes | **no** | **no** |
| nostr-rs-relay (`6324877`) | 262,144 B, the whole `EVENT` message (`limits.max_event_bytes`) | 262,144 B (frame and message) | yes | yes | **no** |
| khatru (`9f99b98`) | none of its own | 512,000 B (`Relay.MaxMessageSize`) | yes | yes | **no** |
| wok (`43129c3`) | 1,048,576 B (`events.max_event_size`) | 2,097,152 B | yes | yes | yes |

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
raise `maxEventSize`, which is what R10 asks of relays that claim support.
