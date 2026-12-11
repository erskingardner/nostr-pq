# M0: Library survey

Status: complete, 2026-12-10. Everything below was checked against the library source
and by running upstream known-answer tests (`kat/`), not taken from READMEs.

## Recommendation

| Primitive | Rust (reference) | TypeScript (second impl) |
| --- | --- | --- |
| SLH-DSA-SHA2-256s | `slh-dsa =0.2.0` (RustCrypto) | `@noble/post-quantum 0.8.0` `slh_dsa_sha2_256s` |
| ML-DSA-44, -65, -87 | `ml-dsa =0.1.3` (RustCrypto) | `@noble/post-quantum 0.8.0` `ml_dsa44`, `ml_dsa65`, `ml_dsa87` |
| X-Wing | `x-wing =0.1.1` (RustCrypto; uses `ml-kem 0.3.7` + `x25519-dalek`) | `@noble/post-quantum 0.8.0` `ml_kem768_x25519` |
| ML-KEM-768 (inside X-Wing) | `ml-kem =0.3.7` | `@noble/post-quantum 0.8.0` `ml_kem768` |
| HKDF-SHA512 | `hkdf =0.13.0` + `sha2 =0.11.3` | `@noble/hashes 2.5.0` |
| BIP-340 + `lift_x` | `secp256k1 =0.33.1` (libsecp256k1) | `@noble/curves 2.5.0` `schnorr` |
| BIP-39 | `bip39 =3.0.0` | `@scure/bip39 2.5.0` |
| NIP-01 event basics | hand-written (`serde_json`, ~30 lines) | hand-written (`JSON.stringify`, ~30 lines) |

The two stacks share no code: RustCrypto + libsecp256k1 on one side, noble/scure on the
other. Any byte disagreement between our implementations therefore points at our spec or
our code, not at a shared dependency.

Pin exact versions (`=x.y.z` in Cargo, exact versions + lockfile in npm) and run `kat/`
in CI. See "Gaps" for why pinning matters more than usual here.

## KAT results

`kat/run.sh` on 2026-12-10 (macOS arm64, Rust 1.99-nightly, Node 24.22):

| Suite | Rust | TS | Upstream source |
| --- | --- | --- | --- |
| SLH-DSA-SHA2-256s keyGen / sigGen (pure, ctx, det + hedged) / sigVer | 48/48 | 38/38 ¹ | NIST ACVP-Server `c719d09` |
| ML-DSA-44 keyGen / sigGen (pure, ctx, rnd=0 + explicit rnd) / sigVer | 95/95 | 70/70 ¹ | NIST ACVP-Server `c719d09` |
| ML-DSA-65, same suites (added for wire v0.4, 2026-12-11) | 95/95 | 70/70 ¹ | NIST ACVP-Server `c719d09` |
| ML-DSA-87, same suites (added for wire v0.4, 2026-12-11) | 95/95 | 70/70 ¹ | NIST ACVP-Server `c719d09` |
| ML-KEM-768 keyGen / encap / decap (incl. implicit reject) | 85/85 | 60/60 ¹ | NIST ACVP-Server `c719d09` |
| X-Wing keygen / encap / decap | 9/9 | 9/9 | draft-connolly-cfrg-xwing-kem-**11** App. C |
| HKDF-SHA512 | 83/83 | 83/83 | Wycheproof |
| BIP-340 sign / verify | 27/27 | 27/27 | bitcoin/bips |
| BIP-39 entropy→mnemonic→seed | 48/48 | 48/48 | trezor/python-mnemonic |
| `is_off_secp256k1` vs library `lift_x` | 209/209 | 209/209 | Euler criterion in Python, incl. 0, p−1, p, 2²⁵⁶−1 |

¹ The TS runner checks pk and sk in one assertion, so counts differ; both cover the same test cases.

ACVP coverage is restricted to the interfaces we use: `signatureInterface = external`,
`preHash = pure` (FIPS 204 Alg. 2 / FIPS 205 Alg. 22 with a context string). We never use
HashML-DSA / HashSLH-DSA or external-μ.

## Per-requirement findings

### Deterministic keygen from seed bytes

| | Rust | TS |
| --- | --- | --- |
| SLH-DSA-256s (96 B = SK.seed ‖ SK.prf ‖ PK.seed) | `SigningKey::<Sha2_256s>::slh_keygen_internal(sk_seed, sk_prf, pk_seed)`: three 32-byte slices, FIPS 205 Alg. 18 argument order | `slh_dsa_sha2_256s.keygen(seed96)`: splits as `[0..32]` SK.seed, `[32..64]` SK.prf, `[64..96]` PK.seed |
| ML-DSA-44/65/87 (32 B ξ) | `SigningKey::<MlDsa44>::from_seed(&ξ)`, likewise `MlDsa65`, `MlDsa87` (FIPS 204 Alg. 6) | `ml_dsa44.keygen(ξ)`, likewise `ml_dsa65`, `ml_dsa87` |
| X-Wing (32 B seed) | `x_wing::DecapsulationKey::from([u8; 32])`; the decapsulation key *is* the seed | `ml_kem768_x25519.keygen(seed32)` |

Both SLH-DSA splits match the ACVP `skSeed`/`skPrf`/`pkSeed` fields, so a 96-byte HKDF
output maps to the same key in both stacks.

### Pure signing with a FIPS context string

| | Rust | TS |
| --- | --- | --- |
| SLH-DSA | `sk.try_sign_with_context(msg, ctx, opt_rand)`, `vk.try_verify_with_context(msg, ctx, sig)` | `sign(msg, sk, { context })`, `verify(sig, msg, pk, { context })` |
| ML-DSA | `sk.sign_deterministic(msg, ctx)`, `sk.sign_randomized(msg, ctx, rng)`, `vk.verify_with_context(msg, ctx, sig)` | `sign(msg, sk, { context, extraEntropy })`, `verify(sig, msg, pk, { context })` |

**Footgun (both RustCrypto crates):** the generic `signature::Signer::sign` / `Verifier::verify`
trait methods use an *empty* context. Our code must call only the `*_with_context` /
`sign_deterministic(msg, ctx)` methods. M2 will wrap them in one function per algorithm so
the trait methods are never reachable from protocol code.

### Deterministic signing for vectors / hedged signing in production

| | Vector mode | Production mode |
| --- | --- | --- |
| SLH-DSA Rust | `opt_rand = None` → uses PK.seed (FIPS 205 deterministic variant) | `opt_rand = Some(32 fresh random bytes)` |
| SLH-DSA TS | `extraEntropy: false` → PK.seed | `extraEntropy` omitted → library draws 32 random bytes |
| ML-DSA Rust | `sign_deterministic` → rnd = 0³² | `sign_randomized(…, &mut OsRng)` |
| ML-DSA TS | `extraEntropy: false` → rnd = 0³² | omitted → random rnd |
| BIP-340 Rust | `schnorr::sign_with_aux_rand(msg, kp, &[0; 32])` | `sign_with_aux_rand` with 32 random bytes |
| BIP-340 TS | `schnorr.sign(msg, sk, new Uint8Array(32))` | `schnorr.sign(msg, sk)` (random aux) |

Do not use `secp256k1`'s `sign_no_aux_rand` for vectors: "no aux" and "aux = 0³²" are
different BIP-340 inputs. The vectors pin aux = 0³².

### `is_off_secp256k1`

Rust: `XOnlyPublicKey::from_slice(b).is_err()` (libsecp256k1 `xonly_pubkey_parse`).
TS: `schnorr.utils.lift_x(bigint)` throws. Both agree with the arithmetic definition
(`x ≥ p` or `(x³+7)^((p−1)/2) ≡ −1 mod p`) on all 209 cases. The spec will define the
predicate arithmetically, as #2575 does, and allow either implementation.

## Gaps and risks

1. **Seeded SLH-DSA keygen is a hidden API in Rust.** `slh_keygen_internal` is
   `#[doc(hidden)]` and documented as "published for KAT validation purposes but not
   intended for general use". Our root derivation depends on it. It is the FIPS 205
   `slh_keygen_internal` function and is KAT-checked, but it could be renamed without a
   semver signal. Mitigation: exact pin, KAT in CI, and a fallback (`fips205 0.5.0`,
   IntegrityChain, not evaluated in depth). It also panics, rather than erroring, on
   wrong-length slices, so our wrapper must pass fixed-size arrays.
2. **Very fresh releases.** `ml-dsa 0.1.3` and `ml-kem 0.3.7` were published
   2026-12-09 (a Cortex-M3 constant-time fix; functionally identical for us). All noble /
   scure packages were published 2026-12-06 to 12-09. `npm audit signatures` verifies
   registry signatures and provenance attestations for all of them. I'd pin these exact
   versions for development, because they are the ones KAT-checked here, and revisit
   before anything ships.
3. **X-Wing revision.** The current draft is `draft-connolly-cfrg-xwing-kem-11`
   (2026-09-23). RustCrypto `x-wing` says it implements draft-06. Per the draft's change
   log, nothing since -06 changes bytes (SHAKE output length notation, an ASN.1 module,
   editorial). The -11 Appendix C vectors pass in both stacks. The spec will pin "-11
   (byte-identical to -06 through -11)". Rust's deterministic encapsulation needs the
   `hazmat` feature; enable it only in the vector generator, not the library.
4. **noble's X-Wing is not called X-Wing.** It is `ml_kem768_x25519` in `hybrid.js`. Its
   docs describe the label `\.//^\` and the SHA3-256 combiner over
   `ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label`, and the -11 KATs confirm it is X-Wing. Don't
   confuse it with `KitchenSink_ml_kem768_x25519` in the same module, which is a different
   combiner.
5. **ML-DSA secret key forms differ.** noble's `secretKey` is the 2,560-byte expanded key.
   Rust keeps the 32-byte ξ. For hot keys generated on a device, the portable thing to
   store is ξ. That's a storage detail, not wire-visible.
6. **Rust ACVP files aren't shipped in the crates.** The published `ml-dsa`/`slh-dsa`
   crates exclude their ACVP tests, so you can't run upstream's own tests from the
   registry. That's why `kat/` exists.
7. **No WASM in the TS stack.** noble is pure JS. For the M5 "WASM / browser" SLH-DSA
   timing, I'll compile RustCrypto `slh-dsa` to `wasm32` and run noble in a browser
   separately, so both numbers are real.

## Nostr event basics

I recommend **not** depending on `rust-nostr` (`nostr 0.45.10`) or `nostr-tools 2.26.1`
in the reference or TS libraries:

- The pieces we need fit in a few dozen lines: event struct, NIP-01 serialization,
  `id`, BIP-340 sign/verify. They're clearer to read inline, and implementers are the
  audience.
- `nostr-tools` pins `@noble/curves`/`@noble/hashes` 2.0.1, which would put two copies
  of the crypto stack in the TS build. `nostr 0.45.x` had three yanked patch releases in
  the last three months.
- NIP-01 serialization: `serde_json::to_string` and `JSON.stringify` produce identical
  escaping. Both use `\b \t \n \f \r \" \\`, lowercase `\u00XX` for other C0 controls,
  and everything else raw (including `/`, DEL, U+2028). That matches what both ecosystems
  already use for `id`. The one divergence: JS strings can hold lone surrogates, which
  Rust can't represent. M1 will pin that, and M2 vectors will include control characters
  and non-BMP characters.
- For relay I/O (CLI, demo): Node 24's global `WebSocket`, and `tungstenite` in Rust.

## Local relay tooling (for M4 / M5)

Docker 29.9 and Go are available, but strfry isn't installed natively. Plan: run strfry
in Docker with a write-policy plugin that is a thin binary over the Rust reference
verifier (strfry plugins speak JSON lines on stdin/stdout). This avoids a third
verifier implementation in Go. khatru stays an option for a second relay if wanted.
