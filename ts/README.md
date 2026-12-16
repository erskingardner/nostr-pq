# nostr-pq (TypeScript)

An independent second implementation of `spec/wire-draft.md` **v0.5**. It was written from the
spec text only. I did not read the Rust reference, and I used the vectors only to check my work.
Where the spec was unclear, the choices are logged in `spec/DECISIONS.md` §2 (M3 entries).

## Run

```sh
npm install   # exact pins + lockfile: @noble/post-quantum 0.8.0 (ML-DSA-44/65/87, SLH-DSA, X-Wing), @noble/curves 2.5.0, @noble/hashes 2.5.0, @scure/bip39 2.5.0
npm test      # every case in every file in ../vectors, plus a few library round-trips
```

Needs Node ≥ 23.6, which runs `.ts` files directly by type stripping. There is no build step.
The source uses only erasable TypeScript syntax (no enums and no parameter properties).
A full run takes about 10 s; most of that is the SLH-DSA signing that rebuilds the valid key-states.

## Layout (by spec section)

| File | Spec | Contents |
| --- | --- | --- |
| `src/constants.ts` | §0 | constants, `Config` (`kindKeyState` is configuration; `DEFAULT_KIND_KEY_STATE` is only a default) |
| `src/encoding.ts` | §1.1–1.3 | canonical hex / base64 / decimal; every parser returns `null` on non-canonical input |
| `src/json.ts` | §1.4, §9.1 | strict JSON parser for untrusted event text (see below) |
| `src/event.ts` | §1.4, §9.1 step 1 | NIP-01 `serialize`, `eventId`, `checkNip01`, `finalizeEvent` (outer sig) |
| `src/algs.ts` | §2 | algorithm table; the only calls into noble (always pure mode, `ctx = CTX`); `Rand` modes |
| `src/framing.ts` | §3 | `enc`, `H`, `u32be`, `u64be` |
| `src/derive.ts` | §4, §6 | `pqSeedFromMnemonic`, `derive`, `rootKey`, `kemKey`, `hostKey`, `keyId`, hot keys |
| `src/identity.ts` | §5 | standby chain, `computePqId`, `deriveIdentity`, `checkIdentity` |
| `src/transcript.ts` | §8.1 | digest `D` and message `M` for `rootsig` / `pqsig` |
| `src/keystate.ts` | §7, §9.1 | `keyStateTags`, `signKeyState`, `validateKeyState` (the recommended check order, D-037) |
| `src/verifier.ts` | §9.2, §10.5 | `Verifier`: current state, fork/taint, revocations, home copies & bindings; `offerKeyState`, `resolve`, `verifyDaily` |
| `src/daily.ts` | §9.3, §10 | `ks`, attribution, `verifyDaily` (pqsig, carrier keys, time rules, oracle), `signDaily` |
| `test/*.test.ts` | | one checker per vector file, plus `coverage.test.ts` (fails if a vector file or field is not checked) and `library.test.ts` |

## Signing modes (§8.2)

Every signing function takes `rand: Rand`:

- `'hedged'`: fresh randomness. This is the default and the only mode for production.
- `'deterministic'`: the vector mode, with SLH-DSA `opt_rand = PK.seed`, ML-DSA `rnd = 0³²` and BIP-340 `aux_rand = 0³²`.
- a 32-byte `Uint8Array`: fixed caller-supplied randomness, used by vectors such as
  `full-epoch0-mirror`. It is used as `opt_rand`, `rnd` or `aux_rand`.

## Notes

- **Untrusted JSON.** The verifiers take either raw event text (a string or UTF-8 bytes) or a
  parsed object. They never pass raw text through `JSON.parse`, because `JSON.parse` has four problems here:
  - it accepts `"\ud800"`;
  - it rounds integers beyond 2⁵³;
  - it reads `1.0` and `1e3` as integers;
  - it keeps the last of duplicate keys.

  `src/json.ts` keeps every number as its literal text, so §9.1's plain-digit rule
  (`^(0|[1-9][0-9]*)$`, so no `-0`, `1.0` or `1e3`) and the range checks are exact. It rejects
  unpaired surrogates, duplicate keys and invalid UTF-8; `event.ts` then requires exactly the seven
  NIP-01 keys. A parsed object passed in directly must have exactly those keys, use safe-integer
  numbers that are not `-0`, and contain only well-formed UTF-16 strings (keys included).
- **Serialization** is written out from the §1.4 escaping rules rather than calling
  `JSON.stringify`. The serialization test also checks that the two agree, as §1.4 says they should.
- **Base64** is a small hand-written decoder plus the §1.2 round-trip test. Node's `Buffer` is
  not used, because it is lenient.
- **Verifier config** (`Config`): `kindKeyState`, `sunset`, and `hotAlgs`, the hot algorithms
  whose signatures this verifier checks. The default is all four; `new Verifier` throws if
  `schnorr-secp256k1` or `ml-dsa-44` is missing. `hotAlgs` only affects daily `pqsig` checks
  (`unsupported`), never key-state validity.
- **Home copies & bindings** (§7.6, §9.2, §10.5): each identity record keeps every §9.1-valid
  copy published under its own home key `(home, id, sig, firstReceivedAt)` before S2–S5, for
  persistent key bindings, earliest-claim conflict resolution, `resolve(key, now, anchorTime)`,
  and the post-sunset anchor check.
- **History oracle** (§10.3): `verifyDaily(event, now, anchorTime, receivedAt?)` and
  `resolve(key, now, anchorTime)` take `anchorTime(event) => number | undefined` (earliest OTS
  Bitcoin block time, or `undefined`). `anchoredBefore(event, t, anchorTime, receivedAt)` accepts
  either an OTS anchor `< t` or a verifier receipt `< t`. The vector checker builds `anchorTime`
  from `anchors`.
