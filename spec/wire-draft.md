# Nostr PQ Rotatable Identities: Provisional Wire Specification

**Version 0.5** · 2026-12-16 · status: provisional; implemented in `rust/` and `ts/`

The NIP draft [NIP-XX](https://github.com/nostr-protocol/nips/pull/2566) (`XX.md`) is the
normative overview of Phases 1–2 (unmodified relays). This document pins the same rules down
to bytes and tests: reason codes, check orders, verifier state, and the formats the shared
vectors in `vectors/` use. The two are meant to agree; a disagreement is a bug in one of them.
Why each choice was made is in `DECISIONS.md`.

Out of scope (interfaces only): the Phase 3 native envelope, OpenTimestamps proof formats,
and NIP-46 / NIP-55 signer RPCs. The provisional X-Wing encryption envelope is specified
separately in `spec/nip44-v3-draft.md`.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119.

Any change to this document that changes bytes on the wire or in a hash input bumps the
version, and the vectors in `vectors/` are regenerated in the same commit.

## 0. Notation and constants

- `‖` is byte concatenation. `"abc"` in a byte context is the ASCII bytes of `abc`.
- `u32be(n)` / `u64be(n)` are 4- / 8-byte big-endian unsigned integers.
- `SHA-256` is FIPS 180-4. `HKDF-SHA512` is RFC 5869 with SHA-512.
- `hex(b)` is lowercase hexadecimal; `b64(b)` is defined in §1.2.
- `0³²` is 32 zero bytes.

| Constant | Value | Meaning |
| --- | --- | --- |
| `KIND_KEY_STATE` | `10203` | Key-state event kind. **Provisional and configurable** in every implementation (it collides with a different format from PR #2434 on the live network). |
| `VERSION_TAG` | `nostr-pq/v1` | Value of the key-state `v` tag. |
| `CTX` | `nostr-pq-v1` (11 bytes) | FIPS 204 / FIPS 205 context string for every signature in this spec. |
| `HKDF_SALT` | `nostr-pq-v1` (11 bytes) | HKDF salt for all derivations. |
| `CHAIN_END` | `0³²` | The commitment after the last standby root. |
| `MAX_ROOT_EPOCH` | `16` | Upper bound on the standby chain length `N` and on `root_epoch`. |
| `DEFAULT_CHAIN_LEN` | `10` | Recommended number of standby roots created at genesis. |
| `MAX_CLASSICAL_EXP` | `31622400` (366 days) | Upper bound on `exp − created_at` for an active classical hot key. |
| `MAX_HOT_KEYS` | `512` | Upper bound on `hot` tags in one key-state. |
| `MAX_INT` | `9007199254740991` (2⁵³ − 1) | Upper bound on every decimal integer in this spec. |
| `MIN_RELAY_EVENT_SIZE` | `1048576` (1 MiB) | Smallest event size limit a relay supporting this spec may enforce (§11). |
| `p` | `0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f` | secp256k1 field prime. |
| `n` | `0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141` | secp256k1 group order. |

## 1. Encodings

### 1.1 Hex

Used for `id`, `pubkey`, `sig` (NIP-01), `pq_id`, the `pq_id` nonce, `next_root`, `home`,
and `key_id`.

A hex string is canonical iff it matches `^([0-9a-f]{2})*$` and has exactly the length the
field requires (64 for 32-byte values, 16 for `key_id`, 2 for the nonce, 128 for `sig`).
Uppercase, `0x` prefixes and whitespace are rejected.
*Rationale: NIP-01 already uses lowercase hex for these fields, and relays filter on them.*

### 1.2 Base64

Used for every public key, signature and ciphertext inside this spec's tags (`past_root`,
`root`, `kem`, `hot`, `rootsig`, `pqsig`), including 32-byte Schnorr keys.

`b64` is RFC 4648 §4 **standard alphabet with `=` padding**. A string `s` is canonical iff
all of the following hold, and decoders MUST reject anything else:

1. `s` matches `^[A-Za-z0-9+/]*={0,2}$` (no whitespace, no line breaks, no URL-safe alphabet);
2. `len(s) % 4 == 0`;
3. `b64encode(b64decode(s)) == s`, which rejects non-zero unused trailing bits and
   non-canonical padding;
4. the decoded length equals the exact length the field's algorithm requires (§2).

*Rationale: "standard base64" in XX.md means RFC 4648 §4, which pads. The round-trip test
gives one canonical form that both implementations can check without a special decoder.*

### 1.3 Decimal integers

Used for `root_epoch`, `seq`, `exp`, `retired_at`, `revoked_at`, and both values of `ks`. A decimal string is canonical iff it matches `^(0|[1-9][0-9]*)$` and
its value is ≤ `MAX_INT`. No sign, no leading zeros, no whitespace.
*Rationale: one parse rule. 2⁵³ − 1 is exact in every JSON stack, JavaScript included.*

Timestamps are Unix seconds, like NIP-01 `created_at`.

### 1.4 Event serialization (NIP-01)

`serialize(pubkey_hex, created_at, kind, tags, content)` is the UTF-8 encoding of the JSON
array `[0,<pubkey_hex>,<created_at>,<kind>,<tags>,<content>]` with:

- no whitespace between tokens;
- integers in decimal with no leading zeros, sign or exponent;
- strings escaped exactly as follows, with every other code point emitted as raw UTF-8:
  `"` → `\"`, `\` → `\\`, U+0008 → `\b`, U+0009 → `\t`, U+000A → `\n`, U+000C → `\f`,
  U+000D → `\r`, and every other code point in U+0000–U+001F → `\u00XX` with **lowercase** hex.
  `/`, U+007F, U+2028 and U+2029 are not escaped.

This is exactly what `JSON.stringify` and `serde_json::to_string` produce for arrays of
strings and integers. Events whose strings contain unpaired UTF-16 surrogates (`\ud800`
and similar after JSON parsing) are invalid and MUST be rejected.
*Rationale: matches the `id` computation both ecosystems already ship; NIP-01's prose says
"verbatim" for other control characters, but no major implementation does that.*

An event's `id` is `hex(SHA-256(serialize(pubkey, created_at, kind, tags, content)))`.

## 2. Algorithm identifiers

| Wire string | Role(s) | Standard | pk bytes | sig / ct bytes | b64 pk chars | b64 sig chars |
| --- | --- | --- | --- | --- | --- | --- |
| `slh-dsa-sha2-256s` | root | FIPS 205, pure, `CTX` | 64 | 29,792 sig | 88 | 39,724 |
| `schnorr-secp256k1` | hot (classical), home | BIP-340 | 32 (x-only) | 64 sig | 44 | n/a (outer `sig`) |
| `ml-dsa-44` | hot (PQ) | FIPS 204, pure, `CTX` | 1,312 | 2,420 sig | 1,752 | 3,228 |
| `ml-dsa-65` | hot (PQ), optional | FIPS 204, pure, `CTX` | 1,952 | 3,309 sig | 2,604 | 4,412 |
| `ml-dsa-87` | hot (PQ), optional | FIPS 204, pure, `CTX` | 2,592 | 4,627 sig | 3,456 | 6,172 |
| `x-wing` | kem | draft-connolly-cfrg-xwing-kem-11 | 1,216 | 1,120 ct | 1,624 | n/a |

**Required and optional.** `slh-dsa-sha2-256s`, `schnorr-secp256k1` and `ml-dsa-44` (and
`x-wing`, for encryption) are required: every verifier of their role MUST implement them.
`ml-dsa-65` and `ml-dsa-87` are optional: a verifier MAY implement them. Every verifier MUST
still accept them in key-states, checking their lengths from this table, whether or not it
implements them. A `pqsig` by a key whose algorithm the verifier doesn't implement is
`unsupported` (§10.2 step 4). The verifier configuration's **`hot_algs`** lists the hot
algorithms it implements; it always includes the required two (a configuration that leaves
either out is a configuration error, which implementations MAY refuse), and both implementations
default to all four. *(DECISIONS D-038.)*

The **classical** set is `{schnorr-secp256k1}`. Every other hot algorithm is post-quantum.

Algorithm identifiers are ASCII strings matching `^[a-z0-9-]{1,32}$`. Inside hash and KDF
inputs they appear as their ASCII bytes, framed by §3 like every other field.
*Rationale: one identifier space for tags, KDF info and transcripts; readable in events;
no separate numeric code table to keep in sync.*

X-Wing is pinned to draft-11. Drafts -06 through -11 are byte-identical; this is checked by
the draft-11 Appendix C vectors in `kat/`.

## 3. Framing

Every hash input, HKDF `info` and signed message in this spec is built with one function:

```text
enc(x_1, …, x_n) = u32be(len(x_1)) ‖ x_1 ‖ … ‖ u32be(len(x_n)) ‖ x_n
H(label, x_1, …, x_n) = SHA-256(enc(label, x_1, …, x_n))
```

Each `x_i` is a byte string. Integers are first converted to byte strings with `u64be`.
A single byte (the `pq_id` nonce) is a 1-byte string. An absent value is the empty string
(length prefix `00000000`).
*Rationale: binary fields can contain `0x00`, so delimiters are ambiguous; a fixed 4-byte
length on every field (including the label) removes every concatenation ambiguity with one
rule and no special cases.*

Labels (all ASCII):

| Label | Used in |
| --- | --- |
| `nostr-pq-v1/pq-seed` | §4.1 `pq_seed` from BIP-39 |
| `nostr-pq-v1/derive` | §4.2 `derive()` |
| `nostr-pq-v1/next-root` | §5.1 standby chain |
| `nostr-pq-v1/pq-id` | §5.2 identity |
| `nostr-pq-v1/key-id` | §6 `key_id` |
| `nostr-pq-v1/sig` | §8 `rootsig` / `pqsig` messages |

## 4. Key derivation

### 4.1 `pq_seed`

`pq_seed` is 32 bytes, obtained in one of two ways:

1. **Sibling of a NIP-06 mnemonic.** Only 24-word (256-bit entropy) BIP-39 mnemonics are
   accepted; implementations MUST refuse 12-, 15-, 18- and 21-word mnemonics for this path.
   The mnemonic MUST be in canonical form: words from the English BIP-39 list, lowercase,
   joined by single U+0020 spaces, with no leading or trailing whitespace. Anything else is
   refused here (user interfaces may clean up input before calling this). The passphrase is
   NFKD-normalized, as BIP-39 requires.
   Let `bip39_seed` be the 64-byte BIP-39 seed, computed with the same passphrase used for
   NIP-06 (empty if none). Then
   ```text
   pq_seed = HKDF-SHA512(ikm = bip39_seed, salt = HKDF_SALT,
                         info = enc("nostr-pq-v1/pq-seed"), L = 32)
   ```
2. **Fresh.** 32 bytes from a CSPRNG.

`pq_seed` MUST NOT be derived from an `nsec` or any secp256k1 private key.

### 4.2 `derive()`

```text
derive(seed, purpose, index, alg, out_len) =
    HKDF-SHA512(ikm = seed, salt = HKDF_SALT,
                info = enc("nostr-pq-v1/derive", purpose, u64be(index), alg),
                L = out_len)
```

Only these calls are defined:

| Key | Call | Consumed as |
| --- | --- | --- |
| `Root_j` | `derive(seed, "root", j, "slh-dsa-sha2-256s", 96)` | `SK.seed = out[0:32]`, `SK.prf = out[32:64]`, `PK.seed = out[64:96]`, passed to FIPS 205 `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` |
| `KEM_k` | `derive(pq_seed, "kem", k, "x-wing", 32)` | the 32-byte X-Wing decapsulation key (`seed` in draft-11 §5) |
| `Host_k` | `derive(pq_seed, "host", k, "schnorr-secp256k1", 32)` | a secp256k1 secret key, big-endian. If the output is `0` or `≥ n`, `Host_k` does not exist and producers use the next index (probability ≈ 2⁻¹²⁸) |

For `Root_j`, `seed` is `pq_seed` by default. A user who wants recovery even from theft of
`pq_seed` uses `pq_seed` for `Root_0` and a separate offline 32-byte **standby seed** for
`Root_1 … Root_N`. The wire format is identical either way.

`Host_k` exists only for accounts with no existing npub to use as home (§7.6). A classical
key derived from the PQ seed is safe; the reverse (PQ keys from an `nsec`) is forbidden.

`out_len` is fixed by `alg`, so the HKDF prefix property (a shorter output being a prefix of
a longer one) never produces related keys across calls.

Hot signing keys are **never** derived. They are generated on the device:

- `schnorr-secp256k1`: 32 CSPRNG bytes, retried until they form a valid secp256k1 secret key.
- `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`: 32 CSPRNG bytes `ξ`, passed to FIPS 204
  `ML-DSA.KeyGen_internal(ξ)` for that parameter set. Devices SHOULD store `ξ`.

## 5. Identity

### 5.1 Standby root chain

At genesis the owner fixes a chain length `N` (`1 ≤ N ≤ MAX_ROOT_EPOCH`, default
`DEFAULT_CHAIN_LEN`) and creates `N + 1` roots `R_0 … R_N`, each an `(alg, pk)` pair. `R_0` is
the first active root; `R_1 … R_N` are standbys used in that order. Commitments are hashed
backwards from the end of the chain:

```text
next_N = CHAIN_END
next_j = H("nostr-pq-v1/next-root", alg_{j+1}, pk_{j+1}, next_{j+1})   for j = N−1 … 0
```

`pk_j` is the raw public key (64 bytes for SLH-DSA-256s). `next_j` commits to every standby
after `R_j`, so the whole chain is fixed by `pq_id` at genesis. Revealing `R_{j+1}` reveals
nothing about later roots.

Unused standbys never appear on the wire; verifiers never learn `N` until the chain is
exhausted (`next_root` equals `CHAIN_END`).

### 5.2 `pq_id`

```text
pq_id = H("nostr-pq-v1/pq-id", [nonce], alg_0, pk_0, next_0)
```

`[nonce]` is a 1-byte string. `nonce` is the smallest value in `0x00..0xff` for which
`is_off_secp256k1(pq_id)` holds. If no value qualifies (probability 2⁻²⁵⁶), genesis fails
and new root keys must be generated.

The standby chain is mandatory (`N ≥ 1`). There is no form without one. *(DECISIONS D-011.)*

### 5.3 `is_off_secp256k1`

For a 32-byte string `b`, let `x` be its big-endian integer value:

```text
is_off_secp256k1(b) = (x ≥ p) or ((x³ + 7)^((p−1)/2) mod p = p − 1)
```

This holds exactly when BIP-340 `lift_x(x)` fails. Implementations MAY evaluate it with a
library x-only public key parser (`kat/` checks that libsecp256k1 and noble agree with the
arithmetic definition, including at 0, p−1, p and 2²⁵⁶−1).

### 5.4 Identity check

Given a key-state at epoch `e` (§7), the verifier recomputes the chain upwards from the current
commitment and checks the result against `pq_id`:

```text
c = next_root                                   # next_e
for j = e down to 1:
    c = H("nostr-pq-v1/next-root", R_j.alg, R_j.pk, c)
next_0 = c
```

Then, in this order:

1. `H("nostr-pq-v1/pq-id", [nonce], R_0.alg, R_0.pk, next_0) == pq_id`, else `pq_id_mismatch`.
   (Any tampered root, reordered root or altered `next_root` lands here.)
2. `is_off_secp256k1(pq_id)`, else `pq_id_on_curve`.
3. For every `i` in `0 .. nonce−1`:
   `is_off_secp256k1(H("nostr-pq-v1/pq-id", [i], R_0.alg, R_0.pk, next_0))` is **false**,
   else `pq_id_nonce_not_minimal`.

## 6. `key_id`

```text
key_id = H("nostr-pq-v1/key-id", alg, pk)[0:8]
```

`pk` is the raw public key bytes (32-byte x-only key for Schnorr, the 1,312-byte encoded key
for ML-DSA-44). On the wire `key_id` is 16 lowercase hex characters. It is a lookup hint
only: signatures are always verified against the full `pk` from the key-state.

## 7. Key-state event

### 7.1 Envelope

| Field | Value |
| --- | --- |
| `kind` | `KIND_KEY_STATE` |
| `pubkey` | the `home` key for the canonical copy; any secp256k1 key for mirrors (§7.6) |
| `created_at` | authorization time of this state; also the reference point for `exp` limits |
| `content` | `""` (empty) |
| `sig` | BIP-340 over `id` by `pubkey` (NIP-01) |
| `tags` | exactly the tags in §7.2, in canonical order |

### 7.2 Tags

Tags MUST appear in exactly this order. Any other tag name (including NIP-31 `alt`), any other
order, a wrong element count, or a non-canonical encoding is a reject.

| # | Tag | Cardinality | Notes |
| --- | --- | --- | --- |
| 1 | `["v", "nostr-pq/v1"]` | exactly 1 | |
| 2 | `["Q", <hex 32: pq_id>, <hex 1: nonce>]` | exactly 1 | one letter, so relays index it |
| 3 | `["root_epoch", <dec e>]` | exactly 1 | `0 ≤ e ≤ MAX_ROOT_EPOCH` |
| 4 | `["seq", <dec>]` | exactly 1 | |
| 5 | `["past_root", <alg_j>, <b64 pk_j>]` | exactly `e`, in order `j = 0 … e−1` | roots already rotated away from; the first is the genesis root |
| 6 | `["root", <alg_e>, <b64 pk_e>]` | exactly 1 | the current root `R_e` |
| 7 | `["next_root", <hex next_e>]` | exactly 1 | commitment to the remaining standbys; `CHAIN_END` when none remain |
| 8 | `["home", <hex 32>]` | exactly 1 | the home key (§7.6); MUST be a valid x-only point |
| 9 | `["kem", "x-wing", <b64 pk>]` | 0 or 1 | encryption key |
| 10 | `["hot_min", <alg>]` | 0 or 1 | only `ml-dsa-44` is allowed |
| 11 | `["hot", <alg>, <b64 pk>, <status>, (<dec time>)]` | 0 … `MAX_HOT_KEYS`, sorted by `key_id` (§6, computed) ascending, no two with the same `key_id` | §7.4 |
| 12 | `["rootsig", <b64 sig>]` | exactly 1, last | §8; signed by the current root, with its algorithm |

A key-state MUST NOT contain `pqsig` tags.

Allowed values: root algorithms `{slh-dsa-sha2-256s}`; hot algorithms
`{schnorr-secp256k1, ml-dsa-44, ml-dsa-65, ml-dsa-87}`; kem algorithms `{x-wing}`; `hot_min`
values `{ml-dsa-44}` (it means "no active classical keys", whatever PQ algorithms are listed).

**No size limit.** A key-state has no size limit other than `MAX_HOT_KEYS`, and verifiers MUST
NOT reject one for its size. `MIN_RELAY_EVENT_SIZE` is a requirement on relays (§11 R10), not a
cap on states: 512 `ml-dsa-87` keys at epoch 16 come to about 1.8 MB (§13). *(DECISIONS D-039.)*

The format carries nothing a verifier can compute: a root's position in the chain is its
position among the `past_root` tags, `rootsig` uses the current root's algorithm, and a hot key's
`key_id` is computed from `(alg, pk)`. Redundant fields would each need a consistency check and
an error case. *(DECISIONS D-036.)*

### 7.3 Why canonical order and strict tags

There is exactly one byte representation for each state. That means deterministic vectors,
parsers that need no lookahead, and no false fork alarms from two signers that order tags
differently (§9.2 compares exact signed content). Unknown tags are rejected rather than
ignored because an ignored tag could carry a security rule (as `hot_min` does) that old
verifiers would silently drop. Extensions bump `VERSION_TAG`. *(DECISIONS D-008.)*

### 7.4 `hot` entries

`["hot", alg, b64(pk), status, time?]`

- Entries are sorted by their computed `key_id` (§6), strictly ascending, so no two entries
  share a `key_id` (`hot_not_sorted`). That keeps `pqsig` lookups by `key_id` unambiguous. A
  producer whose new key collides with a listed `key_id` (probability about 2⁻⁶⁴ per pair)
  generates another key.
- `pk` MUST have the exact length for `alg`. A Schnorr `pk` MUST be a valid x-only point
  (`lift_x` succeeds), else `bad_hot_pk`.
- `status` is one of:

| `status` | `time` element | Constraints |
| --- | --- | --- |
| `active` | `exp`: REQUIRED for classical algorithms, OPTIONAL for PQ | classical: `exp ≤ created_at + MAX_CLASSICAL_EXP` |
| `retired` | `retired_at`: REQUIRED | `retired_at ≤ created_at` |
| `revoked` | `revoked_at`: REQUIRED | `revoked_at ≤ created_at` |

- Tag length is 5 when `time` is present and 4 when it is absent.
- If `hot_min` is present, no `active` entry may have a classical `alg` (`hot_min_violation`).
- **Sunset:** verifiers are configured with an optional `sunset[alg]` timestamp per classical
  algorithm (XX.md leaves the date TBD; this version ships with no default). Entries for
  post-quantum algorithms are ignored everywhere. If `created_at ≥ sunset[alg]`, no `active`
  entry may use `alg` (`sunset_violation`).
- `revoked` entries MUST be kept in every later state (§9.2 step S5). `retired` entries SHOULD
  stay for as long as their history matters, and MAY be dropped. Dropping one changes how the
  key's old events verify: with no entry to find they are `invalid:not_authorized` (or
  `invalid:unknown_key_id` for a `pqsig`), not `valid_historical`; an untagged event from a
  dropped key gives `not_pq` (§10.1 rule 2); and if it was a home key that the state no longer
  names as `home`, the key is no longer bound to the identity (§7.6). *(DECISIONS D-041, D-044.)*

The **end of validity** of an entry `K` is

```text
T_end(K) = min of: K.exp (if active and present), K.retired_at, K.revoked_at,
                   sunset[K.alg] (if K.alg is classical and a sunset is configured)
```

and is `+∞` if none apply.

### 7.5 Root chain on the wire

At epoch `e`, the state reveals `R_0 … R_{e−1}` (`past_root`), `R_e` (`root`) and `next_e`
(`next_root`). That is everything §5.4 needs to hash back up to `pq_id`. Each rotation adds
one ~125-byte `past_root` tag, so a state's size barely depends on its epoch.

No rotation receipts and no signatures by past roots are needed: every standby is fixed by
`pq_id` from genesis, so someone holding the current root cannot redirect the chain to a
standby of their choosing. *(DECISIONS D-012.)*

### 7.6 Home, mirrors and bindings

The key-state is self-authenticating through `rootsig` and `pq_id`, so the outer `pubkey`
carries no authority.

- **Home.** The `home` tag names one secp256k1 key, the **home key**. The owner publishes every
  state under it. That is the **canonical copy**, found with
  `{"kinds":[KIND_KEY_STATE],"authors":[home]}`. Once `pq_id` is known,
  `{"kinds":[KIND_KEY_STATE],"#Q":[pq_id]}` finds every copy whichever key hosts it. For existing
  users the home key is their existing npub; for accounts with none it is `Host_0` (§4.2). Home
  has no signing authority: it need not be a `hot` entry, and it keeps working after `hot_min`.
- **Mirrors.** Copies of the same state MAY be published under any other secp256k1 key or
  hosted elsewhere (`.well-known`, Blossom). They are backups and bind nothing. A mirror normally
  reuses the home copy's tags verbatim (only `pubkey`, `id` and `sig` differ); a mirror whose
  `rootsig` was signed separately is still the same state, because the state digest excludes
  `rootsig`.
- **Daily events** point at home: `["Q", <pq_id>, <home>]` (§10.1). The pointer is a hint
  that the event's author controls. Because every copy also names `home` under the root
  signature, a client steered to a stale copy still learns where the canonical one is.
- **Moving home.** A new state MAY name a different home, for example after the old home key
  is stolen along with a signer. The owner SHOULD keep publishing the latest state under the
  previous home too for as long as they hold its key, and SHOULD anchor the first state
  published under the new home (§12). An anchor covers only the home key its copy was published
  under, so without one the new home is no longer bound after the sunset
  (vector `post-sunset-moved-home-not-anchored`).

**Bindings.** A **home copy** of `X` under `k` is a §9.1-valid key-state of `X`, of any
`(root_epoch, seq)`, with `pubkey == home == k`. It carries both sides' consent: `rootsig` names
`k`, and the outer `sig` is `k` agreeing. A secp256k1 key `k` is **bound** to `X` at time `now`
when:

1. the verifier holds a home copy of `X` under `k`, and, after the classical sunset
   (`sunset[schnorr-secp256k1]` is configured and `now ≥ sunset[schnorr-secp256k1]`), one that
   is `anchored_before` the sunset (§10.3); and
2. `X`'s current state `C` still names `k`, as `home` or as a `schnorr-secp256k1` `hot` entry of
   any status.

Without `k`'s half, anyone could publish an identity naming someone else's npub as home and
claim, or revoke, that npub's events. After a secp256k1 break that half could be forged, which is
why the sunset requires an anchor. A binding outlives a move of home: a stolen npub is `revoked`,
revoked entries never leave the state, so the npub stays bound and its thief can't escape the
revocation by omitting tags. To release a key on purpose, move home and drop its `retired` entry.
*(DECISIONS D-044.)*

**Conflicting claims.** If several identities meet both conditions for `k`, `k` is bound to the
one with the **earliest claim**. An identity `X`'s claim time for `k` is the earliest time the
verifier can prove for any home copy of `X` under `k`:

```text
claim_time(X, k) = min over home copies S of X under k of min(anchor_time(S), first_received_at(S))
```

where `anchor_time(S)` is the Bitcoin block time of an OpenTimestamps attestation if one exists
(`None` treated as `+∞`, §10.3), and `first_received_at(S)` is when this verifier first received
`S` by its own clock.
Equal claim times go to the smallest `pq_id` (byte order). A conflict normally means the npub was
stolen and the thief created an identity of their own, so verifiers MUST expose the conflict to
callers and clients MUST warn about it. Notice that `claim_time(X, k) < sunset[schnorr-secp256k1]`
is equivalent to holding a home copy `anchored_before` the sunset. *(DECISIONS D-045.)*

### 7.7 Example (shape only; real values are in `vectors/`)

```json
{
  "kind": 10203,
  "pubkey": "<hex: home key>",
  "created_at": 1796292000,
  "tags": [
    ["v", "nostr-pq/v1"],
    ["Q", "<hex 32>", "01"],
    ["root_epoch", "1"],
    ["seq", "7"],
    ["past_root", "slh-dsa-sha2-256s", "<b64 64 B>"],
    ["root", "slh-dsa-sha2-256s", "<b64 64 B>"],
    ["next_root", "<hex 32>"],
    ["home", "<hex 32>"],
    ["kem", "x-wing", "<b64 1216 B>"],
    ["hot", "schnorr-secp256k1", "<b64 32 B>", "active", "1827828000"],
    ["hot", "ml-dsa-44", "<b64 1312 B>", "active"],
    ["hot", "schnorr-secp256k1", "<b64 32 B>", "revoked", "1796200000"],
    ["rootsig", "<b64 29792 B>"]
  ],
  "content": "",
  "id": "…", "sig": "…"
}
```

## 8. Signing transcripts

### 8.1 `rootsig` and `pqsig`

For an event `E` and a signature tag of purpose `P` (`root` for `rootsig`, `hot` for `pqsig`):

```text
tags'   = E.tags with every tag whose first element is "rootsig" or "pqsig" removed
          (relative order of the remaining tags preserved)
subject = pq_id (hex)  if P = root
          E.pubkey     if P = hot
D       = SHA-256(serialize(subject, E.created_at, E.kind, tags', E.content))
M       = enc("nostr-pq-v1/sig", P, alg, key_id_bytes, D)
          where alg is the signing key's algorithm (the current root's for P = root, the hot
          key's for P = hot), and key_id_bytes = the 8 raw bytes of key_id for P = hot, empty
          for P = root
sig     = Sign(sk, M, ctx = CTX)      # FIPS 205 slh_sign / FIPS 204 ML-DSA.Sign, pure mode
```

- `rootsig` substitutes `pq_id` for the outer `pubkey`, so one root signature is valid for the
  home copy and every mirror (§7.6) and is already in the form a Phase 3 event
  (`pubkey = pq_id`) would need.
- `pqsig` binds the actual `E.pubkey`, so a PQ-signed event can't be re-wrapped under a
  different outer key.
- `D` for purpose `root` is the **state digest**. Fork detection compares state digests, not
  event `id`s, because mirrors have different `id`s, and hedged SLH-DSA signing gives the same
  content a different `rootsig` on each signing.

`rootsig` and `pqsig` MUST each be the **last** tag of their event. An event can't carry both:
a key-state can't carry `pqsig`, and daily events can't carry `rootsig`.

Signing order: build the event without the signature tag, compute `M`, sign, append the tag,
then compute NIP-01 `id` and the outer BIP-340 `sig`.

### 8.2 Deterministic vs hedged

Production signers MUST use hedged signing: SLH-DSA with fresh `opt_rand`, ML-DSA with fresh
`rnd`, BIP-340 with fresh `aux_rand`. Vectors use the deterministic variants (SLH-DSA
`opt_rand = PK.seed`, ML-DSA `rnd = 0³²`, BIP-340 `aux_rand = 0³²`). Verifiers MUST NOT
assume determinism.

### 8.3 Signer state

A signer MUST NOT sign two different states with the same `(root_epoch, seq)`. Re-publishing
SHOULD re-send the identical event rather than re-sign (re-signing the *same* state is harmless,
since it has the same digest, but costs a fresh SLH-DSA signature). Signers SHOULD persist the last signed
`(root_epoch, seq)` before releasing a signature. A violation is indistinguishable from root
compromise (§9.2 S4) and can only be cleared by rotating.

## 9. Key-state verification

### 9.1 Stateless validation

Input: event `S` and verifier configuration (`KIND_KEY_STATE`, `sunset` map; `hot_algs` plays
no part here, §2). Output: a parsed state, or a reason code.

**What is normative.** Whether `S` is accepted or rejected is normative. The reason codes and
the order below are RECOMMENDED: they make verifiers easy to compare against the shared vectors
(which assert codes in this order), but a verifier MAY check in another order, for example
cheapest first, and report another code for an input with several faults. *(DECISIONS D-037.)*

1. **NIP-01.**
   - `bad_event_json`: the input is not a NIP-01 event: a JSON object with string `id`,
     `pubkey`, `sig` and `content`, integer `created_at` in `0 … MAX_INT` and `kind` in
     `0 … 65535`, and `tags` an array of non-empty arrays of strings; or it is not valid UTF-8,
     or a string has an unpaired UTF-16 surrogate. These bounds are normative, because values
     outside them serialize differently across languages and so change the event `id`.
     How the JSON is *spelled* is NIP-01's business, not this spec's. Verifiers SHOULD be strict
     about it too: reject unknown or repeated keys, and integers written with a sign, fraction or
     exponent. Vectors for spelling are marked advisory (a lenient parser may accept them).
   - `bad_event_id`: `id` is not canonical 64-character hex, or differs from §1.4.
   - `bad_event_sig`: `pubkey` is not canonical 64-character hex or not a valid x-only point,
     `sig` is not canonical 128-character hex, or BIP-340 verification of `sig` over `id` fails.
2. **Kind and content.** `S.kind == KIND_KEY_STATE` (`wrong_kind`); `S.content == ""`
   (`bad_content`).
3. **Tags.** First the structure, then each tag's values in tag order (recommended order).
   1. Structure (`bad_tag_structure`): the sequence of tag names matches §7.2 (names, order,
      cardinalities, `pqsig` and unknown names forbidden), and every tag has the element count
      in the table below. In this step `past_root` may appear 0 to `MAX_ROOT_EPOCH` times and
      `hot` 0 to `MAX_HOT_KEYS` times; that the `past_root` count equals `root_epoch` is
      checked in step 3.2.
   2. Values, tag by tag in order, each tag's elements left to right:

| Tag | Checks, in order |
| --- | --- |
| `v` | value is `VERSION_TAG` (`bad_version`) |
| `Q` | 64-hex (`bad_encoding`); nonce 2-hex (`bad_encoding`) |
| `root_epoch` | decimal (`bad_encoding`); `≤ MAX_ROOT_EPOCH` and equal to the number of `past_root` tags (`bad_tag_structure`) |
| `seq` | decimal (`bad_encoding`) |
| `past_root` | alg allowed for roots (`unsupported_alg`); pk base64 of the alg's length (`bad_encoding`) |
| `root` | alg allowed for roots (`unsupported_alg`); pk base64 of the alg's length (`bad_encoding`) |
| `next_root` | 64-hex (`bad_encoding`) |
| `home` | 64-hex (`bad_encoding`); valid x-only point (`bad_home`) |
| `kem` | alg allowed for KEM (`unsupported_alg`); pk base64 of the alg's length (`bad_encoding`) |
| `hot_min` | value allowed for `hot_min` (`unsupported_alg`) |
| `hot` | alg allowed for hot keys (`unsupported_alg`); pk base64 of the alg's length (`bad_encoding`); `time`, if present, decimal (`bad_encoding`). `status` is checked in step 4 |
| `rootsig` | signature base64 of the current root algorithm's length (`bad_encoding`) |

   Element counts (tag name included): `v`, `root_epoch`, `seq`, `next_root`, `home`, `hot_min`,
   `rootsig`: 2; `Q`, `root`, `kem`, `past_root`: 3; `hot`: 4 or 5.

4. **Hot entries**, one entry at a time in tag order; for each entry, these checks in order:
   1. `bad_hot_pk`: a Schnorr `pk` is not a valid x-only point.
   2. `hot_not_sorted`: the entry's `key_id` (§6) is not strictly greater than the previous
      entry's (this also catches duplicates and `key_id` collisions).
   3. `bad_hot_status`: `status` is not `active`, `retired` or `revoked`, or a `retired` /
      `revoked` entry has no `time`.
   4. `exp_missing`: an `active` classical entry has no `exp`.
   5. `exp_too_long`: an `active` classical entry has `exp > created_at + MAX_CLASSICAL_EXP`.
   6. `time_after_created_at`: `retired_at` or `revoked_at` is greater than `created_at`.
   7. `hot_min_violation`: `hot_min` is present and the entry is `active` and classical.
   8. `sunset_violation`: the entry is `active` and classical, `sunset[alg]` is configured, and
      `created_at ≥ sunset[alg]`.
5. **Identity** per §5.4: `pq_id_mismatch`, `pq_id_on_curve`, `pq_id_nonce_not_minimal`.
6. **Root signature:** `rootsig` verifies under `R_e` with `R_e`'s algorithm over `M` with
   `P = root` (§8.1), else `bad_rootsig`.

Steps 1–5 are cheap and run before the SLH-DSA verification.

### 9.2 Stateful acceptance

A verifier keeps, per `pq_id`:

- the **current state** `C`: the highest valid state seen, with its `(root_epoch, seq)`, state
  digest, `home`, hot entries (including `revoked` entries), and optional `kem`;
- at most one **tainted epoch** marker;
- a record of every **home copy** it has seen: every candidate `S` that passes §9.1 and arrived
  under the home key it names itself (`S.pubkey == S.home`), of any `(root_epoch, seq)`, whatever
  S2–S5 decide about it (including downgrades, forks, and dropped revocations). For each home
  copy, the key `k = S.home`, the event's `id` and `sig`, and the time this verifier first
  received it (`first_received_at`) are enough. If the same event `id` is offered again later,
  keep the earlier `first_received_at`.

To save space when an oracle is static or OTS proofs are evaluated on arrival, one value per
`(pq_id, k)` — the earliest `claim_time(pq_id, k)` (§7.6) — is enough for both the conflict rule
and the post-sunset check. A verifier MUST NOT discard earlier claims simply because one copy is
anchored before the sunset: it must keep the earliest claim time.

States are ordered lexicographically by `(root_epoch, seq)`, so a higher `root_epoch` wins
regardless of `seq`. `created_at` plays no part in ordering.

On receiving a candidate `S` at verifier clock time `received_at` (from the home copy, a mirror,
or any other host):

- S1. Run §9.1. On failure, the result is `rejected` (with the §9.1 code). `C` is unchanged, no
  home copy is recorded, and the candidate is treated as *unavailability*, not as a state change.
- (Record home copy) If `S.pubkey == S.home`, record `(S.home, S.id, S.sig, received_at)` under
  `S.pq_id`, keeping the earliest `received_at` if `S.id` was already recorded. This runs before
  S2–S5 so valid home copies of older, forked, or revocation-dropping states are still recorded.
- S2. If there is no `C`: accept `S` (`accepted`).
- S3. If `(S.e, S.seq) < (C.e, C.seq)`: `ignored_downgrade`; `C` unchanged.
- S4. If `(S.e, S.seq) == (C.e, C.seq)`: if the state digests are equal, `duplicate`; otherwise
  `fork`. On a fork, `C` is unchanged and epoch `C.e` becomes **tainted**. The verifier SHOULD
  retain both states as evidence.
- S5. If `(S.e, S.seq) > (C.e, C.seq)`: every `revoked` entry in `C` must appear in `S` as
  `revoked` with the same `alg` and `pk` and a `revoked_at` no later than in `C`, else
  `revocation_dropped` (moving `revoked_at` later would re-validate events in between).
  Otherwise accept `S` as the new `C` (`accepted`). If `S.e` is greater than the tainted epoch,
  the taint is cleared.

**While an epoch is tainted**, the verifier MUST show a warning for the identity and defer
high-value actions (sending encrypted messages to its KEM key, trusting hot-key additions)
until a state with a **higher `root_epoch`** is accepted. A higher `seq` in the same epoch is
accepted as `C` but does not clear the taint: a fork means the current root is in two hands,
and only a rotation proves which hand is the owner's.

Clients SHOULD fetch the key-state from at least two places (the home copy named by the event,
the home named inside any copy they get, mirrors, `.well-known`, Blossom) and feed every
candidate through S1–S5.

### 9.3 Freshness hint `ks`

`["ks", "<root_epoch>", "<seq>"]` on daily events: exactly three elements, both values canonical
decimals (§1.3). If any well-formed `ks` tag names a pair higher than `C`, the verifier marks `C` stale and SHOULD
refetch. Malformed `ks` tags are ignored. `ks` is never a reason to reject an event.

## 10. Daily events (Phases 1–2, option (b))

### 10.1 Attribution

**Provisional (XX.md Open Question 3: per-device signing):** each device signs with its own
key in `pubkey`. Upgraded clients aggregate those events under the identity. Option (a), where
only the existing npub signs, is the special case of a single Schnorr hot key.

Tags on daily events:

- `["Q", <hex 32: pq_id>, <hex 32: home>]`: claims attribution to `pq_id` and points at the
  canonical key-state copy. One letter, so relays index it and `{"#Q": [pq_id]}` finds an
  identity's tagged events from every device. At most one. Both values MUST be canonical;
  `pq_id` MUST be off-curve, and `home` MUST be a valid x-only point (`bad_pq_id_tag`).
  The legacy `pq_id` tag name is not recognized; an event carrying only `["pq_id", …]` is
  treated as having no `Q` tag. *(DECISIONS D-043.)*
- `["ks", "<e>", "<seq>"]`: optional freshness hint (§9.3).
- `["pqsig", <hex key_id>, <b64 sig>]`: PQ signature (§8.1) by the hot key with that `key_id`,
  using that key's algorithm. At most one, and it MUST be the last tag.

An event `E` is attributed to identity `X` if either:

1. `E` carries `["Q", X, …]`; or
2. `E` carries no `Q` tag and no `pqsig`, `E.pubkey` is **bound** to `X` (§7.6, including the
   post-sunset anchor requirement and earliest-claim conflict rule), and `X`'s current state `C`
   lists `E.pubkey` as a `schnorr-secp256k1` `hot` entry of any status (step 5 then applies the
   time rules). This covers an existing npub's past and present events, including a thief's after
   the npub is revoked and home has moved. *(DECISIONS D-044, D-045.)*

Other device keys must tag their events.

An event with `pqsig` MUST carry a `Q` tag (`pqsig_without_pq_id`).

### 10.2 Verification

Input: `E`, `now`, an optional `received_at` (when this verifier itself received `E` by its own
clock; if absent, treated as `now`), the verifier's §9.2 state, the `sunset` map, and the history
oracle (§10.3). Output: one of `valid`, `valid_historical`, `unverified`, `unsupported`,
`need_state`, `not_pq`, or `invalid` (with a recommended code, as in §9.1: the outcome is
normative, the code and check order are not), plus `stale` (from `ks`), `tainted` (from §9.2),
and `conflict` (from §7.6 when attribution via rule 2 resolved a key with conflicting claims)
flags. `stale` and `tainted` are reported for every outcome after `X` is known (step 3
succeeded), including `unsupported` and `invalid:*` from steps 4 and 5; for `need_state`,
`not_pq` and failures in steps 1–2 they are false. `conflict` is true iff attribution used
rule 2 and more than one identity met both binding conditions for `E.pubkey` (even if `X` did
not list `E.pubkey` as a hot key, or regardless of steps 4–5).

1. NIP-01 validity of `E`, exactly as §9.1 step 1 (`bad_event_json`, `bad_event_id`,
   `bad_event_sig`). Phases 1–2 events always carry a valid outer signature, including
   PQ-signed ones. An event of kind `KIND_KEY_STATE` is `invalid:wrong_kind` here (§9 handles
   key-states).
2. Tag rules from §10.1, in this order: any `rootsig` tag (`rootsig_in_daily_event`); more than
   one `Q` tag (`multiple_pq_id_tags`); a `Q` tag that is not exactly
   `["Q", <64-hex off-curve>, <64-hex valid x-only point>]` (`bad_pq_id_tag`); more than one
   `pqsig` tag (`multiple_pqsig`); a `pqsig` tag that is not the last tag (`pqsig_not_last`);
   a `pqsig` without a `Q` tag (`pqsig_without_pq_id`); a `pqsig` tag that is not 3
   elements with a 16-hex `key_id` and canonical base64 (any length) as the signature
   (`bad_pqsig_tag`). *(The reason code strings still refer to `pq_id`, the concept, rather than
   the tag letter `Q`.)*
3. If `E` has no attribution (§10.1): `not_pq`. If no verified `C` exists for `X`: `need_state`.
4. Select the key `K`:
   - **pqsig path** (`E` has `pqsig`): `K` is the `hot` entry with that `key_id`
     (`unknown_key_id`); `K.alg` MUST be post-quantum (`pqsig_key_classical`); if `K.alg` is not
     in the verifier's `hot_algs`, the outcome is `unsupported` and verification stops; otherwise
     the signature MUST have `K.alg`'s length and verify under `K.pk` with `K.alg` over `M` with
     `P = hot` (`bad_pqsig`). `E.pubkey` is
     a *carrier* key with no authority; it need not appear in the key-state. An event with an
     invalid `pqsig` MUST NOT fall back to the Schnorr path.
   - **Schnorr path** (no `pqsig`): `K` is the `hot` entry with alg `schnorr-secp256k1` whose
     `pk == E.pubkey` (`not_authorized`). The outer `sig` (already checked in step 1) is the
     hot-key signature.
5. Time checks against `T_end(K)` (§7.4):
   - `E.created_at ≥ T_end(K)` → `invalid:after_key_end`;
   - else if `K` is `active` and `now < T_end(K)` → `valid`;
   - else, the key is no longer live and the event claims a time before `T_end(K)`. There is
     **reason for doubt** if `K` is `revoked` (it may be in a thief's hands), or `K.alg` is
     classical and `sunset[K.alg]` is configured and `now ≥ sunset[K.alg]` (classical
     signatures are then presumed forgeable):
     - with reason for doubt: `valid_historical` if `anchored_before(E, T_end(K))` (§10.3, using
       `received_at` if present, else `now`), otherwise `unverified`;
     - without (retired or expired keys, classical before sunset, PQ keys not revoked):
       `valid_historical`.

`unverified` is not `invalid`: it means "can't be shown to predate the key's end of validity".
`unsupported` means the verifier can't check the signature's algorithm; clients SHOULD show such
events as unverified rather than hide them.
Clients MAY add a display grace window for recently expired, unrevoked keys; that is UI
policy and not part of the outcome.

`hot_min` needs no separate event rule. A state carrying `hot_min` has no active classical
keys, so every classical key in it has `T_end` at or before its `retired_at` / `revoked_at`.
An owner moving to PQ-only signing because they fear secp256k1 is weakening should mark
classical keys `revoked` rather than `retired`, so their unanchored history requires proof.

### 10.3 History oracle and receipt anchors

```text
anchor_time(E) -> Option<u64>
```

Returns the earliest Bitcoin block time of a valid OpenTimestamps attestation of `E`'s NIP-03 v2
digest (`SHA-256("nostr-ots-v2" ‖ id ‖ sig)`, PR #2569), or `None` if no attestation is known.
Proof formats and block-time rules are out of scope; implementations take the oracle as an
interface, and vectors supply a fake (a table of event `id` → anchor time). The oracle is asked
about daily events (§10.2 step 5) and about key-state home copies (§7.6 claim times and
post-sunset bindings), so the fake table holds ids of both.

```text
anchored_before(E, t) = (anchor_time(E) < t) or (first_received_at(E) < t)
```

`anchored_before(E, t)` is true when there is a valid OpenTimestamps attestation whose Bitcoin
block time is strictly before `t`, **or** when this verifier itself received `E` strictly before
`t` by its own clock and kept a record of it. It MUST rest on the verifier's own clock and
record, never on `E.created_at` or another party's claim. *(DECISIONS D-046.)*

### 10.4 Carrier keys

Every Phases 1–2 event needs a valid NIP-01 outer signature, even when it is authorized by
`pqsig`. The outer key of a `pqsig` event is a **carrier**: any secp256k1 key the device
holds. It has no authority, need not appear in the key-state, and may be listed there with
any status. Verifiers never consult it for authorization (§10.2 step 4).

Devices SHOULD use their own former `schnorr-secp256k1` hot key (now `retired` or `revoked`)
as the carrier, so legacy clients keep showing their events under the npub followers already
know. A device with no former key uses a fresh random key. Devices SHOULD NOT use the home key
as a carrier, because that puts the home key on every device.

### 10.5 Resolving keys to identities

Follows, mutes, lists and web-of-trust scores name a secp256k1 key today. Upgraded clients and
services resolve keys through bindings (§7.6) so what others attach to an npub covers every key
the identity uses and survives key loss:

- **`resolve(k)`:** for a 32-byte key `k` at time `now`:
  - if `is_off_secp256k1(k)`, `k` is already a `pq_id` (returns `k`, unbound, no conflict);
  - if `k` is bound to `X` (§7.6), returns `X` along with whether conflicting claims exist;
  - otherwise returns `k` itself (unbound, no conflict).
  Device and carrier keys are not bound: their events name the identity in `Q`.
- **Lists:** in follow lists (`kind: 3`), mute lists (`kind: 10000`) and follow sets
  (`kind: 30000`), clients SHOULD record `pq_id` as a fifth element:
  `["p", <key>, <relay>, <petname>, <pq_id>]`, with `""` for unused elements.
- **Follows, mutes, scores:** following `X` queries `{"#Q": [pq_id]}` plus
  `{"authors": [<every key bound to X>]}` for untagged events. Mutes and scores attach to
  `pq_id`; only `valid` and `valid_historical` events count toward scores.
- **Replaceable events:** for each `(pq_id, kind)`, or `(pq_id, kind, d)` for addressable kinds,
  the current version is the one with the highest `created_at` among `valid` and
  `valid_historical` events attributed to the identity, with NIP-01's lowest-`id` tie-break.
  Key-states are excluded. Clients MUST resolve the current version across all devices before
  editing it, or they will overwrite another device's changes. (Reference resolver in
  `rust/src/replaceable.rs` and `ts/src/replaceable.ts`.)

## 11. Relay policy (optional, for upgraded relays)

An upgraded relay runs the same verifier, with its own clock as `now`, and keeps a per-`pq_id`
current state `C` (across all hosting pubkeys).

Key-state events (`kind == KIND_KEY_STATE`):

- R1. Reject `invalid: pq key-state: <code>` if §9.1 fails. This blocks junk overwrites by
  anyone who has broken a hosting key's secp256k1.
- R2. Reject `blocked: pq key-state downgrade` if `(e, seq)` is below the relay's `C` for that
  `pq_id`, even if `created_at` is newer.
- R3. Reject `blocked: pq key-state fork` if `(e, seq)` equals `C` with a different state
  digest. Keep the first-seen state and log the evidence. Reject `revocation_dropped` the same way.
- R4. Otherwise accept, and apply normal NIP-01 replaceable semantics per `(pubkey, kind)`.
  Copies under different pubkeys are all stored.

Daily events (attributed per §10.1):

- R5. Reject `invalid: pq <code>` for any `invalid:*` outcome of §10.2.
- R6. Reject `blocked: pq unverified` for `unverified` (a revoked key, or a classical key past
  sunset, without an anchor).
- R7. Accept `valid` and `valid_historical`.
- R8. `need_state` and `unsupported`: accept (default), or reject under a stricter policy option
  (`require_known_state`, `reject_unsupported`).
- R9. `not_pq`: legacy behavior.

Size floor (applies to every relay that claims support for this spec, upgraded or not):

- R10. A relay MUST accept events of at least `MIN_RELAY_EVENT_SIZE` bytes of serialized JSON,
  and WebSocket messages large enough to carry an `EVENT` message with such an event. It
  SHOULD advertise its limits in NIP-11 (`max_message_length`, `max_event_tags`).

The floor covers every `ml-dsa-44` state the limits allow (at most 958 KB). States with hundreds
of `ml-dsa-65` / `ml-dsa-87` keys can exceed it (up to about 1.8 MB) and reach only relays with
larger limits; relays SHOULD raise their limits as accounts grow. Relays with smaller limits
still work for typical accounts (§13), but this spec makes no promise about them.

## 12. Producer procedures (informative)

- **Genesis:** obtain `pq_seed` (§4.1). Derive `R_0 … R_N` (§4.2; standbys optionally from a
  standby seed). Compute the chain (§5.1) and `pq_id` with the minimal nonce (§5.2). Choose the
  home key (the existing npub, or `Host_0`). Publish a `seq = 0` state under home, listing the
  existing npub (if any) as an `active` Schnorr hot key. Owners SHOULD anchor this home copy
  with OpenTimestamps (§10.3) and keep the attestation available: after the classical sunset,
  verifiers need it to attribute the npub's untagged events (§10.1). Keep `pq_seed` (and the
  standby seed) offline; the signer holds only `R_0`'s 96-byte seed and the home key.
- **Add / renew / retire / revoke / `hot_min` / KEM change:** build the new state with
  `seq + 1` and `created_at` strictly greater than the previous state's (so legacy relays
  replace it). Bump every classical `exp` while you're at it. Sign `rootsig` with the current
  root and publish under home.
- **Rotation `e → e+1`** (requires `next_root ≠ CHAIN_END`): re-derive `R_{e+1}` and
  `next_{e+1}` from the offline seed. Move `R_e` into a `past_root` tag. Set `root = R_{e+1}`,
  `next_root = next_{e+1}` and `root_epoch = e+1`; `seq` SHOULD keep increasing. Sign `rootsig`
  with `R_{e+1}`. If the signer was compromised, also move `home` to a fresh key (e.g. the next
  `Host_k`) and revoke every hot key the signer held. A thief holding `R_e` can't do any of
  this, because they lack `R_{e+1}`.
- **Moving home** (with a rotation or on its own): publish the new state under the new home,
  and under the previous home too while you hold its key. Owners SHOULD anchor the first copy
  under the new home with OpenTimestamps, as at genesis, before the classical sunset.
- **Moving to PQ-only (`hot_min`):** authorize an `ml-dsa-*` hot key on each device, then
  publish a state with `hot_min` in which every classical key is `retired` (or `revoked`, if
  the owner doubts secp256k1, §10.2). Each device keeps signing the outer `sig` with its old
  Schnorr key as carrier (§10.4) and adds `Q` and `pqsig` tags.
- **Restore after losing every device:** re-derive everything from the seed; fetch the latest
  state (for the epoch, `seq` and revoked list); revoke the lost devices' keys and authorize new
  ones. If the latest state truly can't be found, rotate to the next standby: a higher epoch
  wins without knowing the old `seq`.

## 13. Sizes (measured; details and timings in `bench/RESULTS.md`)

Base key-state (one Schnorr hot key, X-Wing): 42,231 bytes, of which `rootsig` is 39,739. Each
rotation adds 125 bytes. A hot entry adds 97 bytes (Schnorr), 1,784 (ML-DSA-44), 2,636
(ML-DSA-65) or 3,488 (ML-DSA-87). With `MAX_HOT_KEYS` entries at epoch 16, a state is 957,543
bytes with ML-DSA-44 keys, 1,393,767 with ML-DSA-65 and 1,829,991 with ML-DSA-87; there is no
size cap (§7.2). A daily note grows by 139 bytes with a `Q` tag and by a further 3,260
(ML-DSA-44), 4,444 (ML-DSA-65) or 6,204 (ML-DSA-87) with a `pqsig`.

Relay defaults, read from source (2026-12-10):

| Relay | Max event size | Per-tag value limit |
| --- | --- | --- |
| strfry (`4cd3cf6`) | 65,536 B normalized JSON (`events.maxEventSize`); WebSocket payload 131,072 | 1,024 B, **single-letter tag names only** (`src/events.cpp:37`) |
| wok (`43129c3`) | 1 MiB (`DEFAULT_MAX_EVENT_SIZE`); WebSocket payload 2 MiB | 1,024 B, single-letter tag names only |
| nostr-rs-relay (`6324877`) | 262,144 B, whole `EVENT` message (`limits.max_event_bytes`) | none |
| khatru (`9f99b98`) | none of its own; WebSocket message 512,000 B | none by default |

Consequences: every tag in this spec that holds a key or signature has a multi-letter name.
strfry's default is below `MIN_RELAY_EVENT_SIZE` (R10), so operators raise
`events.maxEventSize`; the local test setup runs strfry at 1 MiB. On an unchanged strfry a
key-state still fits at any epoch with up to about 200 Schnorr or 13 ML-DSA-44 hot keys.

### 13.1 Fetching and verifying on demand (informative)

A key-state is about 42 KB, almost all of it `rootsig`, and verifying one costs one SLH-DSA
verify: about 0.3 ms native and 1–3 ms in a desktop browser. For 1,000 authors that's 42 MB
and 3.5 s of verifying in TypeScript. Nothing here requires fetching up front, so clients keep
it off the critical path:

- **Fetch when an event names an identity.** Fetch a key-state when an event about to be shown
  carries a `Q` tag (§10). Untagged events need no fetch, since §10.1 rule 2 only looks at
  identities the client already tracks. To learn whether a followed account has upgraded, ask
  for key-states published under its pubkey (its home copy), and cache a negative answer for a
  while. Once `pq_id` is known, `{"kinds":[KIND_KEY_STATE],"#Q":[pq_id]}` finds every copy
  whichever key hosts it, even if a thief has overwritten the home slot.
- **Verify once.** Keep the tracked record per `pq_id` (§9.2: `C`, taint, home copies), and
  skip any event id already accepted. A repeat of the same id has the same author and content,
  so it can't change the record.
- **Refetch when told.** Refetch an identity when a `ks` tag (§9.3) says `C` is stale, and
  otherwise on a slow timer.
- **Verify off the UI thread** (a worker): in a browser without a JIT, such as Safari in
  Lockdown Mode, one key-state verify takes 35–120 ms.

Trusted indexers MAY serve compact attestations of verified states (for example as NIP-85
trusted assertions) for faster cold starts, while clients verify raw states for high-value
contacts.

## 14. Open issues

1. **Phase 3 envelope.** Pending convergence with #2575's `"v1:" + base64url(suite_id ‖ …)`
   `sig` container. The `rootsig` transcript is already Phase 3-ready (`subject = pq_id`).
2. **Standby chain exhaustion.** After `N` rotations `next_root` is `CHAIN_END` and the identity
   can't rotate again. A later version could let the last root sign a fresh commitment.
3. **Per-device signing.** Each device signing with its own key is provisional, and so are the
   rules built on it in §10.5: the fifth `p` element, and latest-`created_at` merging for
   replaceable events, which loses concurrent edits from two devices.
4. **Home-slot squatting (accepted limitation).** A thief holding both the home key and the
   current root (one signer app) can keep replacing the home copy on legacy relays. The owner
   recovers by rotating and moving home (§12); the rotation wins for every verifier that sees it.
   Not mitigated further.
5. **Backdated revocations (accepted limitation).** Whoever holds the current root can revoke a
   key with an early `revoked_at`, making the owner's own unanchored events from that key
   `unverified`. Revocations persist across rotations, so this can't be undone; anchored events
   are unaffected. Deliberate: losing proof of authorship is safer than attributing a thief's
   events.
6. **OpenTimestamps profile, sunset date, default `exp`, NIP-19 prefixes, NIP-49 v2:** deferred.
   That includes how verifiers find attestations for home copies (§10.1 rule 2), for example
   NIP-03 attestation events.
7. **Strict tags** (D-008) mean any key-state extension needs a new `VERSION_TAG`.
8. **`kem` index.** Restoring historical KEM keys requires trying `kem/0 … kem/k`; the state
   doesn't record `k`.

## Changelog

- **v0.5** (2026-12-16): synced with XX.md (`9493e30`). The `pq_id` tag is renamed to `Q` in
  key-states and daily events so relays index it (`{"#Q":[pq_id]}`); `pq_id` tags are no longer
  recognized, and all signed event vectors are regenerated (D-043). A persistent binding rule
  replaces `home_seen`: a key `k` is bound to `X` when the verifier holds any §9.1-valid home
  copy of `X` under `k` (anchored before sunset once past sunset) and `X`'s current state still
  names `k` as `home` or as a Schnorr hot key of any status, so revocations survive moving home
  (D-044). Conflicting claims go to the earliest provable claim time (OTS block time or verifier
  receipt time, smallest `pq_id` on tie), and conflicts are exposed to callers (D-045). The
  oracle returns an anchor time (`anchor_time`), and `anchored_before(E, t)` also accepts the
  verifier's own receipt record before `t` (D-046). Added §10.5 "Resolving keys to identities"
  (`resolve(k)`, lists, replaceable events moved from §14).
- **v0.4** (2026-12-11): synced with XX.md, which is now the normative overview. Optional hot
  algorithms `ml-dsa-65` and `ml-dsa-87` (FIPS 204 pure mode with `CTX`): every verifier accepts
  them in key-states, and a verifier that hasn't implemented one returns the new daily outcome
  `unsupported`, which relays accept by default (D-038). Key-states have no size cap; the 1 MiB
  floor binds relays only (D-039). After the Schnorr sunset, §10.1 rule 2 binds an untagged
  event to an identity only if a valid home copy of one of its key-states is anchored before
  the sunset (D-040). Dropping a retired hot entry is allowed but un-attributes its events
  (D-041). §13.1 notes NIP-85 indexers. No byte changes for existing events; new vectors for
  all of the above.
- **v0.3** (2026-12-10): simplifications after both implementations. Untagged events are
  attributed through `home` only: the hosts set is replaced by one `home_seen` flag, which keeps
  the home key's consent (M3-017). Redundant fields removed: `past_root`
  index, `rootsig` algorithm, `hot` `key_id`, `pqsig` algorithm (`key_id_mismatch` and
  `alg_mismatch` are gone; `pqsig_key_classical` is new). `ks` is `["ks", e, seq]`. Accept/reject
  is normative; reason codes and check order are recommended. Strict JSON *spelling* is advisory;
value bounds stay normative.
- **v0.2** (2026-12-10): standby roots are a hash chain fixed at genesis (no rotation receipts;
  `genesis_root` and `rotation` tags replaced by `past_root`); `home` tag, and daily `pq_id` tag
  gains the home pointer; `Host_k` derivation; a fork taints its epoch until rotation; history
  rule requires anchors only for revoked keys and post-sunset classical keys; chain-conflict
  check removed; signer-state rule; `alt` explicitly rejected; 1 MiB relay size floor (R10);
  carrier keys; exact check order for §9.1 and §10.2; `revoked_at` may not move later; hosts
  set for attribution; after the second implementation (M3): exact seven-field event JSON with
  plain-digit integers, canonical mnemonics only, structure-step bounds, `ks` arity, sunsets for
  classical algorithms only. v0.1 was never implemented. First version with vectors.
- **v0.1** (2026-12-10): first draft.
