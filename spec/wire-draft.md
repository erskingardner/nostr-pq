# Nostr PQ Rotatable Identities: Provisional Wire Specification

**Version 0.1** · 2026-12-10 · status: provisional, unimplemented

This document pins the bytes that the architecture draft
[NIP-XX](https://github.com/nostr-protocol/nips/pull/2566) (`XX.md`) leaves open, for
Phases 1–2 (unmodified relays). Where this document and `XX.md` disagree, this document
records a deliberate choice; each one is listed in `DECISIONS.md`. Changes that `XX.md`
itself should make are listed in `feedback-for-xx.md`.

Out of scope for v0.1 (interfaces only): the Phase 3 native envelope, OpenTimestamps
proof formats, NIP-46 / NIP-55 signer RPCs, and the X-Wing message envelope.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119.

Any change to this document that changes bytes on the wire or in a hash input bumps the
version, and the vectors in `vectors/` are regenerated in the same commit.

## 0. Notation and constants

- `‖` is byte concatenation. `"abc"` in a byte context is the ASCII bytes of `abc`.
- `u32be(n)` / `u64be(n)` are 4- / 8-byte big-endian unsigned integers.
- `SHA-256` is FIPS 180-4. `HKDF-SHA512` is RFC 5869 with SHA-512.
- `hex(b)` is lowercase hexadecimal; `b64(b)` is defined in §1.2.

| Constant | Value | Meaning |
| --- | --- | --- |
| `KIND_KEY_STATE` | `10203` | Key-state event kind. **Provisional and configurable** in every implementation (it collides with a different format from PR #2434 on the live network). |
| `VERSION_TAG` | `nostr-pq/v1` | Value of the key-state `v` tag. |
| `CTX` | `nostr-pq-v1` (11 bytes) | FIPS 204 / FIPS 205 context string for every signature in this spec. |
| `HKDF_SALT` | `nostr-pq-v1` (11 bytes) | HKDF salt for all derivations. |
| `MAX_CLASSICAL_EXP` | `31622400` (366 days) | Upper bound on `exp − created_at` for an active classical hot key. |
| `MAX_ROOT_EPOCH` | `16` | Upper bound on `root_epoch`. |
| `MAX_HOT_KEYS` | `512` | Upper bound on `hot` tags in one key-state. |
| `MAX_INT` | `9007199254740991` (2⁵³ − 1) | Upper bound on every decimal integer in this spec. |
| `p` | `0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f` | secp256k1 field prime. |

## 1. Encodings

### 1.1 Hex

Used for `id`, `pubkey`, `sig` (NIP-01), `pq_id`, the `pq_id` nonce, `next_root`,
rotation `next` commitments, and `key_id`.

A hex string is canonical iff it matches `^([0-9a-f]{2})*$` and has exactly the length the
field requires (64 for 32-byte values, 16 for `key_id`, 2 for the nonce, 128 for `sig`).
Uppercase, `0x` prefixes and whitespace are rejected.
*Rationale: NIP-01 already uses lowercase hex for these fields, and relays filter on them.*

### 1.2 Base64

Used for every public key, signature and ciphertext inside this spec's tags (`root`,
`genesis_root`, `rotation`, `kem`, `hot`, `rootsig`, `pqsig`), including 32-byte Schnorr keys.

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

Used for `root_epoch`, `seq`, `exp`, `retired_at`, `revoked_at`, rotation epochs, and both
halves of `ks`. A decimal string is canonical iff it matches `^(0|[1-9][0-9]*)$` and its
value is ≤ `MAX_INT`. No sign, no leading zeros, no whitespace.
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
| `schnorr-secp256k1` | hot (classical) | BIP-340 | 32 (x-only) | 64 sig | 44 | n/a (outer `sig`) |
| `ml-dsa-44` | hot (PQ) | FIPS 204, pure, `CTX` | 1,312 | 2,420 sig | 1,752 | 3,228 |
| `x-wing` | kem | draft-connolly-cfrg-xwing-kem-11 | 1,216 | 1,120 ct | 1,624 | n/a |

Reserved (MUST be rejected by v0.1 verifiers, listed so the strings are not reused):
`ml-dsa-65`, `ml-dsa-87`.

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
| `nostr-pq-v1/next-root` | §5.1 root commitments |
| `nostr-pq-v1/pq-id` | §5.2 identity |
| `nostr-pq-v1/key-id` | §6 `key_id` |
| `nostr-pq-v1/sig` | §8.1 `rootsig` / `pqsig` messages |
| `nostr-pq-v1/rotation` | §8.3 rotation receipts |

## 4. Key derivation

### 4.1 `pq_seed`

`pq_seed` is 32 bytes, obtained in one of two ways:

1. **Sibling of a NIP-06 mnemonic.** Only 24-word (256-bit entropy) BIP-39 mnemonics are
   accepted; implementations MUST refuse 12-, 15-, 18- and 21-word mnemonics for this path.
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
derive(pq_seed, purpose, index, alg, out_len) =
    HKDF-SHA512(ikm = pq_seed, salt = HKDF_SALT,
                info = enc("nostr-pq-v1/derive", purpose, u64be(index), alg),
                L = out_len)
```

Only these calls are defined:

| Key | Call | Consumed as |
| --- | --- | --- |
| `Root_k` | `derive(pq_seed, "root", k, "slh-dsa-sha2-256s", 96)` | `SK.seed = out[0:32]`, `SK.prf = out[32:64]`, `PK.seed = out[64:96]`, passed to FIPS 205 `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` |
| `KEM_k` | `derive(pq_seed, "kem", k, "x-wing", 32)` | the 32-byte X-Wing decapsulation key (`seed` in draft-11 §5) |

`out_len` is fixed by `alg`, so the HKDF prefix property (a shorter output being a prefix of
a longer one) never produces related keys across calls.

`Root_1` MAY instead be generated independently (fresh 96 bytes) and kept in a separate
offline backup. The wire format is identical either way.

Hot signing keys are **never** derived from `pq_seed`. They are generated on the device:

- `schnorr-secp256k1`: 32 CSPRNG bytes, retried until they form a valid secp256k1 secret key.
- `ml-dsa-44`: 32 CSPRNG bytes `ξ`, passed to FIPS 204 `ML-DSA.KeyGen_internal(ξ)`. Devices
  SHOULD store `ξ`.

## 5. Identity

### 5.1 Root commitments

For epoch `k ≥ 0`, the commitment to the next root `Root_{k+1}` is

```text
next_k = H("nostr-pq-v1/next-root", alg_{k+1}, pk_{k+1})
```

where `pk_{k+1}` is the raw public key bytes of `Root_{k+1}` (64 bytes for SLH-DSA-256s).

### 5.2 `pq_id`

```text
pq_id = H("nostr-pq-v1/pq-id", [nonce], alg_0, pk_0, next_0)
```

`[nonce]` is a 1-byte string. `nonce` is the smallest value in `0x00..0xff` for which
`is_off_secp256k1(pq_id)` holds. If no value qualifies (probability 2⁻²⁵⁶), genesis fails
and new root keys must be generated.

`next_0` is mandatory. There is no placeholder form. *(See DECISIONS D-011.)*

### 5.3 `is_off_secp256k1`

For a 32-byte string `b`, let `x` be its big-endian integer value:

```text
is_off_secp256k1(b) = (x ≥ p) or ((x³ + 7)^((p−1)/2) mod p = p − 1)
```

This holds exactly when BIP-340 `lift_x(x)` fails. Implementations MAY evaluate it with a
library x-only public key parser (`kat/` checks that libsecp256k1 and noble agree with the
arithmetic definition, including at 0, p−1, p and 2²⁵⁶−1).

### 5.4 Nonce minimality

A verifier given `(pq_id, nonce, alg_0, pk_0, next_0)` MUST check, in this order:

1. `H("nostr-pq-v1/pq-id", [nonce], alg_0, pk_0, next_0) == pq_id`, else `pq_id_mismatch`;
2. `is_off_secp256k1(pq_id)`, else `pq_id_on_curve`;
3. for every `i` in `0 .. nonce−1`:
   `is_off_secp256k1(H("nostr-pq-v1/pq-id", [i], alg_0, pk_0, next_0))` is **false**,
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
| `pubkey` | any secp256k1 x-only key (see §7.6, "hosting") |
| `created_at` | authorization time of this state; also the reference point for `exp` limits |
| `content` | `""` (empty) |
| `sig` | BIP-340 over `id` by `pubkey` (NIP-01) |
| `tags` | exactly the tags in §7.2, in canonical order |

### 7.2 Tags

Tags MUST appear in exactly this order. Any other tag name, any other order, a wrong
element count, or a non-canonical encoding is a reject.

| # | Tag | Cardinality | Elements |
| --- | --- | --- | --- |
| 1 | `["v", "nostr-pq/v1"]` | exactly 1 | |
| 2 | `["pq_id", <hex 32>, <hex 1: nonce>]` | exactly 1 | |
| 3 | `["root_epoch", <dec e>]` | exactly 1 | `0 ≤ e ≤ MAX_ROOT_EPOCH` |
| 4 | `["seq", <dec>]` | exactly 1 | |
| 5 | `["genesis_root", <alg_0>, <b64 pk_0>]` | 1 iff `e ≥ 1`, else 0 | the epoch-0 root |
| 6 | `["rotation", <dec j>, <alg_j>, <b64 pk_j>, <hex next_j>, <b64 sig_j>]` | exactly `max(e−1, 0)`, `j = 1 … e−1` ascending | §7.5 |
| 7 | `["root", <alg_e>, <b64 pk_e>]` | exactly 1 | current root |
| 8 | `["next_root", <hex next_e>]` | exactly 1 | commitment to `Root_{e+1}` |
| 9 | `["kem", "x-wing", <b64 pk>]` | 0 or 1 | encryption key |
| 10 | `["hot_min", <alg>]` | 0 or 1 | v0.1 allows only `ml-dsa-44` |
| 11 | `["hot", <hex key_id>, <alg>, <b64 pk>, <status>, (<dec time>)]` | 0 … `MAX_HOT_KEYS`, sorted by `key_id` ascending, no duplicate `key_id` | §7.4 |
| 12 | `["rootsig", <alg_e>, <b64 sig>]` | exactly 1, last | §8.1 |

A key-state MUST NOT contain `pqsig` tags.

Allowed values in v0.1: root algorithms `{slh-dsa-sha2-256s}`; hot algorithms
`{schnorr-secp256k1, ml-dsa-44}`; kem algorithms `{x-wing}`; `hot_min` values `{ml-dsa-44}`.

### 7.3 Why canonical order

There is exactly one byte representation for each state, so vectors are deterministic and a
parser needs no lookahead. Reordering is not a third-party malleability concern (`rootsig`
covers tag order), but it would let the owner's own software produce many encodings of one
state. *(DECISIONS D-008.)*

### 7.4 `hot` entries

`["hot", key_id, alg, b64(pk), status, time?]`

- `key_id` MUST equal §6 recomputed from `(alg, pk)`, else `key_id_mismatch`.
- `pk` MUST have the exact length for `alg`. A Schnorr `pk` MUST be a valid x-only point
  (`lift_x` succeeds), else `bad_hot_pk`.
- `status` is one of:

| `status` | `time` element | Constraints |
| --- | --- | --- |
| `active` | `exp`: REQUIRED for classical algorithms, OPTIONAL for PQ | classical: `exp ≤ created_at + MAX_CLASSICAL_EXP` |
| `retired` | `retired_at`: REQUIRED | `retired_at ≤ created_at` |
| `revoked` | `revoked_at`: REQUIRED | `revoked_at ≤ created_at` |

- Tag length is 6 when `time` is present and 5 when it is absent.
- If `hot_min` is present, no `active` entry may have a classical `alg` (`hot_min_violation`).
- **Sunset:** verifiers are configured with an optional `sunset[alg]` timestamp per classical
  algorithm (XX.md leaves the date TBD; v0.1 ships with no default). If
  `created_at ≥ sunset[alg]`, no `active` entry may use `alg` (`sunset_violation`).
- `revoked` entries MUST be kept in every later state (§9.2 step S5). `retired` entries MAY
  be dropped.

The **end of validity** of an entry `K` is

```text
T_end(K) = min of: K.exp (if active and present), K.retired_at, K.revoked_at,
                   sunset[K.alg] (if configured)
```

and is `+∞` if none apply.

### 7.5 Root chain and rotation receipts

Let `e = root_epoch`. The verifier reconstructs roots `R_0 … R_e` (each an `(alg, pk)` pair)
and commitments `next_0 … next_e`:

- `R_e` = `root` tag; `next_e` = `next_root` tag.
- If `e = 0`: `R_0 = R_e` and `next_0 = next_e`.
- If `e ≥ 1`: `R_0` = `genesis_root` tag; for `1 ≤ j ≤ e−1`, `R_j` and `next_j` come from
  rotation receipt `j`; and `next_0 = H("nostr-pq-v1/next-root", R_1.alg, R_1.pk)`.

Chain checks for `e ≥ 1`, in order of `j`:

1. for `2 ≤ j ≤ e`: `H("nostr-pq-v1/next-root", R_j.alg, R_j.pk) == next_{j−1}`, else `chain_mismatch`;
2. for `1 ≤ j ≤ e−1`: `sig_j` verifies under `R_j` over the receipt message (§8.3), else `bad_receipt_sig`.

The `j = 1` step is checked through `pq_id` itself (§5.4), because `next_0` is derived from `R_1`.

**Why receipts stop at `e−1`.** `next_e` is already covered by `rootsig`, which `Root_e` signs,
so a receipt for `j = e` would duplicate it. Leaving it out keeps an epoch-1 state under
strfry's default 64 KiB event limit; a second 29,792-byte signature would push it to ~82 KB.
The owner creates receipt `j` while holding `Root_j` (normally during the ceremony that
rotates into epoch `j`), keeps it in the offline backup, and publishes it from epoch `j+1`
on. *(DECISIONS D-012.)*

### 7.6 Hosting (option (b) discovery)

The key-state is self-authenticating through `rootsig` and `pq_id`, so the outer `pubkey`
carries no authority. A key-state event MAY be published under any secp256k1 key, and
identical copies (the same `created_at`, `tags` and `content`) MAY appear under many keys.
Every key that signs a daily event attributed to `pq_id` SHOULD host a current copy under its
own `pubkey`, so that verifiers can find the state with
`{"kinds":[KIND_KEY_STATE],"authors":[event.pubkey]}`.

A **binding** between a secp256k1 key `N` and `pq_id` exists when `N` is listed as a
`schnorr-secp256k1` `hot` entry in a valid state for `pq_id` **and** a copy of that state is
published under `N`. The second condition is `N`'s consent, which makes this the
"dual-signed" Phase 1 binding from XX.md.

### 7.7 Example (shape only; real values are in `vectors/`)

```json
{
  "kind": 10203,
  "pubkey": "<hex: any hosting key, typically the user's existing npub>",
  "created_at": 1796292000,
  "tags": [
    ["v", "nostr-pq/v1"],
    ["pq_id", "<hex 32>", "01"],
    ["root_epoch", "0"],
    ["seq", "4"],
    ["root", "slh-dsa-sha2-256s", "<b64 64 B>"],
    ["next_root", "<hex 32>"],
    ["kem", "x-wing", "<b64 1216 B>"],
    ["hot", "0c1f…", "schnorr-secp256k1", "<b64 32 B>", "active", "1827828000"],
    ["hot", "5a90…", "ml-dsa-44", "<b64 1312 B>", "active"],
    ["hot", "e3d2…", "schnorr-secp256k1", "<b64 32 B>", "revoked", "1796200000"],
    ["rootsig", "slh-dsa-sha2-256s", "<b64 29792 B>"]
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
          where key_id_bytes = the 8 raw bytes of key_id for P = hot, and empty for P = root
sig     = Sign(sk, M, ctx = CTX)      # FIPS 205 slh_sign / FIPS 204 ML-DSA.Sign, pure mode
```

- `rootsig` substitutes `pq_id` for the outer `pubkey`, so one root signature is valid for
  every hosting copy (§7.6) and is already in the form a Phase 3 event (`pubkey = pq_id`)
  would need.
- `pqsig` binds the actual `E.pubkey`, so a PQ-signed event can't be re-wrapped under a
  different outer key.
- `D` for purpose `root` is the **state digest**. Fork detection compares state digests, not
  event `id`s, because copies have different `id`s, and hedged SLH-DSA signing gives the same
  content a different `rootsig` on each signing.

`rootsig` and `pqsig` MUST each be the **last** tag of their event. An event with both is
invalid in v0.1 (a key-state can't carry `pqsig`, and daily events can't carry `rootsig`).

Signing order: build the event without the signature tag, compute `M`, sign, append the tag,
then compute NIP-01 `id` and the outer BIP-340 `sig`.

### 8.2 Deterministic vs hedged

Production signers MUST use hedged signing: SLH-DSA with fresh `opt_rand`, ML-DSA with fresh
`rnd`, BIP-340 with fresh `aux_rand`. Vectors use the deterministic variants (SLH-DSA
`opt_rand = PK.seed`, ML-DSA `rnd = 0³²`, BIP-340 `aux_rand = 0³²`). Verifiers MUST NOT
assume determinism.

### 8.3 Rotation receipts

```text
M_rot(j) = enc("nostr-pq-v1/rotation", pq_id_bytes, u64be(j), alg_j, pk_j, next_j_bytes)
sig_j    = Sign(sk_{Root_j}, M_rot(j), ctx = CTX)
```

## 9. Key-state verification

### 9.1 Stateless validation

Input: event `S`, verifier configuration (`KIND_KEY_STATE`, `sunset` map). Output: a parsed
state or the reason code of the **first** failing step.

1. `S.kind == KIND_KEY_STATE` (`wrong_kind`); `S.content == ""` (`bad_content`).
2. NIP-01: `id` canonical and equal to §1.4 (`bad_event_id`); `pubkey` canonical hex and `sig`
   a valid BIP-340 signature by `pubkey` over `id` (`bad_event_sig`); every tag a non-empty
   array of strings; no unpaired surrogates (`bad_event_json`).
3. Tag structure per §7.2: names, order, cardinalities and element counts (`bad_tag_structure`);
   every element in its canonical encoding (§1) and of the exact length for its algorithm
   (`bad_encoding`); `v == VERSION_TAG` (`bad_version`); algorithms allowed in their slot
   (`unsupported_alg`); `root_epoch ≤ MAX_ROOT_EPOCH`, and rotation receipts numbered `1 … e−1`
   (`bad_tag_structure`); `rootsig` alg equals `root` alg (`bad_tag_structure`).
4. `hot` entries per §7.4 in this order: `key_id_mismatch`, `bad_hot_pk`, `hot_not_sorted`
   (which includes duplicate `key_id`s), `bad_hot_status` (unknown status, missing or
   extra `time`), `exp_missing`, `exp_too_long`, `time_after_created_at`, `hot_min_violation`,
   `sunset_violation`.
5. Root chain per §7.5: `chain_mismatch`, `bad_receipt_sig`.
6. Identity per §5.4: `pq_id_mismatch`, `pq_id_on_curve`, `pq_id_nonce_not_minimal`.
7. `rootsig` verifies under `R_e` over `M` with `P = root` (§8.1), else `bad_rootsig`.

Steps 1–4 are cheap and SHOULD run before any SLH-DSA verification.

### 9.2 Stateful acceptance

A verifier keeps at most one **current state** `C` per `pq_id`: the highest valid state seen,
with its `(root_epoch, seq)`, state digest, root chain, and revoked entries. States are ordered
lexicographically by `(root_epoch, seq)`, so a higher `root_epoch` wins regardless of `seq`.
`created_at` plays no part in ordering.

On receiving a candidate `S` (from any relay, mirror or host):

- S1. Run §9.1. On failure, the result is `rejected:<code>`. `C` is unchanged, and the
  candidate is treated as *unavailability*, not as a state change.
- S2. If there is no `C`: accept `S` (`accepted`).
- S3. If `(S.e, S.seq) < (C.e, C.seq)`: `ignored_downgrade`; `C` unchanged.
- S4. If `(S.e, S.seq) == (C.e, C.seq)`: if the state digests are equal, `duplicate`;
  otherwise `fork`. On a fork, `C` is unchanged and the verifier MUST surface a warning and
  defer high-value actions for this identity until a state with higher `(root_epoch, seq)` is
  accepted. The verifier SHOULD retain both digests as evidence.
- S5. If `(S.e, S.seq) > (C.e, C.seq)`:
  - every `next_j` for `0 ≤ j ≤ min(S.e, C.e)` in `S` equals the same commitment in `C`,
    and every `R_j` for `j ≤ min(S.e, C.e)` is equal, else `chain_conflict` (which is also a
    fork signal);
  - every `revoked` entry in `C` appears in `S` as `revoked` with the same `pk`, else
    `revocation_dropped`;
  - otherwise accept `S` as the new `C` (`accepted`).

Clients SHOULD fetch the key-state from at least two independent sources (relays, mirrors
under other hosting keys, `.well-known`, Blossom) and feed every candidate through S1–S5.

### 9.3 Freshness hint `ks`

`["ks", "<root_epoch>:<seq>"]` on daily events (both halves canonical decimals, §1.3). If it
names a pair higher than `C`, the verifier marks `C` stale and SHOULD refetch. `ks` is never
a reason to reject an event.

## 10. Daily events (Phases 1–2, option (b))

### 10.1 Attribution

**Provisional decision (XX.md Open Question 1, option (b)):** each device signs with its own
key in `pubkey`. Upgraded clients aggregate those events under the identity. Option (a), where
only the existing npub signs, is the special case of a single Schnorr hot key.

Tags on daily events:

- `["pq_id", <hex 32>]`: claims attribution to `pq_id`. At most one; the value MUST be
  canonical and off-curve (`bad_pq_id_tag`).
- `["ks", "<e>:<seq>"]`: optional freshness hint (§9.3).
- `["pqsig", <hex key_id>, <alg>, <b64 sig>]`: PQ signature (§8.1). At most one, and it MUST
  be the last tag.

An event `E` is attributed to identity `X` if either:

1. `E` carries `["pq_id", X]`; or
2. `E` carries no `pq_id` tag, has no `pqsig`, and `E.pubkey` has a binding to `X` (§7.6).
   This covers the existing npub's past events.

An event with `pqsig` MUST carry a `pq_id` tag (`pqsig_without_pq_id`).

### 10.2 Verification

Input: `E`, `now`, the verifier's current state `C` for `X` (or none), the `sunset` map, and
the history oracle (§10.3). Output: one of `valid`, `valid_historical`, `unverified`,
`need_state`, `not_pq`, or `invalid:<code>`, plus a `stale` flag from `ks`.

1. NIP-01 validity of `E` (`bad_event_id`, `bad_event_sig`, `bad_event_json`). Phases 1–2
   events always carry a valid outer signature, including PQ-signed ones.
2. Tag rules from §10.1 (`bad_pq_id_tag`, `multiple_pq_id_tags`, `multiple_pqsig`,
   `pqsig_not_last`, `pqsig_without_pq_id`, `rootsig_in_daily_event`).
3. If `E` has no attribution (§10.1): `not_pq`. If no verified `C` exists for `X`: `need_state`.
4. Select the key `K`:
   - **pqsig path** (`E` has `pqsig`): `K` is the `hot` entry with that `key_id`
     (`unknown_key_id`); its alg MUST equal the tag alg and be post-quantum (`alg_mismatch`);
     the `pqsig` MUST verify under `K.pk` over `M` with `P = hot` (`bad_pqsig`). `E.pubkey` is
     a *carrier* key with no authority; it need not appear in the key-state. An event with an
     invalid `pqsig` MUST NOT fall back to the Schnorr path.
   - **Schnorr path** (no `pqsig`): `K` is the `hot` entry with alg `schnorr-secp256k1` whose
     `pk == E.pubkey` (`not_authorized`). The outer `sig` (already checked in step 1) is the
     hot-key signature.
5. Time checks against `T_end(K)` (§7.4):
   - `E.created_at ≥ T_end(K)` → `invalid:after_key_end`;
   - else if `K` is `active` and `now < T_end(K)` → `valid`;
   - else (retired, revoked, expired or sunset key; event claims a time before `T_end(K)`):
     `valid_historical` if `anchored_before(E, T_end(K))`, otherwise `unverified`.

`unverified` is not `invalid`: it means "can't be shown to predate the key's end of validity".
Clients MAY add a display grace window for recently expired, unrevoked keys; that is UI
policy and not part of the outcome.

`hot_min` needs no separate event rule. A state carrying `hot_min` has no active classical
keys, so every classical key in it has `T_end` ≤ its `retired_at` / `revoked_at`.

### 10.3 History oracle

```text
anchored_before(E, t) -> bool
```

True iff there is a valid OpenTimestamps attestation of `E` whose Bitcoin block time is `< t`.
The attested digest is NIP-03 v2 (`SHA-256("nostr-ots-v2" ‖ id ‖ sig)`, PR #2569). Proof
formats and block-time rules are out of scope for v0.1; implementations take the oracle as an
interface, and vectors supply a fake (a table of event `id` → anchor time).

## 11. Relay policy (optional, for upgraded relays)

An upgraded relay runs the same verifier, with its own clock as `now`, and keeps a per-`pq_id`
current state `C` (across all hosting pubkeys).

Key-state events (`kind == KIND_KEY_STATE`):

- R1. Reject `invalid: pq key-state: <code>` if §9.1 fails. This blocks junk overwrites by
  anyone who has broken a hosting key's secp256k1.
- R2. Reject `blocked: pq key-state downgrade` if `(e, seq)` is below the relay's `C` for that
  `pq_id`, even if `created_at` is newer.
- R3. Reject `blocked: pq key-state fork` if `(e, seq)` equals `C` with a different state
  digest; reject `chain_conflict` and `revocation_dropped` the same way. Keep the first-seen
  state and log the evidence.
- R4. Otherwise accept, and apply normal NIP-01 replaceable semantics per `(pubkey, kind)`.
  Copies under different pubkeys are all stored.

Daily events (attributed per §10.1):

- R5. Reject `invalid: pq <code>` for any `invalid:*` outcome of §10.2 (bad `pqsig`, unknown
  `key_id`, `not_authorized`, `after_key_end`, malformed tags).
- R6. Reject `blocked: pq revoked key` when `K` is `revoked` and the outcome is `unverified`
  (revoked keys are presumed compromised, so unanchored events claiming earlier times are
  rejected).
- R7. Accept `valid`, `valid_historical`, and `unverified` from expired or retired keys.
- R8. `need_state`: accept (default) or reject under a `require_known_state` policy option.
- R9. `not_pq`: legacy behavior.

Relays SHOULD advertise a NIP-11 `max_message_length` and event size limit large enough for
key-states (§13).

## 12. Producer procedures (informative)

- **Genesis:** obtain `pq_seed` (§4.1); derive `Root_0`, `Root_1` (or generate `Root_1`
  separately); compute `next_0`, then `pq_id` with the minimal nonce; publish a `seq = 0`
  state under the existing npub with that npub as an `active` Schnorr hot key. Export
  `pq_seed` and `Root_1` to the offline backup; the signer keeps only `Root_0`'s 96-byte seed.
- **Add / renew / retire / revoke / `hot_min` / KEM change:** build the new state with
  `seq + 1` and `created_at` strictly greater than the previous state's (so legacy relays
  replace it). Bump every classical `exp` while you're at it. Sign `rootsig` with the current root.
- **Rotation `e → e+1`:** load `Root_{e+1}` from the offline backup; generate `Root_{e+2}`
  (derived as `root/(e+2)` or fresh) and compute `next_{e+1}`; carry `genesis_root` and
  receipts `1 … e`, where receipt `e` was made while `Root_e` was held; create receipt `e+1`
  for the backup; set `root_epoch = e+1`; `seq` SHOULD keep increasing; sign `rootsig` with
  `Root_{e+1}`. A compromised `Root_e` signer can't do this, because it lacks `Root_{e+1}`.

## 13. Sizes (to be replaced by measured numbers in `bench/RESULTS.md`)

Base key-state (epoch 0, one Schnorr hot key, X-Wing): about 42 KB, almost all `rootsig`.
Each Schnorr hot entry adds about 110 bytes; each ML-DSA-44 hot entry about 1.8 KB. An epoch
≥ 2 state adds about 40 KB per receipt.

Relay defaults, read from source (2026-12-10):

| Relay | Max event size | Per-tag value limit |
| --- | --- | --- |
| strfry (`4cd3cf6`) | 65,536 B normalized JSON (`events.maxEventSize`); WebSocket payload 131,072 | 1,024 B, **single-letter tag names only** (`src/events.cpp:37`) |
| wok (`43129c3`) | 1 MiB (`DEFAULT_MAX_EVENT_SIZE`); WebSocket payload 2 MiB | 1,024 B, single-letter tag names only |

Consequences: every tag in this spec that holds a key or signature has a multi-letter name.
On default strfry, an epoch-0 or epoch-1 state fits with up to about 200 Schnorr or about
12 ML-DSA-44 hot keys; an epoch-2 state does not fit.

## 14. Open issues

1. **Phase 3 envelope.** Pending convergence with #2575's `"v1:" + base64url(suite_id ‖ …)`
   `sig` container. The `rootsig` transcript is already Phase 3-ready (`subject = pq_id`).
2. **Rotations beyond epoch 1.** Only `next_0` is fixed by `pq_id`. For `j ≥ 1`, `next_j` is
   authenticated by `Root_j` signatures, so if `Root_j` leaks before every verifier has seen
   an epoch-`j` state, an attacker can build a competing epoch-`j+1` chain. Verifiers that have
   cached epoch `j` reject it (`chain_conflict`); fresh verifiers see a `fork`. Hash-chaining
   future commitments would close this but gives up choosing `Root_{j+1}`'s algorithm at
   rotation time.
3. **Hosting cost.** §7.6 asks every signing key to host a copy, so N devices store N × 42 KB
   per update. Alternatives: a host hint in the daily `pq_id` tag, or an indexed single-letter
   tag on the key-state. Revisit after M5 measurements.
4. **Replaceable events under option (b).** How upgraded clients merge `kind: 0`, `3`, `10002`
   and similar events published by several device keys of one identity (proposed: latest
   `created_at` among `valid` events attributed to the identity). Not pinned in v0.1.
5. **Legacy-slot squatting.** A thief holding both the npub and `Root_0` (one signer app) can
   keep replacing the npub's `KIND_KEY_STATE` slot on legacy relays with epoch-0 states that
   carry fresh `created_at`. Verifiers that have seen epoch 1, upgraded relays, mirrors under
   other hosting keys, and `ks` all mitigate this; a fresh client reading only that slot does not.
6. **OpenTimestamps profile, sunset date, default `exp`, NIP-19 prefixes, NIP-49 v2:** deferred.
7. **Strict unknown-tag rejection** (D-008) means any future key-state extension needs a new
   `VERSION_TAG`.
8. **`kem` index.** Restoring historical KEM keys requires trying `kem/0 … kem/k`; the state
   doesn't record `k`.

## Changelog

- **v0.1** (2026-12-10): first draft.
