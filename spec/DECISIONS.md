# Decisions

Every choice that `XX.md` leaves open or ambiguous, as pinned in `wire-draft.md`. Each
entry lists what we picked, the alternatives, and why. Entries are provisional and may change;
any change to bytes bumps the wire-draft version.

Section 2 logs disagreements found while building the second implementation (M3).

## 1. Design decisions

### D-001 · Option (b) for Schnorr hot keys on legacy relays (XX Open Question 1). *Provisional.*
- **Picked:** each device signs with its own key in `pubkey` and adds `["pq_id", …]`.
  Upgraded clients aggregate those events under the identity (wire §10.1).
- **Alternatives:** (a) only the existing npub signs until Phase 3.
- **Why:** (a) is the one-hot-key special case of (b), so supporting (b) covers both. Only (b)
  gives per-device revocation in Phases 1–2. Cost: legacy clients show one account per device.

### D-002 · Base64 is RFC 4648 §4, padded, canonical by round-trip
- **Alternatives:** unpadded; base64url (as in #2575's `sig` container); hex.
- **Why:** XX says "standard base64", which in RFC 4648 includes padding. Padding costs at most
  2 bytes. "Re-encode equals input" is a strictness test every stack can run without a special
  decoder, and it rejects non-zero trailing bits. If Phase 3 adopts #2575's container, that
  slot has its own encoding; tag payloads don't need to match it.

### D-003 · Decimal integers are canonical and ≤ 2⁵³ − 1
- **Alternatives:** u64 range; allowing leading zeros.
- **Why:** exact in JavaScript and every JSON stack; one canonical string per value.

### D-004 · NIP-01 serialization pinned to `JSON.stringify` / `serde_json` behavior
- **Alternatives:** NIP-01's literal prose ("all other characters verbatim").
- **Why:** M0 showed both libraries produce byte-identical output for all of U+0000–U+007F,
  U+2028/9, BOM, and non-BMP characters. That is the `id` both ecosystems already compute.
  Unpaired surrogates are representable in JS but not in Rust, so they're invalid.

### D-005 · Algorithm identifiers are ASCII strings everywhere, hash inputs included
- **Alternatives:** 1-byte numeric suite IDs (as in #2575).
- **Why:** one identifier space for tags, HKDF info and transcripts, and no separate code table.
  Length-prefixing removes the usual objection (ambiguous concatenation).

### D-006 · One framing function: `u32be` length prefix on every field, label included
- **Alternatives:** `0x00` delimiters (mptfire's fix PR); `u16be` lengths; varints; prefixing
  only variable-length fields.
- **Why:** binary fields can contain `0x00`. A prefix on *every* field, label included, means
  there are no special cases to get wrong. `u32` fits a 29,792-byte SLH-DSA signature.
  Integers are `u64be` byte strings and then framed like everything else.

### D-007 · Domain labels are `nostr-pq-v1/<name>`; `CTX` and salt are `nostr-pq-v1`
- **Alternatives:** XX's illustrative strings (`nostr-pq-id-v1`, `nostr-next-root`); different
  FIPS contexts per purpose.
- **Why:** one family is easy to audit for uniqueness. Purpose separation is already inside the
  framed message (`root` / `hot` / `rotation`); `CTX` separates at the primitive level, from
  other protocols that might reuse a key.

### D-008 · Key-state tags in canonical order; unknown tags rejected
- **Alternatives:** any order; ignoring unknown tags.
- **Why:** one byte representation per state gives deterministic vectors and simple parsers.
  An ignored unknown tag could carry a future security rule (a policy, say) that old verifiers
  silently drop, so extensions bump `VERSION_TAG` instead. Cost: every extension is a new
  version (open issue 7).

### D-009 · HKDF `info` is a framed tuple, not the string `"{purpose}/{index}/{alg}"`
- **Alternatives:** XX's literal string with pinned decimal index and an alg charset without `/`.
- **Why:** the task's "one framing convention for every hash and KDF input" rule. The slash
  string would be unambiguous with enough restrictions, but it would be the only input framed
  differently. `index` is `u64be`.

### D-010 · `pq_seed` from BIP-39: HKDF-SHA512 over the 64-byte BIP-39 seed; 24 words only
- **Picked:** `HKDF-SHA512(ikm = bip39_seed, salt = "nostr-pq-v1", info = enc("nostr-pq-v1/pq-seed"), 32)`.
  The BIP-39 passphrase is the same one NIP-06 uses.
- **Alternatives:** HKDF over the raw 32-byte entropy; a separate passphrase.
- **Why:** XX says "sibling from the same 512-bit BIP-39 seed". NIP-06's `nsec` comes from that
  seed through HMAC-SHA512("Bitcoin seed", …), and our HKDF extract keys HMAC with a different
  salt, so the two are independent. 12-word mnemonics are refused (XX: 128-bit entropy is too
  weak under Grover).

### D-011 · `next_root` is mandatory at genesis (XX Open Question 6)
- **Alternatives:** an all-zero placeholder that disables rotation.
- **Why:** simplest safe option. A placeholder would need a version flag in `pq_id`
  (mptfire M7) and removes all theft recovery. It costs one extra SLH-DSA keygen at genesis.

### D-012 · Rotation receipts only for `j = 1 … e−1`; separate `genesis_root` tag
- **Alternatives:** a receipt for every `j ≤ e` (XX's wording: "the 1-step rotation receipt …
  signed by Root_1"); no receipts at all, with future roots hash-chained at genesis.
- **Why:** at epoch `e`, `rootsig` (by `Root_e`) already authenticates `next_e`, so receipt
  `e` duplicates it. Leaving it out keeps epoch-1 states at ~42 KB instead of ~82 KB, which
  fits strfry's 64 KiB default. `genesis_root` is needed because `pq_id`'s preimage needs
  `Root_0` after rotation; `next_0` is recomputed from `R_1`. Hash-chaining would remove
  receipt signatures and the epoch ≥ 2 weakness (open issue 2), but it fixes future root
  algorithms at genesis, contrary to XX's agility goal.

### D-013 · `rootsig` signs with `subject = pq_id`; `pqsig` signs with `subject = event.pubkey`
- **Alternatives:** both bind the outer `pubkey` (mptfire's construction).
- **Why:** under option (b), key-states must be findable under many keys (D-016). Binding the
  outer key would force one 29,792-byte root signature per hosting copy. `pq_id` also makes the
  transcript exactly what a Phase 3 event (`pubkey = pq_id`) would sign. The npub's consent
  still comes from its own outer `sig`. `pqsig` keeps binding the real `pubkey`, so a PQ-signed
  event can't be re-wrapped under another carrier key.

### D-014 · Signed message `M = enc("nostr-pq-v1/sig", purpose, alg, key_id, D)`
- **Alternatives:** XX/mptfire's `prefix ‖ 0x00 ‖ … ‖ digest`; signing `D` directly with
  everything in the FIPS context.
- **Why:** same content as mptfire's round-2 construction, framed per D-006. For `rootsig`,
  `key_id` is the empty string, since a root is identified by its position in the chain.

### D-015 · `rootsig` / `pqsig` must be the last tag; at most one each; never both
- **Alternatives:** any position; several `pqsig`s.
- **Why:** canonical placement, and simple "pqsig stripped or moved" negative tests. The
  transcript strips them wherever they are, so position is purely a canonicality rule. A
  key-state can't carry `pqsig`, because `rootsig` already makes it PQ-authenticated
  (feedback F-011).

### D-016 · Key-states may be hosted under any pubkey; discovery is `authors = [event.pubkey]`
- **Alternatives:** host only under a "home" npub and put a host hint in the daily `pq_id` tag;
  an indexed single-letter tag on the key-state; an addressable kind with `d = pq_id`.
- **Why:** the least new mechanism. It reuses replaceable-event lookup, needs no new indexed tag
  (whose letter could collide with other NIPs' meanings), and works for PQ carrier keys too. The cost is N copies (open issue 3). A
  *binding* (npub ↔ `pq_id`) additionally requires the npub to be listed as a hot key, so
  hosting alone claims nothing.

### D-017 · `pqsig` events use a carrier key with no authority; no fallback to Schnorr
- **Why:** in Phases 1–2 every event needs a valid secp256k1 outer signature for legacy relays,
  even when the account has `hot_min` and no active classical keys. Falling back to the Schnorr
  path after a bad `pqsig` would let a `pqsig`-stripping attacker downgrade the event.

### D-018 · `key_id = H("nostr-pq-v1/key-id", alg, pk)[0:8]`, not per-identity
- **Alternatives:** include `pq_id` in the hash.
- **Why:** it's a lookup hint only, and duplicates are rejected per state. Including `pq_id`
  would make a key's id differ between identities, with no security gain.

### D-019 · Classical `exp ≤ created_at + 366 days`; `retired_at`, `revoked_at ≤ created_at`
- **Why:** XX says "≤ 12 months from authorization". The state's `created_at` is the only
  root-signed authorization time. 366 days absorbs leap years. Future-dated retirement or
  revocation has no meaning.

### D-020 · One history rule for every non-live key, classical or PQ
- **Picked:** `created_at ≥ T_end` → invalid; live key → valid; otherwise valid_historical if
  anchored before `T_end`, else unverified.
- **Alternatives:** trust retired PQ keys' old events without an anchor (key assumed wiped).
- **Why:** XX states the rule only for classical keys. The uniform version is simpler and never
  less safe. Distinguishing "claims to be after end of validity" (invalid) from "claims to be
  before it, can't prove it" (unverified) implements XX's "unverified, not invalid".

### D-021 · `hot_min` has no time of its own; v0.1 value is only `ml-dsa-44`
- **Why:** a state with `hot_min` can't have active classical keys, so each classical key's
  `retired_at` / `revoked_at` already marks when classical signing ended. XX's "verifiable
  creation postdates the hot_min state" reduces to the normal `T_end` rule.

### D-022 · Sunset is verifier configuration with no default
- **Why:** XX leaves the date TBD. Vectors set an explicit test value.

### D-023 · Fork = same `(root_epoch, seq)` with a different state digest; commitments immutable
- **Picked:** compare the `rootsig` transcript digest `D`, not event ids. For verifiers with a
  cached state, root chain commitments (`next_j`, `R_j` for `j ≤ min(epochs)`) can never change,
  not even mid-epoch (`chain_conflict`).
- **Why:** mirrors and hedged signing produce different event bytes for the same state.
  Immutable commitments stop an attacker holding `Root_e` from re-committing `next_e` to their
  own key (open issue 2). Cost: an owner who loses their `Root_{e+1}` backup can't replace the
  commitment and has lost the ability to rotate.

### D-024 · Revoked entries are permanent across states; retired entries may be dropped
- **Why:** XX says revoked keys MUST be retained. Checking it against the cached state stops a
  `Root_e` thief from un-revoking a key for verifiers that saw the revocation.

### D-025 · `kem` tag optional; no KEM index on the wire
- **Why:** signing-only accounts are valid. Restoring old KEM keys works by trying `kem/0 … k`
  against the published key. Recording `k` would leak the rotation count (open issue 8).

### D-026 · Limits: `MAX_ROOT_EPOCH = 16`, `MAX_HOT_KEYS = 512`
- **Why:** bounded verification work (each receipt costs one SLH-DSA verify), per mptfire's
  "bound the chain" nit. Relay event-size limits bind long before these do.

### D-027 · Reason codes and check order are normative
- **Why:** negative vectors should assert *why* an input is rejected, not just *that* it is.
  Otherwise an implementation that rejects for the wrong reason passes. Each negative vector
  contains a single fault.

### D-028 · Relay policy: revoked key + `unverified` → reject; expired or retired + `unverified` → accept
- **Why:** revocation signals possible compromise, which makes backdated forgeries likely.
  Expiry and clean retirement don't, and legitimate old events keep circulating.

### D-029 · Library versions pinned exactly (M0, approved 2026-12-10)
- `slh-dsa 0.2.0`, `ml-dsa 0.1.3`, `ml-kem 0.3.7`, `x-wing 0.1.1`, `hkdf 0.13.0`, `sha2 0.11.3`,
  `secp256k1 0.33.1`, `bip39 3.0.0`; `@noble/post-quantum 0.8.0`, `@noble/curves 2.5.0`,
  `@noble/hashes 2.5.0`, `@scure/bip39 2.5.0`. Gated by `kat/`.

### D-030 · Test relays: strfry (Docker) and wok, through one write-policy plugin
- **Why:** both speak strfry's write-policy protocol (JSON lines on stdin/stdout), so one Rust
  plugin over the reference verifier serves both. wok can be changed for testing new behavior.

### D-031 · No draft version in-band
- **Picked:** `VERSION_TAG = "nostr-pq/v1"` and labels `nostr-pq-v1/*` for every draft; the draft
  version is recorded in each vector file.
- **Alternatives:** `nostr-pq/v1-draft.N` in-band.
- **Why:** nothing is deployed; only local test relays and generated keys are used. The bytes
  get re-labelled once, when this becomes a companion NIP.

## 2. Implementation disagreements (M3)

*None yet. Each entry: what differed, whether it was a spec gap or a bug, the fix, and the
spec version bump.*
