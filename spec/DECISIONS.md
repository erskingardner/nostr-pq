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
  framed message (`root` / `hot`); `CTX` separates at the primitive level, from other protocols
  that might reuse a key.

### D-008 · Key-state tags in canonical order; unknown tags rejected
- **Alternatives:** any order; ignoring unknown tags.
- **Why:** one byte representation per state gives deterministic vectors and simple parsers.
  An ignored unknown tag could carry a future security rule (a policy, say) that old verifiers
  silently drop, so extensions bump `VERSION_TAG` instead. Cost: every extension is a new
  version (open issue 6).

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

### D-011 · The standby chain is mandatory at genesis (XX Open Question 6)
- **Alternatives:** an all-zero placeholder that disables rotation.
- **Why:** simplest safe option. A placeholder would need a version flag in `pq_id`
  (mptfire M7) and removes all theft recovery. It costs `N` extra SLH-DSA keygens at genesis.

### D-012 · Standby roots form a hash chain fixed at genesis; no rotation receipts (v0.2)
- **Picked:** at genesis, create `R_0 … R_N` (all `slh-dsa-sha2-256s`). `next_N = 0³²`,
  `next_j = H(next-root, alg_{j+1}, pk_{j+1}, next_{j+1})`, and `pq_id` commits to `next_0`. The
  state at epoch `e` carries `past_root` tags for `R_0 … R_{e−1}`, `root = R_e` and
  `next_root = next_e`; the verifier hashes back up to `pq_id` (wire §5).
- **Alternatives:** (A, v0.1) one step of pre-commitment per epoch plus root-signed rotation
  receipts for `j = 1 … e−1`; (B) A, plus a rule that cached verifiers treat commitments as
  immutable (`chain_conflict`).
- **Why:** under A and B, `next_j` for `j ≥ 1` is only as safe as `Root_j`. A thief holding
  `Root_j` could commit to a root of their own and win the next rotation for any verifier that
  hadn't cached the old commitment (feedback F-001). With a chain, every standby is fixed by
  `pq_id`, so holding the current root never lets anyone redirect a rotation. It also removes
  all receipt signatures: a state's size barely grows with its epoch (~120 B per rotation
  instead of ~40 KB), so every epoch fits strfry's 64 KiB default.
- **Cost:** future root algorithms are fixed at genesis, against XX's algorithm-agility goal.
  The chain has a fixed length (open issue 2). Reviewed with the author 2026-12-10, who chose
  the chain with the same hash family throughout.
- **Recovery:** the seed plus the latest state recovers everything. The seed alone also works:
  rotating to the next standby wins without knowing the old `seq` (it burns a standby).

### D-013 · `rootsig` signs with `subject = pq_id`; `pqsig` signs with `subject = event.pubkey`
- **Alternatives:** both bind the outer `pubkey` (mptfire's construction).
- **Why:** a key-state may be hosted under the home key and any number of mirrors (D-016). Binding the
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

### D-016 · One home copy named in the state; mirrors optional (v0.2)
- **Picked:** the key-state carries `["home", <x-only pubkey>]` under the root signature. The
  owner publishes every state under that key; daily events carry
  `["pq_id", <pq_id>, <home>]`. Lookup is `authors = [home hint]`, plus the home named inside
  any copy found, plus the client's cache; keep the highest valid state. Identical mirrors may
  be published under any key. Existing users' home is their existing npub; PQ-native accounts
  use `Host_0 = derive(pq_seed, "host", 0, "schnorr-secp256k1", 32)`.
- **Alternatives:** (v0.1) every signing key hosts a copy, discovery `authors = [event.pubkey]`;
  an indexed single-letter tag on the key-state; an addressable kind with `d = pq_id`.
- **Why:** one copy to update instead of N (one per device) and a single canonical place to
  look. Putting `home` under the root signature means a client steered to a stale copy still
  learns where the canonical one is, and a home key thief can't redirect it. Home has no
  signing authority. No new indexed tag (whose letter could collide with other NIPs).
- **Cost:** the jump from "old npub" to "new `pq_id`" is a little odd for existing users, but
  manageable (author, 2026-12-10). `Host_k` adds a third derivation purpose, which contradicts
  XX's "only two purposes" (feedback F-020). In Phase 3, home becomes `pq_id` itself.

### D-017 · `pqsig` events use a carrier key with no authority; no fallback to Schnorr
- **Why:** in Phases 1–2 every event needs a valid secp256k1 outer signature for legacy relays,
  even when the account has `hot_min` and no active classical keys. Falling back to the Schnorr
  path after a bad `pqsig` would let a `pqsig`-stripping attacker downgrade the event.
- **Carrier choice (author, 2026-12-10):** any key is allowed; devices SHOULD reuse their former
  Schnorr hot key so legacy followers see no change (alternatives: a fresh key per device, which
  looks like a new account; the home key, which would put it on every device). No byte impact.

### D-018 · `key_id = H("nostr-pq-v1/key-id", alg, pk)[0:8]`, not per-identity
- **Alternatives:** include `pq_id` in the hash.
- **Why:** it's a lookup hint only, and duplicates are rejected per state. Including `pq_id`
  would make a key's id differ between identities, with no security gain.

### D-019 · Classical `exp ≤ created_at + 366 days`; `retired_at`, `revoked_at ≤ created_at`
- **Why:** XX says "≤ 12 months from authorization". The state's `created_at` is the only
  root-signed authorization time. 366 days absorbs leap years. Future-dated retirement or
  revocation has no meaning.

### D-020 · History rule: anchors are required only where there is reason for doubt (v0.2)
- **Picked:** `created_at ≥ T_end` → invalid; active key and `now < T_end` → valid; otherwise,
  if the key is revoked, or is classical and past a configured sunset → valid_historical when
  anchored before `T_end`, else unverified; any other non-live key → valid_historical.
- **Alternatives:** (v0.1) require an anchor for every non-live key, classical or PQ; XX's text,
  which states the rule only for classical keys.
- **Why:** requiring anchors for every expired or retired key would make most of the network's
  ordinary history `unverified`, since almost nothing is timestamped today. The rule only matters
  when someone may hold the key and backdate: after revocation (signals theft) or once classical
  signatures are presumed forgeable (sunset). Distinguishing "claims to be after end of
  validity" (invalid) from "claims to be before it, can't prove it" (unverified) implements XX's
  "unverified, not invalid". Owners moving to PQ-only because they fear secp256k1 should mark
  classical keys `revoked`, not `retired`.

### D-021 · `hot_min` has no time of its own; its only value is `ml-dsa-44`
- **Why:** a state with `hot_min` can't have active classical keys, so each classical key's
  `retired_at` / `revoked_at` already marks when classical signing ended. XX's "verifiable
  creation postdates the hot_min state" reduces to the normal `T_end` rule.

### D-022 · Sunset is verifier configuration with no default
- **Why:** XX leaves the date TBD. Vectors set an explicit test value.

### D-023 · Fork = same `(root_epoch, seq)` with a different state digest; a fork taints its epoch (v0.2)
- **Picked:** compare the `rootsig` transcript digest `D`, not event ids. On a fork, keep the
  current state and mark its epoch tainted. Later states in the same epoch are accepted but the
  taint stays until a state with a higher `root_epoch` is accepted. Signers MUST never sign two
  different states with the same `(root_epoch, seq)` (wire §8.3).
- **Alternatives:** (v0.1) also reject any change to cached chain commitments
  (`chain_conflict`); freezing the identity entirely on a fork; ignoring forks.
- **Why:** mirrors and hedged signing produce different event bytes for the same state. With the
  hash chain (D-012) commitments can't change, so `chain_conflict` is gone. A fork means the
  current root is in two hands; only a rotation (which needs the next standby) shows which one
  is the owner's, so a higher `seq` alone doesn't clear the warning.

### D-024 · Revoked entries are permanent across states; retired entries may be dropped
- **Why:** XX says revoked keys MUST be retained. Checking it against the cached state stops a
  `Root_e` thief from un-revoking a key for verifiers that saw the revocation.

### D-025 · `kem` tag optional; no KEM index on the wire
- **Why:** signing-only accounts are valid. Restoring old KEM keys works by trying `kem/0 … k`
  against the published key. Recording `k` would leak the rotation count (open issue 7).

### D-026 · Limits: `MAX_ROOT_EPOCH = 16` (also the max chain length), `DEFAULT_CHAIN_LEN = 10`, `MAX_HOT_KEYS = 512`
- **Why:** bounded verification work (each epoch costs one hash), per mptfire's "bound the
  chain" nit. Relay event-size limits bind long before these do. The author asked for at least
  5–10 standby roots; each costs one SLH-DSA keygen at genesis and nothing on the wire until used.

### D-027 · Reason codes and check order are normative
- **Why:** negative vectors should assert *why* an input is rejected, not just *that* it is.
  Otherwise an implementation that rejects for the wrong reason passes. Most negative vectors
  contain a single fault; the `order-*` vectors deliberately contain two, to pin the order of
  adjacent checks (added after M3-001).

### D-028 · Relay policy: reject every `unverified`; accept `valid` and `valid_historical`
- **Why:** under D-020 `unverified` arises only with reason for doubt (a revoked key, or a
  classical key past sunset, without an anchor), where backdated forgeries are likely. Ordinary
  expired or retired keys' events are `valid_historical`, so legitimate old events keep circulating.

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

### D-032 · `home` and daily `pq_id` tag shapes (v0.2)
- **Picked:** key-state `["home", <hex 32>]`, exactly one, a valid x-only point. Daily
  `["pq_id", <pq_id>, <home>]`, exactly three elements.
- **Alternatives:** a relay hint as a third element; home as an optional tag defaulting to
  the outer pubkey.
- **Why:** a mandatory, root-signed home avoids a default rule that depends on which copy you
  happened to fetch. Relay hints are left to NIP-65 / outbox.

### D-033 · No `alt` tag on key-states (v0.2)
- **Alternatives:** allow one NIP-31 `alt` tag as an exception to strict tags.
- **Why:** strict means strict (author, 2026-12-10). One exception invites more.

### D-034 · Relays supporting this spec accept events of at least 1 MiB
- **Picked:** `MIN_RELAY_EVENT_SIZE = 1048576`, normative for relays claiming support (wire R10).
- **Alternatives:** design to strfry's 64 KiB default; XX's "≥ 2 MiB" target.
- **Why:** author's call (2026-12-10). 1 MiB covers the largest key-state the limits allow
  (~960 KB) with no special cases, and wok already defaults to it. strfry operators change one
  config value. The design still fits typical accounts under 64 KiB.

### D-035 · Clarifications made while writing the reference (M2)
None of these was a design question; each is the simplest reading that two implementations
can reproduce exactly. All are now in the wire spec.
- **Exact check order** for §9.1 (structure before values; values tag by tag; hot checks entry
  by entry) and §10.2 step 2. *Alternative:* order only by step. *Why:* negative vectors assert
  one code (D-027), and an event with two faults must give the same code everywhere.
- **`bad_event_json` is precise:** exactly the seven NIP-01 keys (superseded "unknown fields
  ignored" after M3-007), `created_at` in `0 … 2⁵³−1` and `kind` in `0 … 65535` written as plain
  digits, tags non-empty arrays of strings.
- **`revoked_at` may not move later** across states (S5). *Why:* moving it later would
  re-validate a thief's events dated in between, i.e. a partial un-revocation.
- **Verifiers track the hosts of the current state** for attribution rule 2 (an untagged event
  counts only if its key hosts a copy). Reset on accept, extended on duplicate. If several
  identities qualify, the smallest `pq_id` wins (determinism only; it can't happen honestly).
- **`bad_pqsig_tag`** is a new daily code for a malformed `pqsig` tag; a well-formed tag with a
  signature of the wrong length is `bad_pqsig`.
- **`Host_k` for an invalid scalar does not exist**; producers use the next index.
- **Malformed `ks` tags are ignored**, and the `stale` / `tainted` flags are reported for every
  outcome once the identity is known, including `invalid:*` from steps 4–5 (M3-010).
- **Vector-only fixed randomness:** vectors may sign with caller-supplied randomness to show
  that verifiers don't assume determinism (`full-epoch0-mirror`).

## 2. Implementation disagreements (M3)

Second implementation: `ts/` (TypeScript, noble/scure), written from `wire-draft.md` v0.2 alone.
I did not read the Rust code. **Result: every case in every vector file passed on the first run.
No vector disagreed with my reading of the spec, so nothing in `ts/` was changed to match a vector.**
The entries below are the places where I had to guess, where the spec is silent, or where the
vectors pass but would not catch a plausible mistake by a third implementer. I found the last
group by mutation testing: I broke `ts/` on purpose and checked whether any vector failed.
None of these entries changes bytes on the wire, so none bumps the spec version yet.

### M3-001 · The normative check order is mostly untested (vector gap)
- **Spec:** §9.1 and §10.2 fix the check order, and D-027 makes reason codes normative.
- **Implemented:** the exact order.
- **Vectors:** each negative vector has exactly one fault (D-027), so order rarely matters to the
  expected code. I swapped `wrong_kind` and `bad_content`, and moved `hot_not_sorted` ahead of
  `key_id_mismatch`. All 76 `keystate-invalid` cases still passed.
- **Kind:** vector gap. An implementation with a different order passes the suite and gives a
  different code on any input with two faults.
- **Changed:** nothing. **Suggest:** a few vectors with two faults, built so each pair of adjacent
  checks has to be ordered correctly to get the expected code.
- **Resolution (spec v0.2 rev, M3 follow-up):** Two-fault `order-*` vectors now exist: 19 in `keystate-invalid.json` and 5 in `daily.json`. All three order mutations now fail a vector: `wrong_kind`/`bad_content`, `hot_not_sorted`/`key_id_mismatch`, and daily `pqsig_not_last`/`pqsig_without_pq_id`. No change to `ts/`.

### M3-002 · S5 with an unchanged `revoked_at` is untested (vector gap)
- **Spec:** §9.2 S5 says a revoked entry must reappear with a `revoked_at` "no later than in `C`",
  so an equal value is allowed.
- **Implemented:** `≤`.
- **Vectors:** the only `revocations` step that expects `accepted` moves `revoked_at` *earlier*.
  With `<` in place of `≤`, all vectors still passed. That implementation would reject every
  ordinary state update after a revocation as `revocation_dropped`.
- **Kind:** vector gap, and it is the common case in practice.
- **Changed:** nothing. **Suggest:** a sequence step that repeats a revocation unchanged in a
  higher `seq` and expects `accepted`.
- **Resolution (spec v0.2 rev, M3 follow-up):** `keystate-sequence.json` `revocations` now has a step that keeps `revoked_at` unchanged and expects `accepted`. The `<` mutation now fails it. No change to `ts/`.

### M3-003 · Where `past_root` cardinality is checked; `root_epoch ≤ 16` is never decisive
- **Spec:** §9.1 3.1 checks "cardinalities" in the structure step. §7.2 gives `past_root` the
  cardinality "exactly `e`", but `e` is a value, which the `root_epoch` row checks in 3.2.
- **Implemented:** the structure step accepts any number of consecutive `past_root` tags. The
  count is compared with `root_epoch` in 3.2, and the bound `≤ MAX_ROOT_EPOCH` comes from that
  same comparison. `MAX_HOT_KEYS` is checked in the structure step, because §7.2 lists it as a
  cardinality.
- **Ambiguity:** suppose an implementer bounds `past_root` tags by 16 in step 3.1. Then 17
  `past_root` tags with a non-canonical `seq` give `bad_tag_structure` for them and
  `bad_encoding` for me.
- **Vectors:** `root-epoch-above-max` uses `root_epoch` 17 with *zero* `past_root` tags, so the
  count check rejects it anyway. With the `≤ MAX_ROOT_EPOCH` clause deleted, all vectors still
  passed. No vector has 513 `hot` tags.
- **Kind:** spec ambiguity (minor) and vector gap.
- **Changed:** nothing. **Suggest:** say in 3.1 that `past_root` is "0 or more"; add a vector with
  17 well-formed `past_root` tags and `root_epoch` 17; add a vector with 513 `hot` tags.
- **Resolution (spec v0.2 rev, M3 follow-up):** §9.1 3.1 now bounds `past_root` to 0 … `MAX_ROOT_EPOCH` and `hot` to 0 … `MAX_HOT_KEYS` in the structure step; the count = `root_epoch` check stays in 3.2. **`ts/` changed:** added the `past_root` bound to the structure step (`seventeen-past-roots` failed before; `ts/` already bounded `hot`). Removing either bound now fails a vector (`seventeen-past-roots`, `hot-513-entries`). Note: the `≤ MAX_ROOT_EPOCH` clause in the 3.2 `root_epoch` row is now unreachable, because any `root_epoch` above 16 fails the count check with the same code. Deleting it still passes every vector. That is harmless; the clause could be kept as documentation or dropped.

### M3-004 · "A `duplicate` adds its pubkey to the hosts" is never decisive (vector gap)
- **Spec:** §9.2 hosts set and §10.1 attribution rule 2.
- **Implemented:** as written.
- **Vectors:** with the `hosts.add` on `duplicate` deleted, all vectors still passed.
  `mirror-host-untagged` gives `not_pq` because the mirror key is not a `hot` entry, so whether
  the mirror is a host never matters.
- **Kind:** vector gap.
- **Changed:** nothing. **Suggest:** a daily case whose mirror host is also a Schnorr `hot` entry,
  with an untagged event that is `valid` only after the mirror copy has been offered.
- **Resolution (spec v0.2 rev, M3 follow-up):** New daily cases `device-hosting-copy-untagged` and `retired-host-untagged` (key-states `A-host-S1`, `A-host-S3`) make the hosts set decisive. Dropping the `duplicate` host update now fails 2 cases. No change to `ts/`.

### M3-005 · JSON integer syntax for `created_at` and `kind`
- **Spec:** §9.1 says "an integer in `0 … MAX_INT`" and does not say which JSON number literals
  count as integers.
- **Implemented:** only integer literal syntax (`-?(0|[1-9][0-9]*)`, no fraction and no exponent),
  range-checked exactly. `1.0` and `1e3` give `bad_event_json`, and `-0` is accepted as 0.
- **Divergence:** a stack built on `JSON.parse` would accept `1800000000.0` and `1.8e9` as integers
  and compute the same `id`, because serialization re-emits `1800000000`. Typed decoders usually
  reject floats for an integer field. (Integers beyond 2⁵³ are not a problem for a `JSON.parse`
  stack: any literal above `MAX_INT` rounds to at least 2⁵³ and still fails the range check.)
- **Vectors:** none.
- **Kind:** spec gap.
- **Changed:** nothing. **Suggest:** "`created_at` and `kind` MUST be JSON integer literals (no
  fraction or exponent part)", and a decision on `-0`.
- **Resolution (spec v0.2 rev, M3 follow-up):** §9.1 now requires plain digits `^(0|[1-9][0-9]*)$` in the JSON text, so `-0`, `1.0` and `1e3` are `bad_event_json`. **`ts/` changed:** the parser keeps each number's literal text and applies the rule (`created-at-minus-zero` failed before; `ts/` had accepted `-0` as 0). A caller's parsed object must use safe-integer numbers that are not `-0`.

### M3-006 · Duplicate keys in event JSON
- **Spec:** silent.
- **Implemented:** `bad_event_json`.
- **Divergence:** `JSON.parse` keeps the last value, some parsers keep the first, and typed decoders
  often error. A relay and a client could then disagree about which `id`, `sig` or `tags` an event
  has: a differential-parsing risk.
- **Vectors:** none.
- **Kind:** spec gap.
- **Changed:** nothing. **Suggest:** reject duplicate keys normatively, as `bad_event_json`.
- **Resolution (spec v0.2 rev, M3 follow-up):** §9.1 now requires exactly the seven NIP-01 keys, each once; unknown and repeated keys are rejected. **`ts/` changed:** added the exact-key-set check (`unknown-field` failed before; `ts/` already rejected duplicate keys).

### M3-007 · Scope of the unpaired-surrogate rule; invalid UTF-8
- **Spec:** §9.1 says "any string contains an unpaired UTF-16 surrogate". It is unclear whether
  this covers unknown extra fields (which are otherwise ignored) and object keys.
- **Implemented:** a reject for a surrogate in any string anywhere in the event, keys included, and
  `bad_event_json` for raw input that is not valid UTF-8.
- **Vectors:** both `lone-surrogate` vectors put the surrogate in a known field.
- **Pitfall:** an implementation that reads the event with `JSON.parse` and serializes with
  `JSON.stringify` gets `bad_event_id`, not `bad_event_json`, for these vectors. The vectors do
  catch that.
- **Kind:** spec gap (minor).
- **Changed:** nothing.
- **Resolution (spec v0.2 rev, M3 follow-up):** With unknown keys now rejected, the question of surrogates in unknown fields is moot. Invalid UTF-8 and invalid JSON are now explicitly `bad_event_json`. This matches `ts/`; no further change.

### M3-008 · BIP-39 mnemonic normalization
- **Spec:** §4.1 says "24-word" and nothing about whitespace, case, or how the mnemonic string is
  normalized before the seed is derived.
- **Implemented:** `@scure/bip39` behavior. It refuses double spaces, leading or trailing
  whitespace, newlines and uppercase words. It accepts U+3000, which NFKD maps to a space.
- **Divergence:** a library that splits on whitespace would accept those inputs. It would then
  either derive from the re-joined string (a different PBKDF2 input from the raw string) or
  derive from the raw string. Either way, two implementations could disagree between refusing
  a mnemonic and producing a `pq_seed`, or produce different `pq_seed`s from the same mnemonic.
- **Vectors:** canonical spacing only.
- **Kind:** spec gap.
- **Changed:** nothing. **Suggest:** pin it, e.g. "the mnemonic is the NFKD form of the words
  joined by single U+0020; other input MUST be normalized to this form or refused", plus vectors.
- **Resolution (spec v0.2 rev, M3 follow-up):** §4.1 now requires canonical mnemonics (lowercase English words, single U+0020, no outer whitespace) and refuses anything else; `vectors/README.md` gives `bip39_seed: null` unless the mnemonic is canonical. **`ts/` changed:** a canonical-form check now runs before scure (`mnemonic[11]` failed before: scure's NFKD turned the U+3000 separators into spaces and accepted it). `bip39Seed` applies the same check. See M3-016 for the passphrase.

### M3-009 · Attribution rule 2: a Schnorr `hot` entry of any status?
- **Spec:** §10.1 rule 2 says "`E.pubkey` is listed as a `schnorr-secp256k1` `hot` entry".
- **Implemented:** any status (`active`, `retired`, `revoked`), with step 5 deciding the outcome.
  This matches "covers the existing npub's past and present events".
- **Divergence:** a third implementer could read "listed" as "active". Untagged legacy events
  from a retired npub would then be `not_pq` instead of `valid_historical`.
- **Vectors:** only an active key.
- **Kind:** unclear wording, untested.
- **Changed:** nothing. **Suggest:** "(any status)", and a vector with a retired home npub.
- **Resolution (spec v0.2 rev, M3 follow-up):** §10.1 rule 2 now says "of any status", and the new `retired-host-untagged` vector expects `valid_historical`. This matches `ts/`; no change.

### M3-010 · `stale` / `tainted` on `invalid:*` outcomes after step 3
- **Spec:** §10.2 says the flags are "reported only once `X` is known (step 3 succeeded)".
- **Implemented:** flags computed from `C` for every outcome after step 3, including
  `invalid:not_authorized`, `unknown_key_id`, `bad_pqsig` and `after_key_end`. Flags are false for
  `not_pq`, `need_state` and anything that fails in steps 1–2.
- **Divergence:** another implementer might report flags only for the non-invalid outcomes.
- **Vectors:** no case combines a step 4–5 `invalid` with a `ks` tag or a taint.
- **Kind:** unclear, untested.
- **Changed:** nothing.
- **Resolution (spec v0.2 rev, M3 follow-up):** §10.2 now reports the flags for every outcome after step 3, including `invalid:*` from steps 4–5. New vectors `flags-on-invalid` and `tainted-on-invalid`. This matches `ts/`; no change.

### M3-011 · What makes a `ks` tag "well-formed"
- **Spec:** §9.3 shows `["ks", "<e>:<seq>"]`, says both halves are canonical decimals, and says
  malformed tags are ignored.
- **Implemented:** exactly 2 elements, exactly one `:`, and both halves canonical. A
  `["ks", "0:5", "x"]` tag is ignored.
- **Vectors:** only the value is ever malformed (`0:02`).
- **Kind:** spec gap (minor; it affects only the `stale` flag).
- **Changed:** nothing.
- **Resolution (spec v0.2 rev, M3 follow-up):** §9.3 now says exactly two elements, with one `:` between two canonical decimals. New vector `ks-three-elements-ignored`. This matches `ts/`; no change.

### M3-012 · `sunset` configured for a non-classical algorithm
- **Spec:** §7.4 says sunset is "per classical algorithm", but the `T_end` formula includes
  `sunset[K.alg] (if configured)` with no classical qualifier. `sunset_violation` and the §10.2
  "reason for doubt" are classical-only.
- **Implemented:** the literal `T_end` reading. A configured `sunset["ml-dsa-44"]` would end that
  key's validity, but it would raise neither `sunset_violation` nor doubt.
- **Vectors:** only `schnorr-secp256k1` is configured.
- **Kind:** spec gap (minor).
- **Changed:** nothing. **Suggest:** say that the configuration holds classical algorithms only, or
  qualify `T_end`.
- **Resolution (spec v0.2 rev, M3 follow-up):** §7.4 now says sunset entries for post-quantum algorithms are ignored everywhere, `T_end` included. **`ts/` changed:** `T_end` now applies a sunset only to classical algorithms (`pq-sunset-ignored` failed before, because `ts/` had followed the old literal `T_end` text).

### M3-013 · Do mirrors carry the same `rootsig`? (producer-side wording)
- **Spec:**
  - §7.6 defines mirrors as "identical copies (the same `created_at`, `tags` and `content`)".
  - §8.3 says "re-publishing means re-sending the identical event, never re-signing".
  - §8.1 motivates the state digest with "hedged SLH-DSA signing gives the same content a
    different `rootsig` on each signing", and `full-epoch0-mirror` / `A-mirror` re-sign with a
    different `rootsig`, expecting `duplicate`.
- **Implemented:** the verifier compares digests, as specified. There was no disagreement.
- **Problem:** the producer guidance contradicts itself on whether a mirror may re-sign the same
  state. Under §7.6's literal wording, a mirror with a different `rootsig` is not "identical tags".
- **Kind:** spec wording.
- **Changed:** nothing. **Suggest:** "the same `created_at`, `content` and tags other than
  `rootsig`", or say that mirrors SHOULD copy `rootsig` verbatim and that verifiers tolerate
  re-signing.
- **Resolution (spec v0.2 rev, M3 follow-up):** §7.6 now says a mirror normally reuses the home copy's tags verbatim, and a separately signed `rootsig` is still the same state. §8.3 now says re-publishing SHOULD re-send rather than re-sign, and re-signing the same state is harmless. No code impact.

### M3-014 · §1 of this file is stale after the M3 resolutions
- **Text:** D-035 still says "`bad_event_json` is precise: … unknown fields ignored", which
  contradicts the new §9.1 (exactly seven keys). It also says the flags are "reported only once
  the identity is known", which is now refined by §10.2. D-027 says "each negative vector
  contains a single fault", which the new `order-*` vectors deliberately break.
- **Kind:** documentation. Nothing in the wire spec or the vectors is affected.
- **Changed:** nothing; I did not edit §1. **Suggest:** amend D-035 and D-027 to point at the
  M3 resolutions.

### M3-015 · Are the seven keys compared before or after JSON unescaping?
- **Spec:** §9.1 says "exactly the seven keys … each once".
- **Implemented:** comparison after decoding escapes, as JSON defines object member names.
  `{"id": …}` therefore counts as `id` and is accepted, and an event with both `"id"` and
  `"id"` is rejected as a repeated key.
- **Divergence:** an implementation that compares raw key text would reject `"id"` as an
  unknown key. The repeated-key case gives `bad_event_json` either way; the single escaped key
  does not.
- **Vectors:** none.
- **Kind:** spec gap (minor).
- **Changed:** nothing. **Suggest:** say "after JSON unescaping" (or ban escapes in key names),
  plus a vector.

### M3-016 · BIP-39 passphrase normalization
- **Spec:** §4.1 now pins the mnemonic's form but says only "the same passphrase used for
  NIP-06" about the passphrase.
- **Implemented:** scure applies BIP-39's NFKD to the passphrase, so `é` (U+00E9) and `e` +
  U+0301 give the same seed. I checked this.
- **Divergence:** an implementation that hashes the passphrase without NFKD gets a different
  `pq_seed` for any non-ASCII passphrase that is not already in NFKD form.
- **Vectors:** passphrases are `""` and `"TREZOR"` only.
- **Kind:** spec gap (minor; BIP-39 already requires NFKD, but nothing here tests it).
- **Changed:** nothing. **Suggest:** "the passphrase is NFKD-normalized as in BIP-39", plus a
  vector with a composed non-ASCII passphrase.
