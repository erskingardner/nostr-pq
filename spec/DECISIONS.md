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
  Otherwise an implementation that rejects for the wrong reason passes. Each negative vector
  contains a single fault.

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
- **`bad_event_json` is precise:** `created_at` in `0 … 2⁵³−1`, `kind` in `0 … 65535`, tags
  non-empty arrays of strings, unknown fields ignored.
- **`revoked_at` may not move later** across states (S5). *Why:* moving it later would
  re-validate a thief's events dated in between, i.e. a partial un-revocation.
- **Verifiers track the hosts of the current state** for attribution rule 2 (an untagged event
  counts only if its key hosts a copy). Reset on accept, extended on duplicate. If several
  identities qualify, the smallest `pq_id` wins (determinism only; it can't happen honestly).
- **`bad_pqsig_tag`** is a new daily code for a malformed `pqsig` tag; a well-formed tag with a
  signature of the wrong length is `bad_pqsig`.
- **`Host_k` for an invalid scalar does not exist**; producers use the next index.
- **Malformed `ks` tags are ignored**, and the `stale` / `tainted` flags are reported only once
  the identity is known.
- **Vector-only fixed randomness:** vectors may sign with caller-supplied randomness to show
  that verifiers don't assume determinism (`full-epoch0-mirror`).

## 2. Implementation disagreements (M3)

*None yet. Each entry: what differed, whether it was a spec gap or a bug, the fix, and the
spec version bump.*
