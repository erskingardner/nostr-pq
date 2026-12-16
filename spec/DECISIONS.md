# Decisions

Every choice that `XX.md` leaves open or ambiguous, as pinned in `wire-draft.md`. Each
entry lists what we picked, the alternatives, and why. Entries are provisional and may change;
any change to bytes bumps the wire-draft version.

Section 2 logs disagreements found while building the second implementation (M3).

## 1. Design decisions

### D-001 · Option (b) for Schnorr hot keys on legacy relays (XX Open Question 3). *Provisional.*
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

### D-011 · The standby chain is mandatory at genesis (settled in XX.md)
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
  hadn't cached the old commitment. With a chain, every standby is fixed by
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
  *(v0.3: `rootsig` no longer carries an alg either; see D-036.)*

### D-015 · `rootsig` / `pqsig` must be the last tag; at most one each; never both
- **Alternatives:** any position; several `pqsig`s.
- **Why:** canonical placement, and simple "pqsig stripped or moved" negative tests. The
  transcript strips them wherever they are, so position is purely a canonicality rule. A
  key-state can't carry `pqsig`, because `rootsig` already makes it PQ-authenticated.

### D-016 · One home copy named in the state; mirrors optional (v0.2) *(indexed-tag rejection superseded by D-043)*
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
  manageable (author, 2026-12-10). `Host_k` adds a third derivation purpose, listed in XX.md's
  `derive()` table. In Phase 3, home becomes `pq_id` itself.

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

### D-027 · Reason codes and check order are normative *(superseded by D-037)*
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

### D-032 · `home` and daily `pq_id` tag shapes (v0.2) *(tag name superseded by D-043)*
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
  config value. The design still fits typical accounts under 64 KiB. *(v0.4, D-039: the floor
  is a relay requirement only. Key-states have no size cap, and states with many ML-DSA-65 or
  -87 keys can exceed it.)*

### D-035 · Clarifications made while writing the reference (M2)
None of these was a design question; each is the simplest reading that two implementations
can reproduce exactly. All are now in the wire spec.
- **Exact check order** for §9.1 (structure before values; values tag by tag; hot checks entry
  by entry) and §10.2 step 2. *Alternative:* order only by step. *Why:* negative vectors assert
  one code (D-027), and an event with two faults must give the same code everywhere.
- **`bad_event_json` is precise:** exactly the seven NIP-01 keys (superseded "unknown fields
  ignored" after M3-007), `created_at` in `0 … 2⁵³−1` and `kind` in `0 … 65535` written as plain
  digits, tags non-empty arrays of strings. *(v0.3, D-037: these strict-parsing rules are a
  SHOULD and their vectors are advisory.)*
- **`revoked_at` may not move later** across states (S5). *Why:* moving it later would
  re-validate a thief's events dated in between, i.e. a partial un-revocation.
- **Verifiers track the hosts of the current state** for attribution rule 2 (an untagged event
  counts only if its key hosts a copy). Reset on accept, extended on duplicate. If several
  identities qualify, the smallest `pq_id` wins (determinism only; it can't happen honestly).
  *(Superseded in v0.3 by D-036: rule 2 goes through `home` only; there is no hosts set.)*
- **`bad_pqsig_tag`** is a new daily code for a malformed `pqsig` tag; a well-formed tag with a
  signature of the wrong length is `bad_pqsig`.
- **`Host_k` for an invalid scalar does not exist**; producers use the next index.
- **Malformed `ks` tags are ignored**, and the `stale` / `tainted` flags are reported for every
  outcome once the identity is known, including `invalid:*` from steps 4–5 (M3-010).
- **Vector-only fixed randomness:** vectors may sign with caller-supplied randomness to show
  that verifiers don't assume determinism (`full-epoch0-mirror`).

### D-036 · No redundant fields on the wire; attribution through `home` only (v0.3) *(`home_seen` / rule 2 superseded by D-044)*
After M3, with both implementations written, five simplifications (author, 2026-12-10):
- **Picked:**
  - `hot` is `["hot", alg, b64(pk), status, time?]`; entries are sorted by the *computed*
    `key_id`. `past_root` is `["past_root", alg, b64(pk)]` (position gives the epoch).
    `rootsig` is `["rootsig", b64(sig)]` (the alg is the current root's). `pqsig` is
    `["pqsig", key_id, b64(sig)]` (the alg is the named key's).
  - Codes `key_id_mismatch` and `alg_mismatch` are gone. New daily code `pqsig_key_classical`:
    `pqsig` names a key that exists but is classical.
  - Attribution rule 2 (an untagged event): `E.pubkey` equals some tracked state's `home`, that
    key is a Schnorr hot entry of that state, of any status, and the verifier has seen that
    state published under its home (`home_seen`, which carries over to a newer state with the
    same home). The hosts set (D-035) is replaced by this one flag. *(The first v0.3 draft had no `home_seen`; M3-017 showed that let anyone claim,
    or revoke, someone else's npub.)*
  - `ks` is `["ks", "<e>", "<seq>"]`, exactly three elements.
- **Alternatives:** keep the v0.2 forms, where each redundant field had to match a computed
  value and so had its own reject code and its own negative vectors.
- **Why:** a field a verifier can compute can only be wrong, never informative. Each one cost a
  check, a code, an order rule and vectors in both implementations. Rule 2 through `home` needs
  one flag instead of a set of hosts (M3-004 showed the set was hard to test), and the flag is
  exactly the home key's consent (§7.6 Bindings). Honest owners always publish under home (§12),
  so the flag only ever stays false for a mirror-only copy or a hostile claim. `ks` as two
  elements avoids a second parser for `<e>:<seq>`. Size: about 20 bytes less per hot entry.
- **Cost:** a verifier can't look up a `pqsig` key by `key_id` without first computing the
  `key_id`s of the hot keys; that is one hash per hot key, once per state.

### D-037 · Accept/reject is normative; reason codes and check order are recommended (v0.3)
- **Picked:** whether an input is accepted (and the daily outcome class) is normative. The
  reason codes and the §9.1 / §10.2 check order are RECOMMENDED. Strict JSON *spelling*
  (unknown or repeated keys, signed / fractional / exponent integers) is a SHOULD, and those
  vectors carry `"advisory": true`; accept/reject is normative for every other input. Value
  bounds (`created_at ≤ MAX_INT`, `kind ≤ 65535`), non-empty tags and the surrogate rule stay
  normative, because they change serialization and so the `id` (M3-019).
- **Alternatives:** D-027 (codes and order normative); leave JSON strictness unspecified.
- **Why:** an implementer who checks cheapest-first (for example the outer signature before a
  42 KB `rootsig`) should still conform. Codes stay in the vectors so implementations can
  compare notes, and the `order-*` vectors still pin the recommended order. JSON parsing is
  NIP-01's business; this spec shouldn't make a relay that accepts `"kind": 1.0e0` everywhere
  else non-conforming here.

### D-038 · Optional hot algorithms ML-DSA-65 and ML-DSA-87; daily outcome `unsupported` (v0.4)
- **Picked** (XX.md):
  - `ml-dsa-65` and `ml-dsa-87` join the hot algorithms, FIPS 204 pure mode with context `CTX`,
    keygen `KeyGen_internal(ξ)` like ML-DSA-44. Schnorr and ML-DSA-44 stay required, and
    `hot_min` stays `ml-dsa-44`.
  - Every verifier accepts all four in key-states. Parsing a key-state needs only the key length,
    so §9.1 never depends on which algorithms a verifier can verify.
  - A verifier setting `hot_algs` lists the algorithms whose signatures it can verify (default
    all four; Schnorr and ML-DSA-44 always). In §10.2 a `pqsig` that names a key of an algorithm
    outside `hot_algs` gives `unsupported`. The check sits after `unknown_key_id` and
    `pqsig_key_classical`, and before the signature-length check, so a verifier never needs the
    lengths of an algorithm it hasn't implemented. The `stale` / `tainted` flags are reported as
    for any other outcome once the identity is known.
  - Relays accept `unsupported` by default (R8), since another relay or client may verify it;
    `pq-policy --reject-unsupported` is the stricter option.
- **Alternatives:** (A) a verifier that lacks the algorithm rejects the key-state, which splits
  identities by client; (B) report `unverified`, which already means "missing history" and
  would mix two causes; (C) check the length first, which needs per-algorithm tables in every
  verifier.
- **Why:** optional algorithms must not fork the view of an identity, so key-states stay
  universal and only the daily signature check can be skipped, visibly. Both libraries already
  implement all three ML-DSA levels; ACVP KATs for 65 and 87 were added to `kat/`.
- **Cost:** a new outcome for clients to display, and vectors for both settings.

### D-039 · No size cap on key-states; the 1 MiB floor binds relays only (v0.4)
- **Picked** (XX.md): a key-state is valid at any size within `MAX_HOT_KEYS` (512) and the
  other value bounds. `MIN_RELAY_EVENT_SIZE` (R10) is what a relay claiming support must accept,
  not a validity rule. 512 ML-DSA-87 keys at epoch 16 come to 1,829,995 bytes (measured).
- **Alternatives:** (A) cap a key-state at 1 MiB, which makes validity depend on serialization
  details and forbids states some owners can legitimately build; (B) lower `MAX_HOT_KEYS` per
  algorithm so every state fits 1 MiB.
- **Why:** a size cap adds a check that only bites in extreme cases, while a relay limit
  already bounds what gets stored. An owner who needs hundreds of ML-DSA-87 devices can find
  relays that accept the size.
- **Cost:** a valid state may not propagate on relays that implement just the floor.

### D-040 · After the sunset, a home binding needs a home copy anchored before the sunset (v0.4) *(superseded by D-044, D-045, D-046)*
- **Picked** (XX.md): after `sunset[schnorr-secp256k1]`, §10.1 rule 2 binds an untagged event
  with author `H` to identity `X` only if, besides the v0.3 conditions, the verifier has a
  §9.1-valid key-state `S` of `X`, of any `(e, seq)`, with `S.pubkey == H`, `S.home == H`, and
  `anchored_before(S, sunset)` (strictly before). The tracker therefore keeps every valid home
  copy of `X` it sees, whatever S2–S5 decide about it. Only identities meeting every condition
  enter the smallest-`pq_id` tie-break. Before the sunset nothing changes. Producers SHOULD
  OpenTimestamps the home copy at genesis (§12); how verifiers find attestations is open (§14).
- **Alternatives:** (A) require the anchor on the current state, which would force every
  owner to re-anchor after every change and to finish before the sunset; (B) accept an anchor
  at the sunset second (`≤`), which admits a forgery dated exactly at the sunset; (C) no anchor
  (v0.3), under which someone who breaks secp256k1 can publish their own state naming a
  victim's npub as home, sign it as that npub, and claim the victim's notes, winning the
  tie-break if their `pq_id` sorts first.
- **Why:** the home key's signature is the consent in rule 2, and after a break it proves
  nothing unless it provably predates the break. Any earlier home copy shows that consent, and
  one anchor at genesis covers all later states with the same home.
- **Cost:** verifiers need the anchor oracle (§10.3) for key-states too, and the tracker keeps
  extra copies, each about 42 KB. A verifier MAY discard the rest once one copy under a home key
  is known to be anchored (wire §9.2, after M3-025).

### D-041 · Retired hot entries SHOULD stay; dropping one un-attributes its events (v0.4)
- **Picked** (XX.md): owners SHOULD keep `retired` entries. A state that drops one is still
  valid. Its consequences, more precise than XX.md's single `not_authorized`: a `pqsig` event
  naming the dropped key gives `unknown_key_id`, a Schnorr event tagged with `pq_id` gives
  `not_authorized`, and an untagged event from a dropped home key gives `not_pq`.
- **Alternatives:** (A) forbid dropping (a new S-check across states), which grows states
  forever; (B) keep a tombstone with only the `key_id`.
- **Why:** owners who really need the space can drop old keys, and the cost (old events lose
  attribution) falls only on them. No new check or code.
- **Cost:** none for verifiers; an owner who drops a key may lose history they wanted.

### D-042 · Provisional NIP-44 v3 (X-Wing) encryption envelope (`spec/nip44-v3-draft.md`)
- **Picked:** NIP-44 version byte `0x03`, identical padding (including the 6-byte extended length
  prefix), HKDF-SHA256 (`salt = "nip44-v3"`), ChaCha20, HMAC-SHA256 (Encrypt-then-MAC), and
  canonical padded Base64. Replaces static-static `secp256k1` ECDH with one-way X-Wing
  encapsulation (`draft-connolly-cfrg-xwing-kem-11`, 1,120-byte `kem_ct` inline before `nonce`),
  binding `aad_hash = SHA-256(enc("nip44-v3", [0x03], "x-wing", pk_R, kem_ct))` into both
  HKDF-Expand `info` and HMAC input. No sender static key is bound (preserving NIP-59 gift-wrap
  anonymity), and no `kem_key_id` is sent (recipients trial-decapsulate rotated `KEM_k` keys).
- **Alternatives:** (A) ChaCha20-Poly1305 AEAD; (B) HPKE Base mode (`draft-ietf-hpke-pq`) with
  X-Wing.
- **Why:** staying on NIP-44's exact symmetric primitives adds zero new symmetric crypto to
  existing NIP-44 libraries, keeps key-committing Encrypt-then-MAC and NIP-44 padding, and
  satisfies every requirement in XX.md §Encryption (Phase 1).

### D-043 · Rename `pq_id` tag to `Q` in key-states and daily events (v0.5)
- **Picked** (XX.md; supersedes D-016's rejection of an indexed tag and D-032's tag name):
  key-states carry `["Q", <hex 32: pq_id>, <hex 1: nonce>]` and daily events carry
  `["Q", <hex 32: pq_id>, <hex 32: home>]`. Same positions, counts and rules. The concept,
  domain labels (`nostr-pq-v1/pq-id`, etc.), `VERSION_TAG`, and reason code strings
  (`bad_pq_id_tag`, `multiple_pq_id_tags`, `pqsig_without_pq_id`) stay unchanged. Legacy `pq_id`
  tags are no longer recognized (no compatibility path).
- **Alternatives:** keep `pq_id` and rely on `authors: [home]` only; support both `Q` and
  `pq_id` during a transition.
- **Why:** NIP-01 relays index single-letter tags, so `{"#Q": [pq_id]}` finds an identity's
  tagged events from every device and `{"kinds": [10203], "#Q": [pq_id]}` finds its key-states
  whichever key hosts them (even after a thief overwrites the home slot). Nothing is deployed
  yet (D-031), so a clean break avoids a compatibility branch.
- **Cost:** every signed event's bytes change (4 bytes smaller), so all event vectors are
  regenerated.

### D-044 · Persistent binding rule replaces `home_seen` (v0.5)
- **Picked** (XX.md; supersedes D-036's `home_seen` flag and extends D-040): a **home copy** of
  `X` under `k` is any §9.1-valid key-state of `X`, of any `(root_epoch, seq)`, with
  `pubkey == home == k` (recorded before S2–S5, so copies of older, forked, or
  revocation-dropping states count). A secp256k1 key `k` is **bound** to `X` when (1) the
  verifier holds a home copy of `X` under `k` (and after `sunset[schnorr-secp256k1]`, one
  `anchored_before` the sunset), and (2) `X`'s current state `C` still names `k` as `home` or as
  a `schnorr-secp256k1` hot entry of any status. Attribution rule 2 applies when `E.pubkey` is
  bound to `X` and listed in `C` as a `schnorr-secp256k1` hot key. `resolve(k)` returns `X` if
  `k` is bound to `X`, or `k` itself otherwise (an off-curve `k` is already a `pq_id`).
- **Alternatives:** v0.3/v0.4 `home_seen` on the current state's `home` only.
- **Why:** under v0.4, once an owner revoked a stolen npub and moved `home` to a new key, the
  old npub's untagged events flipped to `not_pq` and looked like an ordinary account. Keeping
  the binding for as long as `C` names `k` ensures revocations survive moving home, while
  allowing an owner to release a key on purpose by moving home and dropping its `retired` entry.
- **Cost:** `home-copy-of-fork`, `home-copy-of-older-state`, and `home-copy-dropping-revocation`
  now bind `k` (any valid home copy proves `k`'s consent to `X`, even if S3–S5 don't adopt it).

### D-045 · Conflicting claims go to the earliest claim time; conflicts are exposed (v0.5)
- **Picked** (XX.md; supersedes D-035/D-040's smallest-`pq_id`-only tie-break): when multiple
  identities meet both binding conditions for `k`, `k` is bound to the one with the smallest
  `(claim_time(X, k), pq_id)`, where `claim_time(X, k)` is the minimum of `anchor_time(S)` and
  `first_received_at(S)` across all recorded home copies `S` of `X` under `k`. Verifiers MUST
  expose whether a conflict exists (`conflict: bool` on both `resolve(k)` and rule-2 daily
  verification) so clients can warn. Verifiers MUST keep the earliest claim time per `(pq_id, k)`
  rather than discarding copies once any one is anchored before the sunset.
- **Alternatives:** smallest `pq_id` alone (v0.4).
- **Why:** a thief holding a stolen npub can publish a real home copy for their own identity and
  grind a smaller `pq_id` in ~2 tries. Earliest claim time lets an owner's anchored (or earlier
  received) genesis home copy beat a later thief regardless of `pq_id`.
- **Cost:** the oracle must return a timestamp rather than a boolean (D-046), and trackers must
  record `first_received_at` for each key-state offered.

### D-046 · Oracle returns anchor time; verifier's own receipt record counts as an anchor (v0.5)
- **Picked** (XX.md; extends D-040): the history oracle exposes `anchor_time(E) -> Option<u64>`
  (earliest Bitcoin block time of a valid NIP-03 v2 OTS attestation). `anchored_before(E, t)` is
  true iff `anchor_time(E) < t` OR this verifier itself received `E` strictly before `t` by its
  own clock and recorded it. Never use `created_at` or another party's claim. Both `offer`
  (key-states) and `verify_daily` (optional) take a `received_at` timestamp; in vectors, an
  omitted receipt time defaults to `now`.
- **Alternatives:** OTS-only boolean oracle `anchored_before(E, t) -> bool` (v0.4).
- **Why:** ordering conflicting claims (D-045) requires comparing claim times, not just checking
  against a threshold; and a client or relay that already received an event before its key was
  revoked (or before sunset) doesn't need OpenTimestamps to keep trusting it.
- **Cost:** verifiers that want local receipt-time protection for historical events must persist
  first-seen times; write-policy plugins without access to the relay's event store can only
  record receipt times for events they have seen themselves.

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

### M3-017 · v0.3 rule 2 lets any identity claim any npub's untagged events (spec error, security)
- **Spec (v0.3 §10.1 rule 2, D-036):** an untagged event is attributed to `X` if `E.pubkey` is
  the `home` of `X`'s current state and is listed there as a Schnorr `hot` entry. "It depends
  only on the current state."
- **Implemented:** as written. The vectors agree, and `ts/` does not deviate.
- **Problem:** the state is signed by `X`'s root, not by the npub. A key-state's outer `pubkey`
  carries no authority, and a mirror may be published under any key. So Mallory can publish a
  valid state of her own identity naming Alice's npub `N` as `home` and as an active Schnorr hot
  key. Every verifier that has seen it then attributes all of Alice's untagged events to
  Mallory's `pq_id` as `valid`. Alice's key never signed anything for this. I reproduced it
  against `ts/` with a fresh identity and a stranger's key: `accepted`, then `valid`, attributed
  to Mallory.
  - If Alice has her own identity, the smallest-`pq_id` tie-break still hands her events to
    Mallory, because Mallory can regenerate roots until her `pq_id` is smaller (about two tries).
  - v0.2 required `N` to host a copy (its outer `sig`), which was exactly `N`'s consent.
  - §7.6 "Bindings" still defines the home binding as named by `home` *and* hosting a copy. v0.3
    rule 2 drops the second half, so the two sections now disagree.
- **Kind:** spec error (a security regression from v0.2), not a vector bug.
- **Changed:** nothing in `ts/`.
- **Suggest:** keep "through `home` only", but require home's consent. For example, rule 2
  applies only if the verifier has seen a copy of `C` whose outer `pubkey` is `C.home`: one
  boolean per current state, reset on accept and set when the home copy arrives. That copy is
  the canonical one clients fetch first anyway. Add a vector where a state naming `N` as home
  arrives only under another key and an untagged `N` event gives `not_pq`.
- **Resolution (v0.3, before release):** adopted as suggested: a `home_seen` flag (§9.2), set
  when a copy of `C` arrives under `C.home` (on accept or as a duplicate), required by rule 2
  (§10.1). New daily cases: `home-copy-not-seen`, `home-copy-seen-as-duplicate`,
  `newer-state-only-mirrored`, `foreign-identity-revokes-home`,
  `foreign-identity-loses-to-consented`. Removing the flag from the reference fails them.

### M3-018 · v0.3 vector gaps found by mutation
- **Rule 2's Schnorr-hot-entry condition is never decisive.** Deleting it (attributing any
  untagged event signed by a tracked `home`) still passes all daily vectors. Every key-state in
  `daily.json` lists its home as a hot key. **Suggest:** a PQ-native state whose home
  (`Host_0`) is not a hot entry, with an untagged home event expecting `not_pq`.
- **Recommended-order gap:** moving `bad_hot_pk` after `hot_not_sorted` passes all vectors. Since
  D-037 makes order RECOMMENDED, this is not a conformance gap. It is the one adjacent pair in
  §9.1 step 4 that no `order-*` case pins.
- **Caught:** the other v0.3 mutations, i.e. dropping the home check in rule 2, dropping
  `pqsig_key_classical`, accepting `ks` tags with extra elements, and non-strict `key_id` sorting.
  Parsing `rootsig` with a fixed length instead of the root's algorithm can't be tested while
  only one root algorithm exists.
- **Resolution (v0.3):** new daily case `home-not-hot-untagged` (state `A-home-unlisted`) and
  keystate case `order-hot-pk-before-sorted`.

### M3-019 · "Accept/reject is normative" vs advisory strict JSON
- **Spec (v0.3 §9.1, D-037):** "Whether `S` is accepted or rejected is normative", but step 1's
  strictness is a SHOULD and those vectors are advisory. So acceptance is *not* normative for
  those inputs, and the text doesn't carve them out. The same applies to the normative daily
  outcome class, and to relay R1.
- **Divergence:** some of the advisory items change this spec's own semantics, not just JSON
  spelling:
  - `created_at > MAX_INT` contradicts §0 ("upper bound on every decimal integer in this
    spec"). A JS verifier serializes `2⁵³+1` as `2⁵³`, so a lenient JS verifier and a lenient
    u64 verifier compute different `id`s and reach different outcomes for the same event.
  - `kind > 65535` is outside NIP-01.
  - An empty tag `[]` leaves §9.1 3.1 and §10.2 step 2 (which read the tag name) undefined.
  - Duplicate keys are the differential-parsing case from M3-006.
- **Implemented:** strict, as before. Every advisory vector is asserted with its code and labelled
  `[advisory]` in the test name.
- **Kind:** spec underspecification.
- **Changed:** nothing. **Suggest:**
  - Keep the range and shape bounds normative: `created_at ≤ MAX_INT`, `kind ≤ 65535`, non-empty
    tags, no unpaired surrogates. They affect this spec's arithmetic and parsing.
  - Leave only pure spelling advisory: unknown keys, number syntax, and possibly duplicate keys.
  - State explicitly that the accept/reject rule excludes inputs whose only fault is advisory.
- **Resolution (v0.3):** adopted. §9.1 step 1 makes the bounds, non-empty tags and surrogates
  normative; only spelling is advisory. `empty-tag`, `lone-surrogate`, `created-at-above-max-int`
  and `kind-above-65535` lose the advisory flag (6 advisory cases remain). D-037 updated.

### M3-020 · Small stale or inconsistent text after v0.3
- §9.2 S1 now says the result is `rejected` (with the §9.1 code). `vectors/README.md`
  (`keystate-sequence.json`) still lists `rejected:<code>`, and the sequence vectors assert the
  full string. `ts/` keeps asserting it. The README could say the code part is recommended.
- §7.5 says a rotation adds "~110 bytes", but §13 still says "about 120 bytes".
- With `key_id` no longer on the wire, two distinct hot keys whose computed `key_id`s collide
  can't appear in one state (`hot_not_sorted`). There is no producer rule for this, e.g. "if a
  new hot key's `key_id` collides, generate another". It's negligible (≈ 2⁻⁴⁶ for 512 keys), but
  it is a one-liner in §4.2 or §12.
- **Kind:** documentation. **Changed:** nothing.
- **Resolution (v0.3):** `vectors/README.md` says the code after `rejected:` is recommended;
  §7.5 and §13 now agree (about 125 bytes per rotation, measured from the tag); §7.4 tells a
  producer to generate another key on a `key_id` collision.

### M3-021 · `home_seen` mutations the vectors don't catch
- **Implemented (`ts/`):** as written. S2 and S5 set `home_seen = (S.pubkey == S.home)`. S4
  `duplicate` sets it if `S.pubkey == C.home`. Fork, downgrade, `revocation_dropped` and rejected
  candidates never touch it.
- **Mutation round:** 11 mutations of the `home_seen` logic, run against `daily.json` and
  `keystate-sequence.json`.
  - **Caught (6):**
    - a duplicate never sets the flag;
    - a newer state keeps the old flag instead of resetting;
    - a newer state always sets the flag;
    - the first accept always sets it;
    - the first accept never sets it;
    - rule 2 ignores the flag.
  - **Survived (5):**
    1. **Any `duplicate` sets `home_seen`, whatever its `pubkey`.** This is the important one: it
       re-opens M3-017. Mallory publishes her state under two keys of her own; the second copy is a
       `duplicate`, and a verifier with this bug attributes the victim's untagged events to her.
       Every vector that expects the flag to stay false has at most one non-home copy.
       **Suggest:** a daily case with `A-mirror` and then `A-host-S3`, both duplicates under
       non-home keys, and an untagged home event expecting `not_pq`; ideally the same for
       `M-claims-S0` under two keys.
    2. **On S2/S5, `home_seen` set when the outer `pubkey` is *any* Schnorr hot key of the state,
       not specifically `home`.** No case first-accepts a copy hosted by a non-home device hot key.
       **Suggest:** `A-host-S3` offered alone, then an untagged home event expecting `not_pq`.
    3–5. **A copy under the home key sets the flag on the `fork`, `ignored_downgrade` or
       `revocation_dropped` path.** The spec is clear that it doesn't (only copies of `C` count),
       but nothing tests it. Lower priority. A `newer-state-only-mirrored`-style case followed by a
       home copy of the *older* state, expecting `not_pq`, would pin the downgrade path, which is
       the realistic one.
- **Kind:** vector gaps. The spec text is unambiguous. **Changed:** nothing.

- **Resolution (v0.3):** new daily cases `two-mirrors-no-home-copy`, `hot-key-copy-is-not-home`,
  `home-copy-of-fork`, `home-copy-of-older-state`, `home-copy-dropping-revocation`,
  `foreign-identity-two-copies` and `moved-home-only-mirrored` (key-states `M-claims-S0-copy`,
  `A-unrevokes-S2`, `A-home-moved-mirror`). In the reference, "any duplicate sets the flag",
  "any hot-key host counts as home" and "carry the flag across a home change" each fail them.

### M3-022 · `home_seen` is per state, so a mirror-first update drops attribution (design note)
- **Spec:** §9.2 resets `home_seen` on every accept to whether that copy is the home copy. The
  vector `newer-state-only-mirrored` pins it.
- **Observation:** when the owner publishes `seq + 1` and a client happens to receive it from a
  mirror first (home relay slow or unreachable), the npub's untagged legacy events flip from
  `valid` to `not_pq` until the home copy arrives. Carrying the flag forward would be safe when
  `S.home == C.home` and `C` was home-consented:
  - the newer state is signed by the same identity's root, which the npub already consented to;
  - Mallory can't produce a newer state of someone else's identity.

  A home change (the theft-recovery case in §12) would still reset it.
- **Implemented:** as written (per-state reset). **Kind:** design trade-off, not an error; the
  strict reading is simpler to state and test. **Changed:** nothing. **Suggest:** consider
  carrying the flag forward when `home` is unchanged; otherwise leave as is and maybe note the
  flicker in §9.2.
- **Resolution (v0.3):** adopted. On S5, `home_seen` carries over when the new state names the
  same home (§9.2). `newer-state-only-mirrored` became `newer-state-mirrored-same-home`
  (`valid`); `moved-home-only-mirrored` pins the reset on a home change.

### M3-023 · S5 with a fresh home copy after a non-consented `C` is untested (vector gap)
- **Spec:** §9.2 S5 sets `home_seen` to "whether `S.pubkey` is its home, or the previous
  `home_seen` if `S` names the same home". `ts/` implements this as
  `isHomeCopy(S) || (C.home_seen && S.home == C.home)`.
- **Mutation:** replace it with the carry part only, `C.home_seen && S.home == C.home`, which
  ignores a newer state that arrives *as* the home copy. All vectors still pass. 13 of the 14
  `home_seen` mutations in this round are caught, including "carry regardless of a home change".
- **Consequence of the bug:** after a state was first seen only through mirrors, the npub's
  untagged events would stay `not_pq` even once a newer state arrives from home. The same holds
  after any home move, so after the §12 theft recovery the new home's untagged events would
  never be attributed.
- **Kind:** vector gap. **Changed:** nothing. **Suggest:**
  - offer `A-mirror` (flag false), then a newer state published under home, then an untagged
    home event expecting `valid`;
  - the home-move counterpart: `A-home-moved-mirror`'s state published under its new home.
- **Resolution (v0.3):** new daily cases `moved-home-copy` (key-state `A-home-moved`) and
  `newer-home-copy-after-mirror`. The carry-only mutation now fails in the reference.

### M3-024 · v0.4 post-sunset home binding: mutations the vectors don't catch
- **Implemented (`ts/`):** as written (§9.2 home copies, §10.1 rule 2 after the sunset, D-040).
  Every §9.1-valid candidate with `pubkey == its own home` is kept per identity (deduplicated by
  event `id`), whatever S2–S5 decide. After `sunset[schnorr-secp256k1]` (`now ≥ sunset`), rule 2
  also needs a kept copy with `pubkey == E.pubkey` and `anchored_before(copy, sunset)`. The
  anchor condition filters candidates *before* the smallest-`pq_id` tie-break.
- **Caught:** `≤` instead of `<`, rule off entirely, tie-break before the filter, keeping only the
  current home copy. For `hot_algs`: ignoring it, checking it after the length check, dropping
  the flags on `unsupported`, and letting it affect key-state validity.
- **Survived (all vectors pass):**
  1. **Any anchored home copy of `X` counts, whatever its `pubkey`.** This one matters. Mallory
     anchors a home copy of her own identity `M`, under her own home, before the sunset. After
     the sunset (secp256k1 presumed broken), she publishes a newer state of `M` naming victim
     `V` as home and as a Schnorr hot key, under `V` with a forged outer sig (`home_seen`). An
     implementation with this bug attributes `V`'s untagged notes to `M`. The spec text is
     clear ("published under `E.pubkey`"); only the vectors miss it.
     **Suggest:** a moved-home case. `A`'s old-home copy is anchored, the current state names a
     new home with no anchored copy, and an untagged new-home event after the sunset expects
     `not_pq`.
  2. **Home copies kept only on `accepted`.** No case has the only anchored home copy arrive as
     `ignored_downgrade`, `fork` or `revocation_dropped`. **Suggest:** offer `A-home-retired`,
     then `A` with `A`'s id anchored (a downgrade), expecting `valid_historical`.
  3. **Any copy kept, not only `pubkey == its own home`.** This differs only for an old-state copy
     published under the key that a *later* state names as home. Untested, and low priority.
  4. **`now > sunset` instead of `≥`.** No case has `now == sunset`. Low priority.
  5. **The rule triggered by any configured sunset** (e.g. one for `ml-dsa-44`). `pq-sunset-ignored`
     uses a tagged `pqsig` event. **Suggest:** an untagged home event with only a PQ sunset
     configured and no anchors, expecting `valid`.
- **Kind:** vector gaps. **Changed:** nothing.
- **Resolved (2026-12-11):** five daily vectors added (95 cases):
  `post-sunset-moved-home-not-anchored` and `-anchored` (survivor 1; checked by planting the
  mutation in Rust, which then fails it), `post-sunset-older-home-copy-offered-late` (2),
  `at-sunset-home-not-anchored` (4) and `pq-sunset-ignored-for-home-binding` (5). Survivor 3 is
  left untested: keeping extra copies can only matter for a copy under a key that a later state
  names as home, and rule 2 still requires `pubkey == E.pubkey` and an anchor of that copy.

### M3-025 · v0.4 underspecified points (minor)
- **Storing home copies.** "Keeps every §9.1-valid home copy, whatever S2–S5 decide" sets no
  bound, and each copy is about 42 KB. Hedged re-signing by the owner, or a root-plus-home thief
  producing forks, adds a distinct copy every time.
  - **Suggest:** "MAY discard a home copy once another kept copy with the same `home` is known
    to be anchored before the sunset, and MAY keep only a digest of copies it can't anchor".
  - Also note that the post-sunset check queries the oracle once per kept copy for every
    untagged event. `ts/` does that naively; a verifier would cache "this home is anchored
    before the sunset" per (identity, home).
- **`hot_algs` without the required two.** §2 says it "always includes" `schnorr-secp256k1` and
  `ml-dsa-44` but not what a verifier does with a config that omits them. `ts/` refuses the
  config: `new Verifier` throws.
- **`hot_algs` and `pqsig_key_classical`.** For a `pqsig` naming a Schnorr key, the classical
  check comes first, so a config without Schnorr verification could never reach `unsupported`
  for it. That is consistent with the order, but worth one sentence if `hot_algs` ever becomes
  more flexible.
- **Kind:** spec gaps (minor). **Changed:** nothing.
- **Resolved (2026-12-11), wording only:** wire §2 now says a `hot_algs` without the required two
  is a configuration error that implementations MAY refuse (`ts/` does). Wire §9.2 lets a verifier
  discard the other copies under a home key once one is known to be anchored, and cache that per
  `(pq_id, home)`. The `pqsig_key_classical` point needs nothing while `hot_algs` always holds
  Schnorr.
