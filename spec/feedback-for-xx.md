# Feedback for XX.md (PR #2566)

Changes the architecture draft itself should make, found while writing the wire spec and
implementations. Each item names the XX.md passage, the problem, and a suggested fix.
Severity: **H** = a security claim or deployability claim is wrong as written; **M** = an
ambiguity that changes bytes or behavior; **L** = wording.

Status: none of these has been sent upstream yet.

## From M1 (wire-draft v0.1)

### F-001 (H) · Pre-rotation protects only the first rotation
*XX: "a valid `root_epoch: 1` event signed by `Root_1` permanently supersedes and kills `Root_0`
everywhere"; "Any subsequent rotation (`Root_1 -> Root_2`) embeds each prior root's signed
`next_k` commitment."*
That claim holds for epoch 0 → 1, because `next_0` is fixed inside `pq_id`. For `j ≥ 1`, `next_j`
is authenticated only by `Root_j`'s own signatures. If `Root_j` leaks (for example, it is
placed in a signer that is later compromised), the thief can sign a different `next_j'` and
race to epoch `j+1` with a root of their own choosing. Verifiers that cached an epoch-`j` state
detect the conflict; fresh verifiers see two valid epoch-`j+1` chains (a fork).
**Suggest:** state the limitation; say `Root_j` (`j ≥ 1`) needs the same custody as `pq_seed`
until `Root_{j+1}` is used; require cached verifiers to treat committed `next_j` as immutable
(wire D-023). Optionally mention hash-chained multi-step pre-commitment as an alternative that
trades away algorithm agility.

### F-002 (H) · Relay size assumptions are off for strfry's defaults
*XX: "~2.5% of a 2 MiB relay event limit"; "targeting ≥ 2 MiB relay event limits across the network"; "30 devices ≈ 96 KB" for `ml-dsa-44`.*
strfry's default `events.maxEventSize` is 65,536 bytes (`golpe.yaml`, `strfry.conf`, commit
`4cd3cf6`); wok's is 1 MiB. On a default strfry, a key-state fits about 12 `ml-dsa-44` hot keys,
and any state carrying two SLH-DSA-256s signatures (~80 KB) is rejected.
strfry's `maxTagValSize = 1024` applies only to single-letter tag names, so the
multi-letter `rootsig` tag is fine.
**Suggest:** quote real defaults (see `bench/RESULTS.md` once M5 lands); note that key or
signature payloads must never go in single-letter tags; drop the "2 MiB" framing or call it a
requirement on upgraded relays.

### F-003 (M) · Rotation receipt for the current epoch is redundant and costs ~40 KB
*XX: "embeds the 1-step rotation receipt (… `next_1`, signed by `Root_1`)".*
At epoch `e`, `rootsig` (by `Root_e`) already signs `next_root`. A separate `Root_e` receipt
duplicates it and pushes epoch-1 states past 64 KiB.
**Suggest:** "for each epoch `j` from 1 to `root_epoch − 1`, a receipt signed by `Root_j`
committing `next_j`; the current epoch's commitment is covered by `rootsig`". Also say the state
must carry the genesis root `(alg_0, Root_0_pk)` after rotation, since `pq_id`'s preimage
needs it.

### F-004 (M) · `rootsig` should not bind the outer `pubkey`
*XX: transcript "computed over the canonical event"; mptfire's construction serializes the outer `pubkey`.*
Under option (b), and under "host anywhere", one state must be valid under many outer keys.
Binding the outer `pubkey` forces one ~30 KB root signature per hosting key. Substituting
`pq_id` for `pubkey` in the `rootsig` transcript makes one signature valid for every copy, and
it is already the Phase 3 form. `pqsig` should keep binding the real `pubkey`.
**Suggest:** say so in "Non-Circular Signing Transcript".

### F-005 (M) · Fork detection must compare signed content, not event bytes
*XX: "two validly `rootsig`-signed states with the same `(root_epoch, seq)` but different content".*
"Content" needs a definition. Hedged SLH-DSA signing gives the same state a different `rootsig`
every time, and copies under different hosting keys differ in `pubkey`, `id` and `sig`.
**Suggest:** define fork as a different `rootsig` transcript digest.

### F-006 (M) · Phase 1–2 PQ-signing devices still need a secp256k1 carrier key
*XX: "`ml-dsa-44` events carry `pqsig` … in addition to the normal outer `sig`"; `hot_min` forbids active classical keys.*
After `hot_min`, the outer `sig` comes from a secp256k1 key that has no authority and is not a
hot key. XX should say that, and that a bad `pqsig` must never fall back to judging the event
by its outer signature (otherwise stripping `pqsig` downgrades it).

### F-007 (M) · Option (b) needs a discovery and binding rule
*XX Open Question 1(b).*
**Suggest:** key-states may be hosted under any pubkey (content is root-authenticated); every
signing key hosts a copy; an npub is *bound* to `pq_id` only when it is listed as a hot key
**and** hosts a copy (its consent). Note the N-copies storage cost.

### F-008 (M) · Legacy-slot squatting by a signer thief
*XX: "A compromised signer then leaks `Root_0` alone … the owner's `root_epoch 1` rotation supersedes everything the attacker published."*
Signer apps usually hold the `nsec` as well. A thief with both can keep re-publishing epoch-0
states with fresh `created_at` into the npub's replaceable slot on legacy relays. Those win
NIP-01 replacement over the owner's epoch-1 state, so a fresh client reading only that slot sees
epoch 0. Upgraded relays (monotonic `(root_epoch, seq)`), mirrors under other keys, and `ks`
mitigate this. "Supersedes" holds only for verifiers that see epoch 1.
**Suggest:** say so, and recommend publishing post-rotation states under non-compromised device
keys as well.

### F-009 (M) · HKDF `info` and every commitment need one framing
*XX: `info = "{purpose}/{index}/{alg}"`; `SHA-256("nostr-pq-id-v1" || nonce || alg_0 || …)`.*
These are illustrative, but readers keep taking them literally.
**Suggest:** write them as framed tuples (`H(label, field, …)`) and point to the wire spec's
single length-prefix rule. Note the label strings will change (`nostr-pq-v1/*`).

### F-010 (M) · `exp` bound and timestamps need a reference time
*XX: "MUST be ≤ 12 months from authorization".*
The only root-signed authorization time is the key-state's `created_at`.
**Suggest:** "`exp − created_at` ≤ 366 days". Also require `retired_at` / `revoked_at` ≤ `created_at`.

### F-011 (L) · Drop `10203` from the `pqsig` priority list
*XX Phase 2.1 lists `kind: 10203` among events to attach `pqsig` to.*
The key-state is already PQ-authenticated by `rootsig`; a `pqsig` adds 3 KB and a second
verification path. The wire spec forbids it.

### F-012 (M) · History rule should cover PQ and retired keys, and separate invalid from unverified
*XX History Verification Rule mentions only classical keys.*
**Suggest:** for every non-live key: `created_at ≥ T_end` → invalid; else verified only if
anchored before `T_end`, otherwise unverified. `T_end` = min(`exp`, `retired_at`, `revoked_at`,
sunset).

### F-013 (L) · `hot_min` needs no separate time
*XX: "classical-key events whose verifiable creation postdates the `hot_min` state MUST be rejected".*
Because a `hot_min` state can't contain active classical keys, each classical key already
carries `retired_at` / `revoked_at`, and the normal `T_end` rule enforces this. Reword to that.

### F-014 (L) · "first Hot Signing Key entry"
*XX: "the user's existing `npub` becomes the **first Hot Signing Key entry**".*
In a canonical encoding, hot entries are sorted (by `key_id`), so "first" means nothing.
**Suggest:** "is listed as a Hot Signing Key".

### F-015 (L) · Revoked keys must stay revoked across states
*XX: revoked keys "MUST remain in the key-state event".*
**Suggest:** add "and MUST NOT return to `active` or `retired` in a later state; verifiers holding
an earlier state reject one that drops or un-revokes a key."

### F-016 (L) · Encoding rule should be MUST, and name the variant
*XX: "SHOULD use standard base64".*
**Suggest:** MUST, RFC 4648 §4 with padding, canonical (reject whitespace and non-zero trailing
bits). With SHOULD, two compliant implementations can fail to interoperate.

### F-017 (L) · NIP-01 serialization edge cases
**Suggest:** a sentence noting that transcripts use the NIP-01 serialization as implemented by
`JSON.stringify` / `serde_json` (lowercase `\u00XX` for C0 controls), and that events with
unpaired surrogates are invalid.

### F-018 (L) · Losing the `Root_{e+1}` backup ends rotation ability
Since committed `next_e` can't safely change mid-epoch (F-001), an owner who loses the
standby root can never rotate again. That's worth stating in the custody discussion.
