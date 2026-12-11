# Feedback for XX.md (PR #2566)

Changes the architecture draft itself should make, found while writing the wire spec and
implementations. Each item names the XX.md passage, the problem, and a suggested fix.
Severity: **H** = a security claim or deployability claim is wrong as written; **M** = an
ambiguity that changes bytes or behavior; **L** = wording.

Status: this file was linked from PR #2566 on 2026-12-11, with F-001 and F-002 summarized
there. Items marked *(adopted in wire v0.2)* are
already how the wire spec works; XX.md should be brought in line.

## Root chain

### F-001 (H) · Pre-rotation protects only the first rotation *(adopted in wire v0.2)*
*XX: "a valid `root_epoch: 1` event signed by `Root_1` permanently supersedes and kills `Root_0`
everywhere"; "Any subsequent rotation (`Root_1 -> Root_2`) embeds each prior root's signed
`next_k` commitment."*
That claim holds for epoch 0 → 1, because `next_0` is fixed inside `pq_id`. For `j ≥ 1`, `next_j`
is authenticated only by `Root_j`'s own signatures. If `Root_j` leaks (for example, it is
placed in a signer that is later compromised), the thief can sign a different `next_j'` and
race to epoch `j+1` with a root of their own choosing. Verifiers that cached an epoch-`j` state
might detect the conflict; fresh verifiers see two valid epoch-`j+1` chains.
**Suggest:** pre-commit a hash chain of `N` standby roots at genesis
(`next_j = H(alg_{j+1}, pk_{j+1}, next_{j+1})`, `next_N` = terminal), with `pq_id` committing to
`next_0`. Every standby is then fixed by `pq_id`, and holding the current root never lets anyone
redirect a rotation. State the trade-off: the root algorithm sequence is fixed at genesis, which
limits root-algorithm agility to "make a new identity".

### F-003 (M) · Rotation receipts are unnecessary *(adopted in wire v0.2)*
*XX: "embeds the 1-step rotation receipt (… `next_1`, signed by `Root_1`)"; "embeds each prior
root's signed `next_k` commitment".*
With the hash chain from F-001, past commitments are recomputed from the revealed roots, so
no receipt signatures are needed. A state at epoch `e` carries `Root_0 … Root_{e−1}` (64 bytes
each), the current root, and `next_e`. That keeps every epoch at ~42 KB instead of adding ~40 KB
per rotation, which matters for F-002.
**Suggest:** replace the receipt text with "the key-state carries every past root public key;
verifiers hash the chain back to `pq_id`".

### F-019 (M) · `pq_id` formula changes with the chain
*XX: `pq_id = SHA-256("nostr-pq-id-v1" || nonce || alg_0 || Root_0_pk || next_root_commitment)`
where the commitment is `H(alg_1 || Root_1_pk)`.*
Under F-001 the commitment is `next_0`, which commits to the whole chain, not just `Root_1`.
The formula's shape is unchanged; its last input's definition changes.
**Suggest:** update the definition of the commitment and say the chain length is chosen at
genesis (the wire spec allows 1–16, default 10).

### F-018 (L) · Chain exhaustion and standby custody
An identity can rotate at most `N` times. After that, the only path is a new identity (or a
future extension where the last root signs a fresh chain). Separately: whoever holds `pq_seed`
(or the separate standby seed) holds every standby, so the custody discussion should say that
backing up the seed covers all future rotations, and that someone who wants recovery even from
seed theft should derive standbys from a second, separately stored seed.

### F-021 (M) · Forks, signer state, and when a fork clears
*XX: "two validly `rootsig`-signed states with the same `(root_epoch, seq)` but different content
… clients MUST surface a warning".*
XX doesn't say what happens next. A fork means the current root is in two hands. A later state
in the same epoch can't show which hand is the owner's; only a rotation to the next standby can.
Also, honest signers can cause a fork by re-signing after a crash.
**Suggest:** "signers MUST NOT sign two different states with the same `(root_epoch, seq)`;
re-publishing means re-sending the identical event. After a fork, clients keep warning until
they see a state with a higher `root_epoch`."

## Discovery and hosting

### F-007 (M) · Option (b) needs a discovery and binding rule
*XX Open Question 1(b).*
**Suggest:** the key-state names one **home** key under the root signature
(`["home", <pubkey>]`); the owner publishes every state under it; daily events carry
`["pq_id", <pq_id>, <home>]` as a lookup hint. Mirrors under other keys are optional. Home has
no signing authority of its own. An npub is bound to `pq_id` as home (named by `home` *and*
publishing a copy of the state under its own signature, which is its consent; if it is also a hot
key, its untagged events count) or as a device (listed as a hot key and signing events that carry
the `pq_id` tag). Without the consent half, anyone could publish an identity naming someone
else's npub as home and claim, or revoke, that npub's events. Copies under other keys bind nothing. For existing
users, home is their existing npub.

### F-020 (L) · A third derivation purpose
*XX: "Only two derivation purposes are defined: `root` and `kem`."*
Accounts with no existing npub need a home key. The wire spec derives it as
`derive(pq_seed, "host", k, "schnorr-secp256k1", 32)`. A classical key derived from the PQ seed is
harmless (the reverse direction is what XX forbids).
**Suggest:** list `host` as a third purpose, or say home keys for new accounts are generated
like hot keys.

### F-008 (M) · Home-slot squatting by a signer thief
*XX: "A compromised signer then leaks `Root_0` alone … the owner's `root_epoch 1` rotation supersedes everything the attacker published."*
Signer apps usually hold the `nsec` (the home key) as well. A thief with both can keep
re-publishing epoch-0 states with fresh `created_at` into the home slot on legacy relays. Those
win NIP-01 replacement over the owner's epoch-1 state, so a fresh client reading only that slot
sees epoch 0. Upgraded relays (monotonic `(root_epoch, seq)`), mirrors, `ks` and client caches
mitigate this; "supersedes" holds only for verifiers that see epoch 1.
**Suggest (author, 2026-12-10: accepted limitation, keep it short):** soften "supersedes
everything" to "supersedes it for every verifier that sees the rotated state", and recommend
that the recovery rotation also moves `home` to a fresh key. No further mitigation.

## Transcripts and encoding

### F-004 (M) · `rootsig` should not bind the outer `pubkey` *(adopted in wire v0.1)*
*XX: transcript "computed over the canonical event"; mptfire's construction serializes the outer `pubkey`.*
One state must be valid under the home key and every mirror. Binding the outer `pubkey` forces
one ~30 KB root signature per copy. Substituting `pq_id` for `pubkey` in the `rootsig`
transcript makes one signature valid for every copy, and it is already the Phase 3 form.
`pqsig` should keep binding the real `pubkey`.
**Suggest:** say so in "Non-Circular Signing Transcript".

### F-005 (M) · Fork detection must compare signed content, not event bytes *(adopted in wire v0.1)*
*XX: "two validly `rootsig`-signed states with the same `(root_epoch, seq)` but different content".*
"Content" needs a definition. Hedged SLH-DSA signing gives the same state a different `rootsig`
every time, and copies under different hosting keys differ in `pubkey`, `id` and `sig`.
**Suggest:** define fork as a different `rootsig` transcript digest.

### F-009 (M) · HKDF `info` and every commitment need one framing
*XX: `info = "{purpose}/{index}/{alg}"`; `SHA-256("nostr-pq-id-v1" || nonce || alg_0 || …)`.*
These are illustrative, but readers keep taking them literally.
**Suggest:** write them as framed tuples (`H(label, field, …)`) and point to the wire spec's
single length-prefix rule. Note the label strings will change (`nostr-pq-v1/*`).

### F-016 (L) · Encoding rule should be MUST, and name the variant
*XX: "SHOULD use standard base64".*
**Suggest:** MUST, RFC 4648 §4 with padding, canonical (reject whitespace and non-zero trailing
bits). With SHOULD, two compliant implementations can fail to interoperate.

### F-017 (L) · NIP-01 serialization edge cases
**Suggest:** a sentence noting that transcripts use the NIP-01 serialization as implemented by
`JSON.stringify` / `serde_json` (lowercase `\u00XX` for C0 controls), and that events with
unpaired surrogates are invalid.

## Hot keys and history

### F-006 (M) · Phase 1–2 PQ-signing devices still need a secp256k1 carrier key
*XX: "`ml-dsa-44` events carry `pqsig` … in addition to the normal outer `sig`"; `hot_min` forbids active classical keys.*
After `hot_min`, the outer `sig` comes from a secp256k1 key that has no authority and is not an
active hot key. XX should say that, and that a bad `pqsig` must never fall back to judging the
event by its outer signature (otherwise a forger of secp256k1 downgrades the event).
**Suggest (author agreed 2026-12-10):** call it a carrier key, and recommend each device keep
using its former Schnorr hot key as carrier, so legacy clients see no change of npub. Not the
home key.

### F-010 (M) · `exp` bound and timestamps need a reference time
*XX: "MUST be ≤ 12 months from authorization".*
The only root-signed authorization time is the key-state's `created_at`.
**Suggest (author agreed 2026-12-10):** "`exp − created_at` ≤ 366 days". Also require
`retired_at` / `revoked_at` ≤ `created_at`.

### F-012 (M) · History rule: say when anchors are needed, and separate invalid from unverified
*XX History Verification Rule mentions only classical keys.*
**Suggest:** let `T_end` = min(`exp`, `retired_at`, `revoked_at`, sunset). For any event:
`created_at ≥ T_end` → invalid. For a key that is no longer live, require an anchor before
`T_end` only where there is reason for doubt (the key is revoked, or is classical and past
sunset); otherwise the event is historically valid without one. Requiring anchors for every
expired key would make nearly all of today's history unverified. Unanchored events in the
doubtful cases are unverified, not invalid. Owners moving to PQ-only out of fear for secp256k1
should revoke, not retire, their classical keys.

### F-013 (L) · `hot_min` needs no separate time
*XX: "classical-key events whose verifiable creation postdates the `hot_min` state MUST be rejected".*
Because a `hot_min` state can't contain active classical keys, each classical key already
carries `retired_at` / `revoked_at`, and the normal `T_end` rule enforces this. Reword to that.

### F-014 (L) · "first Hot Signing Key entry"
*XX: "the user's existing `npub` becomes the **first Hot Signing Key entry**".*
In a canonical encoding, hot entries are sorted (by `key_id`), so "first" means nothing.
**Suggest:** "is listed as a Hot Signing Key" (and, under F-007, "is the home key").

### F-015 (L) · Revoked keys must stay revoked across states
*XX: revoked keys "MUST remain in the key-state event".*
**Suggest:** add "and MUST NOT return to `active` or `retired` in a later state; verifiers holding
an earlier state reject one that drops or un-revokes a key."

### F-011 (L) · Drop `10203` from the `pqsig` priority list
*XX Phase 2.1 lists `kind: 10203` among events to attach `pqsig` to.*
The key-state is already PQ-authenticated by `rootsig`; a `pqsig` adds 3 KB and a second
verification path. The wire spec forbids it.

## Deployment

### F-022 (M) · Root signature: correct the timings, and say what the size costs
*XX: "Used only a few times a year, so ~0.5–1.2 s native sign (~1.5–2 ms verify) and ~40 KB
signature are negligible."*
Measured (`bench/RESULTS.md`, RustCrypto `slh-dsa` 0.2.0 and noble 0.8.0): SLH-DSA-SHA2-256s
signs in 141 ms natively (M4 Max), 0.5–0.7 s in a desktop browser and 0.8–1.1 s in Safari on an
iPhone 16e. It verifies in 0.2 ms natively and 0.75–1.3 ms in either browser. XX's "native"
range matches a browser or phone, so the timings are better than XX says. (A browser without a
JIT, such as Safari in Lockdown Mode, is 20–100× slower: 16–74 s to sign.) The size is the
part that isn't negligible. `rootsig` is 94% of every key-state, so:
- a client meeting 1,000 new authors fetches 42 MB of key-states;
- on a default strfry (64 KiB), a key-state has room for only 13 ML-DSA-44 hot keys.

For comparison, SLH-DSA-SHA2-128s (NIST Category 1, against Category 5 for 256s), measured the
same way:

| | 256s | 128s |
| --- | ---: | ---: |
| Signature | 29,792 B (39.7 KB base64) | 7,856 B (10.5 KB base64) |
| Base key-state (computed) | 42.2 KB | 12.9 KB |
| ML-DSA-44 hot keys on default strfry | 13 | 29 |
| Sign: native / Chrome WASM / iPhone JS | 141 ms / 537 ms / 838 ms | 81 ms / 347 ms / 356 ms |
| Verify: native / Chrome WASM / iPhone JS | 0.20 / 0.75 / 1.06 ms | 0.08 / 0.35 / 0.36 ms |

128s cuts the size by 3.3× but signs only 1.5–2.4× faster, so it trades security margin for
bandwidth, not speed. The root is long-lived and rarely used, which argues for the margin.
**Suggest:** replace the timing claim with measured figures. Then either keep 256s with its
reason stated (Category 5 to match the 256-bit seed, over a 3× smaller state), or consider
128s. This is the author's call; the wire spec keeps 256s. The size math on the same page is
also slightly off: a Schnorr hot key adds 97 bytes, not ~150, so 30 Schnorr devices come to
45.0 KB rather than 46.5 KB.

### F-002 (H) · Relay size assumptions are off for strfry's defaults
*XX: "~2.5% of a 2 MiB relay event limit"; "targeting ≥ 2 MiB relay event limits across the network"; "30 devices ≈ 96 KB" for `ml-dsa-44`.*
strfry's default `events.maxEventSize` is 65,536 bytes (`golpe.yaml`, `strfry.conf`, commit
`4cd3cf6`); wok's is 1 MiB. On a default strfry, a key-state fits 13 `ml-dsa-44` hot keys (measured, `bench/RESULTS.md`).
With receipts as XX describes them, any state past epoch 0 (two SLH-DSA-256s signatures,
~80 KB) would be rejected; the hash chain (F-001, F-003) avoids that.
strfry's `maxTagValSize = 1024` applies only to single-letter tag names, so the
multi-letter `rootsig` tag is fine.
**Suggest (author agreed 2026-12-10):** state a normative floor: relays supporting this NIP
MUST accept events of at least 1 MiB (and WebSocket messages large enough to carry them).
Replace the "2 MiB" framing with that, quote real defaults (strfry 64 KiB, so operators must
raise it; wok 1 MiB; see `bench/RESULTS.md` once M5 lands), and note that key or signature
payloads must never go in single-letter tags. A maximal key-state (512 ML-DSA-44 hot keys) is
about 960 KB, under the floor.
