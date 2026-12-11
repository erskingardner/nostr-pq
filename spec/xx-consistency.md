# XX.md and wire v0.4: consistency check

Checked 2026-12-11: XX.md at `75fada3` (branch `post-quantum-rotatable-identities`) against
[`wire-draft.md`](wire-draft.md) v0.4. XX.md is the normative overview; the wire spec pins its
bytes and tests.

**No contradictions found.** Algorithms and lengths, optional-algorithm handling and the
`unsupported` check order, no size cap, the post-sunset anchor rule, the relay policy, `hot_min`,
the retired-entry rule and the measured numbers all agree. The items below are suggestions for
XX.md. None changes bytes, and the wire spec already does what each one suggests, except item 4.

1. **Exact sizes for ML-DSA-65 and ML-DSA-87** (Key-State Event → Sizes; Algorithms → Hot keys).
   These are now measured (`bench/RESULTS.md`). A hot entry is 2,636 bytes (ML-DSA-65) and
   3,488 (ML-DSA-87), where XX.md says "about 2,640" and "about 3,490". 512 keys at epoch 16 come
   to 1,393,771 bytes (ML-DSA-65) and 1,829,995 (ML-DSA-87). A `pqsig` note is 4,931 bytes
   (ML-DSA-65) or 6,691 (ML-DSA-87). Native timings: ML-DSA-65 signs in 229 µs and verifies in
   63 µs; ML-DSA-87 signs in 251 µs and verifies in 101 µs.
2. **What the verifier keeps** (Verifying a Key-State → Accepting states). The per-`pq_id`
   record lists `C`, the taint and `home_seen`. The post-sunset part of Attribution rule 2 also
   needs every valid copy of any state of `X` published under its home key, including copies
   that S3–S5 don't adopt (an older `seq`, a fork, or one that dropped a revocation), so their
   attestations can be checked. Wire §9.2 says so. Suggest one sentence there.
3. **The tie-break covers only identities meeting every condition** (Attribution, rule 2).
   "If several identities qualify" sits before the post-sunset sub-bullet. Read as a whole,
   rule 2 includes the sub-bullet, but a reader could apply the smallest-`pq_id` choice first.
   Suggest moving that sentence after the sub-bullet, or adding "(including, after the sunset,
   the anchor)". The vector `post-sunset-forged-home-copy` depends on this reading.
4. **Moving home after the sunset date is set** (Home, mirrors and bindings → Moving home;
   OpenTimestamps anchoring). The anchor must be of a copy under the key in question. Anchoring
   the first state covers the first home only. After a move, the new home's untagged events
   lose attribution at the sunset unless a copy under the new home is anchored before it.
   Suggest: "Owners SHOULD also anchor the first state published under a new home." Neither
   XX.md nor the wire spec says this today, so it isn't in the vectors.
5. **The consequence of dropping a retired entry** (Hot keys). XX.md says retired entries
   SHOULD stay and MAY be dropped. Wire §7.4 spells out what dropping one does: its old events
   become `invalid` (`unknown_key_id` for a `pqsig`, `not_authorized` for a Schnorr event), and
   a dropped home key's untagged events become `not_pq`. A clause in XX.md would tell owners
   what they give up.
