# Feedback for XX.md (PR #2566): closed

This file listed 22 changes (F-001 to F-022) that the architecture draft should make, found
while writing the wire spec and the two implementations. It was linked from PR #2566 on
2026-12-11. All 22 were applied to XX.md in commit `ffe9d92` ("NIP-XX: align with wire spec
v0.3 and implementation feedback"), and wire v0.4 is synced to that draft. XX.md is now the
normative overview, and [`wire-draft.md`](wire-draft.md) pins its bytes and tests.

The original text is in this repo's git history. Where each item landed in XX.md:

| Items | Where it landed in XX.md |
| --- | --- |
| F-001, F-003, F-019 | Identity → Standby root chain, `pq_id`, Checking an identity; Tags (`past_root`) |
| F-018 | `derive()` (standby seed, custody); Open Questions #4 |
| F-021 | Signing Transcripts → Signer state; Accepting states (S4, taint) |
| F-007 | Home, mirrors and bindings; Attribution (`home_seen`, v0.3 form) |
| F-020 | `derive()` table (`Host_k` as a third purpose) |
| F-008 | Limitations → Home-slot squatting; Producing States → rotation moves `home` |
| F-004, F-005 | Signing Transcripts (subject `pq_id`, state digest) |
| F-009, F-016, F-017 | Framing; Encodings |
| F-006 | Daily Events → Carrier keys; `pqsig` path, no fallback to Schnorr |
| F-010, F-013, F-015 | Hot keys; Expiry, Renewal and Sunset |
| F-012 | Verifying an event, step 5 |
| F-014 | Hot keys (npub listed as a hot key, normally also home) |
| F-011 | Phase 2 step 2; key-state MUST NOT carry `pqsig` |
| F-002 | Relays → size floor and default-limits table |
| F-022 | Kept SLH-DSA-SHA2-256s; measured timings and sizes; the 128s comparison stays in [`bench/RESULTS.md`](../bench/RESULTS.md) |

New disagreements between XX.md and the wire spec go in
[`xx-consistency.md`](xx-consistency.md), not here.
