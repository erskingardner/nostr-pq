# XX.md and wire v0.4: consistency check

Checked 2026-12-11: XX.md at `75fada3` (branch `post-quantum-rotatable-identities`) against
[`wire-draft.md`](wire-draft.md) v0.4. XX.md is the normative overview; the wire spec pins its
bytes and tests.

**No contradictions found.** Five suggestions for XX.md came out of the check. All five were
applied in XX.md `86b8ce5` ("NIP-XX: settle consistency notes against wire v0.4"), and the wire
spec matches each one:

| Suggestion | XX.md (`86b8ce5`) | Wire v0.4 |
| --- | --- | --- |
| 1. Measured ML-DSA-65/87 sizes and timings | Algorithms → Hot keys; Key-State Event → Sizes; Daily Events | §13; `bench/RESULTS.md` |
| 2. Verifiers keep every valid home copy, adopted or not | Verifying a Key-State → Accepting states | §9.2 |
| 3. The tie-break covers only identities meeting every condition | Attribution, rule 2 sub-bullet | §10.1 rule 2 |
| 4. Anchor the first state under a new home | Home, mirrors and bindings → Moving home; OpenTimestamps anchoring | §7.6 Moving home; §12 (added after `86b8ce5`) |
| 5. What dropping a retired entry costs | Key-State Event → Hot keys | §7.4 |

No bytes or verifier behavior changed: item 4 is advice to owners. The vector
`post-sunset-moved-home-not-anchored` shows its consequence.

New disagreements between XX.md and the wire spec go here.
