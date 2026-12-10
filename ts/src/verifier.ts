// §9.2 Stateful acceptance of key-states (current state, forks/taint, revocations, home_seen).
// §10 daily-event verification is in daily.ts and exposed here as `verifyDaily`.
import { type Config } from './constants.ts';
import { bytesEqual, toHex } from './encoding.ts';
import { SCHNORR } from './algs.ts';
import { validateKeyState, type KeyState, type KeyStateCode } from './keystate.ts';
import { verifyDaily, type AnchoredBefore, type DailyResult } from './daily.ts';

export type AcceptResult =
  | 'accepted' | 'duplicate' | 'fork' | 'ignored_downgrade' | 'revocation_dropped' | `rejected:${KeyStateCode}`;

export interface IdentityRecord {
  current: KeyState;
  /** Some copy of `current` was published under its own home key (§9.2): the home key's consent. */
  homeSeen: boolean;
  /** The tainted epoch marker, or null. */
  taintedEpoch: number | null;
  /** States that conflicted with `current` at the same (root_epoch, seq), kept as evidence. */
  forkEvidence: KeyState[];
}

/** Lexicographic (root_epoch, seq) comparison. */
export function compareVersion(a: { rootEpoch: number; seq: number }, b: { rootEpoch: number; seq: number }): number {
  return a.rootEpoch !== b.rootEpoch ? Math.sign(a.rootEpoch - b.rootEpoch) : Math.sign(a.seq - b.seq);
}

/** Is this copy published under the home key its state names? */
const isHomeCopy = (S: KeyState): boolean => S.event.pubkey === toHex(S.home);

export class Verifier {
  readonly config: Config;
  /** Per pq_id (hex). */
  readonly records = new Map<string, IdentityRecord>();

  constructor(config: Config) {
    this.config = config;
  }

  /** S1–S5 for one candidate key-state (raw JSON text or parsed object). */
  offerKeyState(input: unknown): AcceptResult {
    const v = validateKeyState(input, this.config); // S1
    if (!v.ok) return `rejected:${v.code}`;
    const S = v.state;
    const id = toHex(S.pqId);
    const rec = this.records.get(id);
    if (!rec) { // S2
      this.records.set(id, { current: S, homeSeen: isHomeCopy(S), taintedEpoch: null, forkEvidence: [] });
      return 'accepted';
    }
    const C = rec.current;
    const cmp = compareVersion(S, C);
    if (cmp < 0) return 'ignored_downgrade'; // S3
    if (cmp === 0) { // S4
      if (bytesEqual(S.digest, C.digest)) {
        if (S.event.pubkey === toHex(C.home)) rec.homeSeen = true;
        return 'duplicate';
      }
      rec.taintedEpoch = C.rootEpoch;
      rec.forkEvidence.push(S);
      return 'fork';
    }
    // S5
    for (const r of C.hot.filter((h) => h.status === 'revoked')) {
      const kept = S.hot.some((h) => h.status === 'revoked' && h.alg === r.alg && bytesEqual(h.pk, r.pk) && h.time! <= r.time!);
      if (!kept) return 'revocation_dropped';
    }
    // Carry home_seen over when the home is unchanged (only this identity's root can sign S).
    rec.homeSeen = isHomeCopy(S) || (rec.homeSeen && bytesEqual(S.home, C.home));
    rec.current = S;
    if (rec.taintedEpoch !== null && S.rootEpoch > rec.taintedEpoch) rec.taintedEpoch = null;
    return 'accepted';
  }

  get(pqIdHex: string): IdentityRecord | undefined {
    return this.records.get(pqIdHex);
  }

  /**
   * §10.1 attribution rule 2 for an event with no `pq_id` and no `pqsig` tag: identities whose
   * current state names `pubkey` as `home`, lists it as a Schnorr hot entry (any status), and
   * has been seen published under that home (`homeSeen`). The smallest pq_id wins.
   */
  attributeUntagged(pubkeyHex: string): string | null {
    const ids = [...this.records.entries()]
      .filter(([, r]) => r.homeSeen && toHex(r.current.home) === pubkeyHex && r.current.hot.some((h) => h.alg === SCHNORR && toHex(h.pk) === pubkeyHex))
      .map(([id]) => id)
      .sort(); // equal-length lowercase hex: string order is byte order
    return ids[0] ?? null;
  }

  /** §10.2 daily-event verification at time `now` with history oracle `anchoredBefore`. */
  verifyDaily(input: unknown, now: number, anchoredBefore: AnchoredBefore = () => false): DailyResult {
    return verifyDaily(this, input, now, anchoredBefore);
  }
}
