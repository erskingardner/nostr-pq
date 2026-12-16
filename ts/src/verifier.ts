// §9.2 Stateful acceptance of key-states (current state, forks/taint, revocations, home copies)
// and §7.6 / §10.5 key-to-identity binding resolution.
// §10 daily-event verification is in daily.ts and exposed here as `verifyDaily`.
import { type Config } from './constants.ts';
import { bytesEqual, parseHex, toHex } from './encoding.ts';
import { isOffSecp256k1, REQUIRED_HOT_ALGS, SCHNORR } from './algs.ts';
import { validateKeyState, type KeyState, type KeyStateCode } from './keystate.ts';
import { verifyDaily, type AnchorTime, type DailyResult, type ResolveResult } from './daily.ts';

export type AcceptResult =
  | 'accepted' | 'duplicate' | 'fork' | 'ignored_downgrade' | 'revocation_dropped' | `rejected:${KeyStateCode}`;

/** A §9.1-valid key-state copy received under its own home key (`pubkey == home`). */
export interface HomeCopy {
  /** The home key (64-hex) under which this copy was published. */
  home: string;
  /** Event id (64-hex). */
  id: string;
  /** Event outer signature (128-hex). */
  sig: string;
  /** Earliest verifier clock time at which this copy was received (Infinity if unknown). */
  firstReceivedAt: number;
}

export interface IdentityRecord {
  current: KeyState;
  /** The tainted epoch marker, or null. */
  taintedEpoch: number | null;
  /** States that conflicted with `current` at the same (root_epoch, seq), kept as evidence. */
  forkEvidence: KeyState[];
  /**
   * Every §9.1-valid copy of any state of this identity published under the home key it names
   * (`pubkey == home`), whatever S2–S5 decided, keyed by event id (§9.2).
   */
  homeCopies: Map<string, HomeCopy>;
}

/** Lexicographic (root_epoch, seq) comparison. */
export function compareVersion(a: { rootEpoch: number; seq: number }, b: { rootEpoch: number; seq: number }): number {
  return a.rootEpoch !== b.rootEpoch ? Math.sign(a.rootEpoch - b.rootEpoch) : Math.sign(a.seq - b.seq);
}

export class Verifier {
  readonly config: Config;
  /** Per pq_id (hex). */
  readonly records = new Map<string, IdentityRecord>();

  constructor(config: Config) {
    for (const alg of REQUIRED_HOT_ALGS) if (!config.hotAlgs.includes(alg)) throw new Error(`hotAlgs must include ${alg}`);
    this.config = config;
  }

  /** S1–S5 for one candidate key-state (raw JSON text or parsed object) received at `receivedAt`. */
  offerKeyState(input: unknown, receivedAt: number = Infinity): AcceptResult {
    const v = validateKeyState(input, this.config); // S1
    if (!v.ok) return `rejected:${v.code}`;
    const S = v.state;
    const id = toHex(S.pqId);
    const homeHex = toHex(S.home);
    const isHome = S.event.pubkey === homeHex;
    const rec = this.records.get(id);
    if (!rec) { // S2
      const homeCopies = new Map<string, HomeCopy>();
      if (isHome) homeCopies.set(S.event.id, { home: homeHex, id: S.event.id, sig: S.event.sig, firstReceivedAt: receivedAt });
      this.records.set(id, { current: S, taintedEpoch: null, forkEvidence: [], homeCopies });
      return 'accepted';
    }
    // Record home copy before S3–S5, keeping the earliest first_received_at if S.id was already recorded (§9.2).
    if (isHome) {
      const prev = rec.homeCopies.get(S.event.id);
      if (prev) {
        if (receivedAt < prev.firstReceivedAt) prev.firstReceivedAt = receivedAt;
      } else {
        rec.homeCopies.set(S.event.id, { home: homeHex, id: S.event.id, sig: S.event.sig, firstReceivedAt: receivedAt });
      }
    }
    const C = rec.current;
    const cmp = compareVersion(S, C);
    if (cmp < 0) return 'ignored_downgrade'; // S3
    if (cmp === 0) { // S4
      if (bytesEqual(S.digest, C.digest)) return 'duplicate';
      rec.taintedEpoch = C.rootEpoch;
      rec.forkEvidence.push(S);
      return 'fork';
    }
    // S5
    for (const r of C.hot.filter((h) => h.status === 'revoked')) {
      const kept = S.hot.some((h) => h.status === 'revoked' && h.alg === r.alg && bytesEqual(h.pk, r.pk) && h.time! <= r.time!);
      if (!kept) return 'revocation_dropped';
    }
    rec.current = S;
    if (rec.taintedEpoch !== null && S.rootEpoch > rec.taintedEpoch) rec.taintedEpoch = null;
    return 'accepted';
  }

  get(pqIdHex: string): IdentityRecord | undefined {
    return this.records.get(pqIdHex);
  }

  /**
   * §10.5 `resolve(k)`: resolve a 32-byte key (64-hex) at time `now` through §7.6 bindings.
   * Off-curve keys (already a `pq_id`) and unbound keys return `{ id: keyHex, bound: false, conflict: false }`.
   */
  resolve(keyHex: string, now: number, anchorTime: AnchorTime = () => undefined): ResolveResult {
    const bytes = parseHex(keyHex, 32);
    if (!bytes || isOffSecp256k1(bytes)) return { id: keyHex, bound: false, conflict: false };
    const sunset = this.config.sunset[SCHNORR];
    const afterSunset = sunset !== undefined && now >= sunset;
    const candidates: { pqId: string; claimTime: number }[] = [];
    for (const [pqId, rec] of this.records) {
      // Condition 2: current state still names k as home or as a Schnorr hot entry of any status.
      const namesKey = toHex(rec.current.home) === keyHex
        || rec.current.hot.some((h) => h.alg === SCHNORR && toHex(h.pk) === keyHex);
      if (!namesKey) continue;
      // Condition 1: verifier holds a home copy of X under k (and after sunset, one anchored before sunset).
      let claimTime = Infinity;
      let hasCopy = false;
      for (const copy of rec.homeCopies.values()) {
        if (copy.home !== keyHex) continue;
        hasCopy = true;
        const at = anchorTime(copy);
        const t = Math.min(at ?? Infinity, copy.firstReceivedAt);
        if (t < claimTime) claimTime = t;
      }
      if (!hasCopy) continue;
      if (afterSunset && !(claimTime < sunset)) continue;
      candidates.push({ pqId, claimTime });
    }
    if (candidates.length === 0) return { id: keyHex, bound: false, conflict: false };
    candidates.sort((a, b) =>
      a.claimTime !== b.claimTime
        ? (a.claimTime < b.claimTime ? -1 : 1)
        : (a.pqId < b.pqId ? -1 : a.pqId > b.pqId ? 1 : 0));
    return { id: candidates[0].pqId, bound: true, conflict: candidates.length > 1 };
  }

  /** §10.2 daily-event verification at time `now` with history oracle `anchorTime` and optional `receivedAt`. */
  verifyDaily(input: unknown, now: number, anchorTime: AnchorTime = () => undefined, receivedAt?: number): DailyResult {
    return verifyDaily(this, input, now, anchorTime, receivedAt);
  }
}
