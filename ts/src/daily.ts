// §10 Daily events: attribution, verification (incl. pqsig and carrier keys), and signing.
import { type Config } from './constants.ts';
import { fromHex, parseB64, parseDec, parseHex, toB64, toHex } from './encoding.ts';
import { ALGS, isClassical, isMlDsa, isOffSecp256k1, isValidXOnly, mlDsaSign, pqVerify, SCHNORR, schnorrPublicKey, type Rand } from './algs.ts';
import { keyId, type HotKey } from './derive.ts';
import { checkNip01, finalizeEvent, type Event } from './event.ts';
import { signedMessage, transcriptDigest } from './transcript.ts';
import type { HotEntry } from './keystate.ts';
import type { IdentityRecord } from './verifier.ts';

/** Minimal event fields needed by the §10.3 history oracle (NIP-03 v2 hashes `id` and `sig`). */
export interface AnchorTarget {
  readonly id: string;
  readonly sig: string;
}

/** §10.3 history oracle: earliest Bitcoin block time of a valid OTS attestation, or undefined if none. */
export type AnchorTime = (event: AnchorTarget) => number | undefined;

/** §10.3: true when OTS anchor_time(E) < t or verifier first_received_at(E) < t. */
export function anchoredBefore(event: AnchorTarget, t: number, anchorTime: AnchorTime, receivedAt: number): boolean {
  const at = anchorTime(event);
  return (at !== undefined && at < t) || receivedAt < t;
}

export type DailyCode =
  | 'bad_event_json' | 'bad_event_id' | 'bad_event_sig' | 'wrong_kind'
  | 'rootsig_in_daily_event' | 'multiple_pq_id_tags' | 'bad_pq_id_tag' | 'multiple_pqsig' | 'pqsig_not_last'
  | 'pqsig_without_pq_id' | 'bad_pqsig_tag'
  | 'unknown_key_id' | 'pqsig_key_classical' | 'bad_pqsig' | 'not_authorized' | 'after_key_end';

export type DailyOutcome =
  | 'valid' | 'valid_historical' | 'unverified' | 'unsupported' | 'need_state' | 'not_pq' | `invalid:${DailyCode}`;

export interface DailyResult {
  outcome: DailyOutcome;
  /** The identity X the event was attributed to, if any. */
  pqId: string | null;
  /** A well-formed `ks` tag names a state newer than the current one (§9.3). */
  stale: boolean;
  /** X's current epoch is tainted by a fork (§9.2). */
  tainted: boolean;
  /** Attribution used rule 2 and more than one identity met both binding conditions for E.pubkey (§7.6, §10.2). */
  conflict: boolean;
}

/** Result of resolving a secp256k1 key through §7.6 bindings (§10.5). */
export interface ResolveResult {
  id: string;
  bound: boolean;
  conflict: boolean;
}

/** What daily verification needs from the §9.2 state. */
export interface StateView {
  readonly config: Config;
  get(pqIdHex: string): IdentityRecord | undefined;
  resolve(keyHex: string, now: number, anchorTime?: AnchorTime): ResolveResult;
}

/** §7.4 end of validity T_end(K); Infinity if nothing applies. Sunsets apply to classical algs only. */
export function endOfValidity(k: HotEntry, sunset: Record<string, number>): number {
  const ends: number[] = [];
  if (k.time !== null) ends.push(k.time); // exp if active, else retired_at / revoked_at
  if (isClassical(k.alg) && sunset[k.alg] !== undefined) ends.push(sunset[k.alg]);
  return Math.min(Infinity, ...ends);
}

/** §9.3: `["ks", "<e>", "<seq>"]` with both values canonical decimals, or null if malformed. */
export function parseKs(tag: string[]): { rootEpoch: number; seq: number } | null {
  if (tag[0] !== 'ks' || tag.length !== 3) return null;
  const e = parseDec(tag[1]);
  const s = parseDec(tag[2]);
  return e === null || s === null ? null : { rootEpoch: e, seq: s };
}

export function verifyDaily(
  view: StateView,
  input: unknown,
  now: number,
  anchorTime: AnchorTime = () => undefined,
  receivedAt?: number,
): DailyResult {
  // 1. NIP-01, and not a key-state
  const nip = checkNip01(input);
  if ('code' in nip) return { outcome: `invalid:${nip.code}`, pqId: null, stale: false, tainted: false, conflict: false };
  const E = nip.event;

  // stale and tainted are reported only once X is known and has a current state (step 3);
  // conflict is reported whenever rule 2 saw multiple bound identities for E.pubkey (§10.2).
  let pqId: string | null = null;
  let rec: IdentityRecord | undefined;
  let conflict = false;
  const done = (outcome: DailyOutcome): DailyResult => {
    if (!rec) return { outcome, pqId, stale: false, tainted: false, conflict };
    const C = rec.current;
    const stale = E.tags.some((t) => {
      const ks = parseKs(t);
      return ks !== null && (ks.rootEpoch > C.rootEpoch || (ks.rootEpoch === C.rootEpoch && ks.seq > C.seq));
    });
    return { outcome, pqId, stale, tainted: rec.taintedEpoch !== null, conflict };
  };
  const invalid = (code: DailyCode) => done(`invalid:${code}`);
  if (E.kind === view.config.kindKeyState) return invalid('wrong_kind');

  // 2. Tag rules, in order
  const tags = E.tags;
  if (tags.some((t) => t[0] === 'rootsig')) return invalid('rootsig_in_daily_event');
  const qTags = tags.filter((t) => t[0] === 'Q');
  if (qTags.length > 1) return invalid('multiple_pq_id_tags');
  const qTag = qTags[0];
  if (qTag) {
    const id = parseHex(qTag[1], 32);
    const home = parseHex(qTag[2], 32);
    if (qTag.length !== 3 || !id || !isOffSecp256k1(id) || !home || !isValidXOnly(home)) return invalid('bad_pq_id_tag');
  }
  const pqsigTags = tags.filter((t) => t[0] === 'pqsig');
  if (pqsigTags.length > 1) return invalid('multiple_pqsig');
  const pqsig = pqsigTags[0];
  if (pqsig) {
    if (tags[tags.length - 1] !== pqsig) return invalid('pqsig_not_last');
    if (!qTag) return invalid('pqsig_without_pq_id');
    if (pqsig.length !== 3 || !parseHex(pqsig[1], 8) || !parseB64(pqsig[2], null)) return invalid('bad_pqsig_tag');
  }

  // 3. Attribution (§10.1)
  if (qTag) {
    pqId = qTag[1];
    rec = view.get(pqId);
    if (!rec) return done('need_state');
  } else {
    const resolved = view.resolve(E.pubkey, now, anchorTime);
    conflict = resolved.conflict;
    if (!resolved.bound) return done('not_pq');
    const candidate = view.get(resolved.id);
    if (!candidate || !candidate.current.hot.some((h) => h.alg === SCHNORR && toHex(h.pk) === E.pubkey)) {
      return done('not_pq');
    }
    pqId = resolved.id;
    rec = candidate;
  }
  const C = rec.current;

  // 4. Key selection
  let K: HotEntry | undefined;
  if (pqsig) {
    K = C.hot.find((h) => h.keyId === pqsig[1]);
    if (!K) return invalid('unknown_key_id');
    if (isClassical(K.alg)) return invalid('pqsig_key_classical');
    if (!view.config.hotAlgs.includes(K.alg)) return done('unsupported'); // before any length check
    const sig = parseB64(pqsig[2], ALGS[K.alg].sig); // the named key's algorithm
    const M = signedMessage('hot', K.alg, fromHex(K.keyId), transcriptDigest(E, 'hot'));
    if (!sig || !pqVerify(K.alg, K.pk, M, sig)) return invalid('bad_pqsig');
  } else {
    K = C.hot.find((h) => h.alg === SCHNORR && toHex(h.pk) === E.pubkey);
    if (!K) return invalid('not_authorized');
  }

  // 5. Time checks
  const sunset = view.config.sunset;
  const tEnd = endOfValidity(K, sunset);
  if (E.created_at >= tEnd) return invalid('after_key_end');
  if (K.status === 'active' && now < tEnd) return done('valid');
  const doubt = K.status === 'revoked' || (isClassical(K.alg) && sunset[K.alg] !== undefined && now >= sunset[K.alg]);
  if (!doubt) return done('valid_historical');
  return done(anchoredBefore(E, tEnd, anchorTime, receivedAt ?? now) ? 'valid_historical' : 'unverified');
}

// ---- Signing ------------------------------------------------------------------------------------

export const pqIdTag = (pqId: Uint8Array, home: Uint8Array): string[] => ['Q', toHex(pqId), toHex(home)];
export const qTag = pqIdTag;
export const ksTag = (rootEpoch: number, seq: number): string[] => ['ks', String(rootEpoch), String(seq)];

export interface SignDailyOptions {
  /** The outer key: a device's Schnorr hot key, or a carrier key for PQ-signed events (§10.4). */
  carrierSecret: Uint8Array;
  createdAt: number;
  kind: number;
  /** Tags without `pqsig` (any `pqsig` given here is dropped). Include `Q` to attribute. */
  tags: string[][];
  content: string;
  /** An ML-DSA hot key (44, 65 or 87): adds a `pqsig` as the last tag. */
  pq?: HotKey | null;
  /** Randomness for pqsig and the outer sig. Default: hedged (production). */
  rand?: Rand;
}

/** Build a daily event: optional `pqsig` over (carrier pubkey, …), then NIP-01 id and outer sig. */
export function signDaily(o: SignDailyOptions): Event {
  const rand = o.rand ?? 'hedged';
  let tags = o.tags.filter((t) => t[0] !== 'pqsig');
  if (o.pq) {
    if (!isMlDsa(o.pq.alg)) throw new Error('pqsig needs a post-quantum hot key');
    const pubkey = toHex(schnorrPublicKey(o.carrierSecret));
    const kid = keyId(o.pq.alg, o.pq.pk);
    const D = transcriptDigest({ pubkey, created_at: o.createdAt, kind: o.kind, tags, content: o.content }, 'hot');
    const sig = mlDsaSign(o.pq.sk, signedMessage('hot', o.pq.alg, kid, D), rand, o.pq.alg);
    tags = [...tags, ['pqsig', toHex(kid), toB64(sig)]];
  }
  return finalizeEvent({ created_at: o.createdAt, kind: o.kind, tags, content: o.content }, o.carrierSecret, rand);
}
