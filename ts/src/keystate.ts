// §7 Key-state event: construction and signing (§8, §12), and §9.1 stateless validation.
import { MAX_CLASSICAL_EXP, MAX_HOT_KEYS, MAX_ROOT_EPOCH, VERSION_TAG, type Config } from './constants.ts';
import { parseB64, parseDec, parseHex, toB64, toHex } from './encoding.ts';
import {
  ALGS, HOT_ALGS, HOT_MIN_ALGS, isClassical, isValidXOnly, KEM_ALGS, pqVerify, ROOT_ALGS, slhSign, XWING, type Rand,
} from './algs.ts';
import { keyId } from './derive.ts';
import { checkIdentity, type Identity, type Root } from './identity.ts';
import { checkNip01, finalizeEvent, type Event } from './event.ts';
import { signedMessage, transcriptDigest } from './transcript.ts';

export type HotStatus = 'active' | 'retired' | 'revoked';

export interface HotEntry {
  keyId: string; // 16 hex
  alg: string;
  pk: Uint8Array;
  status: HotStatus;
  time: number | null; // exp (active), retired_at, revoked_at
}

/** Everything a key-state says, apart from the envelope and the signatures. */
export interface KeyStateBody {
  pqId: Uint8Array;
  nonce: number;
  rootEpoch: number;
  seq: number;
  pastRoots: Root[]; // R_0 … R_{e−1}
  root: Root; // R_e
  nextRoot: Uint8Array; // next_e
  home: Uint8Array; // x-only
  kem: Uint8Array | null; // X-Wing encapsulation key
  hotMin: string | null;
  hot: HotEntry[];
}

export interface KeyState extends KeyStateBody {
  event: Event;
  createdAt: number;
  rootsig: Uint8Array;
  /** The state digest D (§8.1, purpose root). Fork detection compares this. */
  digest: Uint8Array;
}

// ---- Construction ------------------------------------------------------------------------------

/** A hot entry from (alg, pk, status, time); `key_id` is computed. */
export function hotEntry(alg: string, pk: Uint8Array, status: HotStatus, time: number | null = null): HotEntry {
  return { keyId: toHex(keyId(alg, pk)), alg, pk, status, time };
}

/** The tags of §7.2 in canonical order, without `rootsig`. Hot entries are sorted by key_id. */
export function keyStateTags(b: KeyStateBody): string[][] {
  const tags: string[][] = [
    ['v', VERSION_TAG],
    ['pq_id', toHex(b.pqId), toHex(Uint8Array.of(b.nonce))],
    ['root_epoch', String(b.rootEpoch)],
    ['seq', String(b.seq)],
    ...b.pastRoots.map((r, j) => ['past_root', String(j), r.alg, toB64(r.pk)]),
    ['root', b.root.alg, toB64(b.root.pk)],
    ['next_root', toHex(b.nextRoot)],
    ['home', toHex(b.home)],
  ];
  if (b.kem) tags.push(['kem', XWING, toB64(b.kem)]);
  if (b.hotMin) tags.push(['hot_min', b.hotMin]);
  const hot = [...b.hot].sort((x, y) => (x.keyId < y.keyId ? -1 : x.keyId > y.keyId ? 1 : 0));
  for (const h of hot) {
    const t = ['hot', h.keyId, h.alg, toB64(h.pk), h.status];
    if (h.time !== null) t.push(String(h.time));
    tags.push(t);
  }
  return tags;
}

export interface SignKeyStateOptions {
  body: KeyStateBody;
  createdAt: number;
  /** SLH-DSA secret key of the current root R_e. */
  rootSk: Uint8Array;
  /** Secret key of the hosting copy's outer `pubkey` (home, or a mirror). */
  hostSecret: Uint8Array;
  kindKeyState: number;
  /** Randomness for `rootsig` and the outer `sig`. Default: hedged (production). */
  rand?: Rand;
  outerRand?: Rand;
}

/**
 * Build and sign a key-state: tags without `rootsig`, sign M (purpose root, subject pq_id),
 * append `rootsig`, then compute `id` and the outer sig (§8.1 signing order).
 */
export function signKeyState(o: SignKeyStateOptions): Event {
  const rand = o.rand ?? 'hedged';
  const unsigned = { pubkey: '', created_at: o.createdAt, kind: o.kindKeyState, tags: keyStateTags(o.body), content: '' };
  const D = transcriptDigest(unsigned, 'root', toHex(o.body.pqId));
  const sig = slhSign(o.rootSk, signedMessage('root', o.body.root.alg, new Uint8Array(0), D), rand);
  const tags = [...unsigned.tags, ['rootsig', o.body.root.alg, toB64(sig)]];
  return finalizeEvent({ created_at: o.createdAt, kind: o.kindKeyState, tags, content: '' }, o.hostSecret, o.outerRand ?? rand);
}

/** The root-chain part of a body at epoch e, from an identity the owner holds (§7.5). */
export function rootChainAt(id: Identity, epoch: number): Pick<KeyStateBody, 'pqId' | 'nonce' | 'rootEpoch' | 'pastRoots' | 'root' | 'nextRoot'> & { rootSk: Uint8Array } {
  if (epoch < 0 || epoch >= id.roots.length) throw new Error('epoch beyond the standby chain');
  const r = (j: number): Root => ({ alg: id.roots[j].alg, pk: id.roots[j].pk });
  return {
    pqId: id.pqId, nonce: id.nonce, rootEpoch: epoch,
    pastRoots: Array.from({ length: epoch }, (_, j) => r(j)),
    root: r(epoch), nextRoot: id.next[epoch], rootSk: id.roots[epoch].sk,
  };
}

// ---- §9.1 Stateless validation ----------------------------------------------------------------

export type KeyStateCode =
  | 'bad_event_json' | 'bad_event_id' | 'bad_event_sig' | 'wrong_kind' | 'bad_content'
  | 'bad_tag_structure' | 'bad_version' | 'bad_encoding' | 'unsupported_alg' | 'bad_home'
  | 'key_id_mismatch' | 'bad_hot_pk' | 'hot_not_sorted' | 'bad_hot_status' | 'exp_missing' | 'exp_too_long'
  | 'time_after_created_at' | 'hot_min_violation' | 'sunset_violation'
  | 'pq_id_mismatch' | 'pq_id_on_curve' | 'pq_id_nonce_not_minimal' | 'bad_rootsig';

export type KeyStateResult = { ok: true; state: KeyState } | { ok: false; code: KeyStateCode };

class Reject extends Error {
  readonly code: KeyStateCode;
  constructor(code: KeyStateCode) { super(code); this.code = code; }
}
const reject = (code: KeyStateCode): never => { throw new Reject(code); };

const ELEMENTS: Record<string, number[]> = {
  v: [2], root_epoch: [2], seq: [2], next_root: [2], home: [2], hot_min: [2],
  pq_id: [3], root: [3], kem: [3], rootsig: [3], past_root: [4], hot: [5, 6],
};

/** §9.1 step 3.1: tag names in the order and cardinalities of §7.2, and element counts. */
function checkStructure(tags: string[][]): void {
  const names = tags.map((t) => t[0]);
  let i = 0;
  const one = (n: string) => { if (names[i] === n) i++; else reject('bad_tag_structure'); };
  const many = (n: string, max: number) => { let k = 0; while (names[i] === n) { i++; k++; } if (k > max) reject('bad_tag_structure'); };
  one('v'); one('pq_id'); one('root_epoch'); one('seq');
  many('past_root', MAX_ROOT_EPOCH); // that the count equals root_epoch is checked in step 3.2
  one('root'); one('next_root'); one('home');
  many('kem', 1); many('hot_min', 1); many('hot', MAX_HOT_KEYS);
  one('rootsig');
  if (i !== names.length) reject('bad_tag_structure');
  for (const t of tags) if (!ELEMENTS[t[0]].includes(t.length)) reject('bad_tag_structure');
}

const need = <T>(x: T | null, code: KeyStateCode): T => (x === null ? reject(code) : x);
const b64Of = (alg: string, s: string, what: 'pk' | 'sig') => need(parseB64(s, ALGS[alg][what]), 'bad_encoding');
const allowed = (set: Set<string>, alg: string) => { if (!set.has(alg)) reject('unsupported_alg'); };

/** Validate a key-state (raw JSON text or parsed object) per §9.1, in the exact check order. */
export function validateKeyState(input: unknown, config: Config): KeyStateResult {
  try {
    return { ok: true, state: validate(input, config) };
  } catch (e) {
    if (e instanceof Reject) return { ok: false, code: e.code };
    throw e;
  }
}

function validate(input: unknown, config: Config): KeyState {
  // 1. NIP-01
  const nip = checkNip01(input);
  if ('code' in nip) reject(nip.code);
  const event = (nip as { event: Event }).event;
  // 2. Kind and content
  if (event.kind !== config.kindKeyState) reject('wrong_kind');
  if (event.content !== '') reject('bad_content');
  // 3.1 Structure
  checkStructure(event.tags);
  // 3.2 Values, tag by tag
  const body: Partial<KeyStateBody> = { pastRoots: [], hot: [], kem: null, hotMin: null };
  const rawHot: { keyId: string; alg: string; pk: Uint8Array; status: string; time: number | null }[] = [];
  let rootsig: Uint8Array = new Uint8Array(0);
  for (const t of event.tags) {
    switch (t[0]) {
      case 'v': if (t[1] !== VERSION_TAG) reject('bad_version'); break;
      case 'pq_id':
        body.pqId = need(parseHex(t[1], 32), 'bad_encoding');
        body.nonce = need(parseHex(t[2], 1), 'bad_encoding')[0];
        break;
      case 'root_epoch': {
        const e = need(parseDec(t[1]), 'bad_encoding');
        const pastCount = event.tags.filter((x) => x[0] === 'past_root').length;
        if (e > MAX_ROOT_EPOCH || e !== pastCount) reject('bad_tag_structure');
        body.rootEpoch = e;
        break;
      }
      case 'seq': body.seq = need(parseDec(t[1]), 'bad_encoding'); break;
      case 'past_root': {
        const j = need(parseDec(t[1]), 'bad_encoding');
        if (j !== body.pastRoots!.length) reject('bad_tag_structure');
        allowed(ROOT_ALGS, t[2]);
        body.pastRoots!.push({ alg: t[2], pk: b64Of(t[2], t[3], 'pk') });
        break;
      }
      case 'root': allowed(ROOT_ALGS, t[1]); body.root = { alg: t[1], pk: b64Of(t[1], t[2], 'pk') }; break;
      case 'next_root': body.nextRoot = need(parseHex(t[1], 32), 'bad_encoding'); break;
      case 'home': {
        const h = need(parseHex(t[1], 32), 'bad_encoding');
        if (!isValidXOnly(h)) reject('bad_home');
        body.home = h;
        break;
      }
      case 'kem': allowed(KEM_ALGS, t[1]); body.kem = b64Of(t[1], t[2], 'pk'); break;
      case 'hot_min': allowed(HOT_MIN_ALGS, t[1]); body.hotMin = t[1]; break;
      case 'hot': {
        const kid = need(parseHex(t[1], 8), 'bad_encoding');
        allowed(HOT_ALGS, t[2]);
        const pk = b64Of(t[2], t[3], 'pk');
        const time = t.length === 6 ? need(parseDec(t[5]), 'bad_encoding') : null;
        rawHot.push({ keyId: toHex(kid), alg: t[2], pk, status: t[4], time });
        break;
      }
      case 'rootsig':
        allowed(ROOT_ALGS, t[1]);
        if (t[1] !== body.root!.alg) reject('bad_tag_structure');
        rootsig = b64Of(t[1], t[2], 'sig');
        break;
    }
  }
  // 4. Hot entries, one at a time
  let prev: string | null = null;
  for (const h of rawHot) {
    if (toHex(keyId(h.alg, h.pk)) !== h.keyId) reject('key_id_mismatch');
    if (isClassical(h.alg) && !isValidXOnly(h.pk)) reject('bad_hot_pk');
    if (prev !== null && !(h.keyId > prev)) reject('hot_not_sorted');
    prev = h.keyId;
    if (!['active', 'retired', 'revoked'].includes(h.status) || (h.status !== 'active' && h.time === null)) reject('bad_hot_status');
    const activeClassical = h.status === 'active' && isClassical(h.alg);
    if (activeClassical && h.time === null) reject('exp_missing');
    if (activeClassical && h.time! - event.created_at > MAX_CLASSICAL_EXP) reject('exp_too_long');
    if (h.status !== 'active' && h.time! > event.created_at) reject('time_after_created_at');
    if (activeClassical && body.hotMin !== null) reject('hot_min_violation');
    const sunset = config.sunset[h.alg];
    if (activeClassical && sunset !== undefined && event.created_at >= sunset) reject('sunset_violation');
    body.hot!.push(h as HotEntry);
  }
  const b = body as KeyStateBody;
  // 5. Identity
  const idCode = checkIdentity(b.pqId, b.nonce, b.pastRoots, b.root, b.nextRoot);
  if (idCode) reject(idCode);
  // 6. Root signature
  const digest = transcriptDigest(event, 'root', toHex(b.pqId));
  if (!pqVerify(b.root.alg, b.root.pk, signedMessage('root', b.root.alg, new Uint8Array(0), digest), rootsig)) reject('bad_rootsig');
  return { ...b, event, createdAt: event.created_at, rootsig, digest };
}
