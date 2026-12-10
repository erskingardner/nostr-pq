// §5 Identity: the standby root chain, pq_id, and the identity check.
import { CHAIN_END, DEFAULT_CHAIN_LEN, LABEL, MAX_ROOT_EPOCH } from './constants.ts';
import { H } from './framing.ts';
import { bytesEqual } from './encoding.ts';
import { isOffSecp256k1, SLH, type SlhKey } from './algs.ts';
import { rootKey } from './derive.ts';

export interface Root { alg: string; pk: Uint8Array }

/** §5.1: next_0 … next_N for roots R_0 … R_N. next_N = CHAIN_END. */
export function chainCommitments(roots: Root[]): Uint8Array[] {
  const N = roots.length - 1;
  const next: Uint8Array[] = new Array(N + 1);
  next[N] = CHAIN_END;
  for (let j = N - 1; j >= 0; j--) next[j] = H(LABEL.nextRoot, roots[j + 1].alg, roots[j + 1].pk, next[j + 1]);
  return next;
}

export const pqIdCandidate = (nonce: number, r0: Root, next0: Uint8Array): Uint8Array =>
  H(LABEL.pqId, Uint8Array.of(nonce), r0.alg, r0.pk, next0);

/** §5.2: pq_id with the smallest nonce making it off-curve. Throws in the 2⁻²⁵⁶ case. */
export function computePqId(r0: Root, next0: Uint8Array): { pqId: Uint8Array; nonce: number } {
  for (let nonce = 0; nonce <= 0xff; nonce++) {
    const pqId = pqIdCandidate(nonce, r0, next0);
    if (isOffSecp256k1(pqId)) return { pqId, nonce };
  }
  throw new Error('no off-curve pq_id for these roots; generate new root keys');
}

/** An identity as its owner holds it (§5.1, §12 genesis). */
export interface Identity {
  roots: (SlhKey & Root)[]; // R_0 … R_N with secret keys
  next: Uint8Array[]; // next_0 … next_N
  pqId: Uint8Array;
  nonce: number;
}

/**
 * Genesis from seeds: R_0 from `pqSeed`, R_1 … R_N from `standbySeed` (or `pqSeed` when null).
 */
export function deriveIdentity(pqSeed: Uint8Array, standbySeed: Uint8Array | null = null, chainLen = DEFAULT_CHAIN_LEN): Identity {
  if (!Number.isInteger(chainLen) || chainLen < 1 || chainLen > MAX_ROOT_EPOCH) throw new Error('chain length must be 1 … MAX_ROOT_EPOCH');
  const roots = Array.from({ length: chainLen + 1 }, (_, j) => ({ alg: SLH, ...rootKey(j === 0 ? pqSeed : (standbySeed ?? pqSeed), j) }));
  const next = chainCommitments(roots);
  return { roots, next, ...computePqId(roots[0], next[0]) };
}

/**
 * §5.4 identity check for a state at epoch e = pastRoots.length. Returns null if it holds,
 * else the reason code.
 */
export function checkIdentity(
  pqId: Uint8Array, nonce: number, pastRoots: Root[], root: Root, nextRoot: Uint8Array,
): 'pq_id_mismatch' | 'pq_id_on_curve' | 'pq_id_nonce_not_minimal' | null {
  const chain = [...pastRoots, root]; // R_0 … R_e
  let c = nextRoot;
  for (let j = chain.length - 1; j >= 1; j--) c = H(LABEL.nextRoot, chain[j].alg, chain[j].pk, c);
  if (!bytesEqual(pqIdCandidate(nonce, chain[0], c), pqId)) return 'pq_id_mismatch';
  if (!isOffSecp256k1(pqId)) return 'pq_id_on_curve';
  for (let i = 0; i < nonce; i++) if (isOffSecp256k1(pqIdCandidate(i, chain[0], c))) return 'pq_id_nonce_not_minimal';
  return null;
}
