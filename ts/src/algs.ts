// §2 Algorithm identifiers, and the only places this package calls the signature libraries.
// Every PQ signature in the spec uses pure mode with ctx = CTX (§8.1); nothing else is reachable.
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { schnorr } from '@noble/curves/secp256k1.js';
import { CTX, SECP256K1_N } from './constants.ts';
import { bytesToBigInt } from './encoding.ts';

export const SLH = 'slh-dsa-sha2-256s';
export const SCHNORR = 'schnorr-secp256k1';
export const MLDSA44 = 'ml-dsa-44';
export const MLDSA65 = 'ml-dsa-65'; // optional (§2)
export const MLDSA87 = 'ml-dsa-87'; // optional (§2)
export const XWING = 'x-wing';

/** Public-key and signature (or ciphertext) lengths in bytes. */
export const ALGS: Record<string, { pk: number; sig: number }> = {
  [SLH]: { pk: 64, sig: 29792 },
  [SCHNORR]: { pk: 32, sig: 64 },
  [MLDSA44]: { pk: 1312, sig: 2420 },
  [MLDSA65]: { pk: 1952, sig: 3309 },
  [MLDSA87]: { pk: 2592, sig: 4627 },
  [XWING]: { pk: 1216, sig: 1120 },
};

/**
 * Allowed values per role (§7.2). Every verifier accepts all of HOT_ALGS in key-states (lengths
 * from ALGS); which of them it can *verify* is configuration (`Config.hotAlgs`, §2).
 */
export const ROOT_ALGS = new Set([SLH]);
export const HOT_ALGS = new Set([SCHNORR, MLDSA44, MLDSA65, MLDSA87]);
export const REQUIRED_HOT_ALGS = [SCHNORR, MLDSA44];
export const KEM_ALGS = new Set([XWING]);
export const HOT_MIN_ALGS = new Set([MLDSA44]);
export const CLASSICAL = new Set([SCHNORR]);

export const isClassical = (alg: string): boolean => CLASSICAL.has(alg);

/**
 * How a signature gets its randomness (§8.2).
 * - 'hedged': fresh randomness (production; the default everywhere).
 * - 'deterministic': SLH-DSA opt_rand = PK.seed, ML-DSA rnd = 0³², BIP-340 aux_rand = 0³² (vectors).
 * - Uint8Array(32): that exact value as opt_rand / rnd / aux_rand (vectors with fixed randomness).
 */
export type Rand = 'hedged' | 'deterministic' | Uint8Array;

const pqEntropy = (r: Rand): Uint8Array | false | undefined =>
  r === 'deterministic' ? false : r === 'hedged' ? undefined : r;

// ---- SLH-DSA-SHA2-256s (roots) ----------------------------------------------------------------

export interface SlhKey { pk: Uint8Array; sk: Uint8Array }

/** FIPS 205 slh_keygen_internal(SK.seed, SK.prf, PK.seed) from the 96-byte seed. */
export function slhKeygen(seed96: Uint8Array): SlhKey {
  if (seed96.length !== 96) throw new Error('SLH-DSA seed must be 96 bytes');
  const { publicKey, secretKey } = slh_dsa_sha2_256s.keygen(seed96);
  return { pk: publicKey, sk: secretKey };
}

export function slhSign(sk: Uint8Array, msg: Uint8Array, rand: Rand = 'hedged'): Uint8Array {
  return slh_dsa_sha2_256s.sign(msg, sk, { context: CTX, extraEntropy: pqEntropy(rand) });
}

// ---- ML-DSA-44 / -65 / -87 (PQ hot keys) --------------------------------------------------------

export interface MlDsaKey { pk: Uint8Array; sk: Uint8Array }

const ML_DSA: Record<string, typeof ml_dsa44> = { [MLDSA44]: ml_dsa44, [MLDSA65]: ml_dsa65, [MLDSA87]: ml_dsa87 };
export const isMlDsa = (alg: string): boolean => alg in ML_DSA;

/** FIPS 204 ML-DSA.KeyGen_internal(ξ) for the parameter set `alg`. */
export function mlDsaKeygen(xi: Uint8Array, alg: string = MLDSA44): MlDsaKey {
  if (xi.length !== 32) throw new Error('ML-DSA seed ξ must be 32 bytes');
  if (!isMlDsa(alg)) throw new Error(`not an ML-DSA algorithm: ${alg}`);
  const { publicKey, secretKey } = ML_DSA[alg].keygen(xi);
  return { pk: publicKey, sk: secretKey };
}

export function mlDsaSign(sk: Uint8Array, msg: Uint8Array, rand: Rand = 'hedged', alg: string = MLDSA44): Uint8Array {
  if (!isMlDsa(alg)) throw new Error(`not an ML-DSA algorithm: ${alg}`);
  return ML_DSA[alg].sign(msg, sk, { context: CTX, extraEntropy: pqEntropy(rand) });
}

/** Verify a PQ signature by alg id. False (never throws) for wrong lengths or unknown algs. */
export function pqVerify(alg: string, pk: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  const lens = ALGS[alg];
  if (!lens || pk.length !== lens.pk || sig.length !== lens.sig) return false;
  const impl = alg === SLH ? slh_dsa_sha2_256s : ML_DSA[alg] ?? null;
  if (!impl) return false;
  try { return impl.verify(sig, msg, pk, { context: CTX }); } catch { return false; }
}

// ---- X-Wing (KEM) -----------------------------------------------------------------------------

/** X-Wing (draft-11) encapsulation key from the 32-byte decapsulation seed. */
export function xwingPublicKey(seed: Uint8Array): Uint8Array {
  return ml_kem768_x25519.keygen(seed).publicKey;
}

// ---- BIP-340 (home, classical hot keys, outer NIP-01 sig) -------------------------------------

/** §5.3 is_off_secp256k1: true iff BIP-340 lift_x fails. */
export function isOffSecp256k1(b: Uint8Array): boolean {
  if (b.length !== 32) return true;
  try { schnorr.utils.lift_x(bytesToBigInt(b)); return false; } catch { return true; }
}

export const isValidXOnly = (b: Uint8Array): boolean => !isOffSecp256k1(b);

export function isValidSecretKey(sk: Uint8Array): boolean {
  if (sk.length !== 32) return false;
  const x = bytesToBigInt(sk);
  return x !== 0n && x < SECP256K1_N;
}

export function schnorrPublicKey(sk: Uint8Array): Uint8Array {
  if (!isValidSecretKey(sk)) throw new Error('invalid secp256k1 secret key');
  return schnorr.getPublicKey(sk);
}

export function schnorrSign(sk: Uint8Array, msg32: Uint8Array, rand: Rand = 'hedged'): Uint8Array {
  if (rand === 'hedged') return schnorr.sign(msg32, sk);
  return schnorr.sign(msg32, sk, rand === 'deterministic' ? new Uint8Array(32) : rand);
}

export function schnorrVerify(pk: Uint8Array, msg32: Uint8Array, sig: Uint8Array): boolean {
  try { return schnorr.verify(sig, msg32, pk); } catch { return false; }
}
