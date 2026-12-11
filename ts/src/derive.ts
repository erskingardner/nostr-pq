// §4 Key derivation, and §6 key_id / hot-key generation.
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { mnemonicToEntropy, mnemonicToSeedSync } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { HKDF_SALT, LABEL } from './constants.ts';
import { enc, H, u64be } from './framing.ts';
import {
  isMlDsa, isValidSecretKey, mlDsaKeygen, SCHNORR, schnorrPublicKey, SLH, slhKeygen, XWING, xwingPublicKey,
  type SlhKey,
} from './algs.ts';

// ---- §4.1 pq_seed ------------------------------------------------------------------------------

/**
 * Entropy of a canonical, valid English BIP-39 mnemonic: lowercase words joined by single U+0020,
 * no leading or trailing whitespace (§4.1). Throws otherwise. The canonical-form check runs first,
 * so the library's own normalization (NFKD, which would turn U+3000 into a space) never rescues input.
 */
function canonicalEntropy(mnemonic: string): Uint8Array {
  if (!/^[a-z]+(?: [a-z]+)*$/.test(mnemonic)) throw new Error('mnemonic is not in canonical form');
  return mnemonicToEntropy(mnemonic, wordlist); // validates words and checksum
}

/** The 64-byte BIP-39 seed of a canonical, valid mnemonic of any length. Throws otherwise. */
export function bip39Seed(mnemonic: string, passphrase = ''): Uint8Array {
  canonicalEntropy(mnemonic);
  return mnemonicToSeedSync(mnemonic, passphrase);
}

/** pq_seed as a sibling of a NIP-06 mnemonic. Only canonical, valid 24-word mnemonics are accepted. */
export function pqSeedFromMnemonic(mnemonic: string, passphrase = ''): Uint8Array {
  const entropy = canonicalEntropy(mnemonic);
  if (entropy.length !== 32) throw new Error('only 24-word mnemonics may derive a pq_seed');
  const seed = mnemonicToSeedSync(mnemonic, passphrase);
  return hkdf(sha512, seed, HKDF_SALT, enc(LABEL.pqSeed), 32);
}

/** A fresh pq_seed from the CSPRNG. */
export const freshPqSeed = (): Uint8Array => randomBytes(32);

// ---- §4.2 derive() -----------------------------------------------------------------------------

export function derive(seed: Uint8Array, purpose: string, index: number | bigint, alg: string, outLen: number): Uint8Array {
  return hkdf(sha512, seed, HKDF_SALT, enc(LABEL.derive, purpose, u64be(index), alg), outLen);
}

/** Root_j: the 96-byte SLH-DSA seed and the key pair from it. */
export function rootKey(seed: Uint8Array, j: number): SlhKey & { seed96: Uint8Array } {
  const seed96 = derive(seed, 'root', j, SLH, 96);
  return { seed96, ...slhKeygen(seed96) };
}

/** KEM_k: the 32-byte X-Wing decapsulation seed and its 1,216-byte encapsulation key. */
export function kemKey(pqSeed: Uint8Array, k: number): { seed: Uint8Array; pk: Uint8Array } {
  const seed = derive(pqSeed, 'kem', k, XWING, 32);
  return { seed, pk: xwingPublicKey(seed) };
}

/** Host_k, or null when the output is 0 or ≥ n (then Host_k does not exist). */
export function hostKey(pqSeed: Uint8Array, k: number): { secret: Uint8Array; pubkey: Uint8Array } | null {
  const secret = derive(pqSeed, 'host', k, SCHNORR, 32);
  if (!isValidSecretKey(secret)) return null;
  return { secret, pubkey: schnorrPublicKey(secret) };
}

/** The first existing Host_j with j ≥ k (what a producer uses when Host_k does not exist). */
export function nextHostKey(pqSeed: Uint8Array, k = 0): { index: number; secret: Uint8Array; pubkey: Uint8Array } {
  for (let j = k; ; j++) {
    const h = hostKey(pqSeed, j);
    if (h) return { index: j, ...h };
  }
}

// ---- §6 key_id ----------------------------------------------------------------------------------

export function keyId(alg: string, pk: Uint8Array): Uint8Array {
  return H(LABEL.keyId, alg, pk).slice(0, 8);
}

// ---- Hot keys (generated on the device, never derived) ------------------------------------------

export interface HotKey { alg: string; secret: Uint8Array; pk: Uint8Array; sk: Uint8Array }

/**
 * A hot key from its stored secret: a secp256k1 secret key for Schnorr, or the 32-byte ξ for
 * ML-DSA-44/65/87. `sk` is what the signing primitive takes.
 */
export function hotKeyFromSecret(alg: string, secret: Uint8Array): HotKey {
  if (alg === SCHNORR) return { alg, secret, pk: schnorrPublicKey(secret), sk: secret };
  if (isMlDsa(alg)) { const k = mlDsaKeygen(secret, alg); return { alg, secret, pk: k.pk, sk: k.sk }; }
  throw new Error(`not a hot key algorithm: ${alg}`);
}

/** Generate a new hot key from the CSPRNG (Schnorr retries until the scalar is valid). */
export function generateHotKey(alg: string): HotKey {
  let secret = randomBytes(32);
  while (alg === SCHNORR && !isValidSecretKey(secret)) secret = randomBytes(32);
  return hotKeyFromSecret(alg, secret);
}
