// Provisional NIP-44 v3 (X-Wing) encryption envelope (`spec/nip44-v3-draft.md`).
//
// Same symmetric construction and padding as NIP-44 v2 (HKDF-SHA256, ChaCha20, HMAC-SHA256,
// padded Base64), with one-way X-Wing encapsulation (`draft-connolly-cfrg-xwing-kem-11`) and
// explicit AAD binding of `(version, alg, pk_R, ct)`.
import { chacha20 } from '@noble/ciphers/chacha.js';
import { expand as hkdfExpand, extract as hkdfExtract } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { concat, parseB64, toB64, utf8 } from './encoding.ts';
import { H } from './framing.ts';

export const NIP44_V3_VERSION = 3;
export const NIP44_V3_SALT = utf8('nip44-v3');
export const NIP44_V3_KEM_ALG = 'x-wing';
export const NIP44_V3_PK_LEN = 1216;
export const NIP44_V3_CT_LEN = 1120;
export const NIP44_V3_NONCE_LEN = 32;
export const NIP44_V3_MAC_LEN = 32;
export const NIP44_V3_MIN_PLAINTEXT_LEN = 1;
export const NIP44_V3_MAX_PLAINTEXT_LEN = 0xffffffff;
export const NIP44_V3_EXTENDED_PREFIX_THRESHOLD = 65536;
export const NIP44_V3_MIN_RAW_LEN = 1 + NIP44_V3_CT_LEN + NIP44_V3_NONCE_LEN + 34 + NIP44_V3_MAC_LEN; // 1219
export const NIP44_V3_MIN_B64_LEN = Math.ceil(NIP44_V3_MIN_RAW_LEN / 3) * 4; // 1628

export type Nip44V3ErrorCode =
  | 'invalid_plaintext_len'
  | 'invalid_public_key'
  | 'invalid_payload'
  | 'unknown_version'
  | 'invalid_mac'
  | 'invalid_padding'
  | 'invalid_utf8';

export class Nip44V3Error extends Error {
  readonly code: Nip44V3ErrorCode;
  constructor(code: Nip44V3ErrorCode) {
    super(code);
    this.name = 'Nip44V3Error';
    this.code = code;
  }
}

const utf8dec = new TextDecoder('utf-8', { fatal: true });

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** NIP-44 padded length bucket (exact JS safe-integer / BigInt arithmetic). */
export function calcPaddedLen(unpaddedLen: number): number {
  if (!Number.isInteger(unpaddedLen) || unpaddedLen < 1 || unpaddedLen > NIP44_V3_MAX_PLAINTEXT_LEN) {
    throw new Nip44V3Error('invalid_plaintext_len');
  }
  if (unpaddedLen <= 32) return 32;
  const nextPower = 2 ** (Math.floor(Math.log2(unpaddedLen - 1)) + 1);
  const chunk = nextPower <= 256 ? 32 : nextPower / 8;
  return chunk * (Math.floor((unpaddedLen - 1) / chunk) + 1);
}

/** NIP-44 padding with extended 6-byte length prefix for plaintexts >= 65536 bytes. */
export function nip44Pad(plaintext: string): Uint8Array {
  const unpadded = utf8(plaintext);
  const len = unpadded.length;
  if (len < NIP44_V3_MIN_PLAINTEXT_LEN || len > NIP44_V3_MAX_PLAINTEXT_LEN) {
    throw new Nip44V3Error('invalid_plaintext_len');
  }
  const paddedLen = calcPaddedLen(len);
  const extended = len >= NIP44_V3_EXTENDED_PREFIX_THRESHOLD;
  const prefixLen = extended ? 6 : 2;
  const out = new Uint8Array(prefixLen + paddedLen);
  const view = new DataView(out.buffer);
  if (extended) {
    view.setUint16(0, 0);
    view.setUint32(2, len);
  } else {
    view.setUint16(0, len);
  }
  out.set(unpadded, prefixLen);
  return out;
}

/** NIP-44 unpadding; rejects non-zero trailing padding bytes and invalid UTF-8. */
export function nip44Unpad(padded: Uint8Array): string {
  if (padded.length < 34) throw new Nip44V3Error('invalid_padding');
  const view = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  const firstTwo = view.getUint16(0);
  let unpaddedLen: number;
  let prefixLen: number;
  if (firstTwo === 0) {
    unpaddedLen = view.getUint32(2);
    if (unpaddedLen < NIP44_V3_EXTENDED_PREFIX_THRESHOLD) throw new Nip44V3Error('invalid_padding');
    prefixLen = 6;
  } else {
    unpaddedLen = firstTwo;
    prefixLen = 2;
  }
  if (padded.length !== prefixLen + calcPaddedLen(unpaddedLen)) {
    throw new Nip44V3Error('invalid_padding');
  }
  const body = padded.subarray(prefixLen, prefixLen + unpaddedLen);
  for (let i = prefixLen + unpaddedLen; i < padded.length; i++) {
    if (padded[i] !== 0) throw new Nip44V3Error('invalid_padding');
  }
  try {
    return utf8dec.decode(body);
  } catch {
    throw new Nip44V3Error('invalid_utf8');
  }
}

/** 32-byte AAD hash binding version, KEM algorithm, recipient public key, and KEM ciphertext. */
export function nip44V3AadHash(recipientPk: Uint8Array, kemCt: Uint8Array): Uint8Array {
  return H('nip44-v3', new Uint8Array([NIP44_V3_VERSION]), NIP44_V3_KEM_ALG, recipientPk, kemCt);
}

/** Derive `(chachaKey, chachaNonce, hmacKey)` from `(ss, nonce, aadHash)`. */
export function nip44V3MessageKeys(
  ss: Uint8Array,
  nonce: Uint8Array,
  aadHash: Uint8Array,
): { chachaKey: Uint8Array; chachaNonce: Uint8Array; hmacKey: Uint8Array } {
  const prk = hkdfExtract(sha256, ss, NIP44_V3_SALT);
  const okm = hkdfExpand(sha256, prk, concat(nonce, aadHash), 76);
  return {
    chachaKey: okm.subarray(0, 32),
    chachaNonce: okm.subarray(32, 44),
    hmacKey: okm.subarray(44, 76),
  };
}

/** Encrypt with caller-supplied 64-byte X-Wing encapsulation seed and 32-byte nonce (for vectors). */
export function nip44V3EncryptDeterministic(
  plaintext: string,
  recipientPk: Uint8Array,
  eseed: Uint8Array,
  nonce: Uint8Array,
): string {
  if (recipientPk.length !== NIP44_V3_PK_LEN) throw new Nip44V3Error('invalid_public_key');
  const padded = nip44Pad(plaintext);
  let cipherText: Uint8Array;
  let sharedSecret: Uint8Array;
  try {
    ({ cipherText, sharedSecret } = xwing.encapsulate(recipientPk, eseed));
  } catch {
    throw new Nip44V3Error('invalid_public_key');
  }
  const aad = nip44V3AadHash(recipientPk, cipherText);
  const { chachaKey, chachaNonce, hmacKey } = nip44V3MessageKeys(sharedSecret, nonce, aad);
  const ciphertext = chacha20(chachaKey, chachaNonce, padded);
  const mac = hmac(sha256, hmacKey, concat(aad, nonce, ciphertext));
  return toB64(concat(new Uint8Array([NIP44_V3_VERSION]), cipherText, nonce, ciphertext, mac));
}

/** Encrypt `plaintext` to `recipientPk` using fresh CSPRNG randomness. */
export function nip44V3Encrypt(plaintext: string, recipientPk: Uint8Array): string {
  return nip44V3EncryptDeterministic(plaintext, recipientPk, randomBytes(64), randomBytes(32));
}

/** Decrypt a NIP-44 v3 payload using the recipient's 32-byte X-Wing decapsulation seed. */
export function nip44V3Decrypt(payload: string, recipientSeed: Uint8Array): string {
  if (typeof payload !== 'string' || payload.length === 0 || payload[0] === '#') {
    throw new Nip44V3Error('unknown_version');
  }
  if (payload.length < NIP44_V3_MIN_B64_LEN) throw new Nip44V3Error('invalid_payload');
  const raw = parseB64(payload, null);
  if (!raw || raw.length < NIP44_V3_MIN_RAW_LEN) throw new Nip44V3Error('invalid_payload');
  if (raw[0] !== NIP44_V3_VERSION) throw new Nip44V3Error('unknown_version');

  const kemCt = raw.subarray(1, 1 + NIP44_V3_CT_LEN);
  const nonce = raw.subarray(1 + NIP44_V3_CT_LEN, 1 + NIP44_V3_CT_LEN + NIP44_V3_NONCE_LEN);
  const ciphertext = raw.subarray(1 + NIP44_V3_CT_LEN + NIP44_V3_NONCE_LEN, raw.length - NIP44_V3_MAC_LEN);
  const mac = raw.subarray(raw.length - NIP44_V3_MAC_LEN);

  const { publicKey, secretKey } = xwing.keygen(recipientSeed);
  const ss = xwing.decapsulate(kemCt, secretKey);
  const aad = nip44V3AadHash(publicKey, kemCt);
  const { chachaKey, chachaNonce, hmacKey } = nip44V3MessageKeys(ss, nonce, aad);
  const expected = hmac(sha256, hmacKey, concat(aad, nonce, ciphertext));
  if (!constantTimeEqual(expected, mac)) throw new Nip44V3Error('invalid_mac');

  const padded = chacha20(chachaKey, chachaNonce, ciphertext);
  return nip44Unpad(padded);
}

/** Try decrypting `payload` with each seed in `recipientSeeds` in order (for rotated `KEM_k` keys). */
export function nip44V3DecryptAny(
  payload: string,
  recipientSeeds: readonly Uint8Array[],
): { index: number; plaintext: string } {
  let lastErr: unknown = new Nip44V3Error('invalid_mac');
  for (let i = 0; i < recipientSeeds.length; i++) {
    try {
      return { index: i, plaintext: nip44V3Decrypt(payload, recipientSeeds[i]) };
    } catch (e) {
      if (e instanceof Nip44V3Error && (e.code === 'unknown_version' || e.code === 'invalid_payload')) throw e;
      lastErr = e;
    }
  }
  throw lastErr;
}
