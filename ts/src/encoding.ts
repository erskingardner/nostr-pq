// §1.1–1.3 Canonical hex, base64 and decimal. Every decoder returns null for anything non-canonical.
import { MAX_INT } from './constants.ts';

const utf8enc = new TextEncoder();
export const utf8 = (s: string): Uint8Array => utf8enc.encode(s);

// ---- §1.1 hex --------------------------------------------------------------------------------

export function toHex(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}

/** Canonical lowercase hex of exactly `len` bytes, or null. */
export function parseHex(s: string, len: number): Uint8Array | null {
  if (typeof s !== 'string' || s.length !== 2 * len || !/^(?:[0-9a-f]{2})*$/.test(s)) return null;
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/** For trusted inputs (test data, secrets): hex of any length, throws if not canonical. */
export function fromHex(s: string): Uint8Array {
  const b = parseHex(s, s.length / 2);
  if (!b) throw new Error(`not canonical hex: ${s.slice(0, 20)}`);
  return b;
}

// ---- §1.2 base64 -----------------------------------------------------------------------------

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_INDEX = new Map([...B64].map((c, i) => [c, i]));

export function toB64(b: Uint8Array): string {
  let s = '';
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i] << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0);
    const rem = b.length - i;
    s += B64[(n >> 18) & 63] + B64[(n >> 12) & 63];
    s += rem > 1 ? B64[(n >> 6) & 63] : '=';
    s += rem > 2 ? B64[n & 63] : '=';
  }
  return s;
}

/**
 * Canonical padded standard base64 (§1.2 rules 1–4), or null. `len` is the required decoded
 * length; pass null for "any length" (only used for the daily `pqsig` tag shape check).
 */
export function parseB64(s: string, len: number | null): Uint8Array | null {
  if (typeof s !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) return null;
  const data = s.replace(/=+$/, '');
  const out = new Uint8Array(Math.floor((data.length * 6) / 8));
  let acc = 0, bits = 0, j = 0;
  for (const c of data) {
    acc = (acc << 6) | B64_INDEX.get(c)!;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (j < out.length) out[j++] = (acc >> bits) & 0xff;
    }
    acc &= (1 << bits) - 1;
  }
  if (toB64(out) !== s) return null; // rule 3: rejects non-zero trailing bits and odd padding
  if (len !== null && out.length !== len) return null;
  return out;
}

// ---- §1.3 decimal ----------------------------------------------------------------------------

/** Canonical decimal integer in 0 … MAX_INT, or null. */
export function parseDec(s: string): number | null {
  if (typeof s !== 'string' || !/^(?:0|[1-9][0-9]*)$/.test(s)) return null;
  if (s.length > 16 || BigInt(s) > BigInt(MAX_INT)) return null;
  return Number(s);
}

// ---- small byte helpers ----------------------------------------------------------------------

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

export function bytesToBigInt(b: Uint8Array): bigint {
  return b.length === 0 ? 0n : BigInt('0x' + toHex(b));
}

/** Byte-wise lexicographic comparison (−1, 0, 1). */
export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  return Math.sign(a.length - b.length);
}
