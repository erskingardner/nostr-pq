// §3 Framing: enc() and H().
import { sha256 } from '@noble/hashes/sha2.js';
import { concat, utf8 } from './encoding.ts';

export function u32be(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n);
  return b;
}

export function u64be(n: number | bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}

/** A field is raw bytes, or an ASCII/UTF-8 string (labels, purposes, alg ids). */
export type Field = Uint8Array | string;
const bytes = (f: Field): Uint8Array => (typeof f === 'string' ? utf8(f) : f);

/** enc(x_1, …, x_n) = u32be(len(x_1)) ‖ x_1 ‖ … */
export function enc(...fields: Field[]): Uint8Array {
  return concat(...fields.flatMap((f) => { const b = bytes(f); return [u32be(b.length), b]; }));
}

/** H(label, x_1, …, x_n) = SHA-256(enc(label, x_1, …, x_n)) */
export function H(label: string, ...fields: Field[]): Uint8Array {
  return sha256(enc(label, ...fields));
}
