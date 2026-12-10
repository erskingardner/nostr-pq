// §8 Signing transcripts for `rootsig` (purpose "root") and `pqsig` (purpose "hot").
import { sha256 } from '@noble/hashes/sha2.js';
import { LABEL } from './constants.ts';
import { enc } from './framing.ts';
import { serialize } from './event.ts';

export type Purpose = 'root' | 'hot';

interface Signable { pubkey: string; created_at: number; kind: number; tags: string[][]; content: string }

/** tags' = tags without any `rootsig` or `pqsig` tag, order preserved. */
export const stripSigTags = (tags: string[][]): string[][] => tags.filter((t) => t[0] !== 'rootsig' && t[0] !== 'pqsig');

/**
 * D = SHA-256(serialize(subject, created_at, kind, tags', content)), with subject = pq_id (hex)
 * for "root" and the event's own pubkey for "hot". For "root" this is the state digest.
 */
export function transcriptDigest(e: Signable, purpose: Purpose, pqIdHex?: string): Uint8Array {
  const subject = purpose === 'root' ? pqIdHex : e.pubkey;
  if (subject === undefined) throw new Error('rootsig transcript needs pq_id');
  return sha256(serialize(subject, e.created_at, e.kind, stripSigTags(e.tags), e.content));
}

/** M = enc("nostr-pq-v1/sig", P, alg, key_id_bytes, D); key_id_bytes is empty for "root". */
export function signedMessage(purpose: Purpose, alg: string, keyIdBytes: Uint8Array, D: Uint8Array): Uint8Array {
  if (purpose === 'root' && keyIdBytes.length !== 0) throw new Error('rootsig has no key_id');
  return enc(LABEL.sig, purpose, alg, keyIdBytes, D);
}
