// §1.4 NIP-01 serialization and event id; §9.1 step 1 (NIP-01 validity); outer signing.
import { sha256 } from '@noble/hashes/sha2.js';
import { MAX_INT } from './constants.ts';
import { fromHex, parseHex, toHex, utf8 } from './encoding.ts';
import { isValidXOnly, schnorrPublicKey, schnorrSign, schnorrVerify, type Rand } from './algs.ts';
import { JsonError, JsonNumber, parseJsonStrict, type Json } from './json.ts';

export interface Event {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
}
export type UnsignedEvent = Omit<Event, 'id' | 'sig'>;

// ---- §1.4 serialization ------------------------------------------------------------------------

const ESCAPES: Record<string, string> = { '"': '\\"', '\\': '\\\\', '\b': '\\b', '\t': '\\t', '\n': '\\n', '\f': '\\f', '\r': '\\r' };

/** A JSON string literal escaped exactly as §1.4 says; every other code point is raw. */
function jsonString(s: string): string {
  if (!s.isWellFormed()) throw new Error('unpaired surrogate');
  return '"' + s.replace(/["\\\u0000-\u001f]/g, (c) => ESCAPES[c] ?? '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')) + '"';
}

function jsonInt(n: number): string {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error(`not an integer in 0 … MAX_INT: ${n}`);
  return String(n);
}

/** serialize(pubkey_hex, created_at, kind, tags, content) as UTF-8 bytes. */
export function serialize(pubkey: string, createdAt: number, kind: number, tags: string[][], content: string): Uint8Array {
  const t = '[' + tags.map((tag) => '[' + tag.map(jsonString).join(',') + ']').join(',') + ']';
  return utf8(`[0,${jsonString(pubkey)},${jsonInt(createdAt)},${jsonInt(kind)},${t},${jsonString(content)}]`);
}

export function eventId(e: UnsignedEvent): string {
  return toHex(sha256(serialize(e.pubkey, e.created_at, e.kind, e.tags, e.content)));
}

/** Compute `id` and the outer BIP-340 `sig` (§8.1 last step). `pubkey` is taken from `secret`. */
export function finalizeEvent(e: Omit<UnsignedEvent, 'pubkey'>, secret: Uint8Array, rand: Rand = 'hedged'): Event {
  const pubkey = toHex(schnorrPublicKey(secret));
  const id = eventId({ ...e, pubkey });
  const sig = toHex(schnorrSign(secret, fromHex(id), rand));
  return { id, pubkey, created_at: e.created_at, kind: e.kind, tags: e.tags, content: e.content, sig };
}

// ---- §9.1 step 1: NIP-01 validity ---------------------------------------------------------------

export type Nip01Code = 'bad_event_json' | 'bad_event_id' | 'bad_event_sig';

/**
 * Validate an event given as raw JSON text (string or UTF-8 bytes, parsed strictly) or as an
 * already-parsed object. Returns a clean `Event` or the first failing NIP-01 code.
 */
export function checkNip01(input: unknown): { event: Event } | { code: Nip01Code } {
  const event = toEvent(input);
  if (!event) return { code: 'bad_event_json' };
  if (!parseHex(event.id, 32) || eventId(event) !== event.id) return { code: 'bad_event_id' };
  const pk = parseHex(event.pubkey, 32);
  const sig = parseHex(event.sig, 64);
  if (!pk || !isValidXOnly(pk) || !sig || !schnorrVerify(pk, fromHex(event.id), sig)) return { code: 'bad_event_sig' };
  return { event };
}

const EVENT_KEYS = ['content', 'created_at', 'id', 'kind', 'pubkey', 'sig', 'tags'];

/**
 * The `bad_event_json` check: exactly the seven NIP-01 keys, types, plain-digit integers in
 * range, and no unpaired surrogates anywhere. Repeated keys are rejected by the strict parser.
 */
export function toEvent(input: unknown): Event | null {
  let v: unknown = input;
  if (input instanceof Uint8Array) {
    try { v = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(input); } catch { return null; }
  }
  if (typeof v === 'string') {
    try { v = parseJsonStrict(v); } catch (e) { if (e instanceof JsonError) return null; throw e; }
  }
  if (!isPlainObject(v) || !allStringsWellFormed(v)) return null;
  if (Object.keys(v).sort().join() !== EVENT_KEYS.join()) return null;
  const { id, pubkey, sig, content, created_at, kind, tags } = v as Record<string, unknown>;
  if (![id, pubkey, sig, content].every((s) => typeof s === 'string')) return null;
  const createdAt = toInt(created_at, MAX_INT);
  const k = toInt(kind, 65535);
  if (createdAt === null || k === null) return null;
  if (!Array.isArray(tags) || !tags.every((t) => Array.isArray(t) && t.length > 0 && t.every((x) => typeof x === 'string'))) return null;
  return {
    id: id as string, pubkey: pubkey as string, created_at: createdAt, kind: k,
    tags: (tags as string[][]).map((t) => [...t]), content: content as string, sig: sig as string,
  };
}

/**
 * An integer in 0 … max. From the strict parser: a literal of plain digits (no sign, fraction or
 * exponent). From a caller's parsed object: a safe-integer JS number that is not −0.
 */
function toInt(x: unknown, max: number): number | null {
  if (x instanceof JsonNumber) return /^(?:0|[1-9][0-9]*)$/.test(x.text) && BigInt(x.text) <= BigInt(max) ? Number(x.text) : null;
  if (typeof x === 'number' && Number.isSafeInteger(x) && x >= 0 && !Object.is(x, -0) && x <= max) return x;
  return null;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function allStringsWellFormed(v: unknown): boolean {
  if (typeof v === 'string') return v.isWellFormed();
  if (Array.isArray(v)) return v.every(allStringsWellFormed);
  if (isPlainObject(v)) return Object.entries(v).every(([k, x]) => k.isWellFormed() && allStringsWellFormed(x as Json));
  return true;
}
