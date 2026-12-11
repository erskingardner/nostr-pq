// Shared helpers for the vector checker. Vectors are read from ../vectors (read-only).
import { readFileSync, readdirSync } from 'node:fs';
import {
  deriveIdentity, fromHex, hotEntry, hotKeyFromSecret, kemKey, rootChainAt, signKeyState,
  type Config, type Event, type HotStatus, type Identity,
} from '../src/index.ts';

export const VECTORS_DIR = new URL('../../vectors/', import.meta.url);

// Vector files are trusted test data, so JSON.parse is fine for them. Untrusted event text
// (`event_json`) is never passed through JSON.parse; it goes to the library's strict parser.
export const loadVectors = (name: string): any => JSON.parse(readFileSync(new URL(name, VECTORS_DIR), 'utf8'));
export const vectorFiles = (): string[] => readdirSync(VECTORS_DIR).filter((f) => f.endsWith('.json')).sort();

export const toConfig = (c: { kind_key_state: number; sunset: Record<string, number>; hot_algs: string[] }): Config =>
  ({ kindKeyState: c.kind_key_state, sunset: { ...c.sunset }, hotAlgs: [...c.hot_algs] });

/** The event under test: raw text when the case has `event_json`, else the parsed object. */
export const caseEvent = (c: { event?: unknown; event_json?: string }): unknown => c.event_json ?? c.event;

/** Plain-object copy of an event with only the NIP-01 fields, for byte-exact comparison. */
export const nip01 = (e: Event) => ({ id: e.id, pubkey: e.pubkey, created_at: e.created_at, kind: e.kind, tags: e.tags, content: e.content, sig: e.sig });

const identities = new Map<string, Identity>();
export function identityFor(pqSeed: string, standbySeed: string | null, chainLen: number): Identity {
  const k = `${pqSeed}/${standbySeed}/${chainLen}`;
  if (!identities.has(k)) identities.set(k, deriveIdentity(fromHex(pqSeed), standbySeed ? fromHex(standbySeed) : null, chainLen));
  return identities.get(k)!;
}

/** Rebuild a key-state from a vector `input` (vectors/README.md, keystate-valid.json). */
export function buildKeyState(input: any, kindKeyState: number): Event {
  const id = identityFor(input.pq_seed, input.standby_seed, input.chain_len);
  const { rootSk, ...chain } = rootChainAt(id, input.root_epoch);
  const hot = input.hot.map((h: any) => hotEntry(h.alg, hotKeyFromSecret(h.alg, fromHex(h.secret)).pk, h.status as HotStatus, h.time));
  return signKeyState({
    body: {
      ...chain,
      seq: input.seq,
      home: fromHex(input.home),
      kem: input.kem_index === null ? null : kemKey(fromHex(input.pq_seed), input.kem_index).pk,
      hotMin: input.hot_min,
      hot,
    },
    createdAt: input.created_at,
    rootSk,
    hostSecret: fromHex(input.host_secret),
    kindKeyState,
    rand: input.randomness === null ? 'deterministic' : fromHex(input.randomness),
  });
}
