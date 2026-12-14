// Client-side replaceable-event resolution across multiple device keys (wire §14 #3,
// XX.md Open Question 3).
//
// Upgraded clients merge replaceable events (`kind: 0`, `3`, `10000..20000` excluding
// `kindKeyState`, and addressable `30000..40000`) per `(pq_id, kind[, d])`:
// 1. Keep only events attributed to a `pq_id` with outcome `valid` or `valid_historical`.
// 2. Pick the highest `created_at`; on a tie, pick the lowest `id` lexicographically (NIP-01).
import type { Event } from './event.ts';
import { verifyDaily, type AnchoredBefore, type StateView } from './daily.ts';

export type ReplaceableSlot =
  | { type: 'regular'; kind: number }
  | { type: 'addressable'; kind: number; d: string };

/** Canonical string key for a `(pqId, slot)` pair, suitable for a `Map`. */
export function slotKey(pqId: string, slot: ReplaceableSlot): string {
  return slot.type === 'regular' ? `${pqId}:${slot.kind}` : `${pqId}:${slot.kind}:${slot.d}`;
}

/** Return the replaceable slot an event occupies, or null for non-replaceable / key-state events. */
export function replaceableSlot(event: Event, kindKeyState: number): ReplaceableSlot | null {
  if (event.kind === kindKeyState) return null;
  if (event.kind === 0 || event.kind === 3 || (event.kind >= 10_000 && event.kind < 20_000)) {
    return { type: 'regular', kind: event.kind };
  }
  if (event.kind >= 30_000 && event.kind < 40_000) {
    const dTag = event.tags.find((t) => t[0] === 'd');
    return { type: 'addressable', kind: event.kind, d: dTag?.[1] ?? '' };
  }
  return null;
}

const beats = (candidate: Event, current: Event): boolean =>
  candidate.created_at !== current.created_at
    ? candidate.created_at > current.created_at
    : candidate.id < current.id;

/**
 * Resolve the winning replaceable event per `(pqId, slot)` from candidate events against `view`.
 * Keys in the returned `Map` are produced by `slotKey(pqId, slot)`.
 */
export function resolveReplaceable(
  view: StateView,
  events: Iterable<Event>,
  now: number,
  anchoredBefore: AnchoredBefore = () => false,
): Map<string, Event> {
  const winners = new Map<string, Event>();
  for (const ev of events) {
    const slot = replaceableSlot(ev, view.config.kindKeyState);
    if (!slot) continue;
    const r = verifyDaily(view, ev, now, anchoredBefore);
    if ((r.outcome !== 'valid' && r.outcome !== 'valid_historical') || r.pqId === null) continue;
    const key = slotKey(r.pqId, slot);
    const cur = winners.get(key);
    if (!cur || beats(ev, cur)) winners.set(key, ev);
  }
  return winners;
}
