// vectors/daily.json (§9.3, §10)
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { fromHex, hotKeyFromSecret, signDaily, Verifier, type AnchorTarget } from '../src/index.ts';
import { buildKeyState, caseEvent, loadVectors, nip01, toConfig } from './helpers.ts';

const v = loadVectors('daily.json');

describe('daily.json', () => {
  for (const [name, input] of Object.entries(v.key_state_inputs)) {
    it(`key_state ${name} rebuilds from key_state_inputs`, () =>
      assert.deepEqual(nip01(buildKeyState(input, v.key_states[name].kind)), v.key_states[name]));
  }
  for (const c of v.cases) {
    it(`${c.name} → ${c.outcome}`, () => {
      const verifier = new Verifier(toConfig(c.config));
      for (const k of c.key_states) {
        const rx = c.key_state_received_at?.[k] ?? c.now;
        verifier.offerKeyState(v.key_states[k], rx);
      }
      const anchorTime = (e: AnchorTarget) => c.anchors[e.id];
      const r = verifier.verifyDaily(caseEvent(c), c.now, anchorTime, c.received_at ?? undefined);
      assert.deepEqual(
        { outcome: r.outcome, stale: r.stale, tainted: r.tainted, conflict: r.conflict },
        { outcome: c.outcome, stale: c.stale, tainted: c.tainted, conflict: c.conflict },
      );
      if (c.signers) {
        const e = c.event;
        const rebuilt = signDaily({
          carrierSecret: fromHex(c.signers.carrier_secret),
          createdAt: e.created_at, kind: e.kind, content: e.content,
          tags: e.tags.filter((t: string[]) => t[0] !== 'pqsig'),
          pq: c.signers.pq_secret ? hotKeyFromSecret(c.signers.pq_alg, fromHex(c.signers.pq_secret)) : null,
          rand: 'deterministic',
        });
        assert.deepEqual(nip01(rebuilt), e, 'honest event does not rebuild');
      }
    });
  }
});
